//! Running commands inside containers: captured one-shot commands and interactive terminals.

use crate::client::Engine;
use anyhow::{anyhow, Result};
use base64::Engine as _;
use bollard::container::LogOutput;
use bollard::exec::{CreateExecOptions, ResizeExecOptions, StartExecResults};
use cd_models::ExecOutput;
use futures_util::StreamExt;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

#[derive(Debug, Default)]
pub struct ExecResult {
    pub code: i64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl ExecResult {
    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).to_string()
    }

    pub fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).to_string()
    }

    pub fn ok(self) -> Result<Self> {
        if self.code == 0 {
            Ok(self)
        } else {
            let msg = self.stderr_text();
            let msg = msg.trim();
            Err(anyhow!("{}", if msg.is_empty() { format!("command exited with code {}", self.code) } else { msg.to_string() }))
        }
    }
}

impl Engine {
    /// Runs a command without a terminal and collects its output.
    pub async fn exec_capture(
        &self,
        container: &str,
        cmd: &[&str],
        stdin: Option<Vec<u8>>,
    ) -> Result<ExecResult> {
        match stdin {
            Some(data) => {
                let len = data.len() as u64;
                self.exec_pipe(container, cmd, len, std::io::Cursor::new(data)).await
            }
            None => self.exec_run(container, cmd, None).await,
        }
    }

    /// Feeds exactly `len` bytes from `source` to the command's stdin.
    ///
    /// The engine connection cannot half-close stdin on a Windows named pipe, so the command
    /// never sees EOF. `head -c <len>` ends the stream itself once all bytes arrived.
    pub async fn exec_pipe<R>(&self, container: &str, cmd: &[&str], len: u64, source: R) -> Result<ExecResult>
    where
        R: tokio::io::AsyncRead + Send + Unpin + 'static,
    {
        let mut wrapped: Vec<String> = vec![
            "sh".into(),
            "-c".into(),
            "n=\"$1\"; shift; head -c \"$n\" | \"$@\"".into(),
            "sh".into(),
            len.to_string(),
        ];
        wrapped.extend(cmd.iter().map(|s| s.to_string()));
        let refs: Vec<&str> = wrapped.iter().map(|s| s.as_str()).collect();
        self.exec_run(container, &refs, Some((len, Box::new(source)))).await
    }

    async fn exec_run(
        &self,
        container: &str,
        cmd: &[&str],
        stdin: Option<(u64, Box<dyn tokio::io::AsyncRead + Send + Unpin>)>,
    ) -> Result<ExecResult> {
        let docker = self.docker();
        let options = CreateExecOptions {
            attach_stdin: Some(stdin.is_some()),
            attach_stdout: Some(true),
            attach_stderr: Some(true),
            cmd: Some(cmd.iter().map(|s| s.to_string()).collect()),
            ..Default::default()
        };
        let created = docker.create_exec(container, options).await?;
        let mut result = ExecResult::default();

        if let StartExecResults::Attached { mut output, mut input } = docker.start_exec(&created.id, None).await? {
            let writer = stdin.map(|(len, mut source)| {
                tokio::spawn(async move {
                    let mut sent = tokio::io::copy(&mut (&mut source).take(len), &mut input).await.unwrap_or(0);
                    // a short source would leave `head` waiting forever, so pad it
                    while sent < len {
                        let pad = vec![0u8; (len - sent).min(64 * 1024) as usize];
                        if input.write_all(&pad).await.is_err() {
                            break;
                        }
                        sent += pad.len() as u64;
                    }
                    let _ = input.flush().await;
                })
            });
            drain(&mut output, &mut result).await?;
            if let Some(writer) = writer {
                writer.abort();
            }
        }

        for _ in 0..50 {
            let inspect = docker.inspect_exec(&created.id).await?;
            if inspect.running != Some(true) {
                result.code = inspect.exit_code.unwrap_or(0);
                return Ok(result);
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        Err(anyhow!("the command did not finish"))
    }
}

async fn drain(
    output: &mut (impl futures_util::Stream<Item = Result<LogOutput, bollard::errors::Error>> + Unpin),
    result: &mut ExecResult,
) -> Result<()> {
    while let Some(item) = output.next().await {
        match item? {
            LogOutput::StdErr { message } => result.stderr.extend_from_slice(&message),
            LogOutput::StdOut { message } | LogOutput::Console { message } => result.stdout.extend_from_slice(&message),
            _ => {}
        }
    }
    Ok(())
}

/// An interactive terminal attached to a container.
pub struct Terminal {
    exec_id: String,
    engine: Engine,
    input: mpsc::UnboundedSender<Vec<u8>>,
    tasks: Vec<JoinHandle<()>>,
    cleanup: Arc<Cleanup>,
}

const SHELL_SCRIPT: &str = "if command -v bash >/dev/null 2>&1; then exec bash; else exec sh; fi";

/// What a terminal runs inside the container. The default is bash when the container has it, otherwise sh.
#[derive(Debug, Clone, Default)]
pub struct TerminalCommand {
    pub cmd: Vec<String>,
    /// Extra `NAME=value` entries on top of the terminal type.
    pub env: Vec<String>,
    pub working_dir: Option<String>,
}

/// Work that runs once when a terminal ends: when its process exits or when it is closed, whichever comes first.
pub type CleanupFn = Box<dyn FnOnce() + Send + 'static>;

struct Cleanup(Mutex<Option<CleanupFn>>);

impl Cleanup {
    fn run(&self) {
        let work = self.0.lock().unwrap().take();
        if let Some(work) = work {
            work();
        }
    }
}

impl Terminal {
    pub async fn start<F>(
        engine: &Engine,
        container: &str,
        session: String,
        cols: u16,
        rows: u16,
        emit: F,
    ) -> Result<Terminal>
    where
        F: Fn(ExecOutput) + Send + Sync + 'static,
    {
        Self::start_with(engine, container, session, cols, rows, TerminalCommand::default(), None, emit).await
    }

    /// Like [`Terminal::start`], with the command to run and work to do once the terminal is over.
    #[allow(clippy::too_many_arguments)]
    pub async fn start_with<F>(
        engine: &Engine,
        container: &str,
        session: String,
        cols: u16,
        rows: u16,
        command: TerminalCommand,
        cleanup: Option<CleanupFn>,
        emit: F,
    ) -> Result<Terminal>
    where
        F: Fn(ExecOutput) + Send + Sync + 'static,
    {
        let docker = engine.docker().clone();
        let mut env = vec!["TERM=xterm-256color".to_string(), "COLORTERM=truecolor".to_string()];
        env.extend(command.env);
        let cmd = if command.cmd.is_empty() {
            vec!["sh".to_string(), "-c".to_string(), SHELL_SCRIPT.to_string()]
        } else {
            command.cmd
        };
        let options = CreateExecOptions {
            attach_stdin: Some(true),
            attach_stdout: Some(true),
            attach_stderr: Some(true),
            tty: Some(true),
            env: Some(env),
            working_dir: command.working_dir,
            cmd: Some(cmd),
            ..Default::default()
        };
        let created = docker.create_exec(container, options).await?;
        let started = docker.start_exec(&created.id, None).await?;
        let StartExecResults::Attached { mut output, mut input } = started else {
            return Err(anyhow!("the terminal could not be attached"));
        };
        let _ = docker
            .resize_exec(&created.id, ResizeExecOptions { width: cols, height: rows })
            .await;

        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let writer = tokio::spawn(async move {
            while let Some(bytes) = rx.recv().await {
                if input.write_all(&bytes).await.is_err() || input.flush().await.is_err() {
                    break;
                }
            }
        });

        let cleanup = Arc::new(Cleanup(Mutex::new(cleanup)));
        let reader_cleanup = cleanup.clone();
        let exec_id = created.id.clone();
        let reader_docker = docker.clone();
        let reader = tokio::spawn(async move {
            let mut buffer: Vec<u8> = Vec::new();
            let mut tick = tokio::time::interval(Duration::from_millis(12));
            let flush = |buffer: &mut Vec<u8>| {
                if !buffer.is_empty() {
                    emit(ExecOutput {
                        session: session.clone(),
                        data: base64::engine::general_purpose::STANDARD.encode(&*buffer),
                        ended: false,
                        exit_code: None,
                    });
                    buffer.clear();
                }
            };
            loop {
                tokio::select! {
                    item = output.next() => match item {
                        Some(Ok(LogOutput::StdOut { message } | LogOutput::StdErr { message } | LogOutput::Console { message })) => {
                            buffer.extend_from_slice(&message);
                            if buffer.len() >= 16 * 1024 {
                                flush(&mut buffer);
                            }
                        }
                        Some(Ok(_)) => {}
                        Some(Err(_)) | None => break,
                    },
                    _ = tick.tick() => flush(&mut buffer),
                }
            }
            flush(&mut buffer);
            let mut exit_code = None;
            for _ in 0..25 {
                if let Ok(inspect) = reader_docker.inspect_exec(&exec_id).await {
                    if inspect.running != Some(true) {
                        exit_code = inspect.exit_code;
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            emit(ExecOutput { session: session.clone(), data: String::new(), ended: true, exit_code });
            reader_cleanup.run();
        });

        Ok(Terminal { exec_id: created.id, engine: engine.clone(), input: tx, tasks: vec![writer, reader], cleanup })
    }

    pub fn write(&self, bytes: Vec<u8>) {
        let _ = self.input.send(bytes);
    }

    pub async fn resize(&self, cols: u16, rows: u16) {
        let _ = self
            .engine
            .docker()
            .resize_exec(&self.exec_id, ResizeExecOptions { width: cols, height: rows })
            .await;
    }

    pub fn close(&self) {
        for task in &self.tasks {
            task.abort();
        }
        self.cleanup.run();
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        self.close();
    }
}
