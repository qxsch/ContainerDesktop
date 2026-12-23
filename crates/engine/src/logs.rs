//! Streaming container logs, split into lines and flushed in small batches.

use crate::client::Engine;
use bollard::container::LogOutput;
use bollard::query_parameters as qp;
use cd_models::{LogBatch, LogLine};
use futures_util::StreamExt;
use std::time::Duration;
use tokio::task::JoinHandle;

#[derive(Default)]
struct Splitter {
    partial: String,
}

impl Splitter {
    fn push(&mut self, chunk: &[u8], stderr: bool, timestamps: bool, out: &mut Vec<LogLine>) {
        self.partial.push_str(&String::from_utf8_lossy(chunk));
        while let Some(pos) = self.partial.find('\n') {
            let line: String = self.partial.drain(..=pos).collect();
            out.push(make_line(line.trim_end_matches(['\n', '\r']), stderr, timestamps));
        }
    }

    fn finish(&mut self, stderr: bool, timestamps: bool, out: &mut Vec<LogLine>) {
        if !self.partial.is_empty() {
            let line = std::mem::take(&mut self.partial);
            out.push(make_line(line.trim_end_matches('\r'), stderr, timestamps));
        }
    }
}

fn make_line(raw: &str, stderr: bool, timestamps: bool) -> LogLine {
    if timestamps {
        if let Some((ts, rest)) = raw.split_once(' ') {
            if ts.len() >= 20 && ts.as_bytes()[0].is_ascii_digit() && ts.contains('T') {
                return LogLine { ts: Some(ts.to_string()), text: rest.to_string(), stderr };
            }
        }
    }
    LogLine { ts: None, text: raw.to_string(), stderr }
}

/// A finite snapshot, independent of the UI's long-lived follow streams.
pub async fn recent(engine: &Engine, id: &str, tail: u32) -> anyhow::Result<Vec<LogLine>> {
    let options = qp::LogsOptionsBuilder::default()
        .stdout(true)
        .stderr(true)
        .timestamps(true)
        .follow(false)
        .tail(&tail.to_string())
        .build();
    let mut stream = engine.docker().logs(id, Some(options));
    let mut stdout = Splitter::default();
    let mut stderr = Splitter::default();
    let mut lines = Vec::new();
    let mut bytes = 0;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        bytes += chunk.as_ref().len();
        anyhow::ensure!(bytes <= 256 * 1024, "Log snapshot too large; reduce tail");
        let err = matches!(chunk, LogOutput::StdErr { .. });
        let split = if err { &mut stderr } else { &mut stdout };
        split.push(chunk.as_ref(), err, true, &mut lines);
    }
    stdout.finish(false, true, &mut lines);
    stderr.finish(true, true, &mut lines);
    Ok(lines)
}

pub fn spawn<F>(
    engine: Engine,
    id: String,
    stream_id: String,
    tail: Option<u32>,
    timestamps: bool,
    emit: F,
) -> JoinHandle<()>
where
    F: Fn(LogBatch) + Send + Sync + 'static,
{
    tokio::spawn(async move {
        let tail = tail.map(|n| n.to_string()).unwrap_or_else(|| "all".to_string());
        let opts = qp::LogsOptionsBuilder::default()
            .stdout(true)
            .stderr(true)
            .follow(true)
            .timestamps(timestamps)
            .tail(&tail)
            .build();
        let docker = engine.docker().clone();
        let mut stream = Box::pin(docker.logs(&id, Some(opts)));

        let (mut out_split, mut err_split) = (Splitter::default(), Splitter::default());
        let mut pending: Vec<LogLine> = Vec::new();
        let mut tick = tokio::time::interval(Duration::from_millis(60));

        loop {
            tokio::select! {
                item = stream.next() => match item {
                    Some(Ok(LogOutput::StdErr { message })) =>
                        err_split.push(&message, true, timestamps, &mut pending),
                    Some(Ok(LogOutput::StdOut { message } | LogOutput::Console { message })) =>
                        out_split.push(&message, false, timestamps, &mut pending),
                    Some(Ok(_)) => {}
                    Some(Err(e)) => {
                        pending.push(LogLine {
                            ts: None,
                            text: format!("[log stream error: {e}]"),
                            stderr: true,
                        });
                        break;
                    }
                    None => break,
                },
                _ = tick.tick() => {
                    if !pending.is_empty() {
                        emit(LogBatch {
                            stream_id: stream_id.clone(),
                            lines: std::mem::take(&mut pending),
                            ended: false,
                        });
                    }
                }
            }
        }

        out_split.finish(false, timestamps, &mut pending);
        err_split.finish(true, timestamps, &mut pending);
        emit(LogBatch { stream_id, lines: pending, ended: true });
    })
}
