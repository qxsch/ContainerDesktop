//! The Windows end of the engine connection: a named pipe that the Docker CLI and this app connect to,
//! with every connection relayed to the engine socket inside the backend distribution.
//!
//! The relay reaches the engine socket without any TCP port: preferably over a Hyper-V socket (`hvsock`),
//! otherwise with `wsl.exe --exec nc -N -U`, which is slower (starting `wsl.exe` takes a moment, so a few
//! connections are kept ready) and only learns that the engine closed a connection once `nc` has exited. The pipe
//! is only open to the account that created it (and administrators).

#[cfg(windows)]
use super::proxy::{self, Rewrite};
use futures_util::future::BoxFuture;
use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::task::JoinHandle;

/// The pipe the Docker CLI uses when no other host is configured.
pub const PIPE_NAME: &str = r"\\.\pipe\docker_engine";
/// The same pipe as a Docker endpoint, for contexts.
pub const PIPE_ENDPOINT: &str = "npipe:////./pipe/docker_engine";

const SOCKET: &str = "/var/run/docker.sock";
/// Connections to the engine kept ready, so a new client does not wait for `wsl.exe` to start.
const WARM: usize = 2;

pub trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}

/// Opens connections to the engine.
pub trait Dialer: Send + Sync + 'static {
    fn dial(&self) -> BoxFuture<'_, io::Result<Box<dyn Duplex>>>;
}

/// A connection to the engine socket: the standard streams of a `nc` that `wsl.exe` runs in the distribution.
pub struct GuestConn {
    child: Child,
    /// Dropped to tell the engine that the client has nothing more to send.
    stdin: Option<ChildStdin>,
    stdout: ChildStdout,
    started: Instant,
}

impl GuestConn {
    fn spawn(distro: &str) -> io::Result<GuestConn> {
        let mut cmd = Command::new("wsl.exe");
        cmd.args(["-d", distro, "--user", "root", "--exec", "/usr/bin/nc", "-N", "-U", SOCKET])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        let mut child = cmd.spawn()?;
        let stdin = child.stdin.take().ok_or_else(|| io::Error::other("no stdin"))?;
        let stdout = child.stdout.take().ok_or_else(|| io::Error::other("no stdout"))?;
        Ok(GuestConn { child, stdin: Some(stdin), stdout, started: Instant::now() })
    }

    fn exited(&mut self) -> bool {
        !matches!(self.child.try_wait(), Ok(None))
    }
}

impl AsyncRead for GuestConn {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

impl AsyncWrite for GuestConn {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.stdin.as_mut() {
            Some(stdin) => Pin::new(stdin).poll_write(cx, buf),
            None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.stdin.as_mut() {
            Some(stdin) => Pin::new(stdin).poll_flush(cx),
            None => Poll::Ready(Ok(())),
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Closing the handle is what ends the child's input; shutting a tokio ChildStdin down does nothing.
        self.stdin = None;
        Poll::Ready(Ok(()))
    }
}

/// Dials the engine in a WSL distribution, keeping a couple of connections warm.
pub struct WslDialer {
    distro: String,
    idle: Mutex<VecDeque<GuestConn>>,
}

impl WslDialer {
    pub fn new(distro: &str) -> Arc<Self> {
        Arc::new(WslDialer { distro: distro.to_string(), idle: Mutex::new(VecDeque::new()) })
    }

    /// Keeps `WARM` connections ready until the returned task is aborted.
    pub fn keep_warm(self: &Arc<Self>) -> JoinHandle<()> {
        let dialer = self.clone();
        tokio::spawn(async move {
            let mut failures = 0u32;
            loop {
                let (missing, died_young) = {
                    let mut idle = dialer.idle.lock().unwrap();
                    let mut young = 0;
                    idle.retain_mut(|c| {
                        let gone = c.exited();
                        if gone && c.started.elapsed() < Duration::from_secs(3) {
                            young += 1;
                        }
                        !gone
                    });
                    (WARM.saturating_sub(idle.len()), young)
                };
                failures = if died_young > 0 { failures.saturating_add(1) } else if missing == 0 { 0 } else { failures };
                if missing > 0 {
                    match GuestConn::spawn(&dialer.distro) {
                        Ok(conn) => dialer.idle.lock().unwrap().push_back(conn),
                        Err(_) => failures = failures.saturating_add(1),
                    }
                }
                // A distribution that is not ready makes every connection die at once: slow down then.
                let wait = Duration::from_millis(400u64 << failures.min(5)).min(Duration::from_secs(10));
                tokio::time::sleep(wait).await;
            }
        })
    }

    pub fn clear(&self) {
        self.idle.lock().unwrap().clear();
    }

    fn take(&self) -> io::Result<GuestConn> {
        loop {
            let ready = self.idle.lock().unwrap().pop_front();
            match ready {
                Some(mut conn) => {
                    if !conn.exited() {
                        return Ok(conn);
                    }
                }
                None => return GuestConn::spawn(&self.distro),
            }
        }
    }
}

impl Dialer for WslDialer {
    fn dial(&self) -> BoxFuture<'_, io::Result<Box<dyn Duplex>>> {
        Box::pin(async move { Ok(Box::new(self.take()?) as Box<dyn Duplex>) })
    }
}

/// A running relay. Dropping it closes the pipe and the connections kept ready.
pub struct Relay {
    accept: JoinHandle<()>,
    warm: Option<JoinHandle<()>>,
    dialer: Option<Arc<WslDialer>>,
}

impl Relay {
    /// Serves `pipe` until dropped, reaching the engine through `wsl.exe` and `nc`. Fails when another process
    /// already serves a pipe of that name.
    #[cfg(windows)]
    pub fn start_wsl(pipe: &str, distro: &str, opts: Rewrite) -> io::Result<Relay> {
        let dialer = WslDialer::new(distro);
        let warm = dialer.keep_warm();
        let accept = serve_pipe(pipe, dialer.clone(), opts)?;
        Ok(Relay { accept, warm: Some(warm), dialer: Some(dialer) })
    }

    /// Serves `pipe` until dropped, reaching the engine through a Hyper-V socket.
    #[cfg(windows)]
    pub fn start_hvsock(pipe: &str, dialer: Arc<super::hvsock::HvDialer>, opts: Rewrite) -> io::Result<Relay> {
        let accept = serve_pipe(pipe, dialer, opts)?;
        Ok(Relay { accept, warm: None, dialer: None })
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.accept.abort();
        if let Some(warm) = &self.warm {
            warm.abort();
        }
        if let Some(dialer) = &self.dialer {
            dialer.clear();
        }
    }
}

/// Accepts connections on a named pipe and relays each to the engine.
#[cfg(windows)]
pub fn serve_pipe(name: &str, dialer: Arc<dyn Dialer>, opts: Rewrite) -> io::Result<JoinHandle<()>> {
    use tokio::net::windows::named_pipe::{PipeMode, ServerOptions};

    // Message mode is what lets the Go-based Docker CLI half-close its end (it sends an empty message), which is
    // how `docker run -i` tells a container that its input is complete.
    let create = |first: bool| {
        let mut options = ServerOptions::new();
        options.pipe_mode(PipeMode::Message).reject_remote_clients(true).first_pipe_instance(first);
        options
    };
    let mut server = create(true).create(name)?;
    let name = name.to_string();
    Ok(tokio::spawn(async move {
        loop {
            if server.connect().await.is_err() {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            let next = loop {
                match create(false).create(&name) {
                    Ok(next) => break next,
                    Err(_) => tokio::time::sleep(Duration::from_secs(1)).await,
                }
            };
            let client = std::mem::replace(&mut server, next);
            let (dialer, opts) = (dialer.clone(), opts.clone());
            tokio::spawn(async move {
                if let Ok(guest) = dialer.dial().await {
                    let _ = proxy::serve(client, guest, opts).await;
                }
            });
        }
    }))
}

/// Whether some process already serves the pipe.
#[cfg(windows)]
pub fn pipe_in_use(name: &str) -> bool {
    use tokio::net::windows::named_pipe::ClientOptions;
    match ClientOptions::new().open(name) {
        Ok(_) => true,
        // All instances busy means a server exists too.
        Err(e) => e.raw_os_error() == Some(231),
    }
}

/// Asks the engine behind the pipe `GET /_ping`, the same check the Docker CLI makes.
#[cfg(windows)]
pub async fn ping(name: &str) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::windows::named_pipe::ClientOptions;

    let mut client = ClientOptions::new().open(name)?;
    client.write_all(b"GET /_ping HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n\r\n").await?;
    let mut answer = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut answer))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "the engine did not answer"))??;
    let text = String::from_utf8_lossy(&answer);
    if text.starts_with("HTTP/1.1 200") && text.trim_end().ends_with("OK") {
        Ok(())
    } else {
        Err(io::Error::other("the engine did not answer the ping"))
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::windows::named_pipe::ClientOptions;

    /// Answers every connection with the request it received, as a stand-in for the engine.
    struct Echo;

    impl Dialer for Echo {
        fn dial(&self) -> BoxFuture<'_, io::Result<Box<dyn Duplex>>> {
            Box::pin(async {
                let (near, mut far) = tokio::io::duplex(1 << 16);
                tokio::spawn(async move {
                    let mut request = vec![0u8; 4096];
                    if let Ok(n) = far.read(&mut request).await {
                        let _ = far.write_all(&request[..n]).await;
                    }
                });
                Ok(Box::new(near) as Box<dyn Duplex>)
            })
        }
    }

    #[tokio::test]
    async fn a_pipe_client_reaches_the_engine_and_a_second_server_is_refused() {
        let name = format!(r"\\.\pipe\cd-relay-test-{}", std::process::id());
        let opts = Rewrite { distro: Some("d".to_string()), host_gateway: true, ..Default::default() };
        let accept = serve_pipe(&name, Arc::new(Echo), opts.clone()).unwrap();
        assert!(serve_pipe(&name, Arc::new(Echo), opts).is_err());

        let mut client = ClientOptions::new().open(&name).unwrap();
        let request = b"GET /_ping HTTP/1.1\r\nHost: d\r\n\r\n";
        client.write_all(request).await.unwrap();
        let mut answer = vec![0u8; request.len()];
        client.read_exact(&mut answer).await.unwrap();
        assert_eq!(answer, request);
        accept.abort();
    }
}
