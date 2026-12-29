//! A newline-delimited JSON-RPC 2.0 MCP client over a guest stdio pipe.

use super::{Out, Pipe};
use anyhow::{bail, Result};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc, Mutex,
    },
    time::{Duration, Instant},
};

pub(super) const PROTOCOL: &str = "2025-11-25";
const SUPPORTED: [&str; 4] = [PROTOCOL, "2025-06-18", "2025-03-26", "2024-11-05"];
pub(super) const MAX_LINE: usize = 4 << 20;
const STDERR_TAIL: usize = 4096;
const MAX_PAGES: usize = 16;
pub(super) const MAX_TOOLS: usize = 128;
/// How long a server gets to exit after its stdin closes.
const GRACE: Duration = Duration::from_secs(3);

type Reply = mpsc::SyncSender<Result<Value, String>>;

#[derive(Default)]
struct Inner {
    pending: HashMap<u64, Reply>,
    exited: Option<String>,
    stderr: Vec<u8>,
    stop_at: Option<Instant>,
}

pub(super) struct Client {
    input: mpsc::Sender<Option<Vec<u8>>>,
    inner: Arc<Mutex<Inner>>,
    changed: Arc<AtomicBool>,
    cancel: Arc<AtomicBool>,
    next: AtomicU64,
    tools_capability: bool,
}

fn send(input: &mpsc::Sender<Option<Vec<u8>>>, message: &Value) -> bool {
    let mut line = serde_json::to_vec(message).unwrap_or_default();
    line.push(b'\n');
    input.send(Some(line)).is_ok()
}

fn tail(inner: &Inner) -> String {
    String::from_utf8_lossy(&inner.stderr).trim().to_string()
}

fn fail(inner: &Mutex<Inner>, why: String) {
    let mut inner = inner.lock().unwrap();
    if inner.exited.is_some() {
        return;
    }
    let stderr = tail(&inner);
    let why = if stderr.is_empty() {
        why
    } else {
        format!("{why}: {stderr}")
    };
    for (_, reply) in inner.pending.drain() {
        let _ = reply.try_send(Err(why.clone()));
    }
    inner.exited = Some(why);
}

fn handle(
    message: Value,
    input: &mpsc::Sender<Option<Vec<u8>>>,
    inner: &Mutex<Inner>,
    changed: &AtomicBool,
) {
    if let Value::Array(batch) = message {
        for m in batch {
            handle(m, input, inner, changed);
        }
        return;
    }
    let id = message.get("id").filter(|id| !id.is_null()).cloned();
    match (message.get("method").and_then(Value::as_str), id) {
        (Some("ping"), Some(id)) => {
            send(input, &json!({"jsonrpc": "2.0", "id": id, "result": {}}));
        }
        // Sampling, roots, elicitation and anything else would let a guest drive the host.
        (Some(method), Some(id)) => {
            send(
                input,
                &json!({"jsonrpc": "2.0", "id": id, "error": {
                    "code": -32601,
                    "message": format!("Container Desktop does not support {method}")
                }}),
            );
        }
        (Some("notifications/tools/list_changed"), None) => changed.store(true, Ordering::SeqCst),
        (Some(_), None) => {}
        (None, Some(id)) => {
            let Some(id) = id.as_u64() else { return };
            let Some(reply) = inner.lock().unwrap().pending.remove(&id) else {
                return;
            };
            let result = match message.get("error") {
                Some(e) => Err(e
                    .get("message")
                    .and_then(Value::as_str)
                    .map(|m| m.chars().take(1024).collect())
                    .unwrap_or_else(|| "The server returned an error".into())),
                None => Ok(message.get("result").cloned().unwrap_or(Value::Null)),
            };
            let _ = reply.try_send(result);
        }
        (None, None) => {}
    }
}

fn read(
    pipe_output: mpsc::Receiver<Out>,
    input: mpsc::Sender<Option<Vec<u8>>>,
    inner: Arc<Mutex<Inner>>,
    changed: Arc<AtomicBool>,
    cancel: Arc<AtomicBool>,
) {
    let mut line = Vec::new();
    loop {
        let stop_at = inner.lock().unwrap().stop_at;
        if let Some(at) = stop_at {
            let now = Instant::now();
            if now >= at {
                cancel.store(true, Ordering::SeqCst);
            }
            // The exec did not report its exit after being cancelled.
            if now >= at + GRACE * 3 {
                fail(&inner, "The server did not stop".into());
                return;
            }
        }
        let out = match pipe_output.recv_timeout(Duration::from_millis(250)) {
            Ok(out) => out,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                fail(&inner, "The server's pipe closed".into());
                return;
            }
        };
        match out {
            Out::Stdout(bytes) => {
                for chunk in bytes.split_inclusive(|&b| b == b'\n') {
                    line.extend_from_slice(chunk);
                    if line.len() > MAX_LINE {
                        fail(&inner, "The server sent a message larger than 4 MiB".into());
                        cancel.store(true, Ordering::SeqCst);
                        return;
                    }
                    if line.ends_with(b"\n") {
                        // Servers may log to stdout. Anything that is not JSON is ignored.
                        if let Ok(message) = serde_json::from_slice::<Value>(&line) {
                            handle(message, &input, &inner, &changed);
                        }
                        line.clear();
                    }
                }
            }
            Out::Stderr(bytes) => {
                let mut inner = inner.lock().unwrap();
                inner.stderr.extend_from_slice(&bytes);
                let excess = inner.stderr.len().saturating_sub(STDERR_TAIL);
                inner.stderr.drain(..excess);
            }
            Out::Exit(result) => {
                fail(
                    &inner,
                    match result {
                        Ok(code) => format!("The server exited with code {code}"),
                        Err(e) => format!("The server stopped: {e}"),
                    },
                );
                return;
            }
        }
    }
}

impl Client {
    /// Initializes the session. Older protocol versions the host understands are accepted.
    pub fn start(pipe: Pipe, timeout: Duration) -> Result<Self> {
        let Pipe {
            input,
            output,
            cancel,
        } = pipe;
        let inner = Arc::new(Mutex::new(Inner::default()));
        let changed = Arc::new(AtomicBool::new(false));
        {
            let (input, inner, changed, cancel) = (
                input.clone(),
                inner.clone(),
                changed.clone(),
                cancel.clone(),
            );
            std::thread::Builder::new()
                .name("guest-mcp-reader".into())
                .spawn(move || read(output, input, inner, changed, cancel))?;
        }
        let mut client = Self {
            input,
            inner,
            changed,
            cancel,
            next: AtomicU64::new(1),
            tools_capability: false,
        };
        let init = client.request(
            "initialize",
            json!({
                "protocolVersion": PROTOCOL,
                "capabilities": {},
                "clientInfo": {
                    "name": "container-desktop",
                    "title": "Container Desktop",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
            timeout,
        )?;
        let version = init["protocolVersion"].as_str().unwrap_or_default();
        if !SUPPORTED.contains(&version) {
            bail!(
                "The server uses MCP protocol version {:?}, which is not supported",
                version.chars().take(32).collect::<String>()
            );
        }
        client.tools_capability = init["capabilities"].get("tools").is_some();
        client.notify("notifications/initialized", None);
        Ok(client)
    }

    fn notify(&self, method: &str, params: Option<Value>) {
        let mut message = json!({"jsonrpc": "2.0", "method": method});
        if let Some(params) = params {
            message["params"] = params;
        }
        send(&self.input, &message);
    }

    pub fn request(&self, method: &str, params: Value, timeout: Duration) -> Result<Value> {
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = mpsc::sync_channel(1);
        {
            let mut inner = self.inner.lock().unwrap();
            if let Some(why) = &inner.exited {
                bail!("{why}");
            }
            inner.pending.insert(id, tx);
        }
        let message = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        if !send(&self.input, &message) {
            self.inner.lock().unwrap().pending.remove(&id);
            bail!("The server's stdin is closed");
        }
        match rx.recv_timeout(timeout) {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(e)) => bail!("{e}"),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.inner.lock().unwrap().pending.remove(&id);
                self.notify(
                    "notifications/cancelled",
                    Some(json!({"requestId": id, "reason": "Timed out"})),
                );
                bail!("{method} timed out after {} s", timeout.as_secs())
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => bail!("The server stopped"),
        }
    }

    /// Follows `nextCursor`, bounded by page and tool limits. Clears the list-changed flag first.
    pub fn list_tools(&self, timeout: Duration) -> Result<Vec<Value>> {
        self.changed.store(false, Ordering::SeqCst);
        if !self.tools_capability {
            return Ok(Vec::new());
        }
        let mut tools = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let params = match &cursor {
                Some(c) => json!({"cursor": c}),
                None => json!({}),
            };
            let page = self.request("tools/list", params, timeout)?;
            let Some(items) = page.get("tools").and_then(Value::as_array) else {
                bail!("The server returned an invalid tools/list result");
            };
            for tool in items {
                if tools.len() >= MAX_TOOLS {
                    return Ok(tools);
                }
                tools.push(tool.clone());
            }
            match page.get("nextCursor").and_then(Value::as_str) {
                Some(c) if !c.is_empty() && cursor.as_deref() != Some(c) => cursor = Some(c.into()),
                _ => return Ok(tools),
            }
        }
        Ok(tools)
    }

    pub fn call(&self, tool: &str, arguments: Value, timeout: Duration) -> Result<Value> {
        self.request(
            "tools/call",
            json!({"name": tool, "arguments": arguments}),
            timeout,
        )
    }

    pub fn changed(&self) -> bool {
        self.changed.load(Ordering::SeqCst)
    }

    pub fn alive(&self) -> bool {
        self.inner.lock().unwrap().exited.is_none()
    }

    pub fn failure(&self) -> Option<String> {
        self.inner.lock().unwrap().exited.clone()
    }
}

impl Client {
    /// Closes stdin and gives the server a grace period before the exec is cancelled.
    pub fn close(&self) {
        let _ = self.input.send(None);
        let mut inner = self.inner.lock().unwrap();
        if inner.exited.is_some() {
            self.cancel.store(true, Ordering::SeqCst);
        } else if inner.stop_at.is_none() {
            inner.stop_at = Some(Instant::now() + GRACE);
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.close();
    }
}
