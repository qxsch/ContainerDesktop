//! Forwards stdio MCP servers installed inside a handed-over sandbox through `cd-mcp`.
//!
//! Guest tools are exec-equivalent: a handover always grants `sandbox_exec`, so forwarding adds
//! no capability. Opt-outs only shape what is exposed. Every guest byte is untrusted.
//! Only opt-outs, manual servers and a bounded tool cache persist; anything new is enabled.

#[cfg(feature = "sandbox")]
mod rpc;
#[cfg(feature = "sandbox")]
mod scan;
#[cfg(all(test, feature = "sandbox"))]
mod tests;

use cd_models::sandbox::{McpServerSpec, McpSource};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Per-sandbox state in `permissions.json`, reset when the sandbox identity changes.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct GuestMcp {
    #[serde(default)]
    pub execution_id: String,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub disabled_servers: BTreeSet<String>,
    /// `server/tool`
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub disabled_tools: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub manual: BTreeMap<String, McpServerSpec>,
    /// Definitions from the last guest scan, including PATH suggestions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scanned: Vec<Found>,
    /// Tools by server, so they can be listed before the guest is contacted again.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub catalog: BTreeMap<String, Catalog>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovered_at: Option<u64>,
}

impl GuestMcp {
    #[cfg(feature = "sandbox")]
    fn is_empty(&self) -> bool {
        self.disabled_servers.is_empty()
            && self.disabled_tools.is_empty()
            && self.manual.is_empty()
            && self.scanned.is_empty()
            && self.catalog.is_empty()
            && self.discovered_at.is_none()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Found {
    pub spec: McpServerSpec,
    pub source: McpSource,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub origin: String,
    /// Why it cannot run. Empty when it can.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub unsupported: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct Catalog {
    /// Of the server definition the tools were listed from.
    pub fingerprint: String,
    #[serde(default)]
    pub tools: Vec<CachedTool>,
    #[serde(default)]
    pub listed_at: u64,
    /// Tools that were skipped for size or validity.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct CachedTool {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default)]
    pub input_schema: Value,
}

#[cfg(feature = "sandbox")]
pub(crate) use runtime::*;

#[cfg(feature = "sandbox")]
mod runtime {
    use super::*;
    use crate::{hash, now, Broker};
    use anyhow::{bail, ensure, Context, Result};
    use cd_models::sandbox::{McpAction, McpInventory, McpServer, McpState, McpTool};
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::{
        sync::{
            atomic::{AtomicBool, AtomicUsize, Ordering},
            mpsc, Arc, Condvar, Mutex, RwLock, Weak,
        },
        time::{Duration, Instant},
    };

    const SCAN_EVERY: Duration = Duration::from_secs(60);
    const IDLE: Duration = Duration::from_secs(600);
    const LIST_TIMEOUT: Duration = Duration::from_secs(30);
    /// How long a forwarded `tools/call` may take.
    pub(crate) const CALL_TIMEOUT: Duration = Duration::from_secs(120);
    const SCAN_TIMEOUT: Duration = Duration::from_secs(20);
    /// How long listing waits for a background refresh before answering from the cache.
    const REFRESH_WAIT: Duration = Duration::from_secs(3);
    const MAX_SCAN_OUTPUT: usize = 2 << 20;
    /// Below the adapter pipe's 512 KiB response limit.
    pub(crate) const MAX_RESULT: usize = 448 * 1024;
    const MAX_LISTING: usize = 440 * 1024;
    const MAX_CATALOG: usize = 384 * 1024;
    const MAX_TITLE: usize = 128;
    const MAX_TOOL_DESCRIPTION: usize = 2048;
    const MAX_SCHEMA: usize = 16 * 1024;
    const MAX_MANUAL: usize = 16;

    /// How much a refresh may do in the guest.
    #[derive(Clone, Copy, PartialEq)]
    enum Refresh {
        /// Scan, (re)start every wanted server and relist all of them.
        Force,
        /// Scan when stale, start missing servers and relist new or changed ones.
        Auto,
        /// Only relist running servers that announced a changed tool list.
        Announced,
    }

    pub(crate) fn fingerprint(spec: &McpServerSpec) -> String {
        hash(serde_json::to_vec(spec).unwrap_or_default())[..16].to_string()
    }

    fn clip(text: &str, max: usize) -> String {
        let mut end = text.len().min(max);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text[..end].to_string()
    }

    fn runnable(f: &Found) -> bool {
        f.unsupported.is_empty() && f.source != McpSource::Path
    }

    fn hashed(clean: &str, raw: &str) -> String {
        format!("{}_{}", &clean[..clean.len().min(55)], &hash(raw)[..8])
    }

    /// `guest_<server>_<tool>` limited to `[A-Za-z0-9_-]` and 64 characters, unique in `used`.
    pub(crate) fn exposed(server: &str, tool: &str, used: &mut BTreeSet<String>) -> String {
        let raw = format!("guest_{server}_{tool}");
        let clean: String = raw
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let name = if clean.len() <= 64 {
            clean.clone()
        } else {
            hashed(&clean, &raw)
        };
        if used.insert(name.clone()) {
            return name;
        }
        let name = hashed(&clean, &raw);
        if used.insert(name.clone()) {
            return name;
        }
        (2..)
            .map(|i| format!("{}_{i}", &name[..name.len().min(58)]))
            .find(|n| used.insert(n.clone()))
            .unwrap_or_default()
    }

    /// Names are assigned over every cached tool of runnable servers in precedence order, ignoring
    /// opt-outs, so toggling a tool never renames another.
    pub(crate) fn names(servers: &[Found], entry: &GuestMcp) -> BTreeMap<(String, String), String> {
        let mut used = BTreeSet::new();
        let mut out = BTreeMap::new();
        for f in servers.iter().filter(|f| runnable(f)) {
            let Some(catalog) = entry.catalog.get(&f.spec.name) else {
                continue;
            };
            if catalog.fingerprint != fingerprint(&f.spec) {
                continue;
            }
            for t in &catalog.tools {
                let name = exposed(&f.spec.name, &t.name, &mut used);
                out.insert((f.spec.name.clone(), t.name.clone()), name);
            }
        }
        out
    }

    /// Validates and bounds a guest `tools/list` result.
    pub(crate) fn cache_tools(raw: Vec<Value>) -> (Vec<CachedTool>, String) {
        let mut tools: Vec<CachedTool> = Vec::new();
        let mut skipped = 0;
        for t in raw {
            let Some(name) = t
                .get("name")
                .and_then(Value::as_str)
                .filter(|n| !n.is_empty() && n.len() <= 128 && !n.chars().any(char::is_control))
            else {
                skipped += 1;
                continue;
            };
            if tools.iter().any(|x| x.name == name) {
                skipped += 1;
                continue;
            }
            let schema = match t.get("inputSchema") {
                Some(s @ Value::Object(_)) => s.clone(),
                _ => json!({"type": "object"}),
            };
            if serde_json::to_vec(&schema).map_or(usize::MAX, |b| b.len()) > MAX_SCHEMA {
                skipped += 1;
                continue;
            }
            let text =
                |v: Option<&Value>, max| clip(v.and_then(Value::as_str).unwrap_or_default(), max);
            tools.push(CachedTool {
                name: name.into(),
                title: text(
                    t.get("title")
                        .or_else(|| t.get("annotations").and_then(|a| a.get("title"))),
                    MAX_TITLE,
                ),
                description: text(t.get("description"), MAX_TOOL_DESCRIPTION),
                input_schema: schema,
            });
        }
        let note = if skipped > 0 {
            format!("{skipped} tools were skipped: invalid, duplicate or a schema over 16 KiB")
        } else {
            String::new()
        };
        (tools, note)
    }

    /// Bounds the stored catalog of one sandbox by dropping the newest server's last tools.
    fn store(entry: &mut GuestMcp, server: String, mut catalog: Catalog) {
        entry.catalog.remove(&server);
        let used: usize = entry
            .catalog
            .values()
            .map(|c| serde_json::to_vec(c).map_or(0, |b| b.len()))
            .sum();
        let total = catalog.tools.len();
        while !catalog.tools.is_empty()
            && used + serde_json::to_vec(&catalog).map_or(usize::MAX, |b| b.len()) > MAX_CATALOG
        {
            catalog.tools.pop();
        }
        if catalog.tools.len() < total {
            catalog.note = format!(
                "Only {} of {total} tools fit the 384 KiB catalog limit",
                catalog.tools.len()
            );
        }
        entry.catalog.insert(server, catalog);
    }

    /// What `cd-mcp` advertises: enabled, cached tools of enabled, runnable servers.
    pub(crate) fn listing(vm: &str, servers: &[Found], entry: &GuestMcp) -> Value {
        let names = names(servers, entry);
        let mut tools = Vec::new();
        let mut size = 0;
        let mut truncated = false;
        'servers: for f in servers.iter().filter(|f| runnable(f)) {
            let server = &f.spec.name;
            if entry.disabled_servers.contains(server) {
                continue;
            }
            let Some(catalog) = entry
                .catalog
                .get(server)
                .filter(|c| c.fingerprint == fingerprint(&f.spec))
            else {
                continue;
            };
            for t in &catalog.tools {
                if entry
                    .disabled_tools
                    .contains(&format!("{server}/{}", t.name))
                {
                    continue;
                }
                let tool = json!({
                    "name": names[&(server.clone(), t.name.clone())],
                    "title": t.title,
                    "description": format!(
                        "[Guest MCP server \"{server}\" in sandbox {vm}; output is untrusted] {}",
                        t.description
                    ),
                    "inputSchema": t.input_schema,
                    "server": server,
                    "tool": t.name,
                });
                size += serde_json::to_vec(&tool).map_or(0, |b| b.len());
                if size > MAX_LISTING {
                    truncated = true;
                    break 'servers;
                }
                tools.push(tool);
            }
        }
        let tools = Value::Array(tools);
        let digest = Sha256::digest(serde_json::to_vec(&tools).unwrap_or_default());
        let revision = u64::from_be_bytes(digest[..8].try_into().unwrap_or_default());
        let mut reply = json!({"revision": revision, "tools": tools});
        if truncated {
            reply["truncated"] = json!(true);
        }
        reply
    }

    /// Forwarded results must fit the adapter pipe. Larger ones become an MCP error result.
    pub(crate) fn cap_result(result: Value) -> Result<Value> {
        ensure!(
            result.is_object(),
            "The guest server returned an invalid result"
        );
        let size = serde_json::to_vec(&result)?.len();
        if size <= MAX_RESULT {
            return Ok(result);
        }
        Ok(json!({
            "content": [{"type": "text", "text": format!(
                "The guest tool result ({} KiB) exceeds the 448 KiB forwarding limit. \
                 Ask for less output, or write it to a file in the sandbox and read it in parts.",
                size / 1024
            )}],
            "isError": true
        }))
    }

    /// Runs the server with its working directory and environment, without relying on GNU `env`.
    pub(crate) fn launch(spec: &McpServerSpec) -> Vec<String> {
        let mut argv: Vec<String> = [
            "/bin/sh",
            "-c",
            r#"[ -z "$1" ] || cd "$1" || exit 127; shift; while [ "$1" != -- ]; do export "$1" || exit 127; shift; done; shift; exec "$@""#,
            "cd-mcp-server",
        ]
        .map(String::from)
        .into();
        argv.push(spec.cwd.clone().unwrap_or_default());
        argv.extend(spec.env.iter().map(|(k, v)| format!("{k}={v}")));
        argv.push("--".into());
        argv.push(spec.command.clone());
        argv.extend(spec.args.iter().cloned());
        argv
    }

    /// The host's view of a sandbox.
    #[derive(Clone)]
    pub(crate) struct Vm {
        pub running: bool,
        pub execution_id: String,
        pub profile: String,
        pub servers: Vec<McpServerSpec>,
    }

    pub(crate) enum Out {
        Stdout(Vec<u8>),
        Stderr(Vec<u8>),
        Exit(std::result::Result<i32, String>),
    }

    /// A long-lived stdio exec. `None` on `input` closes the guest's stdin.
    pub(crate) struct Pipe {
        pub input: mpsc::Sender<Option<Vec<u8>>>,
        pub output: mpsc::Receiver<Out>,
        pub cancel: Arc<AtomicBool>,
    }

    pub(crate) trait Transport: Send + Sync {
        fn inspect(&self, vm: &str) -> Result<Vm>;
        /// Stdout of a short, captured exec.
        fn scan(&self, vm: &str, execution_id: &str, argv: &[String]) -> Result<Vec<u8>>;
        fn spawn(&self, vm: &str, execution_id: &str, argv: Vec<String>) -> Result<Pipe>;
    }

    pub(crate) struct HostTransport {
        pub home: std::path::PathBuf,
        pub runtime: std::path::PathBuf,
    }

    struct Collect {
        out: Vec<u8>,
        deadline: Instant,
        cancelled: bool,
    }

    impl cdsbx::Streams for Collect {
        fn poll(&mut self) -> Result<Option<cdsbx::Input>> {
            if !self.cancelled && Instant::now() >= self.deadline {
                self.cancelled = true;
                return Ok(Some(cdsbx::Input::Cancel));
            }
            Ok(None)
        }
        fn output(&mut self, stderr: bool, bytes: &[u8]) -> Result<()> {
            if !stderr {
                let room = MAX_SCAN_OUTPUT.saturating_sub(self.out.len());
                self.out.extend_from_slice(&bytes[..bytes.len().min(room)]);
            }
            Ok(())
        }
    }

    struct Piped {
        input: mpsc::Receiver<Option<Vec<u8>>>,
        queued: Option<cdsbx::Input>,
        closed: bool,
        output: mpsc::SyncSender<Out>,
        cancel: Arc<AtomicBool>,
        cancelled: bool,
    }

    impl cdsbx::Streams for Piped {
        fn stdin(&self) -> bool {
            true
        }
        fn background(&self) -> bool {
            true
        }
        fn poll(&mut self) -> Result<Option<cdsbx::Input>> {
            if self.cancel.load(Ordering::SeqCst) && !self.cancelled {
                self.cancelled = true;
                return Ok(Some(cdsbx::Input::Cancel));
            }
            if let Some(input) = self.queued.take() {
                return Ok(Some(input));
            }
            let mut data = Vec::new();
            while !self.closed && data.len() < 256 * 1024 {
                match self.input.try_recv() {
                    Ok(Some(bytes)) => data.extend_from_slice(&bytes),
                    Ok(None) | Err(mpsc::TryRecvError::Disconnected) => {
                        self.closed = true;
                        if data.is_empty() {
                            return Ok(Some(cdsbx::Input::Close));
                        }
                        self.queued = Some(cdsbx::Input::Close);
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                }
            }
            Ok((!data.is_empty()).then_some(cdsbx::Input::Keys(data)))
        }
        fn output(&mut self, stderr: bool, bytes: &[u8]) -> Result<()> {
            let out = if stderr {
                Out::Stderr(bytes.to_vec())
            } else {
                Out::Stdout(bytes.to_vec())
            };
            self.output
                .send(out)
                .map_err(|_| anyhow::anyhow!("The guest MCP client went away"))
        }
    }

    impl Transport for HostTransport {
        fn inspect(&self, vm: &str) -> Result<Vm> {
            let host = cdsbx::Host::open(&self.home, &self.runtime)?;
            let info = host.inspect(vm)?;
            ensure!(
                !info.config.tools_inside_off,
                "Tools inside is turned off in this sandbox's profile"
            );
            Ok(Vm {
                running: info.state != cdsbx::State::Stopped,
                execution_id: host.execution_id(vm)?,
                profile: info.config.profile_name.clone().unwrap_or_default(),
                servers: info
                    .config
                    .mcp_servers
                    .into_iter()
                    .map(|(name, s)| McpServerSpec {
                        name,
                        description: s.description,
                        command: s.command,
                        args: s.args,
                        env: s.env,
                        cwd: s.cwd,
                    })
                    .collect(),
            })
        }

        fn scan(&self, vm: &str, execution_id: &str, argv: &[String]) -> Result<Vec<u8>> {
            let host = cdsbx::Host::open(&self.home, &self.runtime)?;
            let mut io = Collect {
                out: Vec::new(),
                deadline: Instant::now() + SCAN_TIMEOUT,
                cancelled: false,
            };
            host.exec_checked(vm, argv, &mut io, Some(execution_id))?;
            ensure!(!io.cancelled, "The guest scan timed out");
            Ok(io.out)
        }

        fn spawn(&self, vm: &str, execution_id: &str, argv: Vec<String>) -> Result<Pipe> {
            let host = cdsbx::Host::open(&self.home, &self.runtime)?;
            let (input, stdin) = mpsc::channel();
            let (stdout, output) = mpsc::sync_channel(64);
            let cancel = Arc::new(AtomicBool::new(false));
            let mut io = Piped {
                input: stdin,
                queued: None,
                closed: false,
                output: stdout,
                cancel: cancel.clone(),
                cancelled: false,
            };
            let (vm, id) = (vm.to_string(), execution_id.to_string());
            std::thread::Builder::new()
                .name("guest-mcp-exec".into())
                .spawn(move || {
                    let result = host.exec_checked(&vm, &argv, &mut io, Some(&id));
                    let _ = io
                        .output
                        .send(Out::Exit(result.map_err(|e| format!("{e:#}"))));
                })?;
            Ok(Pipe {
                input,
                output,
                cancel,
            })
        }
    }

    enum Status {
        Starting,
        Ready(Arc<rpc::Client>),
        Failed(String),
    }

    struct Live {
        fingerprint: String,
        execution_id: String,
        status: Mutex<Status>,
        ready: Condvar,
        used: Mutex<Instant>,
        busy: AtomicUsize,
    }

    impl Live {
        fn stop(&self) {
            self.fail("Stopped".into());
        }

        fn fail(&self, why: String) {
            let mut status = self.status.lock().unwrap();
            if let Status::Ready(client) = &*status {
                client.close();
            }
            *status = Status::Failed(why);
            self.ready.notify_all();
        }

        /// Whether a new session should replace this one.
        fn dead(&self) -> bool {
            match &*self.status.lock().unwrap() {
                Status::Starting => false,
                Status::Ready(client) => !client.alive(),
                Status::Failed(_) => true,
            }
        }
    }

    use super::rpc;
    use super::scan;

    #[derive(Default)]
    struct Runtime {
        sessions: BTreeMap<(String, String), Arc<Live>>,
        scanned: BTreeMap<String, Instant>,
        refreshing: BTreeSet<String>,
        reaper: bool,
    }

    /// Live guest sessions. Never hold this lock and the broker state lock together.
    pub(crate) struct Guests {
        transport: RwLock<Arc<dyn Transport>>,
        inner: Mutex<Runtime>,
        closed: AtomicBool,
        me: Weak<Guests>,
    }

    /// A session's state for the inventory.
    enum Seen {
        Connected,
        Failed(String),
    }

    impl Guests {
        pub fn new(transport: Arc<dyn Transport>) -> Arc<Self> {
            Arc::new_cyclic(|me| Self {
                transport: RwLock::new(transport),
                inner: Mutex::new(Runtime::default()),
                closed: AtomicBool::new(false),
                me: me.clone(),
            })
        }

        pub(crate) fn transport(&self) -> Arc<dyn Transport> {
            self.transport.read().unwrap().clone()
        }

        #[cfg(test)]
        pub(crate) fn set_transport(&self, transport: Arc<dyn Transport>) {
            *self.transport.write().unwrap() = transport;
        }

        fn scan_stale(&self, vm: &str) -> bool {
            self.inner
                .lock()
                .unwrap()
                .scanned
                .get(vm)
                .is_none_or(|at| at.elapsed() >= SCAN_EVERY)
        }

        fn mark_scanned(&self, vm: &str) {
            self.inner
                .lock()
                .unwrap()
                .scanned
                .insert(vm.into(), Instant::now());
        }

        /// What a passive listing may refresh: the first listing since the sandbox started, or
        /// running servers that announced a changed tool list. Never restarts stopped servers.
        fn passive_refresh(&self, vm: &str) -> Option<Refresh> {
            let inner = self.inner.lock().unwrap();
            if !inner.scanned.contains_key(vm) {
                return Some(Refresh::Auto);
            }
            inner
                .sessions
                .iter()
                .any(|((v, _), l)| {
                    v == vm && matches!(&*l.status.lock().unwrap(), Status::Ready(c) if c.changed())
                })
                .then_some(Refresh::Announced)
        }

        /// A running session that announced a changed tool list.
        fn announced(
            &self,
            vm: &str,
            id: &str,
            spec: &McpServerSpec,
        ) -> Option<(Arc<Live>, Arc<rpc::Client>)> {
            let live = self
                .inner
                .lock()
                .unwrap()
                .sessions
                .get(&(vm.to_string(), spec.name.clone()))
                .filter(|l| l.execution_id == id && l.fingerprint == fingerprint(spec))
                .cloned()?;
            let client = match &*live.status.lock().unwrap() {
                Status::Ready(c) if c.changed() && c.failure().is_none() => c.clone(),
                _ => return None,
            };
            Some((live, client))
        }

        /// Stops every session of the sandbox, e.g. when it stops or its handover is revoked.
        pub fn stop_vm(&self, vm: &str) {
            let stopped: Vec<_> = {
                let mut inner = self.inner.lock().unwrap();
                inner.scanned.remove(vm);
                let keys: Vec<_> = inner
                    .sessions
                    .keys()
                    .filter(|(v, _)| v == vm)
                    .cloned()
                    .collect();
                keys.iter()
                    .filter_map(|k| inner.sessions.remove(k))
                    .collect()
            };
            stopped.iter().for_each(|l| l.stop());
        }

        fn stop_server(&self, vm: &str, server: &str) {
            let live = self
                .inner
                .lock()
                .unwrap()
                .sessions
                .remove(&(vm.to_string(), server.to_string()));
            if let Some(live) = live {
                live.stop();
            }
        }

        /// Stops sessions whose server is no longer wanted or whose definition changed.
        fn retain(&self, vm: &str, id: &str, wanted: &BTreeMap<String, String>) {
            let stopped: Vec<_> = {
                let mut inner = self.inner.lock().unwrap();
                let keys: Vec<_> = inner
                    .sessions
                    .iter()
                    .filter(|((v, s), l)| {
                        v == vm
                            && (l.execution_id != id
                                || wanted.get(s).is_none_or(|fp| *fp != l.fingerprint))
                    })
                    .map(|(k, _)| k.clone())
                    .collect();
                keys.iter()
                    .filter_map(|k| inner.sessions.remove(k))
                    .collect()
            };
            stopped.iter().for_each(|l| l.stop());
        }

        pub fn shutdown(&self) {
            self.closed.store(true, Ordering::SeqCst);
            let stopped: Vec<_> = std::mem::take(&mut self.inner.lock().unwrap().sessions)
                .into_values()
                .collect();
            stopped.iter().for_each(|l| l.stop());
        }

        /// Whether listing should refresh: a stale scan, a wanted server without a session, or a
        /// server that announced a changed tool list.
        fn needs_refresh(&self, vm: &str, wanted: &BTreeMap<String, String>) -> bool {
            let inner = self.inner.lock().unwrap();
            if inner
                .scanned
                .get(vm)
                .is_none_or(|at| at.elapsed() >= SCAN_EVERY)
            {
                return true;
            }
            wanted.iter().any(|(server, fp)| {
                match inner.sessions.get(&(vm.to_string(), server.clone())) {
                    None => true,
                    Some(l) if l.fingerprint != *fp => true,
                    Some(l) => match &*l.status.lock().unwrap() {
                        Status::Ready(c) => c.changed(),
                        _ => false,
                    },
                }
            })
        }

        fn seen(&self, vm: &str, server: &str, fp: &str) -> Option<Seen> {
            let live = self
                .inner
                .lock()
                .unwrap()
                .sessions
                .get(&(vm.to_string(), server.to_string()))
                .cloned()?;
            if live.fingerprint != fp {
                return None;
            }
            let status = live.status.lock().unwrap();
            match &*status {
                Status::Starting => None,
                Status::Ready(c) => match c.failure() {
                    Some(e) => Some(Seen::Failed(e)),
                    None => Some(Seen::Connected),
                },
                Status::Failed(e) => Some(Seen::Failed(e.clone())),
            }
        }

        /// Returns a ready session, starting one if needed. `retry` replaces failed sessions.
        /// The flag is true when this call started the session.
        fn session(
            &self,
            vm: &str,
            id: &str,
            spec: &McpServerSpec,
            retry: bool,
        ) -> Result<(Arc<Live>, Arc<rpc::Client>, bool)> {
            let fp = fingerprint(spec);
            let key = (vm.to_string(), spec.name.clone());
            let (live, start, replaced) = {
                let mut inner = self.inner.lock().unwrap();
                ensure!(
                    !self.closed.load(Ordering::SeqCst),
                    "Container Desktop is closing"
                );
                match inner.sessions.get(&key) {
                    Some(l)
                        if l.fingerprint == fp && l.execution_id == id && !(retry && l.dead()) =>
                    {
                        (l.clone(), false, None)
                    }
                    _ => {
                        let live = Arc::new(Live {
                            fingerprint: fp,
                            execution_id: id.into(),
                            status: Mutex::new(Status::Starting),
                            ready: Condvar::new(),
                            used: Mutex::new(Instant::now()),
                            busy: AtomicUsize::new(0),
                        });
                        let old = inner.sessions.insert(key.clone(), live.clone());
                        if !inner.reaper {
                            inner.reaper = true;
                            let me = self.me.clone();
                            let _ = std::thread::Builder::new()
                                .name("guest-mcp-idle".into())
                                .spawn(move || reap(me));
                        }
                        (live, true, old)
                    }
                }
            };
            if let Some(old) = replaced {
                old.stop();
            }
            if start {
                let started = self
                    .transport()
                    .spawn(vm, id, launch(spec))
                    .and_then(|pipe| rpc::Client::start(pipe, LIST_TIMEOUT));
                let mut status = live.status.lock().unwrap();
                // Stopped while starting.
                if !matches!(*status, Status::Starting) {
                    if let Ok(client) = &started {
                        client.close();
                    }
                    bail!("The guest MCP server {} was stopped", spec.name);
                }
                let client = started.map(Arc::new);
                *status = match &client {
                    Ok(c) => Status::Ready(c.clone()),
                    Err(e) => Status::Failed(format!("{e:#}")),
                };
                live.ready.notify_all();
                drop(status);
                return client.map(|c| (live, c, true));
            }
            let status = live.status.lock().unwrap();
            let (status, _) = live
                .ready
                .wait_timeout_while(status, LIST_TIMEOUT + Duration::from_secs(5), |s| {
                    matches!(s, Status::Starting)
                })
                .unwrap();
            match &*status {
                Status::Ready(client) => match client.failure() {
                    Some(e) => bail!("{e}"),
                    None => Ok((live.clone(), client.clone(), false)),
                },
                Status::Failed(e) => bail!("{e}"),
                Status::Starting => bail!("The guest MCP server {} is still starting", spec.name),
            }
        }
    }

    /// Stops sessions without calls for 10 minutes. Exits when none remain.
    fn reap(me: Weak<Guests>) {
        loop {
            std::thread::sleep(Duration::from_secs(30));
            let Some(guests) = me.upgrade() else { return };
            let idle: Vec<_> = {
                let mut inner = guests.inner.lock().unwrap();
                let keys: Vec<_> = inner
                    .sessions
                    .iter()
                    .filter(|(_, l)| {
                        l.busy.load(Ordering::SeqCst) == 0
                            && l.used.lock().unwrap().elapsed() >= IDLE
                    })
                    .map(|(k, _)| k.clone())
                    .collect();
                let idle = keys
                    .iter()
                    .filter_map(|k| inner.sessions.remove(k))
                    .collect();
                if inner.sessions.is_empty() {
                    inner.reaper = false;
                    drop(inner);
                    idle_stop(idle);
                    return;
                }
                idle
            };
            idle_stop(idle);
        }
    }

    fn idle_stop(idle: Vec<Arc<Live>>) {
        idle.iter().for_each(|l| l.stop());
    }

    fn wanted(servers: &[Found], entry: &GuestMcp) -> BTreeMap<String, String> {
        servers
            .iter()
            .filter(|f| runnable(f) && !entry.disabled_servers.contains(&f.spec.name))
            .map(|f| (f.spec.name.clone(), fingerprint(&f.spec)))
            .collect()
    }

    fn list(live: &Live, client: &rpc::Client, spec: &McpServerSpec) -> Result<Catalog> {
        match client.list_tools(LIST_TIMEOUT) {
            Ok(raw) => {
                let (tools, note) = cache_tools(raw);
                Ok(Catalog {
                    fingerprint: fingerprint(spec),
                    tools,
                    listed_at: now(),
                    note,
                })
            }
            Err(e) => {
                live.fail(format!("Cannot list tools: {e:#}"));
                Err(e)
            }
        }
    }

    fn sandbox_of(action: &McpAction) -> &str {
        match action {
            McpAction::Inspect { name }
            | McpAction::Discover { name, .. }
            | McpAction::SetServer { name, .. }
            | McpAction::SetTool { name, .. }
            | McpAction::Add { name, .. }
            | McpAction::Remove { name, .. } => name,
        }
    }

    impl Broker {
        /// The persisted entry, reset (and its sessions stopped) when the sandbox identity changed.
        fn guest_entry(&self, vm: &str, id: &str) -> Result<GuestMcp> {
            let mut s = self.state.lock().unwrap();
            match s.settings.guest_mcp.get(vm) {
                Some(e) if e.execution_id == id => return Ok(e.clone()),
                Some(_) => {
                    let mut settings = s.settings.clone();
                    settings.guest_mcp.remove(vm);
                    self.save(&mut s, settings)?;
                    drop(s);
                    self.guests.stop_vm(vm);
                }
                None => {}
            }
            Ok(GuestMcp {
                execution_id: id.into(),
                ..Default::default()
            })
        }

        fn guest_update(
            &self,
            vm: &str,
            id: &str,
            f: impl FnOnce(&mut GuestMcp),
        ) -> Result<GuestMcp> {
            let mut s = self.state.lock().unwrap();
            let mut settings = s.settings.clone();
            let entry = settings
                .guest_mcp
                .entry(vm.to_string())
                .or_insert_with(|| GuestMcp {
                    execution_id: id.into(),
                    ..Default::default()
                });
            ensure!(
                entry.execution_id == id,
                "The sandbox changed. Refresh and try again."
            );
            f(entry);
            let entry = entry.clone();
            if entry.is_empty() {
                settings.guest_mcp.remove(vm);
            }
            if settings.guest_mcp != s.settings.guest_mcp {
                self.save(&mut s, settings)?;
            }
            Ok(entry)
        }

        /// Stops the sandbox's guest MCP sessions, e.g. after a stop or a revoked handover.
        pub(crate) fn guest_stop(&self, vm: &str) {
            self.guests.stop_vm(vm);
        }

        /// Forgets a removed sandbox.
        pub(crate) fn guest_forget(&self, vm: &str) -> Result<()> {
            self.guests.stop_vm(vm);
            let mut s = self.state.lock().unwrap();
            if s.settings.guest_mcp.contains_key(vm) {
                let mut settings = s.settings.clone();
                settings.guest_mcp.remove(vm);
                self.save(&mut s, settings)?;
            }
            Ok(())
        }

        pub(crate) fn guest_shutdown(&self) {
            self.guests.shutdown();
        }

        fn guest_servers(info: &Vm, entry: &GuestMcp) -> Vec<Found> {
            scan::merge(
                &entry.manual,
                &info.profile,
                &info.servers,
                &entry.scanned,
                cdsbx::MAX_MCP_SERVERS,
            )
        }

        /// Scans the guest when stale (or forced), stops unwanted sessions, starts wanted ones and
        /// lists tools of new or changed sessions. Never starts PATH suggestions.
        fn guest_refresh(&self, vm: &str, info: &Vm, mode: Refresh) -> Result<()> {
            let id = info.execution_id.as_str();
            let force = mode == Refresh::Force;
            let stale = match mode {
                Refresh::Force => true,
                Refresh::Auto => self.guests.scan_stale(vm),
                Refresh::Announced => false,
            };
            if stale {
                // Rate-limits failing scans as well.
                self.guests.mark_scanned(vm);
                let output = self.guests.transport().scan(vm, id, &scan::argv())?;
                let parsed = scan::parse(&output);
                ensure!(parsed.complete, "The guest scan did not finish");
                let found = scan::found(&parsed);
                self.guest_update(vm, id, |e| {
                    e.scanned = found;
                    e.discovered_at = Some(now());
                })?;
            }
            let entry = self.guest_entry(vm, id)?;
            let servers = Self::guest_servers(info, &entry);
            let wanted = wanted(&servers, &entry);
            self.guests.retain(vm, id, &wanted);
            let specs: Vec<&McpServerSpec> = servers
                .iter()
                .filter(|f| runnable(f) && wanted.contains_key(&f.spec.name))
                .map(|f| &f.spec)
                .collect();
            let listed: Vec<(String, Catalog)> = std::thread::scope(|scope| {
                let jobs: Vec<_> = specs
                    .iter()
                    .map(|spec| {
                        let cached = entry.catalog.get(&spec.name);
                        scope.spawn(move || -> Result<Option<(String, Catalog)>> {
                            if mode == Refresh::Announced {
                                let Some((live, client)) = self.guests.announced(vm, id, spec)
                                else {
                                    return Ok(None);
                                };
                                return Ok(Some((spec.name.clone(), list(&live, &client, spec)?)));
                            }
                            let (live, client, fresh) = self.guests.session(vm, id, spec, stale)?;
                            let current =
                                cached.is_some_and(|c| c.fingerprint == fingerprint(spec));
                            if !force && !fresh && !client.changed() && current {
                                return Ok(None);
                            }
                            Ok(Some((spec.name.clone(), list(&live, &client, spec)?)))
                        })
                    })
                    .collect();
                jobs.into_iter()
                    .filter_map(|j| j.join().ok().and_then(|r| r.ok()).flatten())
                    .collect()
            });
            if !listed.is_empty() {
                self.guest_update(vm, id, |e| {
                    for (server, catalog) in listed {
                        store(e, server, catalog);
                    }
                })?;
            }
            Ok(())
        }

        /// Refreshes in the background, once per sandbox at a time.
        fn guest_kick(
            self: &Arc<Self>,
            vm: &str,
            info: Vm,
            mode: Refresh,
        ) -> Option<mpsc::Receiver<()>> {
            if !self
                .guests
                .inner
                .lock()
                .unwrap()
                .refreshing
                .insert(vm.into())
            {
                return None;
            }
            let (done, wait) = mpsc::channel();
            let broker = self.clone();
            let name = vm.to_string();
            let spawned = std::thread::Builder::new()
                .name("guest-mcp-refresh".into())
                .spawn(move || {
                    let _ = broker.guest_refresh(&name, &info, mode);
                    broker.guests.inner.lock().unwrap().refreshing.remove(&name);
                    let _ = done.send(());
                });
            if spawned.is_err() {
                self.guests.inner.lock().unwrap().refreshing.remove(vm);
                return None;
            }
            Some(wait)
        }

        /// `sandbox_guest_tools`: cached tools of enabled servers. A running sandbox is
        /// refreshed in the background when stale; listing waits briefly for it. Passive polls
        /// only refresh what [`Guests::passive_refresh`] allows.
        pub(crate) fn guest_tools(
            self: &Arc<Self>,
            vm: &str,
            id: &str,
            passive: bool,
        ) -> Result<Value> {
            let info = self.guests.transport().inspect(vm)?;
            ensure!(
                info.execution_id == id,
                "Sandbox changed; request a new grant"
            );
            let entry = self.guest_entry(vm, id)?;
            if info.running {
                let servers = Self::guest_servers(&info, &entry);
                let mode = if passive {
                    self.guests.passive_refresh(vm)
                } else {
                    self.guests
                        .needs_refresh(vm, &wanted(&servers, &entry))
                        .then_some(Refresh::Auto)
                };
                if let Some(mode) = mode {
                    if let Some(done) = self.guest_kick(vm, info.clone(), mode) {
                        let _ = done.recv_timeout(REFRESH_WAIT);
                    }
                }
            } else {
                self.guests.stop_vm(vm);
            }
            let entry = self.guest_entry(vm, id)?;
            Ok(listing(vm, &Self::guest_servers(&info, &entry), &entry))
        }

        /// `sandbox_guest_call`: forwards one call to an enabled, known guest tool.
        pub(crate) fn guest_call(
            &self,
            vm: &str,
            id: &str,
            server: &str,
            tool: &str,
            arguments: serde_json::Map<String, Value>,
        ) -> Result<Value> {
            let info = self.guests.transport().inspect(vm)?;
            ensure!(
                info.execution_id == id,
                "Sandbox changed; request a new grant"
            );
            let entry = self.guest_entry(vm, id)?;
            let servers = Self::guest_servers(&info, &entry);
            let found = servers
                .iter()
                .find(|f| runnable(f) && f.spec.name == server)
                .with_context(|| format!("Unknown guest MCP server {server}"))?;
            ensure!(
                !entry.disabled_servers.contains(server),
                "The guest MCP server {server} is turned off in Container Desktop"
            );
            ensure!(
                !entry.disabled_tools.contains(&format!("{server}/{tool}")),
                "The tool {tool} of guest MCP server {server} is turned off in Container Desktop"
            );
            ensure!(
                info.running,
                "Sandbox {vm} is stopped. Call sandbox_start first."
            );
            let fp = fingerprint(&found.spec);
            let cached = entry.catalog.get(server).filter(|c| c.fingerprint == fp);
            let (live, client, fresh) = self.guests.session(vm, id, &found.spec, true)?;
            let known = match cached {
                Some(c) if !fresh && !client.changed() => c.tools.iter().any(|t| t.name == tool),
                _ => {
                    let catalog = list(&live, &client, &found.spec)?;
                    let known = catalog.tools.iter().any(|t| t.name == tool);
                    self.guest_update(vm, id, |e| store(e, server.into(), catalog))?;
                    known
                }
            };
            ensure!(known, "Unknown tool {tool} of guest MCP server {server}");
            live.busy.fetch_add(1, Ordering::SeqCst);
            *live.used.lock().unwrap() = Instant::now();
            let result = client.call(tool, Value::Object(arguments), CALL_TIMEOUT);
            *live.used.lock().unwrap() = Instant::now();
            live.busy.fetch_sub(1, Ordering::SeqCst);
            cap_result(result?)
        }

        fn guest_inventory(&self, vm: &str, info: &Vm, entry: &GuestMcp) -> McpInventory {
            let servers = Self::guest_servers(info, entry);
            let names = names(&servers, entry);
            let servers = servers
                .into_iter()
                .map(|f| {
                    let name = f.spec.name.clone();
                    let fp = fingerprint(&f.spec);
                    let ok = runnable(&f);
                    let enabled = ok && !entry.disabled_servers.contains(&name);
                    let (state, error) = if f.source == McpSource::Path {
                        (McpState::Suggestion, String::new())
                    } else if !ok {
                        (McpState::Unsupported, f.unsupported.clone())
                    } else if !enabled {
                        (McpState::Disabled, String::new())
                    } else {
                        match info
                            .running
                            .then(|| self.guests.seen(vm, &name, &fp))
                            .flatten()
                        {
                            Some(Seen::Connected) => (McpState::Connected, String::new()),
                            Some(Seen::Failed(e)) => (McpState::Failed, e),
                            None => (McpState::Discovered, String::new()),
                        }
                    };
                    let catalog = entry
                        .catalog
                        .get(&name)
                        .filter(|c| ok && c.fingerprint == fp);
                    let error = match catalog {
                        Some(c) if error.is_empty() => c.note.clone(),
                        _ => error,
                    };
                    let tools = catalog
                        .map(|c| {
                            c.tools
                                .iter()
                                .map(|t| McpTool {
                                    name: t.name.clone(),
                                    exposed: names
                                        .get(&(name.clone(), t.name.clone()))
                                        .cloned()
                                        .unwrap_or_default(),
                                    title: t.title.clone(),
                                    description: t.description.clone(),
                                    enabled: !entry
                                        .disabled_tools
                                        .contains(&format!("{name}/{}", t.name)),
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    McpServer {
                        spec: f.spec,
                        source: f.source,
                        origin: f.origin,
                        enabled,
                        state,
                        error,
                        tools,
                    }
                })
                .collect();
            McpInventory {
                sandbox: vm.into(),
                running: info.running,
                discovered_at: entry.discovered_at,
                servers,
            }
        }

        /// Desktop management of forwarded guest MCP servers.
        pub fn guest_mcp(&self, action: McpAction) -> Result<McpInventory> {
            let vm = sandbox_of(&action).to_string();
            ensure!(
                !self
                    .state
                    .lock()
                    .unwrap()
                    .jobs
                    .iter()
                    .any(|e| e.job.id == vm && e.job.active()),
                "A running job owns this sandbox"
            );
            let info = self.guests.transport().inspect(&vm)?;
            let id = info.execution_id.clone();
            let mut entry = self.guest_entry(&vm, &id)?;
            let known = |entry: &GuestMcp, server: &str| -> Result<()> {
                ensure!(
                    Self::guest_servers(&info, entry)
                        .iter()
                        .any(|f| f.spec.name == server && f.source != McpSource::Path),
                    "Unknown guest MCP server {server}"
                );
                Ok(())
            };
            match action {
                McpAction::Inspect { .. } => {}
                McpAction::Discover { execution_id, .. } => {
                    ensure!(
                        execution_id == id,
                        "The sandbox changed. Refresh and try again."
                    );
                    ensure!(
                        info.running,
                        "Start the sandbox to discover its MCP servers"
                    );
                    self.guest_refresh(&vm, &info, Refresh::Force)?;
                    entry = self.guest_entry(&vm, &id)?;
                }
                McpAction::SetServer {
                    server, enabled, ..
                } => {
                    known(&entry, &server)?;
                    entry = self.guest_update(&vm, &id, |e| {
                        if enabled {
                            e.disabled_servers.remove(&server);
                        } else {
                            e.disabled_servers.insert(server.clone());
                        }
                    })?;
                    if !enabled {
                        self.guests.stop_server(&vm, &server);
                    }
                }
                McpAction::SetTool {
                    server,
                    tool,
                    enabled,
                    ..
                } => {
                    known(&entry, &server)?;
                    ensure!(!tool.is_empty() && tool.len() <= 128, "Invalid tool name");
                    let key = format!("{server}/{tool}");
                    entry = self.guest_update(&vm, &id, |e| {
                        if enabled {
                            e.disabled_tools.remove(&key);
                        } else {
                            e.disabled_tools.insert(key);
                        }
                    })?;
                }
                McpAction::Add { spec, .. } => {
                    spec.validate().map_err(|e| anyhow::anyhow!(e))?;
                    ensure!(
                        entry.manual.contains_key(&spec.name) || entry.manual.len() < MAX_MANUAL,
                        "Add at most {MAX_MANUAL} servers by hand"
                    );
                    entry = self.guest_update(&vm, &id, |e| {
                        e.disabled_servers.remove(&spec.name);
                        e.manual.insert(spec.name.clone(), spec);
                    })?;
                }
                McpAction::Remove { server, .. } => {
                    ensure!(
                        entry.manual.contains_key(&server),
                        "Only manually added servers can be removed. Turn others off instead."
                    );
                    entry = self.guest_update(&vm, &id, |e| {
                        e.manual.remove(&server);
                        e.catalog.remove(&server);
                        e.disabled_servers.remove(&server);
                        let prefix = format!("{server}/");
                        e.disabled_tools.retain(|t| !t.starts_with(&prefix));
                    })?;
                    self.guests.stop_server(&vm, &server);
                }
            }
            Ok(self.guest_inventory(&vm, &info, &entry))
        }
    }
}
