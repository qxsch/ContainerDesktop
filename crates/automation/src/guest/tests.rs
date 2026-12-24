use super::{rpc, scan, *};
use crate::Broker;
use anyhow::{ensure, Context, Result};
use cd_engine::EngineManager;
use cd_models::mcp::Call;
use cd_models::sandbox::{McpAction, McpInventory, McpServerSpec, McpSource, McpState};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc, Arc, Mutex,
    },
    time::Duration,
};

/// An in-process stdio MCP server.
#[derive(Clone)]
struct Server {
    version: &'static str,
    tools: Arc<Mutex<Vec<Value>>>,
    /// Every message the host sent.
    seen: Arc<Mutex<Vec<Value>>>,
    closed: Arc<AtomicBool>,
}

fn tool(name: &str) -> Value {
    json!({"name": name, "description": format!("Does {name}"),
        "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}})
}

impl Server {
    fn new(tools: &[&str]) -> Self {
        Self {
            version: "2025-06-18",
            tools: Arc::new(Mutex::new(tools.iter().map(|t| tool(t)).collect())),
            seen: Arc::default(),
            closed: Arc::default(),
        }
    }

    fn methods(&self) -> Vec<String> {
        let seen = self.seen.lock().unwrap();
        seen.iter()
            .filter_map(|m| m["method"].as_str().map(String::from))
            .collect()
    }
}

fn serve(
    server: Server,
    input: mpsc::Receiver<Option<Vec<u8>>>,
    output: mpsc::SyncSender<Out>,
    cancel: Arc<AtomicBool>,
) {
    let send = |v: Value| {
        let mut line = serde_json::to_vec(&v).unwrap();
        line.push(b'\n');
        let _ = output.send(Out::Stdout(line));
    };
    let _ = output.send(Out::Stdout(b"fake server starting\n".to_vec()));
    let _ = output.send(Out::Stderr(b"fake server log\n".to_vec()));
    let mut buffer = Vec::new();
    loop {
        if cancel.load(Ordering::SeqCst) {
            server.closed.store(true, Ordering::SeqCst);
            let _ = output.send(Out::Exit(Err("cancelled".into())));
            return;
        }
        let bytes = match input.recv_timeout(Duration::from_millis(10)) {
            Ok(Some(bytes)) => bytes,
            Ok(None) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                server.closed.store(true, Ordering::SeqCst);
                let _ = output.send(Out::Exit(Ok(0)));
                return;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
        };
        buffer.extend(bytes);
        while let Some(end) = buffer.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = buffer.drain(..=end).collect();
            let message: Value = serde_json::from_slice(&line).unwrap();
            server.seen.lock().unwrap().push(message.clone());
            let id = message["id"].clone();
            let result = match message["method"].as_str() {
                Some("initialize") => {
                    // Requests a server may send. The host must answer ping and refuse the rest.
                    send(json!({"jsonrpc": "2.0", "id": "p1", "method": "ping"}));
                    send(
                        json!({"jsonrpc": "2.0", "id": 2, "method": "sampling/createMessage", "params": {}}),
                    );
                    send(json!({"jsonrpc": "2.0", "id": 3, "method": "roots/list"}));
                    json!({"protocolVersion": server.version, "serverInfo": {"name": "fake", "version": "1"},
                        "capabilities": {"tools": {"listChanged": true}}})
                }
                Some("tools/list") => {
                    let tools = server.tools.lock().unwrap().clone();
                    let start = message["params"]["cursor"]
                        .as_str()
                        .map_or(0, |c| c.parse().unwrap());
                    let end = (start + 2).min(tools.len());
                    let mut page = json!({"tools": tools[start..end]});
                    if end < tools.len() {
                        page["nextCursor"] = json!(end.to_string());
                    }
                    page
                }
                Some("tools/call") => {
                    let arguments = &message["params"]["arguments"];
                    match message["params"]["name"].as_str() {
                        Some("echo") => {
                            json!({"content": [{"type": "text", "text": arguments["text"]}]})
                        }
                        Some("big") => {
                            json!({"content": [{"type": "text", "text": "x".repeat(500 * 1024)}]})
                        }
                        Some("grow") => {
                            let mut tools = server.tools.lock().unwrap();
                            let grown = format!("grown{}", tools.len() - 4);
                            tools.push(tool(&grown));
                            drop(tools);
                            send(
                                json!({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}),
                            );
                            json!({"content": []})
                        }
                        _ => {
                            send(json!({"jsonrpc": "2.0", "id": id,
                                "error": {"code": -32602, "message": "Unknown tool"}}));
                            continue;
                        }
                    }
                }
                _ => continue,
            };
            send(json!({"jsonrpc": "2.0", "id": id, "result": result}));
        }
    }
}

struct Fake {
    vm: Mutex<Vm>,
    scan: Mutex<Vec<u8>>,
    scans: AtomicUsize,
    spawned: Mutex<Vec<Vec<String>>>,
    /// By command.
    servers: Mutex<BTreeMap<String, Server>>,
}

impl Transport for Fake {
    fn inspect(&self, _vm: &str) -> Result<Vm> {
        Ok(self.vm.lock().unwrap().clone())
    }

    fn scan(&self, _vm: &str, execution_id: &str, argv: &[String]) -> Result<Vec<u8>> {
        assert_eq!(execution_id, self.vm.lock().unwrap().execution_id);
        assert_eq!(argv[..2], ["/bin/sh", "-c"]);
        self.scans.fetch_add(1, Ordering::SeqCst);
        Ok(self.scan.lock().unwrap().clone())
    }

    fn spawn(&self, _vm: &str, execution_id: &str, argv: Vec<String>) -> Result<Pipe> {
        assert_eq!(execution_id, self.vm.lock().unwrap().execution_id);
        let at = argv.iter().position(|a| a == "--").context("no command")?;
        let server = self
            .servers
            .lock()
            .unwrap()
            .get(&argv[at + 1])
            .cloned()
            .context("command not found")?;
        self.spawned.lock().unwrap().push(argv);
        let (input, stdin) = mpsc::channel();
        let (stdout, output) = mpsc::sync_channel(64);
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = cancel.clone();
        std::thread::spawn(move || serve(server, stdin, stdout, flag));
        Ok(Pipe {
            input,
            output,
            cancel,
        })
    }
}

fn b64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    // Like busybox: wrapped at 76 columns.
    out.as_bytes()
        .chunks(76)
        .map(|l| std::str::from_utf8(l).unwrap())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Script output for files `(source, path, contents)` and PATH matches.
fn frames(files: &[(&str, &str, &str)], paths: &[&str], complete: bool) -> Vec<u8> {
    let mut out = format!(
        "@@E b64\n@@P\n{}\n@@.\n@@H\n{}\n@@.\n",
        b64(b"/work"),
        b64(b"/home/dev")
    );
    for (source, path, body) in files {
        out += &format!(
            "@@F {source}\n{}\n@@C\n{}\n@@.\n",
            b64(path.as_bytes()),
            b64(body.as_bytes())
        );
    }
    for path in paths {
        out += &format!("@@X\n{}\n@@.\n", b64(path.as_bytes()));
    }
    if complete {
        out += "@@Z\n";
    }
    out.into_bytes()
}

fn spec(name: &str, command: &str) -> McpServerSpec {
    McpServerSpec {
        name: name.into(),
        command: command.into(),
        ..Default::default()
    }
}

const SYSTEM: &str =
    r#"{"mcpServers": {"notes": {"command": "notes-server", "args": ["--stdio"]}}}"#;

fn fake() -> Arc<Fake> {
    Arc::new(Fake {
        vm: Mutex::new(Vm {
            running: true,
            execution_id: "id-1".into(),
            profile: "dev".into(),
            servers: vec![spec("files", "files-server")],
        }),
        scan: Mutex::new(frames(
            &[("system", "/etc/cdsbx/mcp.d/notes.json", SYSTEM)],
            &["/usr/local/bin/mcp-server-git"],
            true,
        )),
        scans: AtomicUsize::new(0),
        spawned: Mutex::default(),
        servers: Mutex::new(BTreeMap::from([
            (
                "files-server".into(),
                Server::new(&["read", "echo", "big", "grow", "write"]),
            ),
            ("notes-server".into(), Server::new(&["search"])),
        ])),
    })
}

fn open(dir: &Path, fake: &Arc<Fake>) -> Result<Arc<Broker>> {
    let b = Broker::open(
        dir.join("state"),
        EngineManager::new("test".into()),
        dir.into(),
    )?;
    let mut state = b.state.lock().unwrap();
    state.settings.enabled = true;
    state.settings.clients.insert("one".into(), "one".into());
    state.sessions.insert("one".into(), "one".into());
    drop(state);
    b.guests.set_transport(fake.clone());
    Ok(b)
}

fn server<'a>(inventory: &'a McpInventory, name: &str) -> &'a cd_models::sandbox::McpServer {
    inventory
        .servers
        .iter()
        .find(|s| s.spec.name == name && s.state != McpState::Unsupported)
        .unwrap()
}

fn exposed_tools(listing: &Value) -> Vec<String> {
    listing["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn the_client_pages_answers_pings_refuses_host_requests_and_follows_list_changes() -> Result<()> {
    let fake = fake();
    let pipe = fake.spawn("vm", "id-1", launch(&spec("files", "files-server")))?;
    let files = fake.servers.lock().unwrap()["files-server"].clone();
    let client = rpc::Client::start(pipe, Duration::from_secs(5))?;
    let tools = client.list_tools(Duration::from_secs(5))?;
    assert_eq!(tools.len(), 5, "three pages of two");
    let seen = files.seen.lock().unwrap().clone();
    assert_eq!(seen[0]["params"]["protocolVersion"], rpc::PROTOCOL);
    assert_eq!(seen[0]["params"]["clientInfo"]["name"], "container-desktop");
    let reply = |id: Value| {
        seen.iter()
            .find(|m| m["id"] == id && m.get("method").is_none())
            .cloned()
    };
    assert_eq!(reply(json!("p1")).unwrap()["result"], json!({}));
    for id in [2, 3] {
        assert_eq!(reply(json!(id)).unwrap()["error"]["code"], -32601);
    }
    assert_eq!(
        files.methods(),
        [
            "initialize",
            "notifications/initialized",
            "tools/list",
            "tools/list",
            "tools/list"
        ]
    );
    let lists: Vec<_> = seen
        .iter()
        .filter(|m| m["method"] == "tools/list")
        .collect();
    assert_eq!(lists[0]["params"], json!({}));
    assert_eq!(lists[2]["params"]["cursor"], "4");

    assert!(!client.changed());
    let result = client.call("grow", json!({}), Duration::from_secs(5))?;
    assert_eq!(result["content"], json!([]));
    assert!(client.changed());
    assert_eq!(client.list_tools(Duration::from_secs(5))?.len(), 6);
    assert!(!client.changed());
    assert!(client
        .call("missing", json!({}), Duration::from_secs(5))
        .unwrap_err()
        .to_string()
        .contains("Unknown tool"));

    client.close();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while client.alive() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(files.closed.load(Ordering::SeqCst));
    assert!(
        client.failure().unwrap().contains("fake server log"),
        "keeps the stderr tail"
    );
    Ok(())
}

#[test]
fn unknown_protocol_versions_are_rejected() -> Result<()> {
    let fake = fake();
    let mut old = Server::new(&[]);
    old.version = "2023-01-01";
    fake.servers
        .lock()
        .unwrap()
        .insert("old".into(), old.clone());
    let pipe = fake.spawn("vm", "id-1", launch(&spec("old", "old")))?;
    let error = rpc::Client::start(pipe, Duration::from_secs(5))
        .err()
        .unwrap();
    assert!(error.to_string().contains("not supported"), "{error}");
    Ok(())
}

#[test]
fn exposed_names_are_sanitized_bounded_stable_and_unique() {
    let mut used = BTreeSet::new();
    assert_eq!(exposed("fs", "read.file", &mut used), "guest_fs_read_file");
    let clash = exposed("fs", "read_file", &mut used);
    assert_ne!(clash, "guest_fs_read_file");
    assert!(clash.starts_with("guest_fs_read_file_"));
    let long = "t".repeat(100);
    let name = exposed("fs", &long, &mut used);
    assert_eq!(name.len(), 64);
    assert_eq!(name, exposed("fs", &long, &mut BTreeSet::new()), "stable");
    for name in &used {
        assert!(name.len() <= 64);
        assert!(name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'));
    }
    assert_eq!(used.len(), 3);

    // Opting out of a tool never renames another.
    let servers = vec![Found {
        spec: spec("fs", "fs"),
        source: McpSource::Profile,
        origin: "dev".into(),
        unsupported: String::new(),
    }];
    let tools = |names: &[&str]| Catalog {
        fingerprint: fingerprint(&servers[0].spec),
        tools: names
            .iter()
            .map(|n| CachedTool {
                name: (*n).into(),
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    let mut entry = GuestMcp::default();
    entry.catalog.insert("fs".into(), tools(&["a.b", "a_b"]));
    let all = exposed_tools(&listing("vm", &servers, &entry));
    entry.disabled_tools.insert("fs/a.b".into());
    let some = exposed_tools(&listing("vm", &servers, &entry));
    assert_eq!(some, all[1..]);
    let listed = listing("vm", &servers, &entry);
    assert!(listed["tools"][0]["description"]
        .as_str()
        .unwrap()
        .starts_with("[Guest MCP server \"fs\" in sandbox vm; output is untrusted] "));
    assert_eq!(listed["tools"][0]["server"], "fs");
    assert_eq!(listed["tools"][0]["tool"], "a_b");
}

#[test]
fn oversized_results_become_an_error_result() -> Result<()> {
    let small = json!({"content": [{"type": "text", "text": "ok"}]});
    assert_eq!(cap_result(small.clone())?, small);
    let big = cap_result(json!({"content": [{"type": "text", "text": "x".repeat(MAX_RESULT)}]}))?;
    assert_eq!(big["isError"], true);
    assert!(big["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("448 KiB"));
    assert!(cap_result(json!("text")).is_err());
    let (tools, note) = cache_tools(vec![
        tool("ok"),
        tool("ok"),
        json!({"name": ""}),
        json!({"name": "huge", "inputSchema": {"type": "object", "description": "x".repeat(20_000)}}),
        json!({"name": "bare"}),
    ]);
    assert_eq!(
        tools.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(),
        ["ok", "bare"]
    );
    assert_eq!(tools[1].input_schema, json!({"type": "object"}));
    assert!(note.starts_with("3 tools were skipped"));
    Ok(())
}

#[test]
fn discovery_applies_precedence_shadowing_and_support_rules() {
    let system = r#"{"mcpServers": {
        "files": {"command": "other"},
        "web": {"type": "http", "url": "https://example.invalid/mcp"},
        "secret": {"command": "s", "env": {"TOKEN": "${input:token}"}},
        "Bad Name": {"command": "b"},
        "notes": {"command": "notes-server", "description": "Notes"}
    }}"#;
    let project = r#"{"mcpServers": {
        "notes": {"command": "n2"},
        "build": {"command": "make-mcp", "cwd": "sub", "args": ["${workspaceFolder}/x"], "env": {"LEVEL": 3}}
    }}"#;
    let vscode = "{\n  // VS Code allows comments\n  \"servers\": {\n    \"build\": {\"command\": \"x\"},\n    \"lint\": {\"type\": \"stdio\", \"command\": \"lint\", \"args\": [\"--root\", \"${workspaceFolderBasename}\"],},\n    /* and trailing commas */\n  },\n  \"inputs\": []\n}";
    let output = frames(
        &[
            ("system", "/etc/cdsbx/mcp.d/a.json", system),
            (
                "user",
                "/home/dev/.config/cdsbx/mcp.d/broken.json",
                "{not json",
            ),
            ("project", "/work/.mcp.json", project),
            ("vscode", "/work/.vscode/mcp.json", vscode),
        ],
        &[
            "/usr/bin/mcp-server-git",
            "/usr/local/bin/mcp-server-git",
            "/usr/bin/make-mcp",
            "/usr/bin/fetch-mcp-server",
        ],
        true,
    );
    let parsed = scan::parse(&output);
    assert!(parsed.complete);
    assert_eq!(
        (parsed.pwd.as_str(), parsed.home.as_str()),
        ("/work", "/home/dev")
    );
    let merged = scan::merge(
        &BTreeMap::new(),
        "dev",
        &[spec("files", "files-server")],
        &scan::found(&parsed),
        16,
    );
    let find = |name: &str, source: McpSource| {
        merged
            .iter()
            .find(|f| f.spec.name == name && f.source == source)
            .unwrap_or_else(|| panic!("{name} from {source:?}"))
    };
    assert_eq!(merged[0].source, McpSource::Profile);
    assert_eq!(merged[0].origin, "dev");
    assert_eq!(
        find("files", McpSource::System).unsupported,
        "Shadowed by Profile (dev)"
    );
    assert!(find("web", McpSource::System)
        .unsupported
        .contains("Only stdio"));
    assert!(find("secret", McpSource::System)
        .unsupported
        .contains("${input:"));
    assert!(!merged
        .iter()
        .find(|f| f.spec.name.contains("Bad") || f.spec.name == "bad-name")
        .unwrap()
        .unsupported
        .is_empty());
    let notes = find("notes", McpSource::System);
    assert!(notes.unsupported.is_empty());
    assert!(notes.spec.args.is_empty());
    assert_eq!(notes.spec.description, "Notes");
    assert!(find("broken", McpSource::User)
        .unsupported
        .starts_with("Invalid JSON"));
    assert_eq!(
        find("notes", McpSource::Project).unsupported,
        "Shadowed by System (/etc/cdsbx/mcp.d/a.json)"
    );
    let build = find("build", McpSource::Project);
    assert!(build.unsupported.is_empty());
    assert_eq!(build.spec.cwd.as_deref(), Some("/work/sub"));
    assert_eq!(build.spec.args, ["/work/x"]);
    assert_eq!(build.spec.env["LEVEL"], "3");
    assert!(find("build", McpSource::VsCode)
        .unsupported
        .starts_with("Shadowed by Project"));
    let lint = find("lint", McpSource::VsCode);
    assert!(lint.unsupported.is_empty(), "{}", lint.unsupported);
    assert_eq!(lint.spec.args, ["--root", "work"]);
    assert_eq!(lint.spec.cwd.as_deref(), Some("/work"));
    let suggestions: Vec<_> = merged
        .iter()
        .filter(|f| f.source == McpSource::Path)
        .map(|f| (f.spec.name.as_str(), f.spec.command.as_str()))
        .collect();
    // make-mcp is already the command of a configured server.
    assert_eq!(
        suggestions,
        [
            ("git", "/usr/bin/mcp-server-git"),
            ("fetch", "/usr/bin/fetch-mcp-server")
        ]
    );
}

#[test]
fn discovery_output_is_bounded() {
    let file = format!(
        "{{\"mcpServers\": {{}}, \"pad\": \"{}\"}}",
        "x".repeat(60 * 1024)
    );
    let files: Vec<(&str, &str, &str)> = (0..9)
        .map(|_| ("system", "/etc/cdsbx/mcp.d/pad.json", file.as_str()))
        .collect();
    let mut output = frames(&files, &[], false);
    output.extend_from_slice(
        format!("@@S user size\n{}\n@@.\n@@L\n", b64(b"/home/dev/big.json")).as_bytes(),
    );
    // A block that is not valid base64 is dropped rather than misread.
    output
        .extend_from_slice(format!("@@F system\n{}\n@@C\n!!!\n@@.\n", b64(b"/x.json")).as_bytes());
    let parsed = scan::parse(&output);
    assert!(!parsed.complete && parsed.limited);
    assert_eq!(parsed.files.len(), 8);
    assert!(parsed.files.iter().map(|f| f.2.len()).sum::<usize>() <= scan::MAX_TOTAL);
    let found = scan::found(&parsed);
    let errors: Vec<_> = found.iter().map(|f| f.unsupported.as_str()).collect();
    assert!(errors.contains(&"Skipped: discovery reads at most 512 KiB of configuration"));
    assert!(errors.contains(&"Skipped: larger than 64 KiB"));
    assert_eq!(found.len(), 2);

    // Without base64 the script falls back to od's hex dump.
    let hex = |b: &[u8]| b.iter().map(|b| format!(" {b:02x}")).collect::<String>();
    let output = format!(
        "@@E hex\n@@F system\n{}\n@@C\n{}\n@@.\n@@Z\n",
        hex(b"/etc/cdsbx/mcp.d/h.json"),
        hex(SYSTEM.as_bytes())
    );
    let found = scan::found(&scan::parse(output.as_bytes()));
    assert_eq!(found[0].spec.command, "notes-server");

    let manual: BTreeMap<_, _> = (0..18)
        .map(|i| (format!("s{i:02}"), spec(&format!("s{i:02}"), "x")))
        .collect();
    let merged = scan::merge(&manual, "", &[], &[], 16);
    assert!(merged[..16].iter().all(|f| f.unsupported.is_empty()));
    assert!(merged[16..]
        .iter()
        .all(|f| f.unsupported == "Limit of 16 servers reached"));
}

fn wait(done: impl Fn() -> bool) -> bool {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !done() {
        if std::time::Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
}

fn saved(b: &Broker) -> Result<Value> {
    Ok(serde_json::from_slice(&std::fs::read(
        b.dir.join("permissions.json"),
    )?)?)
}

fn closed(fake: &Fake, command: &str) -> Arc<AtomicBool> {
    fake.servers.lock().unwrap()[command].closed.clone()
}

#[test]
fn everything_is_enabled_until_opted_out_and_opt_outs_persist_until_the_sandbox_changes(
) -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let fake = fake();
    let b = open(tmp.path(), &fake)?;
    let vm = || "vm".to_string();
    let first = b.guest_mcp(McpAction::Inspect { name: vm() })?;
    assert_eq!(
        fake.scans.load(Ordering::SeqCst),
        0,
        "inspect never contacts the guest"
    );
    assert!(first.discovered_at.is_none());
    assert_eq!(server(&first, "files").state, McpState::Discovered);
    assert!(server(&first, "files").tools.is_empty());
    assert!(b
        .guest_mcp(McpAction::Discover {
            name: vm(),
            execution_id: "stale".into()
        })
        .is_err());

    let found = b.guest_mcp(McpAction::Discover {
        name: vm(),
        execution_id: "id-1".into(),
    })?;
    assert!(found.running && found.discovered_at.is_some());
    let files = server(&found, "files");
    assert_eq!(
        (
            files.state,
            files.enabled,
            files.source,
            files.origin.as_str()
        ),
        (McpState::Connected, true, McpSource::Profile, "dev")
    );
    assert_eq!(files.tools.len(), 5);
    assert!(files.tools.iter().all(|t| t.enabled));
    assert_eq!(files.tools[0].exposed, "guest_files_read");
    let notes = server(&found, "notes");
    assert_eq!(
        (notes.state, notes.source),
        (McpState::Connected, McpSource::System)
    );
    let git = server(&found, "git");
    assert_eq!((git.state, git.enabled), (McpState::Suggestion, false));
    assert_eq!(
        fake.spawned.lock().unwrap().len(),
        2,
        "suggestions never start"
    );

    b.guest_mcp(McpAction::SetTool {
        name: vm(),
        server: "files".into(),
        tool: "write".into(),
        enabled: false,
    })?;
    let off = b.guest_mcp(McpAction::SetServer {
        name: vm(),
        server: "notes".into(),
        enabled: false,
    })?;
    assert_eq!(
        (server(&off, "notes").state, server(&off, "notes").enabled),
        (McpState::Disabled, false)
    );
    assert!(
        !server(&off, "files")
            .tools
            .iter()
            .find(|t| t.name == "write")
            .unwrap()
            .enabled
    );
    assert!(
        wait(|| closed(&fake, "notes-server").load(Ordering::SeqCst)),
        "disabling stops it"
    );
    assert!(b
        .guest_mcp(McpAction::SetServer {
            name: vm(),
            server: "missing".into(),
            enabled: false
        })
        .is_err());
    assert!(
        b.guest_mcp(McpAction::Remove {
            name: vm(),
            server: "files".into()
        })
        .is_err(),
        "only manual servers can be removed"
    );

    let listed = b.guest_tools("vm", "id-1", false)?;
    assert_eq!(
        exposed_tools(&listed),
        [
            "guest_files_read",
            "guest_files_echo",
            "guest_files_big",
            "guest_files_grow"
        ]
    );
    for (server, tool) in [("files", "write"), ("notes", "search")] {
        let error = b
            .guest_call("vm", "id-1", server, tool, Default::default())
            .unwrap_err();
        assert!(error.to_string().contains("turned off"), "{error}");
    }
    let entry = &saved(&b)?["guest_mcp"]["vm"];
    assert_eq!(entry["disabled_servers"], json!(["notes"]));
    assert_eq!(entry["disabled_tools"], json!(["files/write"]));
    assert_eq!(
        entry["catalog"]["files"]["tools"].as_array().unwrap().len(),
        5
    );

    b.shutdown();
    assert!(wait(|| closed(&fake, "files-server").load(Ordering::SeqCst)));
    drop(b);

    // After a restart the cache lists tools before the guest is contacted again.
    fake.vm.lock().unwrap().running = false;
    let spawned = fake.spawned.lock().unwrap().len();
    let b = open(tmp.path(), &fake)?;
    let cached = b.guest_tools("vm", "id-1", false)?;
    assert_eq!(exposed_tools(&cached), exposed_tools(&listed));
    assert_eq!(cached["revision"], listed["revision"]);
    let error = b
        .guest_call("vm", "id-1", "files", "echo", Default::default())
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "Sandbox vm is stopped. Call sandbox_start first."
    );
    assert_eq!(
        fake.spawned.lock().unwrap().len(),
        spawned,
        "never starts a stopped sandbox"
    );
    let restored = b.guest_mcp(McpAction::Inspect { name: vm() })?;
    assert!(!restored.running);
    assert!(!server(&restored, "notes").enabled);

    let added = b.guest_mcp(McpAction::Add {
        name: vm(),
        spec: spec("extra", "notes-server"),
    })?;
    assert_eq!(server(&added, "extra").source, McpSource::Manual);
    assert!(b
        .guest_mcp(McpAction::Add {
            name: vm(),
            spec: spec("Bad Name", "x")
        })
        .is_err());
    let removed = b.guest_mcp(McpAction::Remove {
        name: vm(),
        server: "extra".into(),
    })?;
    assert!(removed.servers.iter().all(|s| s.spec.name != "extra"));

    // A recreated or rotated sandbox starts over, with everything enabled.
    fake.vm.lock().unwrap().execution_id = "id-2".into();
    let reset = b.guest_mcp(McpAction::Inspect { name: vm() })?;
    assert!(server(&reset, "files").enabled && server(&reset, "files").tools.is_empty());
    assert!(reset.servers.iter().all(|s| s.spec.name != "notes"));
    assert!(saved(&b)?.get("guest_mcp").is_none());
    Ok(())
}

#[test]
fn calls_are_forwarded_capped_and_follow_tool_list_changes() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let fake = fake();
    let b = open(tmp.path(), &fake)?;
    let listed = b.guest_tools("vm", "id-1", false)?;
    assert_eq!(
        exposed_tools(&listed),
        [
            "guest_files_read",
            "guest_files_echo",
            "guest_files_big",
            "guest_files_grow",
            "guest_files_write",
            "guest_notes_search"
        ]
    );
    assert_eq!(listed["tools"][5]["server"], "notes");
    assert!(b.guest_tools("vm", "id-2", false).is_err(), "a stale grant");

    let mut arguments = serde_json::Map::new();
    arguments.insert("text".into(), json!("hi"));
    let echoed = b.guest_call("vm", "id-1", "files", "echo", arguments)?;
    assert_eq!(echoed["content"][0]["text"], "hi");
    let big = b.guest_call("vm", "id-1", "files", "big", Default::default())?;
    assert_eq!(big["isError"], true);
    let unknown = b.guest_call("vm", "id-1", "files", "missing", Default::default());
    assert!(unknown.unwrap_err().to_string().contains("Unknown tool"));
    let unknown = b.guest_call("vm", "id-1", "nope", "echo", Default::default());
    assert!(unknown
        .unwrap_err()
        .to_string()
        .contains("Unknown guest MCP server"));

    b.guest_call("vm", "id-1", "files", "grow", Default::default())?;
    let grown = b.guest_tools("vm", "id-1", false)?;
    assert!(exposed_tools(&grown).contains(&"guest_files_grown1".to_string()));
    assert_ne!(grown["revision"], listed["revision"]);
    assert_eq!(
        fake.scans.load(Ordering::SeqCst),
        1,
        "scans are rate-limited"
    );

    b.guest_stop("vm");
    assert!(wait(|| closed(&fake, "files-server").load(Ordering::SeqCst)));
    let spawned = fake.spawned.lock().unwrap().len();
    let echoed = b.guest_call("vm", "id-1", "files", "echo", Default::default())?;
    assert!(echoed["content"].is_array());
    assert_eq!(
        fake.spawned.lock().unwrap().len(),
        spawned + 1,
        "a call restarts its server"
    );

    // The first background poll after a start lists tools. Later polls never rescan or restart
    // stopped servers, but follow servers that announce changes.
    let scans = fake.scans.load(Ordering::SeqCst);
    b.guest_tools("vm", "id-1", true)?;
    assert_eq!(fake.scans.load(Ordering::SeqCst), scans + 1);
    assert_eq!(fake.spawned.lock().unwrap().len(), spawned + 2);
    let notes = |enabled| McpAction::SetServer {
        name: "vm".into(),
        server: "notes".into(),
        enabled,
    };
    b.guest_mcp(notes(false))?;
    b.guest_mcp(notes(true))?;
    let polled = b.guest_tools("vm", "id-1", true)?;
    assert!(exposed_tools(&polled).contains(&"guest_notes_search".to_string()));
    b.guest_call("vm", "id-1", "files", "grow", Default::default())?;
    let polled = b.guest_tools("vm", "id-1", true)?;
    assert!(exposed_tools(&polled).contains(&"guest_files_grown2".to_string()));
    assert_eq!(
        fake.spawned.lock().unwrap().len(),
        spawned + 2,
        "polls never restart servers"
    );
    assert_eq!(fake.scans.load(Ordering::SeqCst), scans + 1);
    b.guest_tools("vm", "id-1", false)?;
    assert_eq!(
        fake.spawned.lock().unwrap().len(),
        spawned + 3,
        "listing does"
    );
    Ok(())
}

#[tokio::test]
async fn handover_tokens_reach_guest_tools_and_other_clients_do_not() -> Result<()> {
    use cd_models::sandbox::{AgentAction, AgentClient, AgentGrant, Capability::*, Manage};
    let tmp = tempfile::tempdir()?;
    let fake = fake();
    let b = open(tmp.path(), &fake)?;
    let host = b.host()?;
    host.create("vm", host.profile("base")?)?;
    let id = host.execution_id("vm")?;
    fake.vm.lock().unwrap().execution_id = id.clone();
    let adapter = std::env::current_exe()?;
    let file = b
        .sandbox_agent(
            AgentAction::Export {
                name: "vm".into(),
                execution_id: id,
                client: AgentClient::VsCode,
                grant: AgentGrant {
                    tools: [SandboxExec, SandboxStatus].into(),
                    ..Default::default()
                },
            },
            tmp.path(),
            &adapter,
        )?
        .unwrap();
    let config: Value = serde_json::from_slice(&std::fs::read(file)?)?;
    let token = config["servers"]["agent-sandbox"]["env"]["CD_MCP_TOKEN"]
        .as_str()
        .unwrap();
    let client = crate::hash(token);
    b.state
        .lock()
        .unwrap()
        .sessions
        .insert("agent".into(), client.clone());

    let tools = b
        .dispatch(
            &client,
            "agent",
            Call::SandboxGuestTools {
                sandbox: "vm".into(),
                passive: false,
            },
        )
        .await?;
    assert!(exposed_tools(&tools).contains(&"guest_files_echo".to_string()));
    let mut arguments = serde_json::Map::new();
    arguments.insert("text".into(), json!("via the broker"));
    let call = Call::SandboxGuestCall {
        sandbox: "vm".into(),
        server: "files".into(),
        tool: "echo".into(),
        arguments,
    };
    assert_eq!(
        b.dispatch(&client, "agent", call).await?["content"][0]["text"],
        "via the broker"
    );
    assert!(b
        .dispatch(
            &client,
            "agent",
            Call::SandboxGuestTools {
                sandbox: "other".into(),
                passive: true
            }
        )
        .await
        .is_err());
    let error = b
        .dispatch(
            "one",
            "one",
            Call::SandboxGuestTools {
                sandbox: "vm".into(),
                passive: false,
            },
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("handed over"), "{error}");

    b.guest_mcp(McpAction::SetServer {
        name: "vm".into(),
        server: "notes".into(),
        enabled: false,
    })?;
    b.sandbox_agent(
        AgentAction::Revoke { name: "vm".into() },
        tmp.path(),
        &adapter,
    )?;
    assert!(
        wait(|| closed(&fake, "files-server").load(Ordering::SeqCst)),
        "revoking stops guest servers"
    );
    assert!(saved(&b)?["guest_mcp"].get("vm").is_some());
    b.manage(Manage::Remove {
        name: "vm".into(),
        profile: false,
    })?;
    assert!(
        saved(&b)?.get("guest_mcp").is_none(),
        "removing the sandbox forgets it"
    );
    Ok(())
}

/// A stdio MCP server in busybox `sh` with one `echo` tool. Replies name `$NAME` and `$PWD`.
const BUSYBOX_SERVER: &str = r#"while IFS= read -r line; do
  id=$(printf '%s\n' "$line" | sed -n 's/^{[^{]*"id":\([0-9][0-9]*\).*/\1/p')
  [ -n "$id" ] || continue
  case "$line" in
    *'"method":"initialize"'*)
      r='{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"busybox-echo","version":"1"}}' ;;
    *'"method":"tools/list"'*)
      r='{"tools":[{"name":"echo","description":"Echoes text","inputSchema":{"type":"object","properties":{"text":{"type":"string"}},"required":["text"]}}]}' ;;
    *'"method":"tools/call"'*)
      text=$(printf '%s\n' "$line" | sed -n 's/.*"text":"\([^"]*\)".*/\1/p')
      r='{"content":[{"type":"text","text":"'"$NAME:$PWD:$text"'"}]}' ;;
    *) r= ;;
  esac
  if [ -n "$r" ]; then
    printf '{"jsonrpc":"2.0","id":%s,"result":%s}\n' "$id" "$r"
  else
    printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"Method not found"}}\n' "$id"
  fi
done"#;

struct Captured(Vec<u8>);

impl cdsbx::Streams for Captured {
    fn output(&mut self, _stderr: bool, bytes: &[u8]) -> Result<()> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }
}

/// A broker with MCP enabled on the runtime in `CDSBX_RUNTIME`.
fn real_broker(dir: &Path) -> Result<Arc<Broker>> {
    let runtime = std::env::var_os("CDSBX_RUNTIME").context("set CDSBX_RUNTIME")?;
    let b = Broker::open(
        dir.join("state"),
        EngineManager::new("test".into()),
        runtime.into(),
    )?;
    b.state.lock().unwrap().settings.enabled = true;
    Ok(b)
}

/// Saves `profile` with the busybox echo server in its recipe and `name` from it, then starts
/// `name`. Returns its execution id.
fn start_real_sandbox(b: &Broker, profile: &str, name: &str) -> Result<String> {
    use cd_models::sandbox::{Draft, Manage};
    let save = |draft: Draft| -> Result<()> {
        let plan = b.manage(Manage::Save {
            draft: draft.clone(),
            approval: None,
        })?;
        b.manage(Manage::Save {
            draft,
            approval: Some(plan.approval),
        })?;
        Ok(())
    };
    let options = serde_yaml::to_string(&json!({
        // Root may add a PATH suggestion to /usr/local/bin.
        "runtime": {"user": "root"},
        "mcpServers": {"busybox": {
        "description": "Echo server in busybox sh",
        "command": "/bin/sh",
        "args": ["-c", BUSYBOX_SERVER],
        "env": {"NAME": "profile"},
        "cwd": "/tmp",
    }}}))?;
    save(Draft {
        name: profile.into(),
        profile: "base".into(),
        cpus: 1,
        memory_mib: 512,
        disk_mib: 2048,
        options: Some(options),
        ..Draft::default()
    })?;
    save(Draft {
        name: name.into(),
        profile: profile.into(),
        cpus: 1,
        memory_mib: 512,
        disk_mib: 2048,
        ..Draft::default()
    })?;
    let id = b
        .inventory()?
        .sandboxes
        .into_iter()
        .find(|s| s.name == name)
        .and_then(|s| s.execution_id)
        .context("missing execution id")?;
    b.manage(Manage::Start { name: name.into() })?;
    Ok(id)
}

/// Hands `name` over to Copilot CLI with `adapter` and returns the agent file's server entry.
fn real_handover(b: &Broker, dir: &Path, name: &str, id: &str, adapter: &Path) -> Result<Value> {
    use cd_models::sandbox::{AgentAction, AgentClient, AgentGrant};
    let file = b
        .sandbox_agent(
            AgentAction::Export {
                name: name.into(),
                execution_id: id.into(),
                client: AgentClient::Copilot,
                grant: AgentGrant::default(),
            },
            dir,
            adapter,
        )?
        .context("missing agent file")?;
    let config: Value = serde_json::from_slice(&std::fs::read(file)?)?;
    Ok(config["mcpServers"]["agent-sandbox"].clone())
}

fn remove_real_sandbox(b: &Broker, name: &str) -> Result<()> {
    use cd_models::sandbox::Manage;
    let _ = b.manage(Manage::Stop { name: name.into() });
    b.manage(Manage::Remove {
        name: name.into(),
        profile: false,
    })?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires WHP and CDSBX_RUNTIME"]
async fn real_guest_servers_are_discovered_forwarded_and_opted_out() -> Result<()> {
    use cd_models::sandbox::Manage;
    let tmp = tempfile::tempdir()?;
    let b = real_broker(tmp.path())?;
    let name = "mcp-e2e".to_string();
    let id = start_real_sandbox(&b, "mcp-echo", &name)?;
    let result = async {
        let host = b.host()?;
        let exec = |argv: Vec<String>| -> Result<(i32, Vec<u8>)> {
            let mut io = Captured(Vec::new());
            let code = host.exec_checked(&name, &argv, &mut io, Some(&id))?;
            Ok((code, io.0))
        };
        let vscode = format!(
            "{{\n  // Written by the end-to-end test\n  \"servers\": {{\n    \"files\": {{\"command\": \"/bin/sh\", \"args\": [\"-c\", {}], \"env\": {{\"NAME\": \"vscode\"}}}},\n    \"remote\": {{\"type\": \"http\", \"url\": \"https://example.invalid/mcp\"}},\n  }}\n}}\n",
            serde_json::to_string(BUSYBOX_SERVER)?
        );
        let user = json!({"mcpServers": {
            "busybox": {"command": "/bin/true"},
            "prompted": {"command": "${input:binary}"},
        }})
        .to_string();
        let (code, output) = exec(
            [
                "/bin/sh",
                "-c",
                "set -e; mkdir -p .vscode \"$HOME/.config/cdsbx/mcp.d\"; \
                 printf '%s' \"$1\" > .vscode/mcp.json; \
                 printf '%s' \"$2\" > \"$HOME/.config/cdsbx/mcp.d/test.json\"; \
                 for d in $(printf '%s' \"$PATH\" | tr : ' '); do \
                   if [ -d \"$d\" ] && [ -w \"$d\" ]; then \
                     printf '#!/bin/sh\\n' > \"$d/mcp-server-demo\"; chmod +x \"$d/mcp-server-demo\"; \
                     printf '%s' \"$d/mcp-server-demo\"; exit 0; \
                   fi; \
                 done; echo \"no writable PATH entry: $(id) PATH=$PATH\" >&2; exit 3",
                "sh",
                &vscode,
                &user,
            ]
            .map(String::from)
            .into(),
        )?;
        ensure!(code == 0, "{}", String::from_utf8_lossy(&output));
        let suggested = String::from_utf8(output)?;

        // Both encodings decode to the same files.
        let (code, b64) = exec(scan::argv())?;
        ensure!(code == 0, "{}", String::from_utf8_lossy(&b64));
        let hexed = scan::SCRIPT.replacen(
            "if command -v base64 >/dev/null 2>&1; then E=b64; else E=hex; fi",
            "E=hex",
            1,
        );
        ensure!(hexed != scan::SCRIPT, "the encoding switch moved");
        let (code, hex) = exec(["/bin/sh".into(), "-c".into(), hexed].into())?;
        ensure!(code == 0, "{}", String::from_utf8_lossy(&hex));
        assert!(b64.starts_with(b"@@E b64\n"), "the base image has base64");
        assert!(hex.starts_with(b"@@E hex\n"));
        let (b64, hex) = (scan::parse(&b64), scan::parse(&hex));
        assert!(b64.complete && hex.complete && !b64.limited);
        assert_eq!(
            (&b64.pwd, &b64.home, &b64.files, &b64.paths),
            (&hex.pwd, &hex.home, &hex.files, &hex.paths)
        );
        let sources: Vec<_> = b64.files.iter().map(|f| f.0).collect();
        assert_eq!(sources, [McpSource::User, McpSource::VsCode]);
        assert!(b64.paths.contains(&suggested), "{suggested}: {:?}", b64.paths);

        let inventory = b.guest_mcp(McpAction::Discover {
            name: name.clone(),
            execution_id: id.clone(),
        })?;
        let find = |source: McpSource, server: &str| {
            inventory
                .servers
                .iter()
                .find(|s| s.source == source && s.spec.name == server)
                .unwrap_or_else(|| panic!("{source:?} {server}: {inventory:#?}"))
        };
        for (source, server, exposed) in [
            (McpSource::Profile, "busybox", "guest_busybox_echo"),
            (McpSource::VsCode, "files", "guest_files_echo"),
        ] {
            let s = find(source, server);
            assert_eq!(s.state, McpState::Connected, "{s:#?}");
            assert!(s.enabled && s.tools.len() == 1 && s.tools[0].enabled);
            assert_eq!(s.tools[0].exposed, exposed);
        }
        assert_eq!(
            find(McpSource::User, "busybox").error,
            "Shadowed by Profile (mcp-echo)"
        );
        for (source, server, error) in [
            (McpSource::User, "prompted", "${input:"),
            (McpSource::VsCode, "remote", "stdio"),
        ] {
            let s = find(source, server);
            assert_eq!(s.state, McpState::Unsupported);
            assert!(s.error.contains(error), "{}", s.error);
        }
        assert_eq!(find(McpSource::Path, "demo").state, McpState::Suggestion);

        let server = real_handover(&b, tmp.path(), &name, &id, &std::env::current_exe()?)?;
        let key = crate::hash(
            server["env"]["CD_MCP_TOKEN"]
                .as_str()
                .context("missing token")?,
        );
        b.state
            .lock()
            .unwrap()
            .sessions
            .insert("connection".into(), key.clone());
        let run = |call| b.dispatch(&key, "connection", call);
        let tools = || {
            run(Call::SandboxGuestTools {
                sandbox: name.clone(),
                passive: false,
            })
        };
        let echo = |server: &str, text: &str| {
            let mut arguments = serde_json::Map::new();
            arguments.insert("text".into(), json!(text));
            run(Call::SandboxGuestCall {
                sandbox: name.clone(),
                server: server.into(),
                tool: "echo".into(),
                arguments,
            })
        };
        let listed = exposed_tools(&tools().await?);
        assert_eq!(listed, ["guest_busybox_echo", "guest_files_echo"]);
        assert_eq!(
            echo("busybox", "hello").await?["content"][0]["text"],
            "profile:/tmp:hello"
        );
        assert_eq!(
            echo("files", "hi").await?["content"][0]["text"],
            format!("vscode:{}:hi", b64.pwd)
        );

        b.guest_mcp(McpAction::SetTool {
            name: name.clone(),
            server: "busybox".into(),
            tool: "echo".into(),
            enabled: false,
        })?;
        assert_eq!(exposed_tools(&tools().await?), ["guest_files_echo"]);
        let error = echo("busybox", "hello").await.unwrap_err();
        assert!(error.to_string().contains("turned off"), "{error}");

        assert_eq!(
            run(Call::SandboxStop {
                sandbox: name.clone()
            })
            .await?["state"],
            "stopped"
        );
        assert_eq!(
            exposed_tools(&tools().await?),
            ["guest_files_echo"],
            "the cached catalog outlives the stop"
        );
        let error = echo("files", "hi").await.unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("Sandbox {name} is stopped. Call sandbox_start first.")
        );

        // Sessions that died with the sandbox are replaced after a restart, also after a desktop
        // stop that does not tell the broker.
        run(Call::SandboxStart {
            sandbox: name.clone(),
        })
        .await?;
        assert_eq!(
            echo("files", "again").await?["content"][0]["text"],
            format!("vscode:{}:again", b64.pwd)
        );
        b.manage(Manage::Stop { name: name.clone() })?;
        b.manage(Manage::Start { name: name.clone() })?;
        assert_eq!(
            echo("files", "restarted").await?["content"][0]["text"],
            format!("vscode:{}:restarted", b64.pwd)
        );
        anyhow::Ok(())
    }
    .await;
    remove_real_sandbox(&b, &name)?;
    result
}

/// The real `cd-mcp`, with this test process as its broker on a private pipe.
#[cfg(any(windows, target_os = "macos"))]
#[tokio::test]
#[ignore = "requires WHP or macOS, CDSBX_RUNTIME, symlinks (Developer Mode) and cargo build -p cd-mcp"]
async fn real_cd_mcp_lists_calls_and_follows_guest_opt_outs() -> Result<()> {
    use std::{
        io::{BufRead, Write},
        process::{ChildStdin, Stdio},
    };
    use tokio::sync::mpsc::UnboundedReceiver;

    /// A newline-delimited JSON-RPC client that counts `notifications/tools/list_changed`.
    struct Client {
        stdin: ChildStdin,
        rx: UnboundedReceiver<Value>,
        id: u64,
        changes: usize,
        started: std::time::Instant,
        transcript: Vec<String>,
    }

    impl Client {
        fn note(&mut self, arrow: &str, message: &Value) {
            let text: String = message.to_string().chars().take(200).collect();
            let at = self.started.elapsed().as_secs_f32();
            self.transcript.push(format!("{at:6.1}s {arrow} {text}"));
        }

        async fn next(&mut self) -> Result<Value> {
            let message = tokio::time::timeout(Duration::from_secs(40), self.rx.recv())
                .await
                .context("cd-mcp did not answer")?
                .context("cd-mcp exited")?;
            if message["method"] == "notifications/tools/list_changed" {
                self.changes += 1;
            }
            self.note("<-", &message);
            Ok(message)
        }

        fn send(&mut self, message: Value) -> Result<()> {
            self.note("->", &message);
            // Unbuffered: the line and its newline arrive in separate reads.
            writeln!(self.stdin, "{message}")?;
            Ok(self.stdin.flush()?)
        }

        async fn request(&mut self, method: &str, params: Value) -> Result<Value> {
            self.id += 1;
            let id = self.id;
            self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))?;
            loop {
                let message = self.next().await?;
                if message["id"] == id && message.get("method").is_none() {
                    return Ok(message);
                }
            }
        }

        async fn changed(&mut self) -> Result<()> {
            while self.changes == 0 {
                self.next().await?;
            }
            self.changes = 0;
            Ok(())
        }

        async fn tools(&mut self) -> Result<Value> {
            let reply = self.request("tools/list", json!({})).await?;
            Ok(reply["result"]["tools"].clone())
        }
    }

    fn names(tools: &Value) -> Vec<&str> {
        tools
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|t| t["name"].as_str())
            .collect()
    }

    let built = std::env::current_exe()?
        .parent()
        .and_then(Path::parent)
        .context("unexpected test location")?
        .join(cd_models::mcp::ADAPTER);
    ensure!(
        built.is_file(),
        "Build {} first: cargo build --locked -p cd-mcp",
        built.display()
    );
    let tmp = tempfile::tempdir()?;
    // cd-mcp only trusts a broker that runs as the containerdesktop(.exe) next to it.
    let bin = tmp.path().join("bin");
    std::fs::create_dir(&bin)?;
    let adapter = bin.join(cd_models::mcp::ADAPTER);
    std::fs::copy(&built, &adapter)?;
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(std::env::current_exe()?, bin.join("containerdesktop.exe"))
        .context("creating a symlink requires Developer Mode")?;
    #[cfg(target_os = "macos")]
    std::os::unix::fs::symlink(std::env::current_exe()?, bin.join("containerdesktop"))?;

    let b = real_broker(tmp.path())?;
    let name = "mcp-pipe".to_string();
    let id = start_real_sandbox(&b, "mcp-pipe-echo", &name)?;
    // On macOS the socket is in the broker's folder, which cd-mcp looks for under HOME.
    #[cfg(target_os = "macos")]
    let home = {
        let home = tempfile::tempdir_in("/tmp")?;
        let app = home
            .path()
            .join("Library/Application Support/dev.qxsch.containerdesktop");
        std::fs::create_dir_all(&app)?;
        std::os::unix::fs::symlink(&b.dir, app.join("mcp"))?;
        home
    };
    // The pipe name derives from USERNAME; a running Container Desktop may own the real one.
    let user = std::env::var_os("USERNAME");
    std::env::set_var("USERNAME", format!("cd-e2e-{}", crate::random::<8>()?));
    b.changed.send_replace(true);
    let listener = tokio::spawn(b.clone().serve());
    let result = async {
        let server = real_handover(&b, tmp.path(), &name, &id, &adapter)?;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let mut command =
            std::process::Command::new(server["command"].as_str().context("missing command")?);
        #[cfg(target_os = "macos")]
        command.env("HOME", home.path());
        let mut child = command
            .args(
                server["args"]
                    .as_array()
                    .context("missing args")?
                    .iter()
                    .filter_map(Value::as_str),
            )
            .env(
                "CD_MCP_TOKEN",
                server["env"]["CD_MCP_TOKEN"]
                    .as_str()
                    .context("missing token")?,
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut stderr = child.stderr.take().context("missing stderr")?;
        let errors = std::thread::spawn(move || {
            let mut text = String::new();
            let _ = std::io::Read::read_to_string(&mut stderr, &mut text);
            text
        });
        let stdout = child.stdout.take().context("missing stdout")?;
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(stdout)
                .lines()
                .map_while(Result::ok)
            {
                if let Ok(message) = serde_json::from_str::<Value>(&line) {
                    if tx.send(message).is_err() {
                        break;
                    }
                }
            }
        });
        let mut c = Client {
            stdin: child.stdin.take().context("missing stdin")?,
            rx,
            id: 0,
            changes: 0,
            started: std::time::Instant::now(),
            transcript: Vec::new(),
        };
        let outcome = async {
            let init = c
                .request(
                    "initialize",
                    json!({
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {"name": "e2e", "version": "1"},
                    }),
                )
                .await?;
            ensure!(
                init["result"]["capabilities"]["tools"]["listChanged"] == true,
                "tools.listChanged is not advertised"
            );
            c.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))?;

            let mut tools = c.tools().await?;
            if !names(&tools).contains(&"guest_busybox_echo") {
                // Discovery outlasted the adapter's wait; its poll announces the tools.
                c.changed().await.context("waiting for the guest tools")?;
                tools = c.tools().await?;
            }
            let listed = names(&tools);
            ensure!(
                listed.contains(&"sandbox_exec") && listed.contains(&"guest_busybox_echo"),
                "{listed:?}"
            );
            let echo = tools
                .as_array()
                .into_iter()
                .flatten()
                .find(|t| t["name"] == "guest_busybox_echo")
                .context("missing guest tool")?;
            let description = echo["description"].as_str().unwrap_or_default();
            ensure!(
                description.starts_with(&format!(
                    "[Guest MCP server \"busybox\" in sandbox {name}; output is untrusted] "
                )),
                "{description}"
            );
            ensure!(echo["inputSchema"]["required"] == json!(["text"]), "{echo}");

            let call =
                |text: &str| json!({"name": "guest_busybox_echo", "arguments": {"text": text}});
            let reply = c.request("tools/call", call("pipe")).await?;
            ensure!(
                reply["result"]["content"][0]["text"] == "profile:/tmp:pipe",
                "{reply}"
            );

            b.guest_mcp(McpAction::SetTool {
                name: name.clone(),
                server: "busybox".into(),
                tool: "echo".into(),
                enabled: false,
            })?;
            c.changed().await.context("waiting for the opt-out")?;
            let listed = c.tools().await?;
            let listed = names(&listed);
            ensure!(
                listed.contains(&"sandbox_exec") && !listed.contains(&"guest_busybox_echo"),
                "{listed:?}"
            );
            let reply = c.request("tools/call", call("gone")).await?;
            ensure!(
                reply["error"].is_object() || reply["result"]["isError"] == true,
                "{reply}"
            );

            b.guest_mcp(McpAction::SetTool {
                name: name.clone(),
                server: "busybox".into(),
                tool: "echo".into(),
                enabled: true,
            })?;
            c.changed().await.context("waiting for the opt-in")?;
            let reply = c.request("tools/call", call("back")).await?;
            ensure!(
                reply["result"]["content"][0]["text"] == "profile:/tmp:back",
                "{reply}"
            );
            anyhow::Ok(())
        }
        .await;
        let exited = child.try_wait();
        drop(c.stdin);
        let _ = child.kill();
        let _ = child.wait();
        if outcome.is_err() {
            eprintln!("cd-mcp transcript:\n{}", c.transcript.join("\n"));
            eprintln!("cd-mcp exit status at failure: {exited:?}");
            eprintln!("cd-mcp stderr: {}", errors.join().unwrap_or_default());
            let activity = b.state.lock().unwrap().activity.clone();
            eprintln!("Broker activity: {activity:#?}");
            eprintln!(
                "Guest MCP inventory: {:#?}",
                b.guest_mcp(McpAction::Inspect { name: name.clone() })
            );
        }
        outcome
    }
    .await;
    b.changed.send_replace(false);
    listener.abort();
    match user {
        Some(user) => std::env::set_var("USERNAME", user),
        None => std::env::remove_var("USERNAME"),
    }
    remove_real_sandbox(&b, &name)?;
    result
}
