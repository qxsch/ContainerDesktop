//! Demo-mode backend for the file browser, terminal, networks, Kubernetes, Rancher Desktop and WSL.
//! Only used when the UI runs outside the Tauri shell (browser preview, screenshots).

use crate::demo::{arg_str, emit, ok, with};
use base64::Engine as _;
use cd_models::*;
use serde_json::Value;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

fn now_ms() -> f64 {
    js_sys::Date::now()
}

fn now_s() -> i64 {
    (now_ms() / 1000.0) as i64
}

fn iso_ago(secs: i64) -> String {
    let date = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(now_ms() - secs as f64 * 1000.0));
    String::from(date.to_iso_string())
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn tag(mut seed: u64, len: usize) -> String {
    const ALPHABET: &[u8] = b"bcdfghjklmnpqrstvwxz2456789";
    (0..len)
        .map(|_| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            ALPHABET[((seed >> 33) as usize) % ALPHABET.len()] as char
        })
        .collect()
}

// ------------------------------------------------------------------ file system

#[derive(Clone)]
struct Node {
    path: String,
    dir: bool,
    text: String,
    binary: bool,
    mime: Option<&'static str>,
    huge: Option<u64>,
    layer: u32,
    change: Option<FsChange>,
    mode: &'static str,
    owner: &'static str,
    age: i64,
    link: Option<String>,
}

fn file(path: &str, text: &str, layer: u32, change: Option<FsChange>) -> Node {
    Node { path: path.into(), dir: false, text: text.into(), binary: false, mime: None, huge: None, layer, change, mode: "rw-r--r--", owner: "root", age: 3600 * 5 + layer as i64 * 86400, link: None }
}

fn dir(path: &str) -> Node {
    Node { dir: true, mode: "rwxr-xr-x", ..file(path, "", 0, None) }
}

const LOGO_SVG: &str = "<svg xmlns='http://www.w3.org/2000/svg' width='160' height='160' viewBox='0 0 160 160'><defs><linearGradient id='g' x1='0' y1='0' x2='1' y2='1'><stop offset='0' stop-color='#22d3ee'/><stop offset='1' stop-color='#7c5cff'/></linearGradient></defs><rect width='160' height='160' rx='34' fill='url(#g)'/><path d='M44 84l36-30 36 30M56 82v34h48V82' fill='none' stroke='white' stroke-width='9' stroke-linecap='round' stroke-linejoin='round'/></svg>";

const NGINX_CONF: &str = "user  nginx;
worker_processes  auto;

error_log  /var/log/nginx/error.log notice;
pid        /var/run/nginx.pid;

events {
    worker_connections  1024;
}

http {
    include       /etc/nginx/mime.types;
    default_type  application/octet-stream;
    sendfile        on;
    keepalive_timeout  65;
    include /etc/nginx/conf.d/*.conf;
}
";

fn app_tree() -> Vec<Node> {
    let mut busybox = file("/bin/busybox", "\u{7f}ELF\u{2}\u{1}\u{1}\u{0}\u{0}\u{0}\u{0}\u{0}\u{0}\u{0}\u{0}\u{0}\u{3}\u{0}>\u{0}\u{1}\u{0}\u{0}\u{0}\u{10}\u{5}\u{0}\u{0}\u{0}\u{0}\u{0}\u{0}@\u{0}\u{0}\u{0}\u{0}\u{0}\u{0}\u{0}busybox 1.37.0 multi-call binary", 0, Some(FsChange::Added));
    busybox.binary = true;
    busybox.mode = "rwxr-xr-x";
    let mut sh = file("/bin/sh", "", 0, Some(FsChange::Added));
    sh.link = Some("/bin/busybox".into());
    sh.mode = "rwxrwxrwx";
    let mut logo = file("/app/public/logo.svg", LOGO_SVG, 3, Some(FsChange::Added));
    logo.mime = Some("image/svg+xml");
    let mut dump = file("/var/backups/dump.sql.gz", "", 3, Some(FsChange::Added));
    dump.huge = Some(3_400_000_000);
    dump.binary = true;
    vec![
        file("/etc/hostname", "a1f3c9d2e4b7\n", 0, Some(FsChange::Added)),
        file("/etc/hosts", "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n172.18.0.2\ta1f3c9d2e4b7\n", 0, Some(FsChange::Added)),
        file("/etc/os-release", "NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.21.0\nPRETTY_NAME=\"Alpine Linux v3.21\"\nHOME_URL=\"https://alpinelinux.org/\"\n", 0, Some(FsChange::Added)),
        file("/etc/nginx/nginx.conf", "user  nginx;\nworker_processes  1;\nevents { worker_connections 256; }\nhttp { include /etc/nginx/conf.d/*.conf; }\n", 1, Some(FsChange::Added)),
        file("/etc/nginx/nginx.conf", NGINX_CONF, 2, Some(FsChange::Modified)),
        file("/etc/nginx/conf.d/default.conf", "server {\n    listen       80;\n    server_name  localhost;\n\n    location / {\n        root   /usr/share/nginx/html;\n        index  index.html index.htm;\n    }\n\n    error_page   500 502 503 504  /50x.html;\n}\n", 1, Some(FsChange::Added)),
        file("/usr/share/nginx/html/index.html", "<!DOCTYPE html>\n<html>\n<head><title>Welcome to nginx!</title></head>\n<body>\n<h1>Welcome to nginx!</h1>\n<p>If you see this page, the web server is successfully installed and working.</p>\n</body>\n</html>\n", 1, Some(FsChange::Added)),
        file("/usr/share/nginx/html/50x.html", "<html><body><h1>An error occurred.</h1></body></html>\n", 1, Some(FsChange::Added)),
        file("/usr/share/nginx/html/50x.html", "", 3, Some(FsChange::Deleted)),
        file("/var/log/nginx/access.log", "172.18.0.1 - - [04/Oct/2026:09:12:41 +0000] \"GET / HTTP/1.1\" 200 615 \"-\" \"Mozilla/5.0\"\n172.18.0.1 - - [04/Oct/2026:09:12:42 +0000] \"GET /favicon.ico HTTP/1.1\" 404 153 \"-\" \"Mozilla/5.0\"\n", 3, Some(FsChange::Added)),
        file("/var/log/nginx/error.log", "2026/10/04 09:12:42 [error] 29#29: *2 open() \"/usr/share/nginx/html/favicon.ico\" failed (2: No such file or directory)\n", 3, Some(FsChange::Added)),
        file("/app/package.json", "{\n  \"name\": \"shop-web\",\n  \"version\": \"2.4.1\",\n  \"scripts\": { \"start\": \"node server.js\" },\n  \"dependencies\": { \"express\": \"^5.1.0\" }\n}\n", 3, Some(FsChange::Added)),
        file("/app/server.js", "const express = require('express');\nconst app = express();\n\napp.get('/health', (_req, res) => res.json({ ok: true }));\napp.use(express.static('public'));\n\napp.listen(3000, () => console.log('listening on :3000'));\n", 3, Some(FsChange::Added)),
        file("/app/config/production.json", "{\n  \"apiUrl\": \"http://shop-api:8080\",\n  \"cache\": { \"host\": \"shop-redis\", \"port\": 6379 }\n}\n", 3, Some(FsChange::Added)),
        logo,
        busybox,
        sh,
        file("/root/.profile", "export PS1='\\u@\\h:\\w\\$ '\n", 0, Some(FsChange::Added)),
        dir("/tmp"),
        dump,
    ]
}

fn data_tree() -> Vec<Node> {
    let mut pg_hba = file("/data/pg_hba.conf", "# TYPE  DATABASE  USER  ADDRESS  METHOD\nlocal   all       all            trust\nhost    all       all   all      scram-sha-256\n", 0, None);
    pg_hba.owner = "postgres";
    let mut conf = file("/data/postgresql.conf", "listen_addresses = '*'\nmax_connections = 100\nshared_buffers = 128MB\nlog_timezone = 'UTC'\n", 0, None);
    conf.owner = "postgres";
    let mut version = file("/data/PG_VERSION", "17\n", 0, None);
    version.owner = "postgres";
    let mut rel = file("/data/base/16384/1259", "", 0, None);
    rel.binary = true;
    rel.text = "\u{0}\u{0}\u{0}\u{0}PostgreSQL heap page".into();
    rel.owner = "postgres";
    vec![pg_hba, conf, version, rel, file("/data/uploads/notes.txt", "Remember to rotate the backups on Friday.\n", 0, None)]
}

#[derive(Default)]
struct Term {
    key: String,
    cwd: String,
    line: String,
    host: String,
}

struct Extra {
    trees: HashMap<String, Vec<Node>>,
    terms: HashMap<String, Term>,
    term_seq: u32,
    kube: KubeStatus,
    releases_checked: i64,
    deps: Vec<Dep>,
    svcs: Vec<Svc>,
    rd: RdStatus,
    wsl: WslResources,
    prefs: AppPrefs,
    endpoints: HashMap<String, Vec<NetworkEndpoint>>,
    net_meta: HashMap<String, NetMeta>,
}

#[derive(Clone, Default)]
struct NetMeta {
    attachable: bool,
    ipv6: bool,
    ip_range: String,
    labels: BTreeMap<String, String>,
}

#[derive(Clone)]
struct Dep {
    ns: String,
    name: String,
    replicas: u32,
    image: String,
    created: i64,
    salt: u64,
}

#[derive(Clone)]
struct Svc {
    ns: String,
    name: String,
    kind: String,
    ip: String,
    ports: String,
    node_ports: Vec<u16>,
    created: i64,
}

fn fresh_kube() -> KubeStatus {
    KubeStatus {
        state: KubeState::Absent,
        version: "v1.37.4-k3s1".into(),
        image: "rancher/k3s:v1.37.4-k3s1".into(),
        api_endpoint: "https://127.0.0.1:6443".into(),
        ingress_http: "http://127.0.0.1:8880".into(),
        kubeconfig_path: on_mac("C:\\Users\\demo\\.kube\\container-desktop.yaml", "/Users/demo/.kube/container-desktop.yaml"),
        context_name: "container-desktop".into(),
        ..Default::default()
    }
}

impl Extra {
    fn new() -> Self {
        Extra {
            trees: HashMap::new(),
            terms: HashMap::new(),
            term_seq: 0,
            kube: fresh_kube(),
            releases_checked: now_s() - 7 * 60,
            deps: Vec::new(),
            svcs: Vec::new(),
            rd: if demo_full() {
                RdStatus {
                    kind: BackendKind::Bundled,
                    installed: true,
                    path: on_mac("C:\\Users\\demo\\AppData\\Local\\dev.qxsch.containerdesktop\\wsl\\data.vhdx", "/Users/demo/.container-desktop/lima/_disks/cd-data/datadisk"),
                    version: "Docker 29.10.2".into(),
                    phase: RdPhase::Running,
                    app_running: true,
                    backend_state: Some("Running".into()),
                    container_engine: Some("moby".into()),
                    distro_present: true,
                    data_disk: Some(demo_data_disk()),
                    ..RdStatus::default()
                }
            } else {
                RdStatus {
                    installed: true,
                    path: on_mac("C:\\Program Files\\Rancher Desktop\\resources\\resources\\win32\\bin\\rdctl.exe", "/Applications/Rancher Desktop.app/Contents/Resources/resources/darwin/bin/rdctl"),
                    version: "1.25.0".into(),
                    phase: RdPhase::Running,
                    app_running: true,
                    backend_state: Some("STARTED".into()),
                    container_engine: Some("moby".into()),
                    ..RdStatus::default()
                }
            },
            wsl: if crate::platform::is_mac() { demo_mac_resources() } else { WslResources {
                config_path: "C:\\Users\\demo\\.wslconfig".into(),
                config_exists: true,
                settings: WslSettings { memory_mb: Some(16384), processors: Some(8), swap_mb: None, auto_memory_reclaim: Some("gradual".into()), sparse_vhd: Some(true) },
                host_cpus: 16,
                host_memory: 64 * 1024 * 1024 * 1024,
                disks: if demo_full() {
                    vec![
                        VmDisk { name: "container-desktop".into(), path: "C:\\Users\\demo\\AppData\\Local\\dev.qxsch.containerdesktop\\wsl\\container-desktop\\ext4.vhdx".into(), size: 336_592_896 },
                        VmDisk { name: "container-desktop-data".into(), path: "C:\\Users\\demo\\AppData\\Local\\dev.qxsch.containerdesktop\\wsl\\data.vhdx".into(), size: 13_400_000_000 },
                    ]
                } else {
                    vec![
                        VmDisk { name: "rancher-desktop".into(), path: "C:\\Users\\demo\\AppData\\Local\\rancher-desktop\\distro\\ext4.vhdx".into(), size: 3_900_000_000 },
                        VmDisk { name: "rancher-desktop-data".into(), path: "C:\\Users\\demo\\AppData\\Local\\rancher-desktop\\distro-data\\ext4.vhdx".into(), size: 21_400_000_000 },
                    ]
                },
                wsl_version: "2.5.9.0".into(),
                ..WslResources::default()
            } },
            prefs: AppPrefs::default(),
            endpoints: HashMap::new(),
            net_meta: HashMap::new(),
        }
    }
}

thread_local! {
    static X: RefCell<Option<Extra>> = const { RefCell::new(None) };
    static LAUNCH_AT_LOGIN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn x<R>(f: impl FnOnce(&mut Extra) -> R) -> R {
    X.with(|cell| {
        let mut cell = cell.borrow_mut();
        f(cell.get_or_insert_with(Extra::new))
    })
}

fn target_key(target: &FsTarget) -> String {
    match target {
        FsTarget::Container { id } => format!("c:{id}"),
        FsTarget::Volume { name } => format!("v:{name}"),
        FsTarget::Image { id, .. } => format!("i:{id}"),
    }
}

fn with_tree<R>(target: &FsTarget, f: impl FnOnce(&mut Vec<Node>) -> R) -> R {
    let key = target_key(target);
    x(|e| {
        let tree = e.trees.entry(key).or_insert_with(|| match target {
            FsTarget::Volume { .. } => data_tree(),
            FsTarget::Image { id, .. } => {
                let mut nodes = app_tree();
                for n in &mut nodes {
                    if n.path == "/etc/nginx/nginx.conf" && n.layer == 2 {
                        n.text.push_str(&format!("# build {}\n", short_id(id)));
                    }
                    if id.starts_with("sha256:b27d40") && n.path == "/app/package.json" {
                        n.text = n.text.replace("2.4.1", "2.4.0");
                    }
                }
                nodes
            }
            _ => app_tree(),
        });
        f(tree)
    })
}

fn norm(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    format!("/{}", parts.join("/"))
}

fn resolve(cwd: &str, path: &str) -> String {
    if path.starts_with('/') {
        norm(path)
    } else {
        norm(&format!("{cwd}/{path}"))
    }
}

fn visible(nodes: &[Node], layer: Option<u32>) -> Vec<&Node> {
    match layer {
        // Merged view: later layers win, whiteouts hide the file.
        None => {
            let mut latest: BTreeMap<&str, &Node> = BTreeMap::new();
            for n in nodes {
                latest.insert(n.path.as_str(), n);
            }
            latest.into_values().filter(|n| n.change != Some(FsChange::Deleted)).collect()
        }
        Some(l) => nodes.iter().filter(|n| n.layer == l).collect(),
    }
}

fn entry_of(n: &Node, name: String, path: String, kind: FsKind, show_change: bool) -> FsEntry {
    FsEntry {
        name,
        path,
        kind,
        size: n.huge.unwrap_or(n.text.len() as u64),
        mode: n.mode.into(),
        mtime: now_s() - n.age,
        owner: n.owner.into(),
        link_target: n.link.clone(),
        change: if show_change { n.change } else { None },
    }
}

fn children(nodes: &[Node], path: &str, layer: Option<u32>) -> Vec<FsEntry> {
    let prefix = if path == "/" { "/".to_string() } else { format!("{path}/") };
    let mut found: BTreeMap<String, FsEntry> = BTreeMap::new();
    for n in visible(nodes, layer) {
        let Some(rest) = n.path.strip_prefix(&prefix) else { continue };
        if rest.is_empty() {
            continue;
        }
        let first = rest.split('/').next().unwrap_or_default().to_string();
        let child_path = format!("{prefix}{first}");
        if rest.contains('/') || n.dir {
            let mut dir_node = dir(&child_path);
            dir_node.age = n.age;
            found.entry(first.clone()).or_insert_with(|| entry_of(&dir_node, first.clone(), child_path.clone(), FsKind::Dir, false));
        } else {
            let kind = if n.link.is_some() { FsKind::Symlink } else { FsKind::File };
            found.insert(first.clone(), entry_of(n, first, child_path, kind, layer.is_some()));
        }
    }
    let mut list: Vec<FsEntry> = found.into_values().collect();
    list.sort_by(|a, b| (a.kind != FsKind::Dir).cmp(&(b.kind != FsKind::Dir)).then(a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    list
}

fn hex_dump(text: &str) -> String {
    text.as_bytes()
        .chunks(16)
        .take(16)
        .enumerate()
        .map(|(i, chunk)| {
            let hex: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
            let ascii: String = chunk.iter().map(|b| if (32..127).contains(b) { *b as char } else { '.' }).collect();
            format!("{:08x}  {:<47}  |{}|", i * 16, hex.join(" "), ascii)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn fs_command(cmd: &str, args: &Value) -> Result<String, String> {
    let target: FsTarget = serde_json::from_value(args.get("target").cloned().unwrap_or(Value::Null)).map_err(|e| e.to_string())?;
    let writable = target.is_writable_kind();
    let layer = match &target {
        FsTarget::Image { layer, .. } => *layer,
        _ => None,
    };
    match cmd {
        "fs_list" => {
            let path = norm(&arg_str(args, "path"));
            let entries = with_tree(&target, |t| children(t, &path, layer));
            if entries.is_empty() && path != "/" {
                let exists = with_tree(&target, |t| t.iter().any(|n| n.path == path && n.dir));
                if !exists {
                    return Err(format!("{path}: no such directory"));
                }
            }
            ok(FsListing {
                path,
                entries,
                truncated: false,
                can_write: writable,
                can_manage: writable,
                notice: match &target {
                    FsTarget::Image { .. } => Some("Images are read-only. Run a container from the image to change files.".into()),
                    FsTarget::Container { .. } => None,
                    FsTarget::Volume { .. } => Some("Listing comes from a hidden helper container that is removed when you close this window.".into()),
                },
            })
        }
        "fs_read" => {
            let path = norm(&arg_str(args, "path"));
            let node = with_tree(&target, |t| visible(t, layer).into_iter().find(|n| n.path == path).cloned()).ok_or_else(|| format!("{path}: no such file"))?;
            let mut file = FsFile { path: path.clone(), size: node.huge.unwrap_or(node.text.len() as u64), mode: node.mode.into(), mtime: now_s() - node.age, owner: node.owner.into(), can_write: writable, ..Default::default() };
            if node.huge.is_some() {
                file.content = FsContent::TooLarge;
            } else if let Some(mime) = node.mime {
                file.content = FsContent::Image;
                file.mime = Some(mime.into());
                file.base64 = Some(b64(node.text.as_bytes()));
                file.can_write = false;
            } else if node.binary {
                file.content = FsContent::Binary;
                file.text = Some(hex_dump(&node.text));
                file.can_write = false;
            } else {
                file.content = FsContent::Text;
                file.text = Some(node.text.clone());
            }
            ok(file)
        }
        "fs_write" => {
            let path = norm(&arg_str(args, "path"));
            let text = arg_str(args, "text");
            with_tree(&target, |t| {
                if let Some(n) = t.iter_mut().find(|n| n.path == path) {
                    n.text = text;
                    n.age = 2;
                } else {
                    let mut n = file(&path, &text, 0, None);
                    n.age = 1;
                    t.push(n);
                }
            });
            ok(())
        }
        "fs_upload" => {
            let dir_path = norm(&arg_str(args, "dir"));
            let name = arg_str(args, "name");
            let bytes = base64::engine::general_purpose::STANDARD.decode(arg_str(args, "base64")).map_err(|e| e.to_string())?;
            let path = norm(&format!("{dir_path}/{name}"));
            with_tree(&target, |t| {
                t.retain(|n| n.path != path);
                let mut n = file(&path, &String::from_utf8_lossy(&bytes), 0, None);
                n.binary = std::str::from_utf8(&bytes).is_err();
                n.age = 1;
                t.push(n);
            });
            ok(())
        }
        "fs_mkdir" => {
            let path = norm(&arg_str(args, "path"));
            with_tree(&target, |t| {
                let mut n = dir(&path);
                n.age = 1;
                t.push(n);
            });
            ok(())
        }
        "fs_delete" => {
            let path = norm(&arg_str(args, "path"));
            let prefix = format!("{path}/");
            with_tree(&target, |t| t.retain(|n| n.path != path && !n.path.starts_with(&prefix)));
            ok(())
        }
        "fs_rename" => {
            let from = norm(&arg_str(args, "from"));
            let to = norm(&arg_str(args, "to"));
            let prefix = format!("{from}/");
            with_tree(&target, |t| {
                for n in t.iter_mut() {
                    if n.path == from {
                        n.path = to.clone();
                    } else if let Some(rest) = n.path.strip_prefix(&prefix) {
                        n.path = format!("{to}/{rest}");
                    }
                }
            });
            ok(())
        }
        "fs_download" => ok(format!("{}{}", on_mac("C:\\Users\\demo\\Downloads\\", "/Users/demo/Downloads/"), arg_str(args, "path").rsplit('/').next().unwrap_or("download"))),
        _ => ok(()),
    }
}

pub(super) fn image_layers(id: &str) -> ImageLayers {
    let step = |index: Option<u32>, size: u64, files: u32, cmd: &str, age: i64| ImageLayer {
        index,
        digest: index.map(|i| if i >= 2 {
            format!("sha256:{i}{}", short_id(id))
        } else { format!("sha256:{}", tag(i as u64 + 7, 24)) }).unwrap_or_default(),
        size,
        files,
        created_by: cmd.into(),
        created: iso_ago(age * 86400),
    };
    ImageLayers {
        id: id.into(),
        platform: "linux/amd64".into(),
        total_size: 312_302_400,
        layers: vec![
            step(Some(0), 8_100_000, 482, "/bin/sh -c #(nop) ADD file:7b2c5d in / ", 21),
            step(None, 0, 0, "/bin/sh -c #(nop)  CMD [\"/bin/sh\"]", 21),
            step(Some(1), 61_300_000, 1204, "/bin/sh -c apk add --no-cache nginx nodejs npm && rm -rf /var/cache/apk/*", 14),
            step(Some(2), 2_400, 1, "/bin/sh -c #(nop) COPY file:91ac in /etc/nginx/nginx.conf ", 14),
            step(None, 0, 0, "/bin/sh -c #(nop) WORKDIR /app", 3),
            step(Some(3), 242_900_000, 9871, "/bin/sh -c #(nop) COPY dir:3f20 in /app ", 1),
            step(None, 0, 0, "/bin/sh -c #(nop)  EXPOSE 80", 1),
            step(None, 0, 0, "/bin/sh -c #(nop)  CMD [\"nginx\" \"-g\" \"daemon off;\"]", 1),
        ],
    }
}

fn demo_text(id: String, path: &str, layer: Option<u32>) -> Result<Option<String>, String> {
    with_tree(&FsTarget::Image { id, layer }, |tree| {
        let Some(n) = visible(tree, layer).into_iter().find(|n| n.path == path && n.change != Some(FsChange::Deleted)) else {
            return Ok(None);
        };
        if n.binary || n.dir || n.link.is_some() || n.huge.is_some() {
            return Err("Only UTF-8 text files up to 1 MiB can be compared.".into());
        }
        Ok(Some(n.text.clone()))
    })
}

// ------------------------------------------------------------------ terminal

fn term_send(session: &str, text: &str, ended: bool) {
    emit(events::EXEC, &ExecOutput { session: session.into(), data: b64(text.as_bytes()), ended, exit_code: ended.then_some(0) });
}

fn prompt(t: &Term) -> String {
    format!("\x1b[1;32mroot@{}\x1b[0m:\x1b[1;34m{}\x1b[0m# ", t.host, t.cwd)
}

fn run_line(session: &str, line: &str) {
    let mut words = line.split_whitespace();
    let Some(name) = words.next() else {
        let p = x(|e| e.terms.get(session).map(prompt)).unwrap_or_default();
        term_send(session, &format!("\r\n{p}"), false);
        return;
    };
    let rest: Vec<&str> = words.collect();
    let (key, cwd, host) = x(|e| e.terms.get(session).map(|t| (t.key.clone(), t.cwd.clone(), t.host.clone()))).unwrap_or_default();
    let target = if let Some(id) = key.strip_prefix("c:") { FsTarget::Container { id: id.into() } } else { FsTarget::Volume { name: key.clone() } };
    let mut out = String::from("\r\n");
    let mut end = false;
    match name {
        "help" => out.push_str("Demo shell. Try: ls, ls -la, cd, cat, pwd, whoami, hostname, uname -a, echo, date, env, clear, exit\r\n"),
        "pwd" => out.push_str(&format!("{cwd}\r\n")),
        "whoami" => out.push_str("root\r\n"),
        "hostname" => out.push_str(&format!("{host}\r\n")),
        "uname" => out.push_str(if rest.contains(&"-a") { "Linux demo 6.6.87.2-microsoft-standard-WSL2 #1 SMP x86_64 GNU/Linux\r\n" } else { "Linux\r\n" }),
        "date" => out.push_str(&format!("{}\r\n", String::from(js_sys::Date::new_0().to_utc_string()))),
        "echo" => out.push_str(&format!("{}\r\n", rest.join(" "))),
        "env" => out.push_str("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\r\nHOSTNAME=demo\r\nNODE_ENV=production\r\nHOME=/root\r\n"),
        "clear" => out = "\x1b[2J\x1b[H".into(),
        "exit" | "logout" => end = true,
        "cd" => {
            let dest = rest.first().map(|p| resolve(&cwd, p)).unwrap_or_else(|| "/root".into());
            let exists = dest == "/" || with_tree(&target, |t| t.iter().any(|n| n.path == dest || n.path.starts_with(&format!("{dest}/"))));
            if exists {
                x(|e| {
                    if let Some(t) = e.terms.get_mut(session) {
                        t.cwd = dest;
                    }
                });
            } else {
                out.push_str(&format!("sh: cd: {dest}: No such file or directory\r\n"));
            }
        }
        "ls" => {
            let long = rest.iter().any(|a| a.starts_with('-') && a.contains('l'));
            let dest = rest.iter().find(|a| !a.starts_with('-')).map(|p| resolve(&cwd, p)).unwrap_or_else(|| cwd.clone());
            let list = with_tree(&target, |t| children(t, &dest, None));
            for e in list {
                let name = if e.kind == FsKind::Dir { format!("\x1b[1;34m{}\x1b[0m", e.name) } else { e.name.clone() };
                if long {
                    out.push_str(&format!("{}{} root root {:>9} {}\r\n", if e.kind == FsKind::Dir { 'd' } else { '-' }, e.mode, e.size, name));
                } else {
                    out.push_str(&format!("{name}  "));
                }
            }
            if !long {
                out.push_str("\r\n");
            }
        }
        "cat" => {
            for p in &rest {
                let path = resolve(&cwd, p);
                match with_tree(&target, |t| visible(t, None).into_iter().find(|n| n.path == path && !n.dir).map(|n| n.text.clone())) {
                    Some(text) => out.push_str(&text.replace('\n', "\r\n")),
                    None => out.push_str(&format!("cat: {p}: No such file or directory\r\n")),
                }
            }
        }
        other => out.push_str(&format!("sh: {other}: not found\r\n")),
    }
    if name == "uname" {
        out = if rest.contains(&"-a") { "\r\nLinux demo 6.6.87.2-microsoft-standard-WSL2 #1 SMP x86_64 GNU/Linux\r\n".into() } else { "\r\nLinux\r\n".into() };
    }
    if end {
        term_send(session, "\r\nlogout\r\n", true);
        return;
    }
    let p = x(|e| e.terms.get(session).map(prompt)).unwrap_or_default();
    term_send(session, &format!("{out}{p}"), false);
}

fn exec_write(session: &str, data: &str) {
    if data.starts_with('\x1b') {
        return;
    }
    let mut echo = String::new();
    let mut lines: Vec<String> = Vec::new();
    let mut interrupted = false;
    x(|e| {
        let Some(t) = e.terms.get_mut(session) else { return };
        for ch in data.chars() {
            match ch {
                '\r' | '\n' => lines.push(std::mem::take(&mut t.line)),
                '\u{7f}' | '\u{8}' => {
                    if t.line.pop().is_some() {
                        echo.push_str("\u{8} \u{8}");
                    }
                }
                '\u{3}' => {
                    t.line.clear();
                    interrupted = true;
                }
                c if !c.is_control() => {
                    t.line.push(c);
                    echo.push(c);
                }
                _ => {}
            }
        }
    });
    if interrupted {
        let p = x(|e| e.terms.get(session).map(prompt)).unwrap_or_default();
        term_send(session, &format!("^C\r\n{p}"), false);
        return;
    }
    if !echo.is_empty() {
        term_send(session, &echo, false);
    }
    for line in lines {
        run_line(session, line.trim());
    }
}

// ------------------------------------------------------------------ Kubernetes

fn kube_pods(deps: &[Dep]) -> Vec<KubePod> {
    let now = now_s();
    let mut pods = Vec::new();
    for dep in deps {
        for i in 0..dep.replicas {
            let age = now - dep.created;
            let starting = age < 4 + i as i64 * 2;
            pods.push(KubePod {
                namespace: dep.ns.clone(),
                name: format!("{}-{}-{}", dep.name, tag(dep.salt, 9), tag(dep.salt + i as u64 + 1, 5)),
                ready: if starting { "0/1".into() } else { "1/1".into() },
                phase: if starting { "ContainerCreating".into() } else { "Running".into() },
                restarts: 0,
                node: "cd-k3s".into(),
                ip: if starting { String::new() } else { format!("10.42.0.{}", 10 + (dep.salt % 40) as u32 + i) },
                created: iso_ago(age.max(0)),
                containers: vec![dep.name.clone()],
            });
        }
    }
    pods
}

fn system_deps() -> Vec<Dep> {
    let created = now_s() - 5;
    [
        ("coredns", "rancher/mirrored-coredns-coredns:1.12.0"),
        ("local-path-provisioner", "rancher/local-path-provisioner:v0.0.31"),
        ("metrics-server", "rancher/mirrored-metrics-server:v0.7.2"),
        ("traefik", "rancher/mirrored-library-traefik:3.3.6"),
    ]
    .iter()
    .enumerate()
    .map(|(i, (name, image))| Dep { ns: "kube-system".into(), name: (*name).into(), replicas: 1, image: (*image).into(), created: created - 20, salt: 100 + i as u64 * 17 })
    .collect()
}

fn system_svcs() -> Vec<Svc> {
    let created = now_s() - 25;
    let svc = |ns: &str, name: &str, kind: &str, ip: &str, ports: &str, node_ports: Vec<u16>| Svc { ns: ns.into(), name: name.into(), kind: kind.into(), ip: ip.into(), ports: ports.into(), node_ports, created };
    vec![
        svc("default", "kubernetes", "ClusterIP", "10.43.0.1", "443/TCP", vec![]),
        svc("kube-system", "kube-dns", "ClusterIP", "10.43.0.10", "53/UDP,53/TCP,9153/TCP", vec![]),
        svc("kube-system", "metrics-server", "ClusterIP", "10.43.88.20", "443/TCP", vec![]),
        svc("kube-system", "traefik", "LoadBalancer", "10.43.12.5", "80:31080/TCP,443:31443/TCP", vec![31080, 31443]),
    ]
}

fn kube_overview() -> KubeOverview {
    x(|e| {
        let mut namespaces: Vec<String> = vec!["default".into(), "kube-system".into()];
        for d in &e.deps {
            if !namespaces.contains(&d.ns) {
                namespaces.push(d.ns.clone());
            }
        }
        let pods = kube_pods(&e.deps);
        let deployments = e
            .deps
            .iter()
            .map(|d| {
                let ready = pods.iter().filter(|p| p.namespace == d.ns && p.name.starts_with(&format!("{}-", d.name)) && p.phase == "Running").count() as u32;
                KubeDeployment { namespace: d.ns.clone(), name: d.name.clone(), desired: d.replicas, ready, available: ready, images: vec![d.image.clone()], created: iso_ago(now_s() - d.created) }
            })
            .collect();
        KubeOverview {
            nodes: vec![KubeNode { name: "cd-k3s".into(), ready: e.kube.node_ready, roles: "control-plane,master".into(), version: e.kube.version.replace("-k3s", "+k3s"), cpu: "8".into(), memory: "15.6 GiB".into(), internal_ip: "172.17.0.6".into(), created: iso_ago(60) }],
            namespaces,
            pods,
            deployments,
            services: e
                .svcs
                .iter()
                .map(|s| KubeService { namespace: s.ns.clone(), name: s.name.clone(), kind: s.kind.clone(), cluster_ip: s.ip.clone(), ports: s.ports.clone(), node_ports: s.node_ports.clone(), created: iso_ago(now_s() - s.created) })
                .collect(),
        }
    })
}

fn kube_publish(f: impl FnOnce(&mut Extra)) {
    let status = x(|e| {
        f(e);
        e.kube.clone()
    });
    emit(events::KUBE, &status);
}

fn kube_after(ms: u64, f: impl FnOnce(&mut Extra) + 'static) {
    leptos::prelude::set_timeout(move || kube_publish(f), Duration::from_millis(ms));
}

fn kube_boot(e: &mut Extra) {
    e.kube.state = KubeState::Running;
    e.kube.node_ready = true;
    e.kube.progress = None;
    e.kube.kubeconfig_written = true;
    e.kube.data_volume = true;
    e.kube.image_present = true;
    if e.deps.is_empty() {
        e.deps = system_deps();
        e.svcs = system_svcs();
    }
}

fn parse_manifests(yaml: &str) -> (Vec<Dep>, Vec<Svc>, Vec<String>) {
    let mut deps = Vec::new();
    let mut svcs = Vec::new();
    let mut applied = Vec::new();
    for doc in yaml.split("\n---") {
        let value = |key: &str| doc.lines().find_map(|l| l.trim().strip_prefix(key).map(|v| v.trim().trim_matches('"').to_string()));
        let kind = value("kind:").unwrap_or_default();
        let name = value("name:").unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        let ns = value("namespace:").unwrap_or_else(|| "default".into());
        let created = now_s();
        match kind.as_str() {
            "Deployment" => {
                let replicas = value("replicas:").and_then(|v| v.parse().ok()).unwrap_or(1);
                let image = value("- image:").or_else(|| value("image:")).unwrap_or_else(|| "nginx:alpine".into());
                applied.push(format!("deployment.apps/{name} created"));
                deps.push(Dep { ns, name: name.clone(), replicas, image, created, salt: created as u64 % 997 });
            }
            "Service" => {
                let node_port = value("nodePort:").and_then(|v| v.parse::<u16>().ok());
                let port = value("- port:").or_else(|| value("port:")).unwrap_or_else(|| "80".into());
                applied.push(format!("service/{name} created"));
                svcs.push(Svc {
                    ns,
                    name: name.clone(),
                    kind: if node_port.is_some() { "NodePort".into() } else { "ClusterIP".into() },
                    ip: format!("10.43.{}.{}", 20 + created % 200, 1 + created % 250),
                    ports: node_port.map(|np| format!("{port}:{np}/TCP")).unwrap_or_else(|| format!("{port}/TCP")),
                    node_ports: node_port.into_iter().collect(),
                    created,
                });
            }
            other if !other.is_empty() => applied.push(format!("{} {name} created", other.to_lowercase())),
            _ => {}
        }
    }
    (deps, svcs, applied)
}

fn kube_command(cmd: &str, args: &Value) -> Result<String, String> {
    match cmd {
        "kube_status" => ok(x(|e| e.kube.clone())),
        "kube_releases" => {
            let checked = x(|e| {
                if args.get("refresh").and_then(Value::as_bool).unwrap_or(false) {
                    e.releases_checked = now_s();
                }
                e.releases_checked
            });
            let tags = |list: &[&str]| list.iter().map(|t| t.to_string()).collect::<Vec<_>>();
            ok(KubeReleases {
                recommended: "v1.37.4-k3s1".into(),
                offered: tags(&["v1.37.4-k3s1", "v1.36.8-k3s1", "v1.35.12-k3s1"]),
                latest_per_minor: tags(&["v1.37.4-k3s1", "v1.36.8-k3s1", "v1.35.12-k3s1", "v1.34.13-k3s1"]),
                source: KubeReleaseSource::Online,
                fetched_at: Some(checked),
                error: None,
            })
        }
        "kube_upgrade" => {
            let version = arg_str(args, "version");
            let current = x(|e| e.kube.version.clone());
            kube_check_upgrade(&current, &version)?;
            let (from, to) = (k3s_display(&current), k3s_display(&version));
            let image = format!("rancher/k3s:{version}");
            let pulling = format!("Upgrading to {to}: pulling {image}");
            kube_publish(move |e| {
                e.kube.state = KubeState::Starting;
                e.kube.node_ready = false;
                e.kube.error = None;
                e.kube.progress = Some(pulling);
            });
            kube_after(1800, move |e| e.kube.progress = Some(format!("Upgrading to {to}: stopping {from}")));
            kube_after(2800, |e| e.kube.progress = Some("Creating the cluster container".into()));
            kube_after(3800, |e| e.kube.progress = Some("Waiting for the node to become ready".into()));
            kube_after(5600, move |e| {
                e.kube.version = version;
                e.kube.image = image;
                kube_boot(e);
            });
            ok(())
        }
        "kube_enable" => {
            let version = Some(arg_str(args, "version")).filter(|v| !v.is_empty()).unwrap_or_else(|| "v1.37.4-k3s1".into());
            if x(|e| e.kube.state) != KubeState::Absent {
                return Err("Kubernetes is already enabled".into());
            }
            kube_publish(|e| {
                e.kube = fresh_kube();
                e.kube.image = format!("rancher/k3s:{version}");
                e.kube.version = version;
                e.kube.state = KubeState::Starting;
                e.kube.progress = Some(format!("Pulling {}", e.kube.image));
            });
            kube_after(1800, |e| e.kube.progress = Some("Creating the cluster container".into()));
            kube_after(3200, |e| e.kube.progress = Some("Waiting for the node to become ready".into()));
            kube_after(5200, kube_boot);
            ok(())
        }
        "kube_start" => {
            kube_publish(|e| {
                e.kube.state = KubeState::Starting;
                e.kube.progress = Some("Starting the cluster container".into());
            });
            kube_after(2200, kube_boot);
            ok(())
        }
        "kube_stop" => {
            kube_publish(|e| {
                e.kube.state = KubeState::Stopped;
                e.kube.node_ready = false;
            });
            ok(())
        }
        "kube_disable" => {
            kube_publish(|e| {
                e.kube = fresh_kube();
                e.deps.clear();
                e.svcs.clear();
            });
            ok(())
        }
        "kube_overview" => ok(kube_overview()),
        "kube_delete" => {
            let (kind, ns, name) = (arg_str(args, "kind"), arg_str(args, "namespace"), arg_str(args, "name"));
            x(|e| match kind.as_str() {
                "deployment" => e.deps.retain(|d| !(d.ns == ns && d.name == name)),
                "service" => e.svcs.retain(|s| !(s.ns == ns && s.name == name)),
                _ => {
                    // Deleting a pod makes its controller create a fresh one.
                    if let Some(d) = e.deps.iter_mut().find(|d| d.ns == ns && name.starts_with(&format!("{}-", d.name))) {
                        d.salt += 13;
                        d.created = now_s();
                    }
                }
            });
            ok(())
        }
        "kube_restart" => {
            let (ns, name) = (arg_str(args, "namespace"), arg_str(args, "name"));
            x(|e| {
                if let Some(d) = e.deps.iter_mut().find(|d| d.ns == ns && d.name == name) {
                    d.salt += 29;
                    d.created = now_s();
                }
            });
            ok(())
        }
        "kube_scale" => {
            let (ns, name) = (arg_str(args, "namespace"), arg_str(args, "name"));
            let replicas = args.get("replicas").and_then(|v| v.as_u64()).unwrap_or(1) as u32;
            x(|e| {
                if let Some(d) = e.deps.iter_mut().find(|d| d.ns == ns && d.name == name) {
                    d.replicas = replicas;
                    d.created = now_s();
                }
            });
            ok(())
        }
        "kube_pod_logs" => {
            let pod = arg_str(args, "pod");
            ok(format!("[{}] starting {pod}\n[{}] listening on :80\n[{}] GET / 200 2ms\n[{}] GET /health 200 1ms\n", iso_ago(40), iso_ago(32), iso_ago(8), iso_ago(2)))
        }
        "kube_apply" => {
            let (deps, svcs, applied) = parse_manifests(&arg_str(args, "yaml"));
            if applied.is_empty() {
                return Err("error: no objects passed to apply".into());
            }
            x(|e| {
                for d in deps {
                    e.deps.retain(|x| !(x.ns == d.ns && x.name == d.name));
                    e.deps.push(d);
                }
                for s in svcs {
                    e.svcs.retain(|x| !(x.ns == s.ns && x.name == s.name));
                    e.svcs.push(s);
                }
            });
            ok(applied.join("\n"))
        }
        "kube_load_image" => ok(format!("{} imported into the cluster", arg_str(args, "image"))),
        "kube_kubeconfig" => {
            let merge = args.get("merge").and_then(|v| v.as_bool()).unwrap_or(false);
            kube_publish(|e| e.kube.kubeconfig_merged = merge);
            ok(())
        }
        _ => unreachable!(),
    }
}

// ------------------------------------------------------------------ Rancher Desktop and WSL

/// `?edition=full` in the address plays the full edition, with its own backend, instead of the UI-only one.
pub fn demo_full() -> bool {
    demo_query("edition=full")
}

fn demo_query(wanted: &str) -> bool {
    let location = web_sys::window().and_then(|w| js_sys::Reflect::get(&w, &"location".into()).ok());
    let search = location.and_then(|l| js_sys::Reflect::get(&l, &"search".into()).ok()).and_then(|s| s.as_string()).unwrap_or_default();
    search.trim_start_matches('?').split('&').any(|p| p == wanted)
}

/// A Windows or a macOS path, for the desktop the demo runs on.
fn on_mac(windows: &str, mac: &str) -> String {
    if crate::platform::is_mac() { mac } else { windows }.to_string()
}

/// The VM's limits and disks on macOS: the full edition's Lima VM, or Rancher Desktop's.
fn demo_mac_resources() -> WslResources {
    const GIB: u64 = 1 << 30;
    let full = demo_full();
    WslResources {
        config_path: if full { "/Users/demo/.container-desktop/limits.json" } else { "Rancher Desktop preferences" }.into(),
        config_exists: true,
        settings: WslSettings { memory_mb: Some(8192), processors: Some(6), ..Default::default() },
        host_cpus: 12,
        host_memory: 36 * GIB,
        disks: if full {
            vec![
                VmDisk { name: "container-desktop".into(), path: "/Users/demo/.container-desktop/lima/container-desktop/diffdisk".into(), size: 1_480_000_000 },
                VmDisk { name: "container-desktop-data".into(), path: "/Users/demo/.container-desktop/lima/_disks/cd-data/datadisk".into(), size: 13_400_000_000 },
            ]
        } else {
            vec![
                VmDisk { name: "rancher-desktop basedisk".into(), path: "/Users/demo/Library/Application Support/rancher-desktop/lima/0/basedisk".into(), size: 640_000_000 },
                VmDisk { name: "rancher-desktop diffdisk".into(), path: "/Users/demo/Library/Application Support/rancher-desktop/lima/0/diffdisk".into(), size: 21_400_000_000 },
            ]
        },
        wsl_version: if full { "Lima 2.3.1" } else { "Rancher Desktop v1.25.0" }.into(),
        editable: true,
        note: (!full).then(|| "Rancher Desktop keeps these limits in its preferences and restarts its VM to apply them.".to_string()),
        auto_processors: full.then_some(6),
        auto_memory_mb: full.then_some(8192),
    }
}

/// The full edition's data disk. `&disk=full` in the address plays one that is nearly full.
fn demo_data_disk() -> DataDisk {
    const GIB: u64 = 1 << 30;
    let full = demo_query("disk=full");
    let mut disk = DataDisk {
        path: on_mac("C:\\Users\\demo\\AppData\\Local\\dev.qxsch.containerdesktop\\wsl\\data.vhdx", "/Users/demo/.container-desktop/lima/_disks/cd-data/datadisk"),
        limit: 32 * GIB,
        file_size: if full { 30 * GIB } else { 13_400_000_000 },
        used: Some(if full { 28 * GIB } else { 12 * GIB }),
        available: Some(if full { 3 * GIB } else { 19 * GIB + GIB / 4 }),
        host_free: Some(212 * GIB),
        ..Default::default()
    };
    disk.assess();
    disk
}

fn rd_engine_name() -> &'static str {
    if demo_full() { "the built-in backend" } else { "Rancher Desktop" }
}

fn rd_publish(f: impl FnOnce(&mut RdStatus)) {
    let status = x(|e| {
        f(&mut e.rd);
        e.rd.clone()
    });
    emit(events::RD, &status);
}

fn rd_after(ms: u64, f: impl FnOnce(&mut RdStatus) + 'static) {
    leptos::prelude::set_timeout(move || rd_publish(f), Duration::from_millis(ms));
}

fn rd_cycle(down: &'static str, up: &'static str) {
    rd_publish(|r| {
        r.phase = RdPhase::Stopping;
        r.busy = Some(down.into());
    });
    rd_after(1500, move |r| {
        r.phase = RdPhase::Stopped;
        r.app_running = false;
        r.busy = Some(up.into());
    });
    rd_after(2600, |r| r.phase = RdPhase::Starting);
    rd_after(4200, |r| {
        r.phase = RdPhase::Running;
        r.app_running = true;
        r.busy = None;
    });
}

// ------------------------------------------------------------------ networks

fn network_detail(id: &str) -> Result<NetworkDetail, String> {
    let summary = with(|d| d.networks.iter().find(|n| n.id == id || n.name == id).cloned()).ok_or_else(|| format!("network {id} not found"))?;
    let containers = with(|d| d.containers.clone());
    let endpoints = x(|e| {
        e.endpoints
            .entry(summary.id.clone())
            .or_insert_with(|| {
                let base = summary.subnet.split('/').next().unwrap_or("").rsplit_once('.').map(|(p, _)| p.to_string()).unwrap_or_default();
                containers
                    .iter()
                    .filter(|c| match &summary.compose_project {
                        Some(p) => c.compose_project.as_deref() == Some(p.as_str()) && c.is_running(),
                        None => summary.name == "bridge" && c.is_devcontainer,
                    })
                    .enumerate()
                    .map(|(i, c)| NetworkEndpoint { container_id: c.id.clone(), container_name: c.name.clone(), ipv4: format!("{base}.{}/16", i + 2), ipv6: String::new(), mac: format!("02:42:ac:11:00:{:02x}", i + 2) })
                    .collect()
            })
            .clone()
    });
    let meta = x(|e| e.net_meta.get(&summary.id).cloned()).unwrap_or_default();
    let mut options = BTreeMap::new();
    let mut labels = meta.labels.clone();
    if summary.name == "bridge" {
        options.insert("com.docker.network.bridge.default_bridge".into(), "true".into());
        options.insert("com.docker.network.bridge.name".into(), "docker0".into());
    }
    if let Some(p) = &summary.compose_project {
        labels.insert("com.docker.compose.project".into(), p.clone());
        labels.insert("com.docker.compose.network".into(), "default".into());
    }
    let pools = if summary.subnet.is_empty() { vec![] } else { vec![IpamPool { subnet: summary.subnet.clone(), gateway: summary.gateway.clone(), ip_range: meta.ip_range.clone() }] };
    Ok(NetworkDetail { summary, attachable: meta.attachable, ipv6: meta.ipv6, ingress: false, ipam_driver: "default".into(), pools, options, labels, endpoints })
}

/// Built like the engine's: every network with the containers attached to it, then the ports running containers publish.
fn demo_topology() -> Result<ResourceGraph, String> {
    let networks = with(|d| d.networks.clone());
    let containers = with(|d| d.containers.clone());
    let mut graph = ResourceGraph::default();
    for network in &networks {
        let network_node = format!("network:{}", network.id);
        graph.nodes.push(GraphNode {
            id: network_node.clone(),
            kind: "network".into(),
            title: network.name.clone(),
            detail: format!("{} · {}", network.driver, network.subnet),
            state: if network.internal { "internal" } else { "ready" }.into(),
        });
        for endpoint in network_detail(&network.id)?.endpoints {
            let container = containers.iter().find(|c| c.id == endpoint.container_id);
            let container_node = format!("container:{}", endpoint.container_id);
            if !graph.nodes.iter().any(|n| n.id == container_node) {
                graph.nodes.push(GraphNode {
                    id: container_node.clone(),
                    kind: "container".into(),
                    title: container.map(|c| c.name.clone()).unwrap_or(endpoint.container_name),
                    detail: container.map(|c| c.image.clone()).unwrap_or_default(),
                    state: container.map(|c| c.state.clone()).unwrap_or_else(|| "unknown".into()),
                });
            }
            graph.edges.push(GraphEdge { source: container_node, target: network_node.clone(), label: endpoint.ipv4, kind: "attachment".into() });
        }
    }
    for container in containers.iter().filter(|c| c.is_running()) {
        for port in &container.ports {
            let Some(host_port) = port.public_port else { continue };
            let port_node = format!("port:{}:{}:{}", container.id, host_port, port.private_port);
            graph.nodes.push(GraphNode {
                id: port_node.clone(),
                kind: "port".into(),
                title: format!("{}:{host_port}", port.ip),
                detail: format!("{}/{}", port.private_port, port.proto),
                state: "published".into(),
            });
            graph.edges.push(GraphEdge { source: port_node, target: format!("container:{}", container.id), label: "publishes".into(), kind: "port".into() });
        }
    }
    graph.nodes.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(graph)
}

fn network_command(cmd: &str, args: &Value) -> Result<String, String> {
    match cmd {
        "create_network" => {
            let request: NetworkCreate = serde_json::from_value(args.get("request").cloned().unwrap_or(Value::Null)).map_err(|e| e.to_string())?;
            if with(|d| d.networks.iter().any(|n| n.name == request.name)) {
                return Err(format!("network with name {} already exists", request.name));
            }
            let seq = with(|d| d.networks.len()) as u32;
            let subnet = if request.subnet.is_empty() { format!("172.{}.0.0/16", 20 + seq) } else { request.subnet.clone() };
            let gateway = if request.gateway.is_empty() { subnet.split('/').next().unwrap_or("").rsplit_once('.').map(|(p, _)| format!("{p}.1")).unwrap_or_default() } else { request.gateway.clone() };
            let id = format!("{}{}", tag(now_s() as u64, 12), "0123456789abcdef".repeat(3));
            with(|d| {
                d.networks.push(NetworkSummary {
                    id: id.clone(),
                    name: request.name.clone(),
                    driver: if request.driver.is_empty() { "bridge".into() } else { request.driver.clone() },
                    scope: "local".into(),
                    internal: request.internal,
                    subnet,
                    gateway,
                    containers: 0,
                    created: iso_ago(0),
                    builtin: false,
                    compose_project: None,
                });
            });
            x(|e| {
                e.net_meta.insert(id.clone(), NetMeta { attachable: request.attachable, ipv6: request.ipv6, ip_range: request.ip_range.clone(), labels: request.labels.clone() });
            });
            emit(events::CHANGED, &());
            ok(id)
        }
        "inspect_network" => network_detail(&arg_str(args, "id")).and_then(ok),
        "connect_network" => {
            let (network, container) = (arg_str(args, "network"), arg_str(args, "container"));
            let name = with(|d| d.containers.iter().find(|c| c.id == container || c.name == container).map(|c| c.name.clone())).ok_or("container not found")?;
            let detail = network_detail(&network)?;
            let id = detail.summary.id.clone();
            let ipv4 = Some(arg_str(args, "ipv4")).filter(|v| !v.is_empty()).unwrap_or_else(|| {
                let base = detail.summary.subnet.split('/').next().unwrap_or("").rsplit_once('.').map(|(p, _)| p.to_string()).unwrap_or_default();
                format!("{base}.{}", detail.endpoints.len() + 2)
            });
            x(|e| {
                e.endpoints.entry(id.clone()).or_default().push(NetworkEndpoint { container_id: container.clone(), container_name: name, ipv4, ipv6: String::new(), mac: format!("02:42:ac:12:00:{:02x}", 10 + detail.endpoints.len()) });
            });
            with(|d| {
                if let Some(n) = d.networks.iter_mut().find(|n| n.id == id) {
                    n.containers += 1;
                }
            });
            emit(events::CHANGED, &());
            ok(())
        }
        "disconnect_network" => {
            let (network, container) = (arg_str(args, "network"), arg_str(args, "container"));
            let detail = network_detail(&network)?;
            let id = detail.summary.id.clone();
            x(|e| {
                if let Some(list) = e.endpoints.get_mut(&id) {
                    list.retain(|ep| ep.container_id != container);
                }
            });
            with(|d| {
                if let Some(n) = d.networks.iter_mut().find(|n| n.id == id) {
                    n.containers = n.containers.saturating_sub(1);
                }
            });
            emit(events::CHANGED, &());
            ok(())
        }
        "prune_networks" => {
            let deleted = with(|d| {
                let before = d.networks.len();
                d.networks.retain(|n| n.builtin || n.containers > 0);
                (before - d.networks.len()) as u32
            });
            emit(events::CHANGED, &());
            ok(PruneResult { reclaimed: 0, deleted })
        }
        _ => unreachable!(),
    }
}

// ------------------------------------------------------------------ updates

thread_local! {
    static UPDATE: RefCell<Option<UpdateStatus>> = const { RefCell::new(None) };
}

/// The demo always has the next minor version waiting.
fn demo_update() -> UpdateStatus {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let mut parts = current.split('.').map(|p| p.parse::<u64>().unwrap_or(0));
    let (major, minor) = (parts.next().unwrap_or(0), parts.next().unwrap_or(0));
    let version = format!("{major}.{}.0", minor + 1);
    let notes = format!(
        "## Container Desktop {version}\n\n\
         A release with updates built in.\n\n\
         ### New\n\n\
         - **Updates from GitHub.** Container Desktop checks for new releases when it starts and about once a day, and installs them when you say so.\n\
         - Release notes like these, right in the app.\n\
         - The tray menu offers the update while the window is closed.\n\n\
         ### Fixed\n\n\
         - Long container names no longer push the other columns out of view.\n\
         - `docker buildx` builders that use the `docker-container` driver show their platforms again.\n\n\
         **Full changelog**: https://github.com/qxsch/ContainerDesktop/releases"
    );
    UpdateStatus {
        automatic: true,
        available: Some(UpdateRelease {
            title: format!("Container Desktop {version}"),
            notes,
            url: "https://github.com/qxsch/ContainerDesktop/releases".into(),
            published: iso_ago(2 * 86400 + 3 * 3600),
            size: 4_690_000,
            version,
        }),
        checked: Some(now_s() - 90),
        current,
        ..Default::default()
    }
}

fn update_with<R>(f: impl FnOnce(&mut UpdateStatus) -> R) -> R {
    UPDATE.with(|u| f(u.borrow_mut().get_or_insert_with(demo_update)))
}

fn update_publish(change: impl FnOnce(&mut UpdateStatus)) {
    let status = update_with(|s| {
        change(s);
        s.clone()
    });
    emit(events::UPDATE, &status);
}

/// Plays the download and install; the real app closes at the end and the installer starts it again.
fn update_step() {
    let delay = match update_with(|s| s.phase) {
        UpdatePhase::Downloading => 160,
        UpdatePhase::Verifying => 700,
        UpdatePhase::Installing => 1800,
        _ => return,
    };
    leptos::prelude::set_timeout(
        || {
            match update_with(|s| s.phase) {
                UpdatePhase::Downloading => update_publish(|s| {
                    s.received = (s.received + s.total / 18).min(s.total);
                    if s.received >= s.total {
                        s.phase = UpdatePhase::Verifying;
                    }
                }),
                UpdatePhase::Verifying => update_publish(|s| s.phase = UpdatePhase::Installing),
                UpdatePhase::Installing => update_publish(|s| {
                    let version = s.available.take().map(|r| r.version).unwrap_or_default();
                    s.phase = UpdatePhase::Idle;
                    s.received = 0;
                    s.outcome = Some(UpdateOutcome { ok: true, message: format!("Container Desktop was updated to {version} (demo).") });
                    s.current = version;
                }),
                _ => return,
            }
            update_step();
        },
        Duration::from_millis(delay),
    );
}

fn update_command(cmd: &str, args: &Value) -> Result<String, String> {
    match cmd {
        "update_status" => ok(update_with(|s| s.clone())),
        "update_set_automatic" => {
            let enabled = args["enabled"].as_bool().ok_or("Missing automatic update check setting")?;
            update_publish(|s| s.automatic = enabled);
            ok(())
        }
        "update_check" => {
            update_publish(|s| s.checked = Some(now_s()));
            ok(update_with(|s| s.clone()))
        }
        "update_install" => {
            if update_with(|s| s.available.is_none()) {
                return Err("There is no update to install.".into());
            }
            update_publish(|s| {
                s.phase = UpdatePhase::Downloading;
                s.received = 0;
                s.total = s.available.as_ref().map(|r| r.size).unwrap_or(0);
                s.install_error = None;
            });
            update_step();
            ok(())
        }
        "update_cancel" => {
            update_publish(|s| {
                if s.phase == UpdatePhase::Downloading {
                    s.phase = UpdatePhase::Idle;
                    s.received = 0;
                }
            });
            ok(())
        }
        other => Err(format!("demo backend: unknown command {other}")),
    }
}

#[test]
fn demo_login_is_opt_in_and_round_trips_without_the_host() {
    assert_eq!(handle("get_launch_at_login", &Value::Null).unwrap(), "false");
    for enabled in [true, false] {
        let args = serde_json::json!({ "enabled": enabled });
        assert_eq!(handle("set_launch_at_login", &args).unwrap(), enabled.to_string());
        assert_eq!(handle("get_launch_at_login", &Value::Null).unwrap(), enabled.to_string());
    }
    assert!(handle("set_launch_at_login", &Value::Null).is_err());
}

// ------------------------------------------------------------------ dispatcher

pub fn handle(cmd: &str, args: &Value) -> Result<String, String> {
    match cmd {
        "network_topology" => demo_topology().and_then(ok),
        "network_diagnose" => ok(NetworkDiagnostic {
            source: "shop-web-1".into(),
            destination: arg_str(args, "destination"),
            steps: vec![
                DiagnosticStep { name: "DNS".into(), status: "passed".into(), duration_ms: 4, summary: "Resolved to 172.18.0.3".into(), detail: String::new() },
                DiagnosticStep { name: "TCP".into(), status: "passed".into(), duration_ms: 11, summary: format!("Connected to port {}", args["port"]), detail: String::new() },
                DiagnosticStep { name: "Routing".into(), status: "passed".into(), duration_ms: 21, summary: "Routing trace completed (up to 8 hops).".into(), detail: "1 172.18.0.1".into() },
                DiagnosticStep { name: "HTTP".into(), status: "passed".into(), duration_ms: 18, summary: "HTTP 200".into(), detail: String::new() },
            ],
            summary: "DNS, TCP and HTTP probes succeeded.".into(),
        }),
        "kube_graph" => ok(ResourceGraph {
            nodes: vec![
                GraphNode { id: "namespace:default".into(), kind: "namespace".into(), title: "default".into(), detail: "Namespace".into(), state: "ready".into() },
                GraphNode { id: "service:default/hello".into(), kind: "service".into(), title: "hello".into(), detail: "NodePort".into(), state: "published".into() },
                GraphNode { id: "workload:default/hello".into(), kind: "workload".into(), title: "hello".into(), detail: "2 replicas".into(), state: "running".into() },
                GraphNode { id: "pod:default/hello-1".into(), kind: "pod".into(), title: "hello-1".into(), detail: "nginx:alpine".into(), state: "running".into() },
            ],
            edges: vec![
                GraphEdge { source: "namespace:default".into(), target: "service:default/hello".into(), label: "contains".into(), kind: "namespace".into() },
                GraphEdge { source: "service:default/hello".into(), target: "workload:default/hello".into(), label: "selects".into(), kind: "selector".into() },
                GraphEdge { source: "workload:default/hello".into(), target: "pod:default/hello-1".into(), label: "owns".into(), kind: "owner".into() },
            ],
            warnings: vec![],
        }),
        "helm_tool_status" => ok(HelmToolStatus { installed: true, version: "v3.17.1".into(), error: String::new() }),
        "helm_list" => ok(vec![HelmRelease {
            name: "hello".into(), namespace: "default".into(), revision: 2, updated: "5 minutes ago".into(),
            status: "deployed".into(), chart: "hello-1.2.0".into(), app_version: "2.4.1".into(),
        }]),
        "helm_history" => ok(vec![HelmReleaseRevision {
            revision: 2, updated: "5 minutes ago".into(), status: "deployed".into(), chart: "hello-1.2.0".into(),
            app_version: "2.4.1".into(), description: "Upgrade complete".into(),
        }]),
        "diagnostics_overview" => ok(DiagnosticsOverview {
            app_version: env!("CARGO_PKG_VERSION").into(), engine_connected: true,
            engine_version: "29.1.0".into(), backend_status: "Demo engine".into(),
            events: vec![DiagnosticEvent {
                timestamp: now_s().to_string(), operation: "network.diagnose".into(), status: "ok".into(),
                duration_ms: 33, detail: String::new(),
            }],
        }),
        "diagnostics_export" => ok(SupportBundleResult {
            path: "Demo mode · bundle export is available in the desktop app".into(),
            files: vec!["application.json".into(), "engine.json".into(), "activity.json".into()],
            warnings: vec![],
        }),
        "telemetry_status" => ok(TelemetryStatus::default()),
        "telemetry_configure" => ok(TelemetryStatus {
            config: serde_json::from_value(args["config"].clone()).unwrap_or_default(),
            ..Default::default()
        }),
        "telemetry_test" => ok(()),
        "image_sbom_export" => ok("Demo mode · export is available in the desktop app"),
        c if c.starts_with("fs_") => fs_command(c, args),
        c if c.starts_with("az_") || c.starts_with("s2s_") => crate::demo_azure::handle(c, args),
        c if c.starts_with("update_") => update_command(c, args),
        "image_layers" => ok(image_layers(&arg_str(args, "id"))),
        "image_efficiency" => ok((image_layers(&arg_str(args, "id")), 272_802_400u64)),
        "image_compare" => crate::demo_images::comparison(&arg_str(args, "id"), &arg_str(args, "other")).and_then(ok),
        "image_path_history" => {
            let path = norm(&arg_str(args, "path"));
            let target = FsTarget::Image { id: arg_str(args, "id"), layer: None };
            ok(with_tree(&target, |tree| tree.iter().filter(|n| n.path == path).map(|n| PathRevision {
                layer: n.layer, size: n.huge.unwrap_or(n.text.len() as u64), change: n.change.unwrap_or(FsChange::Added),
                kind: if n.dir { FsKind::Dir } else if n.link.is_some() { FsKind::Symlink } else { FsKind::File },
            }).collect::<Vec<_>>()))
        }
        "image_text_pair" => {
            let path = norm(&arg_str(args, "path"));
            let layer = |key: &str| args[key].as_u64().map(|v| v as u32);
            ok((demo_text(arg_str(args, "id"), &path, layer("left_layer"))?,
                demo_text(arg_str(args, "other"), &path, layer("right_layer"))?))
        }
        "image_analysis_tool" => match arg_str(args, "tool").as_str() {
            "dive" => ok("Demo Dive report · 87.4% efficiency\n39500000 bytes · 2 references · /var/cache/apk"),
            "dredge" if args["other"].is_string() => ok("Demo Dredge comparison\nModified: /etc/nginx/nginx.conf"),
            "dredge" => ok("Demo Dredge root listing\netc/  i=0  m=2\napp/  i=3\nbin/  i=0"),
            _ => Err("Unsupported image analysis tool.".into()),
        },
        "reveal_path" | "window_theme" => ok(()),
        "exec_start" => {
            let id = arg_str(args, "id");
            let session = x(|e| {
                e.term_seq += 1;
                let session = format!("demo-term-{}", e.term_seq);
                let host: String = id.chars().take(12).collect();
                e.terms.insert(session.clone(), Term { key: format!("c:{id}"), cwd: "/".into(), line: String::new(), host });
                session
            });
            let banner = x(|e| e.terms.get(&session).map(prompt)).unwrap_or_default();
            let title=if args["sandbox_id"].is_string() {"Demo only · simulated agent terminal · type help"}else{"demo shell · type help for commands"};
            term_send(&session, &format!("\x1b[2m{title}\x1b[0m\r\n{banner}"), false);
            ok(session)
        }
        "exec_write" => {
            exec_write(&arg_str(args, "session"), &arg_str(args, "data"));
            ok(())
        }
        "exec_resize" => ok(()),
        "exec_stop" => {
            let session = arg_str(args, "session");
            x(|e| e.terms.remove(&session));
            ok(())
        }
        "create_network" | "inspect_network" | "connect_network" | "disconnect_network" | "prune_networks" => network_command(cmd, args),
        "kube_status" | "kube_releases" | "kube_upgrade" | "kube_enable" | "kube_start" | "kube_stop" | "kube_disable" | "kube_overview" | "kube_delete" | "kube_restart" | "kube_scale"
        | "kube_pod_logs" | "kube_apply" | "kube_load_image" | "kube_kubeconfig" => kube_command(cmd, args),
        "rd_status" => ok(x(|e| e.rd.clone())),
        "rd_start" => {
            rd_publish(|r| {
                r.phase = RdPhase::Starting;
                r.busy = Some(format!("Starting {}…", rd_engine_name()));
            });
            rd_after(2200, |r| {
                r.phase = RdPhase::Running;
                r.app_running = true;
                r.busy = None;
            });
            ok(())
        }
        "rd_stop" => {
            rd_publish(|r| {
                r.phase = RdPhase::Stopping;
                r.busy = Some(format!("Shutting down {}…", rd_engine_name()));
            });
            rd_after(1800, |r| {
                r.phase = RdPhase::Stopped;
                r.app_running = false;
                r.busy = None;
            });
            ok(())
        }
        "wsl_install" => {
            rd_publish(|r| r.busy = Some("Installing WSL…".into()));
            rd_after(2500, |r| {
                r.needs_wsl = false;
                r.installed = true;
                r.phase = RdPhase::Stopped;
                r.busy = None;
            });
            ok(())
        }
        "backend_reset" => {
            let everything = args.get("everything").and_then(Value::as_bool).unwrap_or(true);
            rd_publish(move |r| {
                r.phase = RdPhase::Stopping;
                r.busy = Some(if everything { "Removing the backend and its data…" } else { "Removing the backend's system…" }.into());
            });
            if everything {
                rd_after(2000, |r| {
                    r.phase = RdPhase::Stopped;
                    r.app_running = false;
                    r.distro_present = false;
                    r.busy = None;
                });
            } else {
                rd_after(1500, |r| {
                    r.phase = RdPhase::Starting;
                    r.app_running = false;
                    r.busy = Some("Setting up the backend's system…".into());
                });
                rd_after(4000, |r| {
                    r.phase = RdPhase::Running;
                    r.app_running = true;
                    r.busy = None;
                });
            }
            ok(())
        }
        "backend_grow_data_disk" => {
            let gib = args.get("gib").and_then(Value::as_u64).unwrap_or(0);
            let current = x(|e| e.rd.data_disk.as_ref().map(|d| d.limit).unwrap_or(0));
            if gib << 30 <= current {
                return Err(format!("The limit can only be raised: the data disk's limit is {} already.", cd_models::gib(current)));
            }
            let running = x(|e| e.rd.phase == RdPhase::Running);
            rd_publish(move |r| {
                if running {
                    r.phase = RdPhase::Starting;
                }
                r.busy = Some(if running { "Restarting the engine to raise the data disk's limit…" } else { "Raising the data disk's limit…" }.into());
            });
            rd_after(if running { 3500 } else { 900 }, move |r| {
                if let Some(disk) = r.data_disk.as_mut() {
                    let added = (gib << 30).saturating_sub(disk.limit);
                    disk.limit = gib << 30;
                    disk.available = disk.available.map(|a| a + added);
                    disk.assess();
                }
                if running {
                    r.phase = RdPhase::Running;
                }
                r.busy = None;
            });
            ok(())
        }
        "wsl_resources" => ok(x(|e| e.wsl.clone())),
        "wsl_save" | "wsl_apply" => {
            let settings: WslSettings = serde_json::from_value(args.get("settings").cloned().unwrap_or(Value::Null)).map_err(|e| e.to_string())?;
            if let Some(mem) = settings.memory_mb {
                if mem < 1024 {
                    return Err("Memory must be at least 1 GB.".into());
                }
            }
            x(|e| e.wsl.settings = settings);
            if cmd == "wsl_apply" {
                rd_cycle(if crate::platform::is_mac() { "Stopping the VM to apply the new limits…" } else { "Shutting down WSL to apply the new limits…" }, if demo_full() { "Restarting the built-in backend…" } else { "Restarting Rancher Desktop…" });
            }
            ok(())
        }
        "get_launch_at_login" => ok(LAUNCH_AT_LOGIN.get()),
        "set_launch_at_login" => {
            let enabled = args["enabled"].as_bool().ok_or("Expected a launch at login switch value.")?;
            LAUNCH_AT_LOGIN.set(enabled);
            ok(enabled)
        }
        "get_prefs" => ok(x(|e| e.prefs.clone())),
        "set_prefs" => {
            let prefs: AppPrefs = serde_json::from_value(args.get("prefs").cloned().unwrap_or(Value::Null)).map_err(|e| e.to_string())?;
            x(|e| e.prefs = prefs);
            ok(())
        }
        other => Err(format!("demo backend: unknown command {other}")),
    }
}
