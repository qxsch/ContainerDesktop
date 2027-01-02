//! Built-in mock backend used when the UI runs outside Tauri (browser preview, screenshots).

use cd_models::*;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::time::Duration;

type Listener = Box<dyn FnMut(&str)>;

pub(crate) struct Demo {
    pub(crate) containers: Vec<ContainerSummary>,
    pub(crate) configs: HashMap<String, ContainerCreate>,
    paused: HashSet<String>,
    pub(crate) images: Vec<ImageSummary>,
    pub(crate) image_pins: Vec<ImagePin>,
    pub(crate) volumes: Vec<VolumeSummary>,
    pub(crate) recovery: crate::demo_volumes::State,
    pub(crate) networks: Vec<NetworkSummary>,
    cache: Vec<BuildCacheEntry>,
    phase: f64,
}

#[derive(Default)]
struct Runtime {
    stream_seq: u64,
    streams: HashSet<String>,
    listeners: HashMap<&'static str, Vec<Listener>>,
    started: bool,
}

thread_local! {
    static RUNTIME: RefCell<Runtime> = RefCell::default();
    static DEFAULT: RefCell<Demo> = RefCell::new(Demo::new(DemoEngine::Default));
    static DESKTOP: RefCell<Demo> = RefCell::new(Demo::new(DemoEngine::Desktop));
    static SELECTED: RefCell<String> = RefCell::new("auto".into());
}

/// Capture this before an await to finish a job on its original inventory.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum DemoEngine {
    Default,
    Desktop,
}

impl DemoEngine {
    pub(crate) fn current() -> Self {
        SELECTED.with_borrow(|s| if s == "desktop-linux" { Self::Desktop } else { Self::Default })
    }

    pub(crate) fn context(self) -> ContextInfo {
        let [default, desktop] = contexts();
        if self == Self::Desktop { desktop } else { default }
    }

    pub(crate) fn with<R>(self, f: impl FnOnce(&mut Demo) -> R) -> R {
        match self {
            Self::Default => DEFAULT.with_borrow_mut(f),
            Self::Desktop => DESKTOP.with_borrow_mut(f),
        }
    }
}

pub(crate) fn with<R>(f: impl FnOnce(&mut Demo) -> R) -> R {
    DemoEngine::current().with(f)
}

fn ctr(id: &str, name: &str, image: &str, state: &str, status: &str, ports: &[(u16, u16)], project: Option<(&str, &str)>, dev: bool, age_min: i64) -> ContainerSummary {
    ContainerSummary {
        id: format!("{id}{}", "0123456789abcdef".repeat(4)).chars().take(64).collect(),
        name: name.to_string(),
        image: image.to_string(),
        image_id: format!("sha256:{id}"),
        command: "\"docker-entrypoint.sh\"".to_string(),
        created: (js_sys::Date::now() / 1000.0) as i64 - age_min * 60,
        state: state.to_string(),
        status: status.to_string(),
        ports: ports
            .iter()
            .map(|(public, private)| PortMapping { ip: "0.0.0.0".into(), private_port: *private, public_port: Some(*public), proto: "tcp".into() })
            .collect(),
        compose_project: project.map(|p| p.0.to_string()),
        compose_service: project.map(|p| p.1.to_string()),
        is_devcontainer: dev,
        is_s2s: name.starts_with("cd-s2s-"),
    }
}

fn img(id: &str, tags: &[&str], mb: u64, age_days: i64, in_use: u32) -> ImageSummary {
    ImageSummary {
        id: format!("sha256:{id}{}", "9f8e7d6c5b4a3210".repeat(3)),
        repo_tags: tags.iter().map(|t| t.to_string()).collect(),
        size: mb * 1_000_000,
        created: (js_sys::Date::now() / 1000.0) as i64 - age_days * 86400,
        in_use,
        dangling: tags.is_empty(),
    }
}

fn net(id: &str, name: &str, driver: &str, subnet: &str, gw: &str, n: u32, builtin: bool, project: Option<&str>) -> NetworkSummary {
    NetworkSummary {
        id: format!("{id}{}", "ab12cd34ef56".repeat(5)),
        name: name.into(),
        driver: driver.into(),
        scope: "local".into(),
        internal: false,
        subnet: subnet.into(),
        gateway: gw.into(),
        containers: n,
        created: "2026-10-02T08:14:00Z".into(),
        builtin,
        compose_project: project.map(String::from),
    }
}

fn vol(name: &str, mb: u64, refs: i64, project: Option<&str>) -> VolumeSummary {
    VolumeSummary {
        name: name.into(),
        driver: "local".into(),
        mountpoint: format!("/var/lib/docker/volumes/{name}/_data"),
        created: "2026-10-01T10:00:00Z".into(),
        size: Some(mb * 1_000_000),
        ref_count: Some(refs),
        compose_project: project.map(String::from),
        managed: false,
    }
}

impl Demo {
    fn new(engine: DemoEngine) -> Self {
        let containers = vec![
            ctr("a4bf91", "cd-s2s-vnet-hub", "container-desktop/s2s", "running", "Up 3 hours", &[], None, false, 197),
            ctr("a1f3c9", "shop-web-1", "ghcr.io/acme/shop-web:2.4.1", "running", "Up 42 minutes", &[(8080, 3000)], Some(("shop", "web")), false, 42),
            ctr("b27d41", "shop-api-1", "ghcr.io/acme/shop-api:2.4.1", "running", "Up 42 minutes", &[(8081, 8080)], Some(("shop", "api")), false, 42),
            ctr("c3e058", "shop-db-1", "postgres:17-alpine", "running", "Up 42 minutes (healthy)", &[(5432, 5432)], Some(("shop", "db")), false, 42),
            ctr("d49a72", "shop-redis-1", "redis:7.4-alpine", "running", "Up 42 minutes", &[(6379, 6379)], Some(("shop", "redis")), false, 42),
            ctr("e5b183", "prometheus", "prom/prometheus:v3.1.0", "running", "Up 3 hours", &[(9090, 9090)], Some(("monitoring", "prometheus")), false, 190),
            ctr("f6c294", "grafana", "grafana/grafana:11.4.0", "running", "Up 3 hours", &[(3001, 3000)], Some(("monitoring", "grafana")), false, 190),
            ctr("0a7d3f", "vsc-ledger-service-7c1e92", "vsc-ledger-service-7c1e92-uid", "running", "Up 9 minutes", &[], None, true, 9),
            ctr("1b8e40", "nginx-scratch", "nginx:1.27", "exited", "Exited (0) 2 days ago", &[], None, false, 2900),
            ctr("2c9f51", "migration-job", "ghcr.io/acme/shop-api:2.4.0", "exited", "Exited (137) 5 hours ago", &[], None, false, 310),
            ctr("3da062", "distroless-api", "gcr.io/distroless/static-debian12:nonroot", "running", "Up 20 minutes", &[(8090, 8080)], None, false, 20),
        ];
        let images = vec![
            img("a1f3c9", &["ghcr.io/acme/shop-web:2.4.1"], 312, 1, 1),
            img("b27d41", &["ghcr.io/acme/shop-api:2.4.1"], 268, 1, 1),
            img("b27d40", &["ghcr.io/acme/shop-api:2.4.0"], 266, 6, 1),
            img("c3e058", &["postgres:17-alpine"], 278, 19, 1),
            img("d49a72", &["redis:7.4-alpine"], 61, 22, 1),
            img("e5b183", &["prom/prometheus:v3.1.0"], 396, 40, 1),
            img("f6c294", &["grafana/grafana:11.4.0"], 512, 31, 1),
            img("0a7d3f", &["vsc-ledger-service-7c1e92-uid"], 1480, 0, 1),
            img("1b8e40", &["nginx:1.27", "nginx:latest"], 192, 14, 1),
            img("3dafe2", &[], 184, 9, 0),
            img("7e2a19", &["node:22-alpine"], 142, 12, 0),
            img("8f3b2a", &["python:3.13-slim"], 126, 33, 0),
            img("3da062", &["gcr.io/distroless/static-debian12:nonroot"], 2, 12, 1),
        ];
        let mut volumes = vec![
            vol("shop_pgdata", 640, 1, Some("shop")),
            vol("shop_redis", 12, 1, Some("shop")),
            vol("monitoring_prometheus", 224, 1, Some("monitoring")),
            vol("monitoring_grafana", 38, 1, Some("monitoring")),
            vol("old_experiment", 77, 0, None),
        ];
        let recovery = crate::demo_volumes::State::seed(engine);
        volumes.extend(recovery.seed_volumes());
        let networks = vec![
            net("11", "bridge", "bridge", "172.17.0.0/16", "172.17.0.1", 1, true, None),
            net("22", "host", "host", "", "", 0, true, None),
            net("33", "none", "null", "", "", 0, true, None),
            net("44", "shop_default", "bridge", "172.18.0.0/16", "172.18.0.1", 4, false, Some("shop")),
            net("55", "monitoring_default", "bridge", "172.19.0.0/16", "172.19.0.1", 2, false, Some("monitoring")),
        ];
        let cache = (0..9)
            .map(|i| BuildCacheEntry {
                id: format!("cache{i:02}"),
                description: ["[build 3/7] RUN npm ci", "[build 5/7] COPY . .", "[stage-1 2/4] RUN apk add --no-cache tini", "pulled from docker.io/library/node:22-alpine", "[build 6/7] RUN npm run build", "local source for context", "[deps 2/3] RUN cargo fetch", "mount / from exec /bin/sh -c pip install", "[final 4/4] COPY --from=build /out /app"][i]
                    .to_string(),
                kind: if i == 5 { "source.local" } else { "regular" }.to_string(),
                size: [410, 38, 9, 120, 96, 3, 540, 74, 22][i] * 1_000_000,
                last_used: Some("2026-10-04T09:30:00Z".to_string()),
                in_use: false,
                shared: i % 3 == 0,
            })
            .collect();
        let image_pins = images.iter().filter(|i| i.repo_tags.iter().any(|t| t == "node:22-alpine"))
            .map(|i| ImagePin { id: i.id.clone(), label: i.repo_tags[0].clone(), pinned: i.created }).collect();
        Demo { containers, configs: HashMap::new(), paused: HashSet::new(), images, image_pins, volumes, recovery, networks, cache, phase: 0.0 }
    }
}

pub(crate) fn emit<T: Serialize>(event: &'static str, payload: &T) {
    let json = serde_json::to_string(payload).unwrap_or_else(|_| "null".into());
    // Listeners may re-enter the demo, so run them outside the borrow.
    let mut taken = RUNTIME.with_borrow_mut(|d| d.listeners.remove(event)).unwrap_or_default();
    for l in taken.iter_mut() {
        l(&json);
    }
    RUNTIME.with_borrow_mut(|d| d.listeners.entry(event).or_default().append(&mut taken));
}

pub fn listen<T: DeserializeOwned + 'static>(event: &'static str, mut handler: impl FnMut(T) + 'static) {
    let boxed: Listener = Box::new(move |json| {
        if let Ok(v) = serde_json::from_str::<T>(json) {
            handler(v);
        }
    });
    RUNTIME.with_borrow_mut(|d| d.listeners.entry(event).or_default().push(boxed));
}

fn start_ticker() {
    let first = RUNTIME.with_borrow_mut(|d| !std::mem::replace(&mut d.started, true));
    if !first {
        return;
    }
    // Pre-roll history so charts are not empty on first paint.
    for _ in 0..90 {
        tick();
    }
    let now = (js_sys::Date::now() / 1000.0) as i64;
    let seeded = [
        (now - 40, "container", "start", "shop-api-1", ""),
        (now - 95, "container", "health_status: healthy", "shop-db-1", ""),
        (now - 260, "image", "pull", "postgres:17-alpine", ""),
        (now - 410, "network", "connect", "shop_default", "shop-web-1"),
        (now - 620, "container", "die", "migration-job", "exit 137"),
        (now - 700, "volume", "create", "shop_pgdata", ""),
    ];
    for (ts, kind, action, name, detail) in seeded.into_iter().rev() {
        emit(events::ENGINE_EVENT, &EngineEvent { ts, kind: kind.into(), action: action.into(), id: String::new(), name: name.into(), detail: detail.into() });
    }
    leptos::prelude::set_interval(tick, Duration::from_secs(1));
}

pub(crate) fn rnd() -> f64 {
    js_sys::Math::random()
}

fn tick() {
    let snapshot = with(|d| {
        d.phase += 0.35;
        let phase = d.phase;
        let stats = d
            .containers
            .iter()
            .filter(|c| c.state == "running" && !d.paused.contains(&c.id))
            .map(|c| {
                let (cpu, mem, net, io, pids) = match c.compose_service.as_deref() {
                    _ if c.image.contains("distroless") => (1.5, 18.0, 40.0, 2.0, 8),
                    Some("web") => (6.0, 180.0, 220.0, 10.0, 18),
                    Some("api") => (14.0, 410.0, 340.0, 60.0, 31),
                    Some("db") => (9.0, 620.0, 90.0, 900.0, 12),
                    Some("redis") => (2.5, 48.0, 150.0, 4.0, 5),
                    Some("prometheus") => (7.0, 520.0, 60.0, 220.0, 22),
                    Some("grafana") => (3.0, 260.0, 25.0, 15.0, 17),
                    _ => (22.0, 1900.0, 30.0, 400.0, 64),
                };
                let wobble = 0.55 + 0.45 * (phase * 0.7 + (c.id.len() as f64)).sin().abs() + 0.25 * rnd();
                ContainerStats {
                    id: c.id.clone(),
                    cpu_percent: cpu * wobble,
                    mem_usage: ((mem + 20.0 * (phase * 0.3).sin()) * 1_048_576.0) as u64,
                    mem_limit: 31_900_000_000,
                    net_rx_bps: net * 1024.0 * wobble,
                    net_tx_bps: net * 512.0 * (0.6 + rnd()),
                    blk_read_bps: io * 1024.0 * rnd(),
                    blk_write_bps: io * 512.0 * rnd(),
                    pids,
                }
            })
            .collect();
        StatsSnapshot { ts_ms: js_sys::Date::now() as i64, containers: stats }
    });
    emit(events::STATS, &snapshot);
    // Connections are sampled every 2 seconds.
    if with(|d| (d.phase / 0.35).round() as u64 % 2 == 0) {
        crate::demo_conns::tick();
    }
}

fn contexts() -> [ContextInfo; 2] {
    [
        ContextInfo { name: "default".into(), endpoint: crate::demo_extra::on_mac("npipe:////./pipe/docker_engine", "unix:///var/run/docker.sock"), description: "Current DOCKER_HOST based configuration".into(), current: true },
        ContextInfo { name: "desktop-linux".into(), endpoint: crate::demo_extra::on_mac("npipe:////./pipe/dockerDesktopLinuxEngine", "unix:///Users/demo/.docker/run/docker.sock"), description: "Docker Desktop".into(), current: false },
    ]
}

fn select_context(name: String) -> Result<String, String> {
    let desktop = name == "desktop-linux";
    if !desktop && name != "auto" && name != "default" {
        return Err(format!("Docker context '{name}' was not found."));
    }
    let previous = SELECTED.with(|s| s.replace(name));
    if desktop != (previous == "desktop-linux") {
        crate::demo_extra::clear_forwards();
        emit(events::STATUS, &status());
    }
    ok(())
}

fn info() -> EngineInfo {
    let desktop = DemoEngine::current() == DemoEngine::Desktop;
    let context = DemoEngine::current().context();
    let (running, total) = with(|d| (d.containers.iter().filter(|c| c.state == "running").count() as u32, d.containers.len() as u32));
    EngineInfo {
        context: context.name,
        endpoint: context.endpoint,
        name: if desktop { "docker-desktop" } else { "DEMO-PC" }.into(),
        server_version: "29.9.2".into(),
        api_version: "1.56".into(),
        os: "linux".into(),
        arch: "x86_64".into(),
        kernel: "6.6.87.2-microsoft-standard-WSL2".into(),
        operating_system: if desktop { "Docker Desktop" } else if crate::demo_extra::demo_full() { "Container Desktop Backend (Alpine Linux 3.25, Docker 29.10.2)" } else { "Rancher Desktop WSL Distribution (containerized)" }.into(),
        ncpu: 16,
        mem_total: 33_600_000_000,
        containers: total,
        running,
        paused: 0,
        stopped: total - running,
        images: with(|d| d.images.len() as u32),
        storage_driver: "overlayfs".into(),
        containerd_store: true,
    }
}

fn status() -> EngineStatus {
    let info = info();
    EngineStatus { connected: true, context: info.context.clone(), endpoint: info.endpoint.clone(), error: None, info: Some(info) }
}

fn disk() -> DiskUsage {
    with(|d| {
        let sec = |count: usize, active: usize, size: u64, reclaim: u64| DiskSection { count: count as u32, active: active as u32, size, reclaimable: reclaim };
        let images_size: u64 = d.images.iter().map(|i| i.size).sum();
        let unused: u64 = d.images.iter().filter(|i| i.in_use == 0).map(|i| i.size).sum();
        let vol_size: u64 = d.volumes.iter().filter_map(|v| v.size).sum();
        let listed = || d.volumes.iter().filter(|v| !v.managed);
        let vol_unused: u64 = listed().filter(|v| v.ref_count == Some(0)).filter_map(|v| v.size).sum();
        let cache_size: u64 = d.cache.iter().map(|c| c.size).sum();
        DiskUsage {
            images: sec(d.images.len(), d.images.iter().filter(|i| i.in_use > 0).count(), images_size, unused),
            containers: sec(d.containers.len(), d.containers.iter().filter(|c| c.state == "running").count(), 38_000_000, 4_000_000),
            volumes: sec(listed().count(), listed().filter(|v| v.ref_count != Some(0)).count(), vol_size, vol_unused),
            build_cache: sec(d.cache.len(), 0, cache_size, cache_size),
            volume_list: d.volumes.clone(),
            build_cache_entries: d.cache.clone(),
        }
    })
}

pub(crate) fn detail(engine: DemoEngine, id: &str) -> Result<ContainerDetail, String> {
    let c = engine.with(|d| d.containers.iter().find(|c| c.id == id).cloned()).ok_or("No such container")?;
    let mut labels = std::collections::BTreeMap::new();
    if let (Some(p), Some(s)) = (&c.compose_project, &c.compose_service) {
        labels.insert("com.docker.compose.project".to_string(), p.clone());
        labels.insert("com.docker.compose.service".to_string(), s.clone());
        labels.insert("com.docker.compose.version".to_string(), "5.7.0".to_string());
    }
    if c.is_devcontainer {
        labels.insert("devcontainer.local_folder".to_string(), "C:\\src\\ledger-service".to_string());
    }
    let mut detail = ContainerDetail {
        id: c.id.clone(),
        name: c.name.clone(),
        image: c.image.clone(),
        created: "2026-10-04T08:51:12Z".into(),
        started_at: "2026-10-04T08:51:13Z".into(),
        state: c.state.clone(),
        restart_count: 0,
        restart_policy: if c.compose_project.is_some() { "unless-stopped" } else { "no" }.into(),
        entrypoint: if c.image.contains("distroless") { "/server" } else { "docker-entrypoint.sh" }.into(),
        command: if c.image.contains("distroless") { "--port=8080" } else { "node server.js" }.into(),
        working_dir: "/app".into(),
        user: if c.image.contains("distroless") { "65532:65532" } else { "node" }.into(),
        hostname: c.id.chars().take(12).collect(),
        env: vec!["NODE_ENV=production".into(), "PORT=3000".into(), "DATABASE_URL=postgres://shop:***@db:5432/shop".into(), "TZ=Europe/Berlin".into()],
        ports: c.ports.clone(),
        mounts: vec![MountInfo { kind: "volume".into(), source: "shop_pgdata".into(), destination: "/var/lib/postgresql/data".into(), read_write: true }, MountInfo { kind: "bind".into(), source: "/run/desktop/mnt/host/c/src/shop".into(), destination: "/app".into(), read_write: false }],
        networks: vec![NetworkAttachment { network: "shop_default".into(), ip: "172.18.0.4".into(), gateway: "172.18.0.1".into(), mac: "02:42:ac:12:00:04".into() }],
        labels,
        memory_limit: 0,
        nano_cpus: 0,
    };
    if let Some(config) = engine.with(|d| d.configs.get(id).cloned()) {
        detail.command = config.command;
        detail.entrypoint = config.entrypoint;
        detail.working_dir = config.working_dir;
        detail.user = config.user;
        detail.labels = config.labels;
        detail.env = config.env.iter().map(|e| format!("{}={}", e.name, e.value)).collect();
        detail.restart_policy = if config.restart.is_empty() { "no".into() } else { config.restart };
        detail.memory_limit = config.memory_mb.saturating_mul(1 << 20);
        detail.nano_cpus = (config.cpus * 1e9) as i64;
        detail.mounts = config.mounts.into_iter().map(|m| MountInfo {
            kind: if m.kind == MountKind::Volume { "volume" } else { "bind" }.into(),
            source: m.source, destination: m.target, read_write: !m.read_only,
        }).collect();
        detail.networks = vec![NetworkAttachment {
            network: if config.network.is_empty() { "bridge".into() } else { config.network }, ..Default::default()
        }];
    }
    Ok(detail)
}

pub(crate) fn action(engine: DemoEngine, id: &str, act: ContainerAction) -> Result<(), String> {
    let name = engine.with(|d| {
        let idx = d.containers.iter().position(|c| c.id == id)?;
        let name = d.containers[idx].name.clone();
        let cid = d.containers[idx].id.clone();
        match act {
            ContainerAction::Start | ContainerAction::Restart => {
                d.paused.remove(&cid);
                if let Some(config) = d.configs.get(&cid) {
                    d.containers[idx].ports = crate::demo_create::mappings(config);
                }
                d.containers[idx].state = "running".into();
                d.containers[idx].status = "Up Less than a second".into();
            }
            ContainerAction::Stop | ContainerAction::Kill => {
                d.containers[idx].state = "exited".into();
                d.containers[idx].status = "Exited (0) Less than a second ago".into();
            }
            ContainerAction::Pause => {
                d.paused.insert(cid);
                d.containers[idx].state = "paused".into();
                d.containers[idx].status = "Up 42 minutes (Paused)".into();
            }
            ContainerAction::Unpause => {
                d.paused.remove(&cid);
                d.containers[idx].state = "running".into();
                d.containers[idx].status = "Up 42 minutes".into();
            }
            ContainerAction::Remove => {
                crate::demo_create::remove(d, idx);
            }
        }
        Some(name)
    }).ok_or("No such container")?;
    if engine == DemoEngine::current() {
        emit(events::ENGINE_EVENT, &EngineEvent { ts: (js_sys::Date::now() / 1000.0) as i64, kind: "container".into(), action: format!("{act:?}").to_lowercase(), id: id.into(), name, detail: String::new() });
        emit(events::CHANGED, &());
    }
    Ok(())
}

/// Opens a demo stream; it stays open until `stop_logs` closes it.
pub(crate) fn open_stream() -> String {
    RUNTIME.with_borrow_mut(|d| {
        d.stream_seq += 1;
        let id = format!("demo-log-{}", d.stream_seq);
        d.streams.insert(id.clone());
        id
    })
}

pub(crate) fn stream_open(id: &str) -> bool {
    RUNTIME.with_borrow(|d| d.streams.contains(id))
}

pub(crate) fn ok<T: Serialize>(v: T) -> Result<String, String> {
    serde_json::to_string(&v).map_err(|e| e.to_string())
}

pub(crate) fn arg_str(args: &Value, key: &str) -> String {
    args.get(key).and_then(|v| v.as_str()).unwrap_or_default().to_string()
}

pub async fn handle_async(cmd: &str, args_json: &str) -> Result<String, String> {
    if matches!(cmd, "create_container" | "edit_container") {
        start_ticker();
        let args: Value = serde_json::from_str(args_json).unwrap_or(Value::Null);
        return crate::demo_create::create_container(&args, cmd == "edit_container").await;
    }
    if cmd == "debug_shell_start" {
        start_ticker();
        let args: Value = serde_json::from_str(args_json).map_err(|e| e.to_string())?;
        return crate::demo_gpu::debug_start(&args).await;
    }
    if cmd == "tool_install" {
        let args: Value = serde_json::from_str(args_json).unwrap_or(Value::Null);
        return crate::demo_tools::install(&args).await;
    }
    // Scans take a moment, so their progress can be seen.
    if matches!(cmd, "image_scan" | "image_sbom_generate") {
        crate::demo_create::sleep(1600).await;
    }
    if cmd == "compose_preview" {
        crate::demo_create::sleep(700).await;
    }
    // Registry round trips: a check asks every registry, a verification fetches signatures and certificates.
    match cmd {
        "image_updates_check" => crate::demo_create::sleep(1400).await,
        "image_verify" => crate::demo_create::sleep(500 + (rnd() * 700.0) as i32).await,
        "engine_network" | "engine_certificates_parse" => crate::demo_create::sleep(350).await,
        _ => {}
    }
    // The real lookup starts Azure PowerShell and takes a minute or more; the preview only has to show that it waits.
    if cmd == "identity_applications" {
        crate::demo_create::sleep(3000).await;
    }
    handle(cmd, args_json)
}

pub fn handle(cmd: &str, args_json: &str) -> Result<String, String> {
    start_ticker();
    let args: Value = serde_json::from_str(args_json).unwrap_or(Value::Null);
    match cmd {
        c if c.starts_with("identit") => crate::demo_identity::handle(c, &args),
        "registry_action" => crate::demo_registry::handle(args),
        "mcp_dashboard" | "mcp_admin" | "mcp_recipes" => crate::demo_mcp::handle(cmd, args),
        "sandbox_inventory" | "sandbox_manage" | "sandbox_agent" | "sandbox_mcp" => crate::demo_sandboxes::handle(cmd, args),
        "sandbox_logs" => crate::demo_netlogs::handle(args),
        "sandbox_credentials" => crate::demo_credentials::handle(args),
        "sandbox_supported" => ok(crate::demo_extra::demo_full()),
        "local_tool_status" | "tool_remove" => crate::demo_tools::handle(cmd, &args),
        "inspect_image" | "image_reports" | "image_security" | "image_security_overview" | "image_scan" | "image_sbom_generate" => crate::demo_images::handle(cmd, &args),
        "compose_projects" | "compose_files" | "compose_action" | "compose_forget" | "compose_preview" | "compose_deploy" | "operation_cancel" | "dockerfile_info" | "build_start"
        | "build_history" | "build_history_remove" | "pick_path" => crate::demo_ops::handle(cmd, &args),
        "gpu_report" | "container_gpu" | "gpu_snapshot" | "gpu_watch" | "debug_shell_check" => crate::demo_gpu::handle(cmd, &args).unwrap_or_else(|| Err(format!("Unknown command {cmd}"))),
        "exec_write" | "exec_resize" | "exec_stop" if crate::demo_gpu::owns(&arg_str(&args, "session")) => crate::demo_gpu::exec(cmd, &args),
        "exec_start" if crate::demo_gpu::lacks_shell(&args) => crate::demo_gpu::exec_without_shell(),
        "engine_status" => ok(status()),
        "engine_info" => ok(info()),
        "list_contexts" => ok(contexts()),
        "selected_context" => SELECTED.with(|s| ok(&*s.borrow())),
        "select_context" => select_context(arg_str(&args, "name")),
        "list_containers" => ok(with(|d| d.containers.clone())),
        "inspect_container" => detail(DemoEngine::current(), &arg_str(&args, "id")).and_then(ok),
        "container_template" | "commit_container" | "export_container" => crate::demo_create::lifecycle(cmd, &args),
        "container_connections" => ok(crate::demo_conns::container(&arg_str(&args, "id"))),
        "container_action" => {
            let act: ContainerAction = serde_json::from_value(args.get("action").cloned().unwrap_or(Value::Null)).map_err(|e| e.to_string())?;
            action(DemoEngine::current(), &arg_str(&args, "id"), act).and_then(|_| ok(()))
        }
        "list_images" => ok(with(|d| d.images.clone())),
        "image_pull" | "image_save" | "image_load" | "image_jobs" | "image_job_cancel" | "image_job_dismiss" | "image_retag" | "image_pins" | "image_pin" => {
            crate::demo_image_ops::handle(cmd, &args)
        }
        "remove_image" => {
            let id = arg_str(&args, "id");
            with(|d| d.images.retain(|i| i.id != id));
            crate::demo_image_ops::forget(&id);
            emit(events::CHANGED, &());
            ok(())
        }
        "prune_images" => crate::demo_image_ops::prune(&args),
        "image_updates_check" | "image_updates" | "image_verify" | "image_signatures" | "image_signers" | "image_signers_save" | "image_rollbacks"
        | "image_rollback" | "engine_network" | "engine_certificates_parse" => crate::demo_updates::handle(cmd, &args),
        "list_networks" => ok(with(|d| d.networks.clone())),
        "remove_network" => {
            let id = arg_str(&args, "id");
            with(|d| d.networks.retain(|n| n.id != id));
            emit(events::CHANGED, &());
            ok(())
        }
        "disk_usage" => ok(disk()),
        "list_volumes" => crate::demo_create::volumes(),
        "create_volume" => crate::demo_create::create_volume(&args),
        "remove_volume" => {
            let name = arg_str(&args, "name");
            crate::demo_volumes::remove(&name)?;
            emit(events::CHANGED, &());
            ok(())
        }
        "prune_volumes" => {
            let unused = with(|d| d.volumes.iter().filter(|v| v.ref_count == Some(0) && !v.managed).cloned().collect::<Vec<_>>());
            let deleted = unused.len() as u32;
            let mut reclaimed = 0;
            for v in unused {
                crate::demo_volumes::remove(&v.name)?;
                reclaimed += v.size.unwrap_or(0);
            }
            emit(events::CHANGED, &());
            ok(PruneResult { reclaimed, deleted })
        }
        "prune_build_cache" => {
            let (reclaimed, deleted) = with(|d| {
                let r = (d.cache.iter().map(|c| c.size).sum::<u64>(), d.cache.len() as u32);
                d.cache.clear();
                r
            });
            emit(events::CHANGED, &());
            ok(PruneResult { reclaimed, deleted })
        }
        "list_builders" => ok(BuildersReport {
            available: true,
            error: None,
            builders: vec![
                BuilderInfo {
                    name: "default".into(),
                    driver: "docker".into(),
                    current: true,
                    nodes: vec![BuilderNode { name: "default".into(), endpoint: "default".into(), status: "running".into(), buildkit: "v0.23.2".into(), platforms: vec!["linux/amd64".into(), "linux/amd64/v2".into(), "linux/amd64/v3".into(), "linux/386".into()] }],
                },
                BuilderInfo {
                    name: "multiarch".into(),
                    driver: "docker-container".into(),
                    current: false,
                    nodes: vec![BuilderNode { name: "multiarch0".into(), endpoint: "default".into(), status: "running".into(), buildkit: "v0.23.2".into(), platforms: vec!["linux/amd64".into(), "linux/arm64".into(), "linux/arm/v7".into(), "linux/riscv64".into(), "linux/ppc64le".into(), "linux/s390x".into()] }],
                },
            ],
        }),
        "start_logs" => ok(crate::demo_logs::start(vec![LogTarget { id: arg_str(&args, "id"), label: String::new() }], args.get("timestamps").and_then(|v| v.as_bool()).unwrap_or(false))),
        "start_merged_logs" => {
            let targets: Vec<LogTarget> = args.get("targets").cloned().and_then(|v| serde_json::from_value(v).ok()).unwrap_or_default();
            ok(crate::demo_logs::start(targets, args.get("timestamps").and_then(|v| v.as_bool()).unwrap_or(false)))
        }
        "stop_logs" => {
            let id = arg_str(&args, "stream_id");
            RUNTIME.with_borrow_mut(|d| d.streams.remove(&id));
            ok(())
        }
        "open_url" => {
            if let Some(w) = web_sys::window() {
                let _ = w.open_with_url_and_target(&arg_str(&args, "url"), "_blank");
            }
            ok(())
        }
        c if c.starts_with("volume_") => crate::demo_volumes::handle(c, &args),
        other => crate::demo_extra::handle(other, &args),
    }
}
