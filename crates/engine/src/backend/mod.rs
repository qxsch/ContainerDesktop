//! The backend of the full edition: a WSL 2 distribution (Alpine with Docker Engine, BuildKit, Compose and
//! emulators for other CPU architectures) that this app imports, starts, updates and stops itself.
//!
//! It lives on two disks. The `container-desktop` distribution holds only the system: the installer carries it as a
//! ready-made VHDX of a few GiB, which the app registers in place and replaces whole when it brings a newer one.
//! [`datadisk`] (`data.vhdx`) holds images, containers, volumes, the build cache and the engine's settings, and
//! outlives every update; its limit starts at 32 GiB and can be raised at any time.
//!
//! * [`distro`] drives `wsl.exe`: import, terminate, unregister.
//! * [`datadisk`] creates, attaches and formats the data disk.
//! * [`relay`] serves the engine on the Windows pipe `\\.\pipe\docker_engine`, so the `docker` CLI,
//!   `compose`, `buildx` and this app reach it the way they reach Docker Desktop.
//! * [`proxy`] and [`paths`] let bind mounts with Windows paths work through that pipe.
//! * [`integration`] points the `docker` CLI at the engine.
//!
//! The edition is detected at run time: the full installer carries `backend\manifest.json` next to the app.

pub mod datadisk;
pub mod distro;
#[cfg(windows)]
pub mod hvsock;
pub mod integration;
pub mod paths;
pub mod proxy;
pub mod relay;

use anyhow::{anyhow, Result};
use cd_models::{BackendKind, DataDisk, RdPhase, RdStatus};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

pub use distro::DISTRO;
pub use integration::CONTEXT;

const APP_DIR: &str = "dev.qxsch.containerdesktop";
const INIT: &str = "/usr/local/sbin/cd-init";
const STOP: &str = "/usr/local/sbin/cd-stop";
const READY_TIMEOUT: Duration = Duration::from_secs(150);
const NEEDS_WSL: &str = "WSL 2 is not installed. Install it first, then start the backend.";
/// How often a running backend checks how full its data disk is.
const USAGE_INTERVAL: Duration = Duration::from_secs(120);

// ----- what the installer carries -----

/// The manifest format this app reads: format 1 carried a root file system tarball.
const FORMAT: u32 = 2;

#[derive(Debug, Clone, Deserialize)]
pub struct Manifest {
    pub format: u32,
    /// The system disk: an ext4 VHDX, compressed with gzip.
    pub system: String,
    pub sha256: String,
    #[serde(default)]
    pub docker: String,
    #[serde(default)]
    pub alpine: String,
}

/// The backend files of the full installer.
#[derive(Debug, Clone)]
pub struct Package {
    pub dir: PathBuf,
    pub manifest: Manifest,
}

impl Package {
    fn load(dir: &Path) -> Option<Package> {
        let text = std::fs::read_to_string(dir.join("manifest.json")).ok()?;
        let manifest: Manifest = serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()?;
        let plain_name = Path::new(&manifest.system).file_name().is_some_and(|n| n == manifest.system.as_str());
        (manifest.format == FORMAT && plain_name).then(|| Package { dir: dir.to_path_buf(), manifest })
    }

    pub fn system(&self) -> PathBuf {
        self.dir.join(&self.manifest.system)
    }
}

fn exe_dir() -> Option<PathBuf> {
    std::env::current_exe().ok()?.parent().map(Path::to_path_buf)
}

fn env_dir(key: &str) -> Option<PathBuf> {
    std::env::var_os(key).filter(|v| !v.is_empty()).map(PathBuf::from)
}

/// The backend files, when this is the full edition. `CD_BACKEND_DIR` points a development build at them.
pub fn locate() -> Option<&'static Package> {
    static PACKAGE: OnceLock<Option<Package>> = OnceLock::new();
    PACKAGE
        .get_or_init(|| {
            let dir = env_dir("CD_BACKEND_DIR").or_else(|| exe_dir().map(|d| d.join("backend")))?;
            Package::load(&dir)
        })
        .as_ref()
}

pub fn is_bundled() -> bool {
    locate().is_some()
}

/// The folder with `docker.exe` that the full installer carries (`CD_CLI_DIR` overrides it for development).
pub fn cli_dir() -> Option<PathBuf> {
    let dir = env_dir("CD_CLI_DIR").or_else(|| exe_dir().map(|d| d.join("bin")))?;
    dir.join(if cfg!(windows) { "docker.exe" } else { "docker" }).is_file().then_some(dir)
}

/// The folder with the `compose` and `buildx` plugins.
pub fn plugins_dir() -> Option<PathBuf> {
    cli_dir().map(|d| d.join("cli-plugins"))
}

// ----- what lives on this PC -----

fn data_dir() -> PathBuf {
    env_dir("LOCALAPPDATA").unwrap_or_else(std::env::temp_dir).join(APP_DIR).join("wsl")
}

/// Where WSL keeps the distribution's disk image, the system disk.
pub fn distro_dir() -> PathBuf {
    data_dir().join(DISTRO)
}

/// The system disk, registered in place: WSL reads and writes it where it is.
fn system_disk_path() -> PathBuf {
    distro_dir().join("ext4.vhdx")
}

/// The data disk with the engine's images, containers, volumes and settings.
pub fn data_disk_path() -> PathBuf {
    data_dir().join("data.vhdx")
}

fn state_path() -> PathBuf {
    data_dir().join("state.json")
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
struct State {
    /// Checksum of the system disk the distribution was created or last updated from.
    #[serde(default)]
    system_sha256: String,
    /// The CLI has been pointed at this backend once, so later choices of the user are left alone.
    #[serde(default)]
    cli_adopted: bool,
}

fn load_state() -> State {
    std::fs::read_to_string(state_path()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

fn save_state(state: &State) -> Result<()> {
    std::fs::create_dir_all(data_dir())?;
    std::fs::write(state_path(), serde_json::to_string_pretty(state)?)?;
    Ok(())
}

/// Registers the engine's Docker context and the CLI plugins. `adopt` also makes it the CLI's current context.
pub fn prepare_cli(adopt: bool) -> std::io::Result<()> {
    integration::apply(plugins_dir().as_deref(), adopt)
}

// ----- run-time state -----

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Op {
    Starting,
    Stopping,
    Installing,
    /// Raising the data disk's limit while the engine is off.
    Resizing,
}

#[derive(Default)]
struct Runtime {
    op: Option<(Op, String)>,
    last_error: Option<String>,
}

fn runtime() -> &'static Mutex<Runtime> {
    static RT: OnceLock<Mutex<Runtime>> = OnceLock::new();
    RT.get_or_init(|| Mutex::new(Runtime::default()))
}

/// One start, stop, reset or install at a time.
static OPERATION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

type Notifier = Box<dyn Fn() + Send + Sync>;
static NOTIFIER: OnceLock<Notifier> = OnceLock::new();

/// Registers what runs when the status changes, also when the engine stops on its own.
pub fn on_change(notify: impl Fn() + Send + Sync + 'static) {
    let _ = NOTIFIER.set(Box::new(notify));
}

fn notify() {
    if let Some(notify) = NOTIFIER.get() {
        notify();
    }
}

fn set_error(text: Option<String>) {
    runtime().lock().unwrap().last_error = text;
}

fn set_text(text: &str) {
    if let Some((_, current)) = runtime().lock().unwrap().op.as_mut() {
        *current = text.to_string();
    }
    notify();
}

async fn run_op<F, Fut>(op: Op, text: &str, work: F) -> Result<()>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<()>>,
{
    let _guard = OPERATION.lock().await;
    {
        let mut rt = runtime().lock().unwrap();
        rt.op = Some((op, text.to_string()));
        rt.last_error = None;
    }
    notify();
    let result = work().await;
    {
        let mut rt = runtime().lock().unwrap();
        rt.op = None;
        if let Err(e) = &result {
            rt.last_error = Some(format!("{e:#}"));
        }
    }
    forget_probe();
    notify();
    result
}

/// What WSL answers, cached because it takes a few hundred milliseconds to ask.
struct Probe {
    at: Instant,
    wsl: bool,
    distro: bool,
}

static PROBE: Mutex<Option<Probe>> = Mutex::new(None);

fn forget_probe() {
    *PROBE.lock().unwrap() = None;
}

async fn probe() -> (bool, bool) {
    if let Some(p) = PROBE.lock().unwrap().as_ref().filter(|p| p.at.elapsed() < Duration::from_secs(10)) {
        return (p.wsl, p.distro);
    }
    let wsl = distro::available().await;
    let present = wsl && distro::is_registered(DISTRO).await;
    *PROBE.lock().unwrap() = Some(Probe { at: Instant::now(), wsl, distro: present });
    (wsl, present)
}

// ----- how full the data disk is -----

/// What is known about the data disk. Reading it takes a `wsl.exe` round trip, so it is kept between status calls;
/// what the engine last saw stays after it stops.
#[derive(Default, Clone, Copy)]
struct DiskFacts {
    limit: Option<u64>,
    used: Option<u64>,
    available: Option<u64>,
}

static DISK: Mutex<DiskFacts> = Mutex::new(DiskFacts { limit: None, used: None, available: None });
/// Counts the starts, so that the disk monitor of an earlier run ends.
static RUN: AtomicU64 = AtomicU64::new(0);

/// The data disk and how full it is, once it exists.
fn data_disk() -> Option<DataDisk> {
    let path = data_disk_path();
    let file_size = std::fs::metadata(&path).ok()?.len();
    if DISK.lock().unwrap().limit.is_none() && !is_alive() {
        // Only while no operation runs: an open handle would keep WSL from attaching the disk.
        if let Ok(_idle) = OPERATION.try_lock() {
            if let Ok(limit) = datadisk::virtual_size(&path) {
                DISK.lock().unwrap().limit = Some(limit);
            }
        }
    }
    let facts = *DISK.lock().unwrap();
    let mut disk = DataDisk {
        path: path.to_string_lossy().to_string(),
        limit: facts.limit.unwrap_or(0),
        file_size,
        used: facts.used,
        available: facts.available,
        host_free: datadisk::drive_space(&path).map(|(free, _)| free),
        ..Default::default()
    };
    disk.assess();
    Some(disk)
}

/// Checks how full the data disk is every [`USAGE_INTERVAL`] while the engine runs, and tells the UI when the
/// warning level or message changes.
fn spawn_disk_monitor() {
    let run = RUN.fetch_add(1, Ordering::SeqCst) + 1;
    tokio::spawn(async move {
        let mut previous = None;
        while RUN.load(Ordering::SeqCst) == run && is_alive() {
            if let Ok(usage) = datadisk::usage().await {
                *DISK.lock().unwrap() = DiskFacts { limit: Some(usage.device), used: Some(usage.used), available: Some(usage.available) };
            }
            let now = data_disk().map(|d| (d.level, d.cause, d.reason));
            if now != previous {
                previous = now;
                notify();
            }
            tokio::time::sleep(USAGE_INTERVAL).await;
        }
    });
}

// ----- the running backend -----

/// A started backend. Dropping it closes the pipe; the engine itself stops through [`stop`].
struct Active {
    relay: relay::Relay,
    /// Watches the `wsl.exe` process that keeps the distribution, and so the engine, running.
    watcher: JoinHandle<()>,
    alive: Arc<AtomicBool>,
    stopping: Arc<AtomicBool>,
}

static ACTIVE: Mutex<Option<Active>> = Mutex::new(None);

fn is_alive() -> bool {
    ACTIVE.lock().unwrap().as_ref().is_some_and(|a| a.alive.load(Ordering::SeqCst))
}

/// What `cd-init` reports on its standard output.
#[derive(Debug, PartialEq)]
enum InitLine {
    Networking(String),
    /// The engine socket is offered on this vsock port of the VM with this id.
    Vsock(u32, String),
    Ready,
    Failed(String),
    Info,
    /// Not from `cd-init`: most likely an error message of `wsl.exe`.
    Other(String),
}

fn parse_init_line(line: &str) -> InitLine {
    let Some(rest) = line.strip_prefix("cd-init:") else { return InitLine::Other(line.to_string()) };
    let rest = rest.trim();
    if rest == "READY" {
        InitLine::Ready
    } else if let Some(mode) = rest.strip_prefix("networking ") {
        InitLine::Networking(mode.trim().to_string())
    } else if let Some(vsock) = rest.strip_prefix("vsock ") {
        let mut words = vsock.split_whitespace();
        match (words.next().and_then(|p| p.parse().ok()), words.next()) {
            (Some(port), Some(vm_id)) => InitLine::Vsock(port, vm_id.to_string()),
            _ => InitLine::Info,
        }
    } else if let Some(message) = rest.strip_prefix("ERROR ") {
        InitLine::Failed(message.trim().to_string())
    } else {
        InitLine::Info
    }
}

struct Ready {
    nat: bool,
    vsock: Option<(u32, String)>,
}

struct Keepalive {
    ready: oneshot::Receiver<Result<Ready, String>>,
    watcher: JoinHandle<()>,
    alive: Arc<AtomicBool>,
    stopping: Arc<AtomicBool>,
}

/// Runs `cd-init` in the distribution and keeps that process: WSL stops a distribution without one.
fn spawn_keepalive() -> Result<Keepalive> {
    let mut cmd = Command::new("wsl.exe");
    cmd.args(["-d", DISTRO, "--user", "root", "--exec", INIT, "--data-disk", datadisk::LABEL])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    let mut child = cmd.spawn().map_err(|e| anyhow!("could not start wsl.exe: {e}"))?;
    let stdout = child.stdout.take();

    let (ready_tx, ready) = oneshot::channel();
    let (alive, stopping) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicBool::new(false)));
    let (alive_flag, stopping_flag) = (alive.clone(), stopping.clone());
    let watcher = tokio::spawn(async move {
        let mut ready_tx = Some(ready_tx);
        let (mut nat, mut vsock, mut failure, mut other) = (true, None, None, None);
        let mut tail: VecDeque<String> = VecDeque::new();
        if let Some(out) = stdout {
            let mut reader = BufReader::new(out);
            let mut buf = Vec::new();
            loop {
                buf.clear();
                if !matches!(reader.read_until(b'\n', &mut buf).await, Ok(n) if n > 0) {
                    break;
                }
                let line = String::from_utf8_lossy(&buf).replace('\0', "").trim().to_string();
                if line.is_empty() {
                    continue;
                }
                match parse_init_line(&line) {
                    InitLine::Networking(mode) => nat = mode == "nat",
                    InitLine::Vsock(port, vm_id) => vsock = Some((port, vm_id)),
                    InitLine::Ready => {
                        if let Some(tx) = ready_tx.take() {
                            let _ = tx.send(Ok(Ready { nat, vsock: vsock.take() }));
                        }
                    }
                    InitLine::Failed(message) => failure = Some(message),
                    InitLine::Other(text) => other = Some(text),
                    InitLine::Info => {}
                }
                tail.push_back(line);
                if tail.len() > 20 {
                    tail.pop_front();
                }
            }
        }
        let code = child.wait().await.ok().and_then(|s| s.code());
        alive_flag.store(false, Ordering::SeqCst);
        forget_probe();
        let detail = failure.or(other).unwrap_or_else(|| match code {
            Some(code) => format!("the engine process ended with exit code {code}"),
            None => "the engine process ended".to_string(),
        });
        if let Some(tx) = ready_tx.take() {
            let _ = tx.send(Err(detail));
        } else if !stopping_flag.load(Ordering::SeqCst) {
            set_error(Some(format!("The backend stopped unexpectedly: {detail}")));
            notify();
        }
    });
    Ok(Keepalive { ready, watcher, alive, stopping })
}

/// Opens the Docker pipe. The engine is reached over a Hyper-V socket when the guest offers one and the VM accepts
/// a connection, otherwise through `wsl.exe`.
#[cfg(windows)]
async fn start_relay(ready: &Ready) -> Result<relay::Relay> {
    use std::sync::Arc;
    let opts = proxy::Rewrite { distro: DISTRO.to_string(), host_gateway: ready.nat };
    let pipe_error = |e: std::io::Error| anyhow!("could not open the Docker pipe {}: {e}", relay::PIPE_NAME);
    if let Some((port, vm_id)) = &ready.vsock {
        if let Ok(dialer) = hvsock::HvDialer::new(vm_id, *port) {
            let dialer = Arc::new(dialer);
            if relay::Dialer::dial(dialer.as_ref()).await.is_ok() {
                return relay::Relay::start_hvsock(relay::PIPE_NAME, dialer, opts).map_err(pipe_error);
            }
        }
    }
    relay::Relay::start_wsl(relay::PIPE_NAME, DISTRO, opts).map_err(pipe_error)
}

#[cfg(not(windows))]
async fn start_relay(_ready: &Ready) -> Result<relay::Relay> {
    Err(anyhow!("the backend runs on Windows only"))
}

fn pipe_in_use() -> bool {
    #[cfg(windows)]
    return relay::pipe_in_use(relay::PIPE_NAME);
    #[cfg(not(windows))]
    return false;
}

async fn wait_for_ping() -> Result<()> {
    #[cfg(windows)]
    {
        let mut last = String::new();
        for _ in 0..60 {
            match relay::ping(relay::PIPE_NAME).await {
                Ok(()) => return Ok(()),
                Err(e) => last = e.to_string(),
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        Err(anyhow!("the engine is running, but not reachable through {}: {last}", relay::PIPE_NAME))
    }
    #[cfg(not(windows))]
    Ok(())
}

// ----- the distribution -----

async fn verify(pkg: &Package) -> Result<()> {
    let (path, expected) = (pkg.system(), pkg.manifest.sha256.to_ascii_lowercase());
    let actual = tokio::task::spawn_blocking(move || -> std::io::Result<String> {
        let mut file = std::fs::File::open(&path)?;
        let mut hasher = Sha256::new();
        std::io::copy(&mut file, &mut hasher)?;
        Ok(hasher.finalize().iter().map(|b| format!("{b:02x}")).collect())
    })
    .await?
    .map_err(|e| anyhow!("could not read the backend files: {e}. Repair or reinstall Container Desktop."))?;
    if actual == expected {
        Ok(())
    } else {
        Err(anyhow!("The backend files are damaged (checksum mismatch). Repair or reinstall Container Desktop."))
    }
}

/// Stops the engine the clean way, then the distribution.
async fn stop_guest() {
    if distro::running().await.iter().any(|d| d.eq_ignore_ascii_case(DISTRO)) {
        let _ = distro::exec(DISTRO, &[STOP], Duration::from_secs(60)).await;
    }
    let _ = distro::terminate(DISTRO).await;
}

/// Checks the system disk the installer carries and unpacks it to `to`.
async fn unpack(pkg: &Package, to: &Path) -> Result<()> {
    verify(pkg).await?;
    let (from, target) = (pkg.system(), to.to_path_buf());
    let result = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        let mut input = flate2::read::GzDecoder::new(std::io::BufReader::with_capacity(1 << 20, std::fs::File::open(&from)?));
        let mut output = std::io::BufWriter::with_capacity(1 << 20, std::fs::File::create(&target)?);
        std::io::copy(&mut input, &mut output)?;
        output.into_inner().map_err(|e| e.into_error())?.sync_all()
    })
    .await?;
    result.map_err(|e| {
        let _ = std::fs::remove_file(to);
        anyhow!("could not unpack the backend's system disk to {}: {e}", to.display())
    })
}

/// Creates the distribution on the first start and replaces it whole after an update of the app. It holds only the
/// system, so nothing of the user's is lost: that is on the data disk.
async fn prepare_distro(pkg: &Package) -> Result<()> {
    let mut state = load_state();
    let registered = distro::is_registered(DISTRO).await;
    if registered && state.system_sha256.eq_ignore_ascii_case(&pkg.manifest.sha256) {
        return Ok(());
    }
    set_text(if registered {
        "Updating the backend…"
    } else if data_disk_path().exists() {
        "Setting up the backend's system…"
    } else {
        "Setting up the backend (first start only)…"
    });
    // Unpacked beside the distribution's folder: unregistering deletes that folder with everything in it.
    std::fs::create_dir_all(data_dir()).map_err(|e| anyhow!("could not create {}: {e}", data_dir().display()))?;
    let staged = data_dir().join("system.new.vhdx");
    unpack(pkg, &staged).await?;
    if registered {
        stop_guest().await;
        distro::unregister(DISTRO).await?;
    }
    let dir = distro_dir();
    if dir.exists() {
        // Left over from an attempt that failed: no distribution uses it.
        std::fs::remove_dir_all(&dir).map_err(|e| anyhow!("could not delete {}: {e}", dir.display()))?;
    }
    std::fs::create_dir_all(&dir).map_err(|e| anyhow!("could not create {}: {e}", dir.display()))?;
    let disk = system_disk_path();
    std::fs::rename(&staged, &disk).map_err(|e| anyhow!("could not move the system disk to {}: {e}", disk.display()))?;
    distro::import_in_place(DISTRO, &disk).await?;
    state.system_sha256 = pkg.manifest.sha256.to_ascii_lowercase();
    save_state(&state)
}

async fn start_inner(pkg: &Package) -> Result<()> {
    {
        let mut active = ACTIVE.lock().unwrap();
        match active.as_ref() {
            Some(a) if a.alive.load(Ordering::SeqCst) => return Ok(()),
            Some(_) => *active = None,
            None => {}
        }
    }
    if !distro::available().await {
        return Err(anyhow!(NEEDS_WSL));
    }
    let others = distro::running_other_engines().await;
    if !others.is_empty() {
        return Err(anyhow!(
            "{} is running. It shares the WSL network with this backend, so only one of them can run: quit it, then start the backend.",
            others.join(" and ")
        ));
    }
    if pipe_in_use() {
        return Err(anyhow!("Another program already provides the Docker pipe. Quit it (Docker Desktop, for example), then start the backend."));
    }

    prepare_distro(pkg).await?;
    let disk = data_disk_path();
    set_text(if disk.exists() { "Attaching the data disk…" } else { "Creating the data disk (first start only)…" });
    datadisk::prepare(&disk).await?;

    set_text("Starting the engine…");
    let keepalive = spawn_keepalive()?;
    let Keepalive { ready, watcher, alive, stopping } = keepalive;
    let ready = match tokio::time::timeout(READY_TIMEOUT, ready).await {
        Ok(Ok(Ok(ready))) => ready,
        failed => {
            let reason = match failed {
                Ok(Ok(Err(detail))) => detail,
                Ok(_) => "the backend stopped while starting".to_string(),
                Err(_) => format!("the engine did not start within {} seconds", READY_TIMEOUT.as_secs()),
            };
            stopping.store(true, Ordering::SeqCst);
            watcher.abort();
            stop_guest().await;
            return Err(anyhow!("The engine could not start: {reason}. The log is /var/log/dockerd.log in the {DISTRO} distribution."));
        }
    };

    let relay = match start_relay(&ready).await {
        Ok(relay) => relay,
        Err(e) => {
            stopping.store(true, Ordering::SeqCst);
            watcher.abort();
            stop_guest().await;
            return Err(e);
        }
    };
    *ACTIVE.lock().unwrap() = Some(Active { relay, watcher, alive, stopping });

    if let Err(e) = wait_for_ping().await {
        stop_inner().await;
        return Err(e);
    }
    spawn_disk_monitor();

    // The CLI is pointed at the backend on the very first start only.
    let mut state = load_state();
    let adopt = !state.cli_adopted;
    if prepare_cli(adopt).is_ok() && adopt {
        state.cli_adopted = true;
        let _ = save_state(&state);
    }
    Ok(())
}

async fn stop_inner() {
    let active = ACTIVE.lock().unwrap().take();
    let mut watcher = None;
    if let Some(Active { relay, watcher: task, stopping, .. }) = active {
        stopping.store(true, Ordering::SeqCst);
        drop(relay);
        watcher = Some(task);
    }
    stop_guest().await;
    if let Some(mut task) = watcher {
        if tokio::time::timeout(Duration::from_secs(15), &mut task).await.is_err() {
            task.abort();
        }
    }
    // Detached while the engine is off, so the data disk can be backed up, moved or replaced.
    datadisk::detach(&data_disk_path()).await;
}

// ----- operations -----

/// Starts the backend: sets WSL up on the first run, starts the engine and serves the Docker pipe.
pub async fn start() -> Result<()> {
    let pkg = locate().ok_or_else(|| anyhow!("this installation has no backend"))?;
    run_op(Op::Starting, "Starting the backend…", || start_inner(pkg)).await
}

/// Stops the containers, the engine and the distribution. Images and volumes stay.
pub async fn stop() -> Result<()> {
    run_op(Op::Stopping, "Stopping the backend…", || async {
        stop_inner().await;
        Ok(())
    })
    .await
}

/// Stops the backend, shuts WSL down (so a new `.wslconfig` takes effect) and starts it again.
pub async fn restart_with_wsl_shutdown() -> Result<()> {
    run_op(Op::Stopping, "Restarting WSL…", || async {
        stop_inner().await;
        distro::shutdown().await
    })
    .await?;
    start().await
}

/// Resets the backend. `everything` deletes the distribution and the data disk, with every image, container and
/// volume. Otherwise only the system is replaced: the distribution is deleted and the backend started again, which
/// imports it afresh from this installation, while the data disk and all on it stay.
pub async fn reset(everything: bool) -> Result<()> {
    let text = if everything { "Removing the backend and its data…" } else { "Removing the backend's system…" };
    run_op(Op::Stopping, text, || async {
        stop_inner().await;
        if distro::is_registered(DISTRO).await {
            distro::unregister(DISTRO).await?;
        }
        let dir = distro_dir();
        if dir.exists() {
            std::fs::remove_dir_all(&dir).map_err(|e| anyhow!("could not delete {}: {e}", dir.display()))?;
        }
        let disk = data_disk_path();
        if everything && disk.exists() {
            std::fs::remove_file(&disk).map_err(|e| anyhow!("could not delete {}: {e}", disk.display()))?;
        }
        if everything {
            *DISK.lock().unwrap() = DiskFacts::default();
        }
        let mut state = load_state();
        state.system_sha256.clear();
        save_state(&state)
    })
    .await?;
    if everything {
        Ok(())
    } else {
        start().await
    }
}

/// Raises the data disk's limit to `new_size` bytes; it is never lowered. A running engine is stopped for it and
/// started again, and the disk's file system grows into the new space as it starts.
pub async fn grow_data_disk(new_size: u64) -> Result<()> {
    let pkg = locate().ok_or_else(|| anyhow!("this installation has no backend"))?;
    let (op, text) = if is_alive() {
        (Op::Starting, "Restarting the engine to raise the data disk's limit…")
    } else {
        (Op::Resizing, "Raising the data disk's limit…")
    };
    run_op(op, text, || async move {
        let path = data_disk_path();
        if !path.exists() {
            return Err(anyhow!("There is no data disk yet: start the backend once to create it."));
        }
        let was_running = is_alive();
        if was_running {
            stop_inner().await;
            set_text("Raising the data disk's limit…");
        }
        let old = datadisk::virtual_size(&path).ok();
        let grown = {
            let path = path.clone();
            tokio::task::spawn_blocking(move || datadisk::grow(&path, new_size)).await?
        };
        if grown.is_ok() {
            let mut facts = DISK.lock().unwrap();
            let limit = datadisk::virtual_size(&path).ok();
            // The file system takes the new space at the next start; until then, count it as available.
            if let (Some(old), Some(new), Some(available)) = (old, limit, facts.available) {
                facts.available = Some(available + new.saturating_sub(old));
            }
            facts.limit = limit;
        }
        if was_running {
            set_text("Starting the engine…");
            start_inner(pkg).await?;
        }
        grown
    })
    .await
}

/// Installs WSL itself (without a Linux distribution). Windows asks for the administrator's consent.
pub async fn install_wsl() -> Result<()> {
    run_op(Op::Installing, "Installing WSL (confirm the Windows prompt)…", || async {
        let script = "$p = Start-Process -FilePath wsl.exe -ArgumentList '--install','--no-distribution' -Verb RunAs -Wait -PassThru; exit $p.ExitCode";
        let mut cmd = Command::new("powershell.exe");
        cmd.args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script]).kill_on_drop(true);
        #[cfg(windows)]
        cmd.creation_flags(0x0800_0000);
        let output = cmd.output().await.map_err(|e| anyhow!("could not start the WSL installation: {e}"))?;
        let code = output.status.code().unwrap_or(-1);
        if code != 0 && code != 3010 {
            return Err(anyhow!("The WSL installation was cancelled or failed (exit code {code})."));
        }
        forget_probe();
        if distro::available().await {
            Ok(())
        } else {
            Err(anyhow!("WSL is installed, but Windows has to restart before it can be used. Restart Windows, then start the backend."))
        }
    })
    .await
}

/// Stops the backend this process started, without needing the async runtime (the app is exiting).
pub fn shutdown_blocking() {
    let Some(Active { relay, stopping, .. }) = ACTIVE.lock().ok().and_then(|mut a| a.take()) else { return };
    stopping.store(true, Ordering::SeqCst);
    drop(relay);

    fn wsl() -> std::process::Command {
        let mut cmd = std::process::Command::new("wsl.exe");
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        cmd
    }
    if let Ok(mut child) = wsl().args(["-d", DISTRO, "--user", "root", "--exec", STOP]).spawn() {
        let deadline = Instant::now() + Duration::from_secs(50);
        while Instant::now() < deadline {
            if !matches!(child.try_wait(), Ok(None)) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = child.kill();
    }
    let _ = wsl().args(["--terminate", DISTRO]).output();
    let _ = wsl().arg("--unmount").arg(data_disk_path()).output();
}

// ----- status -----

fn derive_phase(wsl_present: bool, op: Option<Op>, alive: bool, engine_connected: bool) -> RdPhase {
    if !wsl_present {
        return RdPhase::NotInstalled;
    }
    match op {
        Some(Op::Starting) => return RdPhase::Starting,
        Some(Op::Stopping) => return RdPhase::Stopping,
        Some(Op::Installing | Op::Resizing) | None => {}
    }
    match (alive, engine_connected) {
        (true, true) => RdPhase::Running,
        (true, false) => RdPhase::Starting,
        (false, _) => RdPhase::Stopped,
    }
}

pub async fn status(engine_connected: bool) -> RdStatus {
    let alive = is_alive();
    let (wsl_present, distro_present) = if alive { (true, true) } else { probe().await };
    let (op, last_error) = {
        let rt = runtime().lock().unwrap();
        (rt.op.clone(), rt.last_error.clone())
    };
    let package = locate();
    RdStatus {
        kind: BackendKind::Bundled,
        installed: wsl_present,
        path: data_disk_path().to_string_lossy().to_string(),
        version: package.map(|p| format!("Docker {}", p.manifest.docker)).unwrap_or_default(),
        phase: derive_phase(wsl_present, op.as_ref().map(|(o, _)| *o), alive, engine_connected),
        app_running: alive,
        backend_state: Some(if alive { "Running" } else { "Stopped" }.to_string()),
        container_engine: Some("moby".to_string()),
        busy: op.map(|(_, text)| text),
        last_error,
        needs_wsl: !wsl_present,
        distro_present,
        data_disk: data_disk(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_what_cd_init_prints() {
        assert_eq!(parse_init_line("cd-init: READY"), InitLine::Ready);
        assert_eq!(parse_init_line("cd-init: networking mirrored"), InitLine::Networking("mirrored".into()));
        assert_eq!(
            parse_init_line("cd-init: vsock 17220 C0FFA5EC-CA1D-4337-A41B-CEBF24785BC0"),
            InitLine::Vsock(17220, "C0FFA5EC-CA1D-4337-A41B-CEBF24785BC0".into())
        );
        assert_eq!(parse_init_line("cd-init: vsock nonsense"), InitLine::Info);
        assert_eq!(parse_init_line("cd-init: ERROR the engine exited (exit code 1)"), InitLine::Failed("the engine exited (exit code 1)".into()));
        assert_eq!(parse_init_line("cd-init: starting the engine"), InitLine::Info);
        assert_eq!(parse_init_line("Wsl/Service/E_FAIL"), InitLine::Other("Wsl/Service/E_FAIL".into()));
    }

    #[test]
    fn derives_phase() {
        assert_eq!(derive_phase(false, None, false, false), RdPhase::NotInstalled);
        assert_eq!(derive_phase(true, None, false, false), RdPhase::Stopped);
        assert_eq!(derive_phase(true, None, true, false), RdPhase::Starting);
        assert_eq!(derive_phase(true, None, true, true), RdPhase::Running);
        assert_eq!(derive_phase(true, Some(Op::Starting), false, false), RdPhase::Starting);
        assert_eq!(derive_phase(true, Some(Op::Stopping), true, true), RdPhase::Stopping);
        assert_eq!(derive_phase(true, Some(Op::Installing), false, false), RdPhase::Stopped);
    }

    #[test]
    fn reads_the_manifest_the_build_script_writes() {
        let dir = std::env::temp_dir().join(format!("cd-manifest-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let write = |text: &str| std::fs::write(dir.join("manifest.json"), text).unwrap();

        write("{\"format\":2,\"system\":\"container-desktop-system.vhdx.gz\",\"sha256\":\"ab\",\"size\":5,\"systemDiskGiB\":8,\"docker\":\"29.10.2\",\"alpine\":\"3.25\"}");
        let pkg = Package::load(&dir).unwrap();
        assert_eq!(pkg.manifest.docker, "29.10.2");
        assert_eq!(pkg.system(), dir.join("container-desktop-system.vhdx.gz"));

        write("{\"format\":2,\"system\":\"..\\\\evil.vhdx.gz\",\"sha256\":\"ab\"}");
        assert!(Package::load(&dir).is_none());
        // Format 1 carried a root file system tarball, which this app no longer imports.
        write("{\"format\":1,\"rootfs\":\"container-desktop-rootfs.tar.gz\",\"sha256\":\"ab\"}");
        assert!(Package::load(&dir).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
