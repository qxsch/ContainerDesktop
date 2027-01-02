//! The full edition's backend on macOS: a Lima VM on Apple's Virtualization framework that runs Docker Engine.
//!
//! The app bundle carries `limactl` (in `Contents/Resources/lima`), the guest's setup script and Docker's static Linux
//! engine (in `Contents/Resources/backend/guest`), and a manifest that pins the VM's system image: a Debian cloud image,
//! which is bundled or, by default, downloaded once on the first start and checked against its SHA-512.
//!
//! Everything this backend keeps lives in `~/.container-desktop` (short, because Lima's sockets live under it):
//!
//! * `lima/container-desktop`: the VM, which holds only the system and is replaced whole when the app brings a newer
//!   one (a reset of the system as well);
//! * `lima/_disks/cd-data/datadisk`: the data disk, a sparse raw disk with images, containers, volumes, the build
//!   cache and `/etc/docker/daemon.json`, which outlives every update; its limit starts at 32 GiB and can be raised;
//! * `docker.sock`: the app's relay to Lima's `lima/engine.sock`, used by the `container-desktop` Docker context;
//! * `limits.json`: the VM's memory and CPU limits from the Resources page.
//!
//! The home folder, `/Volumes` and the temporary folders under `/var/folders` are shared with the VM at the same
//! paths, so bind mounts of Mac folders work as they do with Docker Desktop. Published ports reach `localhost`, and
//! `host.docker.internal` reaches the Mac. With Rosetta installed, `linux/amd64` images run on Apple silicon.

use super::*;
use super::integration;
use anyhow::{anyhow, Context as _};
use cd_models::{BackendKind, DataDisk, RdStatus, VmDisk, WslResources, WslSettings};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

/// The Lima instance, which is also the VM's host name (`lima-container-desktop`).
const INSTANCE: &str = DISTRO;
const DATA_DISK: &str = "cd-data";
const DATA_MOUNT: &str = "/mnt/lima-cd-data";
const GUEST_MOUNT: &str = "/opt/container-desktop";
const PROVISION: &str = "cd-provision";
/// Bumped when the VM's configuration changes in a way that needs a new VM (the data disk stays).
const TEMPLATE: u32 = 3;
const GIB: u64 = 1 << 30;
const INITIAL_DATA_LIMIT: u64 = 32 * GIB;
/// The largest data disk this app makes: Lima's disks are files on the Mac's disk, so the drive limits them anyway.
const MAX_DATA_LIMIT: u64 = 64 << 40;
/// The first start downloads the system image, a few hundred MB.
const START_TIMEOUT: Duration = Duration::from_secs(20 * 60);
const STOP_TIMEOUT: Duration = Duration::from_secs(90);
/// How often a running backend checks how full its data disk is.
const USAGE_INTERVAL: Duration = Duration::from_secs(120);
/// How often it checks that the VM still runs.
const ALIVE_INTERVAL: Duration = Duration::from_secs(5);
const ROSETTA: &str = "/Library/Apple/usr/libexec/oah/libRosettaRuntime";

// ----- what the app bundle carries -----

/// The manifest format this app reads.
const FORMAT: u32 = 1;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Image {
    /// `aarch64` or `x86_64`.
    pub arch: String,
    pub url: String,
    pub sha512: String,
    /// The image itself, when the bundle carries it (next to the manifest); otherwise Lima downloads `url`.
    #[serde(default)]
    pub file: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Manifest {
    pub format: u32,
    pub platform: String,
    #[serde(default)]
    pub docker: String,
    #[serde(default)]
    pub lima: String,
    /// Docker's static Linux engine, `docker-<version>.tgz`, in `guest/`.
    pub engine: String,
    pub engine_sha256: String,
    pub image: Image,
}

/// The backend files of the full edition.
#[derive(Debug, Clone)]
pub struct Package {
    pub dir: PathBuf,
    pub manifest: Manifest,
}

fn plain_name(name: &str) -> bool {
    !name.is_empty() && Path::new(name).file_name().is_some_and(|n| n == name)
}

impl Package {
    fn load(dir: &Path) -> Option<Package> {
        let text = std::fs::read_to_string(dir.join("manifest.json")).ok()?;
        let manifest: Manifest = serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()?;
        let files_ok = plain_name(&manifest.engine) && manifest.image.file.as_deref().is_none_or(plain_name);
        (manifest.format == FORMAT && manifest.platform == "macos" && files_ok).then(|| Package { dir: dir.to_path_buf(), manifest })
    }

    fn guest(&self) -> PathBuf {
        self.dir.join("guest")
    }

    /// The bundled system image, if the bundle carries it.
    fn image_file(&self) -> Option<PathBuf> {
        self.manifest.image.file.as_ref().map(|f| self.dir.join(f)).filter(|p| p.is_file())
    }
}

/// The backend files, when this is the full edition. `CD_BACKEND_DIR` points a development build at them.
pub fn locate() -> Option<&'static Package> {
    static PACKAGE: OnceLock<Option<Package>> = OnceLock::new();
    PACKAGE
        .get_or_init(|| {
            let dir = env_dir("CD_BACKEND_DIR").or_else(|| resource_dir().map(|d| d.join("backend")))?;
            Package::load(&dir)
        })
        .as_ref()
}

pub fn is_bundled() -> bool {
    locate().is_some()
}

/// The bundled `limactl` (`CD_LIMA_DIR` points a development build at an unpacked Lima release).
pub fn limactl() -> Option<PathBuf> {
    let dir = env_dir("CD_LIMA_DIR").or_else(|| resource_dir().map(|d| d.join("lima")))?;
    Some(dir.join("bin").join("limactl")).filter(|p| p.is_file())
}

// ----- what lives on this Mac -----

fn home() -> PathBuf {
    env_dir("HOME").unwrap_or_else(std::env::temp_dir)
}

/// `~/.container-desktop`, or `CD_HOME` for tests and development.
fn data_dir() -> PathBuf {
    env_dir("CD_HOME").unwrap_or_else(|| home().join(".container-desktop"))
}

fn lima_home() -> PathBuf {
    data_dir().join("lima")
}

/// The VM's folder, with its system disk.
pub fn distro_dir() -> PathBuf {
    lima_home().join(INSTANCE)
}

/// The data disk with the engine's images, containers, volumes and settings.
pub fn data_disk_path() -> PathBuf {
    lima_home().join("_disks").join(DATA_DISK).join("datadisk")
}

/// The engine's socket on the Mac.
pub fn socket_path() -> PathBuf {
    data_dir().join("docker.sock")
}

fn forwarded_socket() -> PathBuf {
    lima_home().join("engine.sock")
}

pub(super) fn endpoint() -> String {
    format!("unix://{}", socket_path().display())
}

pub(super) fn state_path() -> PathBuf {
    data_dir().join("state.json")
}

fn limits_path() -> PathBuf {
    data_dir().join("limits.json")
}

fn guest_dir() -> PathBuf {
    data_dir().join("guest")
}

/// Where the `docker` CLI is linked for the terminal: add it to `PATH` when no other `docker` is there.
fn bin_dir() -> PathBuf {
    data_dir().join("bin")
}

/// Nothing is cached between status calls on macOS.
pub(super) fn forget_probe() {}

// ----- the docker CLI -----

/// Registers the engine's Docker context and the CLI plugins, and links the bundled `docker` and
/// `cdsbx` CLIs into `~/.container-desktop/bin` (and `/usr/local/bin`, when that is writable and has none yet). `adopt` also
/// makes the engine the CLI's current context.
pub fn prepare_cli(adopt: bool) -> std::io::Result<()> {
    integration::apply(&endpoint(), "Container Desktop backend (Lima VM)", plugins_dir().as_deref(), adopt)?;
    if let Some(cli) = cli_dir() {
        let _ = link_cli(&cli);
    }
    Ok(())
}

fn link_cli(cli: &Path) -> std::io::Result<()> {
    let bin = bin_dir();
    std::fs::create_dir_all(&bin)?;
    for entry in std::fs::read_dir(cli)?.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else { continue };
        if !path.is_file() || !(name == "docker" || name == "cdsbx" || name.starts_with("docker-credential-")) {
            continue;
        }
        let link = bin.join(name);
        if std::fs::read_link(&link).ok().as_deref() != Some(path.as_path()) {
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(&path, &link)?;
        }
        // Like Docker Desktop, a shared location on PATH, but only where nothing else claimed the name: links into
        // this app's own folders are the only ones it replaces.
        let shared = Path::new("/usr/local/bin").join(name);
        let ours = std::fs::read_link(&shared).ok().is_some_and(|target| links_to_us(&target, &bin, cli));
        if (ours || std::fs::symlink_metadata(&shared).is_err()) && writable(Path::new("/usr/local/bin")) {
            let _ = std::fs::remove_file(&shared);
            let _ = std::os::unix::fs::symlink(&link, &shared);
        }
    }
    Ok(())
}

/// Whether a link points into this app's own folders, so it may be replaced: another app's link (Docker Desktop's
/// `/Applications/Docker.app/Contents/Resources/bin/docker`, say) never is.
fn links_to_us(target: &Path, bin: &Path, cli: &Path) -> bool {
    target.starts_with(bin) || target.starts_with(cli)
}

fn writable(dir: &Path) -> bool {
    use std::ffi::CString;
    let Ok(path) = CString::new(dir.as_os_str().as_encoded_bytes()) else { return false };
    // SAFETY: a valid NUL-terminated path.
    dir.is_dir() && unsafe { libc::access(path.as_ptr(), libc::W_OK) } == 0
}

// ----- limactl -----

pub(super) fn lima_command(limactl: &Path) -> Command {
    let mut cmd = Command::new(limactl);
    cmd.env("LIMA_HOME", lima_home()).env_remove("LIMA_INSTANCE").kill_on_drop(true).stdin(std::process::Stdio::null());
    cmd
}

fn blocking_lima(limactl: &Path) -> std::process::Command {
    let mut cmd = std::process::Command::new(limactl);
    cmd.env("LIMA_HOME", lima_home()).env_remove("LIMA_INSTANCE").stdin(std::process::Stdio::null());
    cmd
}

/// What a `limactl` log line says: its level and message (`time="…" level=info msg="…"`).
fn log_message(line: &str) -> Option<(String, String)> {
    let level = line.split_whitespace().find_map(|w| w.strip_prefix("level="))?.trim_matches('"').to_string();
    let start = line.find("msg=")? + 4;
    let rest = &line[start..];
    let msg = if let Some(quoted) = rest.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = quoted.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    if let Some(next) = chars.next() {
                        out.push(next);
                    }
                }
                '"' => break,
                c => out.push(c),
            }
        }
        out
    } else {
        rest.split_whitespace().next().unwrap_or_default().to_string()
    };
    Some((level, msg))
}

/// The most telling error in `limactl`'s output.
fn lima_error(stderr: &str) -> Option<String> {
    let lines: Vec<(String, String)> = stderr.lines().filter_map(log_message).collect();
    lines
        .iter()
        .rev()
        .find(|(level, _)| level == "fatal")
        .or_else(|| lines.iter().rev().find(|(level, _)| level == "error"))
        .map(|(_, msg)| msg.clone())
        .or_else(|| stderr.lines().rev().map(str::trim).find(|l| !l.is_empty()).map(str::to_string))
}

async fn lima(args: &[&str], timeout: Duration) -> Result<String> {
    let limactl = limactl().ok_or_else(|| anyhow!(MISSING_LIMA))?;
    let name = args.iter().take(2).copied().collect::<Vec<_>>().join(" ");
    let output = tokio::time::timeout(timeout, lima_command(&limactl).args(args).output())
        .await
        .map_err(|_| anyhow!("limactl {name} timed out"))?
        .with_context(|| format!("could not run limactl {name}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(anyhow!("limactl {name} failed: {}", lima_error(&stderr).unwrap_or_else(|| "no details".to_string())));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

const MISSING_LIMA: &str = "Lima, which runs the backend's VM, is missing from this installation. Reinstall Container Desktop.";

// ----- the VM's limits -----

fn host() -> (u32, u64) {
    crate::wsl::host_resources()
}

/// The limits when the Resources page leaves them automatic: half the CPUs and a quarter of the memory, at least
/// 2 CPUs and 2 GiB, at most 8 GiB.
fn auto_limits(cpus: u32, memory: u64) -> (u32, u64) {
    let cpus = (cpus / 2).max(2).min(cpus.max(1));
    let memory_mb = (memory / 4 / (1 << 20)).clamp(2048, 8192);
    (cpus, memory_mb)
}

fn load_limits() -> WslSettings {
    std::fs::read_to_string(limits_path()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

/// What the VM gets: the saved limits, or the automatic ones.
fn effective_limits() -> (u32, u64) {
    let (cpus, memory) = host();
    let (auto_cpus, auto_mb) = auto_limits(cpus, memory);
    let saved = load_limits();
    (saved.processors.unwrap_or(auto_cpus), saved.memory_mb.unwrap_or(auto_mb))
}

/// Saves the VM's limits; they apply when the VM starts next.
pub fn save_limits(settings: &WslSettings) -> Result<()> {
    let (cpus, memory) = host();
    crate::wsl::validate(settings, cpus, memory / (1 << 20))?;
    let kept = WslSettings { memory_mb: settings.memory_mb, processors: settings.processors, ..Default::default() };
    std::fs::create_dir_all(data_dir())?;
    std::fs::write(limits_path(), serde_json::to_string_pretty(&kept)?)?;
    Ok(())
}

fn disk_entry(name: &str, path: PathBuf) -> Option<VmDisk> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(&path).ok()?;
    Some(VmDisk { name: name.to_string(), path: path.to_string_lossy().to_string(), size: meta.blocks() * 512 })
}

/// The Resources page's view of the VM: its limits, the Mac's CPUs and memory, and the VM's disks.
pub async fn vm_resources() -> WslResources {
    let (host_cpus, host_memory) = host();
    let (auto_cpus, auto_mb) = auto_limits(host_cpus, host_memory);
    let lima = locate().map(|p| p.manifest.lima.clone()).unwrap_or_default();
    let disks = [disk_entry(INSTANCE, distro_dir().join("diffdisk")), disk_entry(&format!("{INSTANCE}-data"), data_disk_path())]
        .into_iter()
        .flatten()
        .collect();
    WslResources {
        config_path: limits_path().to_string_lossy().to_string(),
        config_exists: limits_path().is_file(),
        settings: load_limits(),
        host_cpus,
        host_memory,
        disks,
        wsl_version: if lima.is_empty() { "Lima".to_string() } else { format!("Lima {lima}") },
        editable: true,
        note: None,
        auto_processors: Some(auto_cpus),
        auto_memory_mb: Some(auto_mb),
    }
}

// ----- the VM's configuration -----

fn rosetta_available() -> bool {
    Path::new(ROSETTA).exists()
}

/// The Lima configuration of the VM.
fn lima_config(pkg: &Package, cpus: u32, memory_mb: u64, rosetta: bool) -> serde_json::Value {
    let image = &pkg.manifest.image;
    let location = pkg.image_file().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| image.url.clone());
    let home = home().to_string_lossy().to_string();
    let provision = format!("#!/bin/sh\nexec {GUEST_MOUNT}/{PROVISION} {GUEST_MOUNT} {DATA_MOUNT}\n");
    let probe = "#!/bin/sh\ntimeout 170 sh -c 'until [ -S /var/run/docker.sock ] && sudo /usr/local/bin/docker version >/dev/null 2>&1; do sleep 1; done'\n";
    let mut config = json!({
        "minimumLimaVersion": "2.0.0",
        "vmType": "vz",
        "arch": image.arch,
        "images": [{ "location": location, "arch": image.arch, "digest": format!("sha512:{}", image.sha512) }],
        "cpus": cpus,
        "memory": format!("{memory_mb}MiB"),
        "disk": "16GiB",
        "mountType": "virtiofs",
        "mounts": [
            { "location": home, "writable": true },
            { "location": "/Volumes", "writable": true },
            { "location": "/private/var/folders", "mountPoint": "/var/folders", "writable": true },
            { "location": "/private/var/folders", "mountPoint": "/private/var/folders", "writable": true },
            { "location": guest_dir().to_string_lossy(), "mountPoint": GUEST_MOUNT, "writable": false },
        ],
        // Lima runs before the guest has mkfs.btrfs and can't select the mount type of an older disk.
        "additionalDisks": [{ "name": DATA_DISK, "format": false, "mount": false, "fsType": "btrfs" }],
        "containerd": { "system": false, "user": false },
        "ssh": { "loadDotSSHPubKeys": false },
        "provision": [{ "mode": "system", "script": provision }],
        "probes": [{ "mode": "readiness", "description": "the Docker engine", "script": probe, "hint": "See journalctl -u docker in the VM" }],
        "hostResolver": { "hosts": { "host.docker.internal": "host.lima.internal" } },
        "portForwards": [
            { "guestSocket": "/var/run/docker.sock", "hostSocket": forwarded_socket().to_string_lossy() },
            // systemd-resolved's LLMNR and mDNS listen in the VM: they are not for the Mac.
            { "guestPortRange": [5353, 5355], "proto": "any", "ignore": true },
        ],
    });
    if rosetta && image.arch == "aarch64" {
        config["vmOpts"] = json!({ "vz": { "rosetta": { "enabled": true, "binfmt": true } } });
    }
    config
}

fn system_key(pkg: &Package) -> String {
    format!("lima-{TEMPLATE}:{}", pkg.manifest.image.sha512.to_ascii_lowercase())
}

fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher)?;
    Ok(hasher.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Copies the guest's setup script and engine to `~/.container-desktop/guest`, which the VM mounts: a folder that
/// stays where it is when the app moves or updates.
async fn sync_guest(pkg: &Package) -> Result<()> {
    let (from, to, manifest) = (pkg.guest(), guest_dir(), pkg.manifest.clone());
    tokio::task::spawn_blocking(move || -> Result<()> {
        std::fs::create_dir_all(&to)?;
        let engine = to.join(&manifest.engine);
        if sha256_file(&engine).ok().as_deref() != Some(manifest.engine_sha256.to_ascii_lowercase().as_str()) {
            let source = from.join(&manifest.engine);
            let actual = sha256_file(&source).map_err(|e| anyhow!("could not read the backend files: {e}. Reinstall Container Desktop."))?;
            if actual != manifest.engine_sha256.to_ascii_lowercase() {
                return Err(anyhow!("The backend files are damaged (checksum mismatch). Reinstall Container Desktop."));
            }
            let staged = to.join(format!("{}.part", manifest.engine));
            std::fs::copy(&source, &staged)?;
            std::fs::rename(&staged, &engine)?;
        }
        for entry in std::fs::read_dir(&to)?.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("docker-") && name != manifest.engine {
                let _ = std::fs::remove_file(entry.path());
            }
        }
        use std::os::unix::fs::PermissionsExt;
        for name in [PROVISION, "cd-snapshot", "cd-imds", "btrfs-progs.deb", "liblzo2-2.deb", "libreiserfscore0t64.deb"] {
            let dest = to.join(name);
            let wanted = std::fs::read(from.join(name)).map_err(|e| anyhow!("could not read the backend files: {e}. Reinstall Container Desktop."))?;
            if std::fs::read(&dest).ok().as_deref() != Some(wanted.as_slice()) {
                std::fs::write(&dest, wanted)?;
            }
            if name.starts_with("cd-") {
                std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o755))?;
            }
        }
        Ok(())
    })
    .await?
}

fn write_config(pkg: &Package) -> Result<PathBuf> {
    let (cpus, memory_mb) = effective_limits();
    let config = lima_config(pkg, cpus, memory_mb, rosetta_available());
    let path = data_dir().join("lima.yaml");
    std::fs::write(&path, serde_yaml::to_string(&config)?)?;
    Ok(path)
}

/// Creates the VM on the first start and replaces it whole when the app brings a newer system. It holds only the
/// system, so nothing of the user's is lost: that is on the data disk.
async fn prepare_vm(pkg: &Package) -> Result<()> {
    let mut state = load_state();
    let key = system_key(pkg);
    let exists = distro_dir().join("lima.yaml").is_file();
    if exists && state.system_sha256 == key {
        let (cpus, memory_mb) = effective_limits();
        lima(&["edit", "--tty=false", "--cpus", &cpus.to_string(), "--memory", &format!("{:.3}", memory_mb as f64 / 1024.0), INSTANCE], Duration::from_secs(60)).await?;
        return Ok(());
    }
    if exists {
        set_text("Updating the backend…");
        delete_vm().await?;
    } else {
        set_text(if data_disk_path().exists() { "Setting up the backend's system…" } else { "Setting up the backend (first start only)…" });
    }
    let config = write_config(pkg)?;
    lima(&["create", "--tty=false", "--name", INSTANCE, &config.to_string_lossy()], Duration::from_secs(120)).await?;
    state.system_sha256 = key;
    save_state(&state)
}

async fn delete_vm() -> Result<()> {
    if distro_dir().exists() {
        lima(&["delete", "--force", INSTANCE], Duration::from_secs(120)).await?;
    }
    let dir = distro_dir();
    if dir.exists() {
        std::fs::remove_dir_all(&dir).map_err(|e| anyhow!("could not delete {}: {e}", dir.display()))?;
    }
    Ok(())
}

async fn prepare_data_disk() -> Result<()> {
    if data_disk_path().exists() {
        return Ok(());
    }
    set_text("Creating the data disk (first start only)…");
    let size = format!("{}GiB", INITIAL_DATA_LIMIT / GIB);
    lima(&["disk", "create", DATA_DISK, "--size", &size, "--format", "raw"], Duration::from_secs(60)).await?;
    Ok(())
}

// ----- the running VM -----

/// The VM's host agent runs while the VM does.
fn host_agent_pid() -> Option<i32> {
    let pid: i32 = std::fs::read_to_string(distro_dir().join("ha.pid")).ok()?.trim().parse().ok()?;
    // SAFETY: signal 0 only checks that the process exists.
    (pid > 0 && unsafe { libc::kill(pid, 0) } == 0).then_some(pid)
}

pub(super) fn is_alive() -> bool {
    host_agent_pid().is_some()
}

/// Set while the app wants the VM running; when it stops anyway, that is an error worth showing.
static WANTED: AtomicBool = AtomicBool::new(false);
/// Counts the starts, so that the monitor of an earlier run ends.
static RUN: AtomicU64 = AtomicU64::new(0);
static RELAY: Mutex<Option<SocketRelay>> = Mutex::new(None);

struct SocketRelay {
    task: tokio::task::JoinHandle<()>,
    path: PathBuf,
    inode: u64,
}

impl Drop for SocketRelay {
    fn drop(&mut self) {
        use std::os::unix::fs::MetadataExt;
        self.task.abort();
        if std::fs::symlink_metadata(&self.path).is_ok_and(|m| m.ino() == self.inode) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Keep the Docker context stable. Only the relay talks to Lima's forward; the app, CLI and Compose all
/// pass through the public socket, including connections that are upgraded for attach or exec.
async fn serve_socket(path: PathBuf, upstream: PathBuf, defaults: proxy::ContainerDefaults) -> Result<SocketRelay> {
    use std::io::ErrorKind;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use tokio::net::{UnixListener, UnixStream};

    if let Ok(meta) = std::fs::symlink_metadata(&path) {
        // Only a stale socket from a previous run can be removed, never a live listener or a symlink.
        if !meta.file_type().is_socket() || !matches!(UnixStream::connect(&path).await, Err(e) if e.kind() == ErrorKind::ConnectionRefused) {
            return Err(anyhow!("The Docker socket {} is already in use", path.display()));
        }
        std::fs::remove_file(&path)?;
    }
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    let inode = std::fs::symlink_metadata(&path)?.ino();
    let opts = proxy::Rewrite { defaults, ..Default::default() };
    let task = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
                result = listener.accept() => {
                    let Ok((client, _)) = result else {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        continue;
                    };
                    let (upstream, opts) = (upstream.clone(), opts.clone());
                    connections.spawn(async move {
                        let guest = UnixStream::connect(upstream).await?;
                        proxy::serve(client, guest, opts).await
                    });
                }
            }
        }
    });
    Ok(SocketRelay { task, path, inode })
}

async fn connect_engine() -> Result<()> {
    if RELAY.lock().unwrap().is_none() {
        let defaults = network::load_container_defaults().await?;
        let relay = serve_socket(socket_path(), forwarded_socket(), defaults).await.context("Cannot serve the Docker socket")?;
        *RELAY.lock().unwrap() = Some(relay);
    }
    wait_for_ping().await
}

/// What `limactl start` reports, in the app's words.
fn start_progress(msg: &str) -> Option<&'static str> {
    if msg.contains("download") || msg.contains("Downloading") {
        Some("Downloading the Linux system (first start only, a few hundred MB)…")
    } else if msg.contains("Starting VZ") || msg.contains("Starting the instance") || msg.contains("[hostagent] Starting") {
        Some("Starting the VM…")
    } else if msg.contains("Waiting for the essential requirement") || msg.contains("Waiting for the optional requirement") {
        Some("Waiting for the VM…")
    } else if msg.contains("The Docker engine") || msg.contains("Waiting for the final requirement") {
        Some("Starting the engine…")
    } else {
        None
    }
}

async fn start_vm() -> Result<()> {
    let limactl = limactl().ok_or_else(|| anyhow!(MISSING_LIMA))?;
    let mut child = lima_command(&limactl)
        .args(["start", "--tty=false", INSTANCE])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("could not run limactl start")?;
    let stderr = child.stderr.take();
    let reader = tokio::spawn(async move {
        let mut tail = String::new();
        if let Some(stderr) = stderr {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if let Some((_, msg)) = log_message(&line) {
                    if let Some(text) = start_progress(&msg) {
                        set_text(text);
                    }
                }
                tail.push_str(&line);
                tail.push('\n');
                if tail.len() > 64 * 1024 {
                    tail.drain(..32 * 1024);
                }
            }
        }
        tail
    });
    let status = match tokio::time::timeout(START_TIMEOUT, child.wait()).await {
        Ok(status) => status.context("limactl start failed")?,
        Err(_) => {
            let _ = child.kill().await;
            return Err(anyhow!("the VM did not start within {} minutes", START_TIMEOUT.as_secs() / 60));
        }
    };
    let tail = reader.await.unwrap_or_default();
    if !status.success() {
        let detail = lima_error(&tail).unwrap_or_else(|| "limactl start failed".to_string());
        return Err(anyhow!("The VM could not start: {detail}. Its log is {}.", distro_dir().join("ha.stderr.log").display()));
    }
    Ok(())
}

/// Asks the engine for `/_ping` through its socket.
async fn ping() -> Result<()> {
    let mut stream = tokio::net::UnixStream::connect(socket_path()).await?;
    stream.write_all(b"GET /_ping HTTP/1.0\r\nHost: docker\r\n\r\n").await?;
    let mut answer = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut answer)).await??;
    let text = String::from_utf8_lossy(&answer);
    if text.starts_with("HTTP/1.") && text.contains(" 200 ") {
        Ok(())
    } else {
        Err(anyhow!("unexpected answer: {}", text.lines().next().unwrap_or_default()))
    }
}

async fn wait_for_ping() -> Result<()> {
    let mut last = String::new();
    for _ in 0..60 {
        match ping().await {
            Ok(()) => return Ok(()),
            Err(e) => last = e.to_string(),
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Err(anyhow!("the engine is running, but not reachable through {}: {last}", socket_path().display()))
}

// ----- how full the data disk is -----

#[derive(Default, Clone, Copy)]
struct DiskFacts {
    used: Option<u64>,
    available: Option<u64>,
}

static DISK: Mutex<DiskFacts> = Mutex::new(DiskFacts { used: None, available: None });

fn parse_df(text: &str) -> Option<(u64, u64)> {
    let line = text.lines().rev().find(|l| l.split_whitespace().all(|w| w.chars().all(|c| c.is_ascii_digit())) && !l.trim().is_empty())?;
    let mut words = line.split_whitespace().map(|w| w.parse::<u64>().ok());
    Some((words.next()??, words.next()??))
}

async fn read_usage() -> Option<(u64, u64)> {
    let out = lima(&["shell", "--workdir", "/", INSTANCE, "--", "df", "-B1", "--output=used,avail", DATA_MOUNT], Duration::from_secs(20)).await.ok()?;
    parse_df(&out)
}

/// The data disk and how full it is, once it exists. Its file is sparse: its length is the limit, its blocks the space
/// it takes on the Mac.
fn data_disk() -> Option<DataDisk> {
    use std::os::unix::fs::MetadataExt;
    let path = data_disk_path();
    let meta = std::fs::metadata(&path).ok()?;
    let facts = *DISK.lock().unwrap();
    let mut disk = DataDisk {
        path: path.to_string_lossy().to_string(),
        limit: meta.len(),
        file_size: meta.blocks() * 512,
        used: facts.used,
        available: facts.available,
        host_free: datadisk::drive_space(&path).map(|(free, _)| free),
        ..Default::default()
    };
    disk.assess();
    Some(disk)
}

/// Watches the running VM: tells the UI when it stopped on its own, and checks how full the data disk is every
/// [`USAGE_INTERVAL`].
fn spawn_monitor() {
    let run = RUN.fetch_add(1, Ordering::SeqCst) + 1;
    tokio::spawn(async move {
        let mut previous = None;
        let mut last_usage: Option<Instant> = None;
        while RUN.load(Ordering::SeqCst) == run {
            if !is_alive() {
                if WANTED.swap(false, Ordering::SeqCst) {
                    RELAY.lock().unwrap().take();
                    set_error(Some(format!("The backend stopped unexpectedly. Its log is {}.", distro_dir().join("ha.stderr.log").display())));
                    notify();
                }
                return;
            }
            if last_usage.is_none_or(|t| t.elapsed() >= USAGE_INTERVAL) {
                last_usage = Some(Instant::now());
                if let Some((used, available)) = read_usage().await {
                    *DISK.lock().unwrap() = DiskFacts { used: Some(used), available: Some(available) };
                }
                let now = data_disk().map(|d| (d.level, d.cause, d.reason));
                if now != previous {
                    previous = now;
                    notify();
                }
            }
            tokio::time::sleep(ALIVE_INTERVAL).await;
        }
    });
}

async fn start_inner(pkg: &Package) -> Result<()> {
    if limactl().is_none() {
        return Err(anyhow!(MISSING_LIMA));
    }
    std::fs::create_dir_all(data_dir()).map_err(|e| anyhow!("could not create {}: {e}", data_dir().display()))?;
    if !is_alive() {
        sync_guest(pkg).await?;
        prepare_data_disk().await?;
        prepare_vm(pkg).await?;
        set_text("Starting the VM…");
        start_vm().await?;
    }
    WANTED.store(true, Ordering::SeqCst);
    if let Err(e) = connect_engine().await {
        WANTED.store(false, Ordering::SeqCst);
        stop_inner().await;
        return Err(e);
    }
    spawn_monitor();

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
    WANTED.store(false, Ordering::SeqCst);
    RUN.fetch_add(1, Ordering::SeqCst);
    RELAY.lock().unwrap().take();
    if !is_alive() {
        return;
    }
    if lima(&["stop", INSTANCE], STOP_TIMEOUT).await.is_err() {
        let _ = lima(&["stop", "--force", INSTANCE], Duration::from_secs(30)).await;
    }
}

// ----- operations -----

/// Starts the backend: sets the VM up on the first run and starts it with the engine.
pub async fn start() -> Result<()> {
    let pkg = locate().ok_or_else(|| anyhow!("this installation has no backend"))?;
    run_op(Op::Starting, "Starting the backend…", || start_inner(pkg)).await
}

/// Stops the containers, the engine and the VM. Images and volumes stay.
pub async fn stop() -> Result<()> {
    run_op(Op::Stopping, "Stopping the backend…", || async {
        stop_inner().await;
        Ok(())
    })
    .await
}

/// Stops the backend and starts it again, so that new memory and CPU limits take effect.
pub async fn restart_with_wsl_shutdown() -> Result<()> {
    run_op(Op::Stopping, "Restarting the VM…", || async {
        stop_inner().await;
        Ok(())
    })
    .await?;
    start().await
}

/// Resets the backend. `everything` deletes the VM and the data disk, with every image, container and volume.
/// Otherwise only the system is replaced: the VM is deleted and the backend started again, which creates it afresh,
/// while the data disk and all on it stay.
pub async fn reset(everything: bool) -> Result<()> {
    let text = if everything { "Removing the backend and its data…" } else { "Removing the backend's system…" };
    run_op(Op::Stopping, text, || async {
        stop_inner().await;
        delete_vm().await?;
        if everything && data_disk_path().exists() {
            let _ = lima(&["disk", "delete", "--force", DATA_DISK], Duration::from_secs(60)).await;
            let dir = lima_home().join("_disks").join(DATA_DISK);
            if dir.exists() {
                std::fs::remove_dir_all(&dir).map_err(|e| anyhow!("could not delete {}: {e}", dir.display()))?;
            }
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

/// Why `new_size` cannot be the data disk's new limit, if it cannot.
fn check_new_limit(current: u64, new_size: u64) -> Option<String> {
    use cd_models::gib;
    if new_size <= current {
        return Some(format!("The limit can only be raised: the data disk's limit is {} already.", gib(current)));
    }
    if new_size > MAX_DATA_LIMIT {
        return Some(format!("The data disk cannot grow beyond {}.", gib(MAX_DATA_LIMIT)));
    }
    None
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
        let current = std::fs::metadata(&path).map(|m| m.len()).map_err(|_| anyhow!("There is no data disk yet: start the backend once to create it."))?;
        let new_size = new_size.div_ceil(1 << 20) << 20;
        if let Some(reason) = check_new_limit(current, new_size) {
            return Err(anyhow!(reason));
        }
        let was_running = is_alive();
        if was_running {
            stop_inner().await;
            set_text("Raising the data disk's limit…");
        }
        let grown = lima(&["disk", "resize", DATA_DISK, "--size", &format!("{}MiB", new_size >> 20)], Duration::from_secs(60)).await.map(|_| ());
        if grown.is_ok() {
            // The file system takes the new space at the next start; until then, count it as available.
            let mut facts = DISK.lock().unwrap();
            if let Some(available) = facts.available {
                facts.available = Some(available + new_size.saturating_sub(current));
            }
        }
        if was_running {
            set_text("Starting the engine…");
            start_inner(pkg).await?;
        }
        grown
    })
    .await
}

/// macOS has no WSL: the VM runs on the Virtualization framework that every supported macOS has.
pub async fn install_wsl() -> Result<()> {
    Err(anyhow!("there is nothing to install on macOS"))
}

/// Stops the VM this process started, without needing the async runtime (the app is exiting).
pub fn shutdown_blocking() {
    RELAY.lock().unwrap().take();
    if !WANTED.swap(false, Ordering::SeqCst) || !is_alive() {
        return;
    }
    RUN.fetch_add(1, Ordering::SeqCst);
    let Some(limactl) = limactl() else { return };
    if let Ok(mut child) = blocking_lima(&limactl).args(["stop", INSTANCE]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn() {
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline {
            if !matches!(child.try_wait(), Ok(None)) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = child.kill();
    }
    let _ = blocking_lima(&limactl).args(["stop", "--force", INSTANCE]).output();
}

// ----- status -----

pub async fn status(engine_connected: bool) -> RdStatus {
    let alive = is_alive();
    let present = limactl().is_some();
    let (op, last_error) = {
        let rt = runtime().lock().unwrap();
        (rt.op.clone(), rt.last_error.clone())
    };
    let package = locate();
    let last_error = last_error.or_else(|| (!present).then(|| MISSING_LIMA.to_string()));
    RdStatus {
        kind: BackendKind::Bundled,
        installed: present,
        path: data_disk_path().to_string_lossy().to_string(),
        version: package.map(|p| format!("Docker {}", p.manifest.docker)).unwrap_or_default(),
        phase: derive_phase(present, op.as_ref().map(|(o, _)| *o), alive, engine_connected),
        app_running: alive,
        backend_state: Some(if alive { "Running" } else { "Stopped" }.to_string()),
        container_engine: Some("moby".to_string()),
        busy: op.map(|(_, text)| text),
        last_error,
        needs_wsl: false,
        distro_present: distro_dir().join("lima.yaml").is_file(),
        data_disk: data_disk(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package(dir: &Path, file: Option<&str>) -> Package {
        Package {
            dir: dir.to_path_buf(),
            manifest: Manifest {
                format: FORMAT,
                platform: "macos".into(),
                docker: "29.10.2".into(),
                lima: "2.3.1".into(),
                engine: "docker-29.10.2.tgz".into(),
                engine_sha256: "ab".into(),
                image: Image { arch: "aarch64".into(), url: "https://example.org/debian.qcow2".into(), sha512: "CD".into(), file: file.map(str::to_string) },
            },
        }
    }

    #[test]
    fn reads_the_manifest_the_build_script_writes() {
        let dir = std::env::temp_dir().join(format!("cd-mac-manifest-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let write = |text: &str| std::fs::write(dir.join("manifest.json"), text).unwrap();
        write(r#"{"format":1,"platform":"macos","docker":"29.10.2","lima":"2.3.1","engine":"docker-29.10.2.tgz","engineSha256":"ab","image":{"arch":"aarch64","url":"https://x/y.qcow2","sha512":"cd"}}"#);
        let pkg = Package::load(&dir).unwrap();
        assert_eq!(pkg.manifest.lima, "2.3.1");
        assert_eq!(pkg.image_file(), None);
        write(r#"{"format":1,"platform":"macos","engine":"../docker.tgz","engineSha256":"ab","image":{"arch":"aarch64","url":"u","sha512":"cd"}}"#);
        assert!(Package::load(&dir).is_none());
        write(r#"{"format":1,"platform":"macos","engine":"docker.tgz","engineSha256":"ab","image":{"arch":"aarch64","url":"u","sha512":"cd","file":"/etc/x.qcow2"}}"#);
        assert!(Package::load(&dir).is_none());
        // The Windows manifest is not one for this platform.
        write(r#"{"format":2,"system":"container-desktop-system.vhdx.gz","sha256":"ab"}"#);
        assert!(Package::load(&dir).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn configures_the_vm() {
        let dir = std::env::temp_dir();
        let config = lima_config(&package(&dir, None), 4, 6144, true);
        assert_eq!(config["vmType"], "vz");
        assert_eq!(config["cpus"], 4);
        assert_eq!(config["memory"], "6144MiB");
        assert_eq!(config["images"][0]["location"], "https://example.org/debian.qcow2");
        assert_eq!(config["images"][0]["digest"], "sha512:CD");
        assert_eq!(config["additionalDisks"][0]["name"], DATA_DISK);
        assert_eq!(config["additionalDisks"][0]["format"], false);
        assert_eq!(config["additionalDisks"][0]["mount"], false);
        assert_eq!(config["vmOpts"]["vz"]["rosetta"]["enabled"], true);
        assert_eq!(config["hostResolver"]["hosts"]["host.docker.internal"], "host.lima.internal");
        assert_eq!(config["portForwards"][0]["hostSocket"], forwarded_socket().to_string_lossy().as_ref());
        assert_ne!(forwarded_socket(), socket_path());
        assert!(config["provision"][0]["script"].as_str().unwrap().contains(DATA_MOUNT));
        let mounts = config["mounts"].as_array().unwrap();
        assert!(mounts.iter().any(|m| m["mountPoint"] == GUEST_MOUNT && m["writable"] == false));
        assert!(mounts.iter().any(|m| m["mountPoint"] == "/var/folders"));
        // No Rosetta: amd64 images do not run, but the VM still starts.
        assert!(lima_config(&package(&dir, None), 4, 6144, false).get("vmOpts").is_none());
        // A bundled image is used from the app bundle.
        let image = dir.join(format!("cd-image-test-{}.qcow2", std::process::id()));
        std::fs::write(&image, b"x").unwrap();
        let name = image.file_name().unwrap().to_str().unwrap();
        let config = lima_config(&package(&dir, Some(name)), 2, 2048, true);
        assert_eq!(config["images"][0]["location"], image.to_string_lossy().as_ref());
        let _ = std::fs::remove_file(&image);
        assert!(serde_yaml::to_string(&config).unwrap().contains("vmType: vz"));
    }

    #[tokio::test]
    async fn mac_clients_reach_the_forward_with_container_defaults() {
        use tokio::net::{UnixListener, UnixStream};
        let dir = std::env::temp_dir().join(format!("cd-sock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let public = dir.join("d");
        let upstream = dir.join("u");
        let server = UnixListener::bind(&upstream).unwrap();
        let defaults = proxy::ContainerDefaults { env: vec![("HTTPS_PROXY".into(), "http://proxy:8080".into())], ca_bundle: true };
        let relay = serve_socket(public.clone(), upstream.clone(), defaults).await.unwrap();
        let mut client = UnixStream::connect(&public).await.unwrap();
        let body = r#"{"Image":"test"}"#;
        let request = format!("POST /containers/create HTTP/1.1\r\nHost: docker\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        client.write_all(request.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let (mut guest, _) = server.accept().await.unwrap();
        let mut received = String::new();
        tokio::time::timeout(Duration::from_secs(5), guest.read_to_string(&mut received)).await.unwrap().unwrap();
        assert!(received.contains("HTTPS_PROXY=http://proxy:8080"));
        assert!(received.contains("ca-certificates.crt:ro"));
        drop(relay);
        assert!(!public.exists());
        drop(server);
        std::fs::remove_file(upstream).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn reads_limactl_logs() {
        let line = r#"time="2026-12-21T20:35:57+01:00" level=info msg="( 4/6) ✅ The Docker engine""#;
        assert_eq!(log_message(line), Some(("info".into(), "( 4/6) ✅ The Docker engine".into())));
        let line = r#"time="x" level=fatal msg="instance \"container-desktop\" does not exist""#;
        assert_eq!(log_message(line).unwrap().1, r#"instance "container-desktop" does not exist"#);
        let stderr = "time=\"x\" level=info msg=\"starting\"\ntime=\"x\" level=error msg=\"disk busy\"\ntime=\"x\" level=fatal msg=\"giving up\"\n";
        assert_eq!(lima_error(stderr).as_deref(), Some("giving up"));
        assert_eq!(lima_error("plain failure\n").as_deref(), Some("plain failure"));
        assert_eq!(start_progress("Attempting to download the image"), Some("Downloading the Linux system (first start only, a few hundred MB)…"));
        assert_eq!(start_progress("( 4/6) 🕐 The Docker engine"), Some("Starting the engine…"));
    }

    #[test]
    fn reads_how_full_the_data_disk_is() {
        assert_eq!(parse_df("    Used     Avail\n132464640 31766757376\n"), Some((132464640, 31766757376)));
        assert_eq!(parse_df("df: no such file\n"), None);
    }

    #[test]
    fn picks_automatic_limits() {
        assert_eq!(auto_limits(10, 16 * GIB), (5, 4096));
        assert_eq!(auto_limits(2, 4 * GIB), (2, 2048));
        assert_eq!(auto_limits(1, 64 * GIB), (1, 8192));
    }

    #[test]
    fn replaces_only_its_own_cli_links() {
        let bin = Path::new("/Users/me/.container-desktop/bin");
        let cli = Path::new("/Applications/Container Desktop.app/Contents/Resources/bin");
        assert!(links_to_us(&bin.join("docker"), bin, cli));
        assert!(links_to_us(&cli.join("docker"), bin, cli));
        assert!(!links_to_us(Path::new("/Applications/Docker.app/Contents/Resources/bin/docker"), bin, cli));
        assert!(!links_to_us(Path::new("/opt/homebrew/bin/docker"), bin, cli));
    }

    #[test]
    fn raises_the_data_disk_limit_only() {
        assert!(check_new_limit(32 * GIB, 64 * GIB).is_none());
        assert!(check_new_limit(64 * GIB, 32 * GIB).unwrap().contains("only be raised"));
        assert!(check_new_limit(32 * GIB, MAX_DATA_LIMIT + 1).is_some());
    }
}
