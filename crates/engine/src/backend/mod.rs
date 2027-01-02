//! The backend of the full edition: a Linux VM with Docker Engine that this app sets up, starts, updates and stops
//! itself. Images, containers, volumes, the build cache and the engine's settings live on a data disk of their own,
//! which outlives every update; the system the VM runs is replaced whole when the app brings a newer one.
//!
//! * On Windows, [`wsl2`] runs the engine in a WSL 2 distribution and serves it on `\\.\pipe\docker_engine`.
//! * On macOS, [`lima`] runs it in a Lima VM on Apple's Virtualization framework and forwards its socket to
//!   `~/.container-desktop/docker.sock`.
//!
//! Both offer the same functions, re-exported here, and share the bookkeeping of what runs: one operation at a time,
//! its progress text, the last error and a notification when any of it changes.
//!
//! The edition is detected at run time: the full installer carries `backend/manifest.json` next to the app (in
//! `Contents/Resources` of the macOS app bundle).

pub mod datadisk;
pub mod distro;
#[cfg(windows)]
pub mod hvsock;
pub mod integration;
pub mod mirrors;
pub mod network;
pub mod paths;
pub mod proxy;
pub mod relay;

#[cfg(target_os = "macos")]
pub mod lima;
#[cfg(not(target_os = "macos"))]
pub mod wsl2;

#[cfg(target_os = "macos")]
use lima as imp;
#[cfg(not(target_os = "macos"))]
use wsl2 as imp;

pub use imp::{
    data_disk_path, distro_dir, grow_data_disk, install_wsl, is_bundled, prepare_cli, reset, restart_with_wsl_shutdown,
    shutdown_blocking, start, status, stop,
};
#[cfg(target_os = "macos")]
pub use lima::{limactl, save_limits, socket_path, vm_resources};

use anyhow::Result;
use cd_models::RdPhase;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

pub use distro::DISTRO;
pub use integration::CONTEXT;

#[cfg_attr(target_os = "macos", allow(dead_code))]
const APP_DIR: &str = "dev.qxsch.containerdesktop";

// ----- what the installer carries -----

fn exe_dir() -> Option<PathBuf> {
    std::env::current_exe().ok()?.parent().map(|p| p.to_path_buf())
}

fn env_dir(key: &str) -> Option<PathBuf> {
    std::env::var_os(key).filter(|v| !v.is_empty()).map(PathBuf::from)
}

/// Where the installer puts the app's resources: next to the executable on Windows, `Contents/Resources` in a macOS
/// app bundle.
fn resource_dir() -> Option<PathBuf> {
    let exe = exe_dir()?;
    if cfg!(target_os = "macos") {
        let resources = exe.parent().map(|contents| contents.join("Resources"));
        if let Some(resources) = resources.filter(|r| r.is_dir()) {
            return Some(resources);
        }
    }
    Some(exe)
}

/// The folder with the `docker` CLI that the full installer carries (`CD_CLI_DIR` overrides it for development).
pub fn cli_dir() -> Option<PathBuf> {
    let dir = env_dir("CD_CLI_DIR").or_else(|| resource_dir().map(|d| d.join("bin")))?;
    dir.join(if cfg!(windows) { "docker.exe" } else { "docker" }).is_file().then_some(dir)
}

/// The folder with the `compose` and `buildx` plugins.
pub fn plugins_dir() -> Option<PathBuf> {
    cli_dir().map(|d| d.join("cli-plugins"))
}

// ----- what the app remembers -----

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
struct State {
    /// Checksum of the system the VM was created or last updated from.
    #[serde(default)]
    system_sha256: String,
    /// The CLI has been pointed at this backend once, so later choices of the user are left alone.
    #[serde(default)]
    cli_adopted: bool,
}

fn load_state() -> State {
    std::fs::read_to_string(imp::state_path()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

fn save_state(state: &State) -> Result<()> {
    let path = imp::state_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, serde_json::to_string_pretty(state)?)?;
    Ok(())
}

// ----- run-time state -----

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Op {
    Starting,
    Stopping,
    #[cfg_attr(target_os = "macos", allow(dead_code))]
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

fn owned(endpoint: &str, bundled: bool, alive: bool) -> bool {
    #[cfg(target_os = "macos")]
    let matches = endpoint == imp::endpoint();
    #[cfg(not(target_os = "macos"))]
    let matches = endpoint == relay::PIPE_ENDPOINT;
    bundled && alive && matches
}

pub(crate) fn owns(endpoint: &str) -> bool {
    owned(endpoint, imp::is_bundled(), imp::is_alive())
}

pub(crate) fn guest_command() -> Result<tokio::process::Command> {
    #[cfg(target_os = "macos")]
    let cmd = {
        let mut cmd = imp::lima_command(&imp::limactl().ok_or_else(|| anyhow::anyhow!("Lima unavailable"))?);
        cmd.args(["shell", "--workdir", "/", DISTRO, "--", "sudo", "-n"]);
        cmd
    };
    #[cfg(not(target_os = "macos"))]
    let cmd = {
        let mut cmd = distro::wsl();
        cmd.args(["-d", DISTRO, "--user", "root", "--exec"]);
        cmd
    };
    Ok(cmd)
}

/// Never run guest commands on behalf of an external Docker context, even if the backend changed mid-job.
pub(crate) async fn snapshot_command(endpoint: &str, args: &[&str]) -> Result<String> {
    snapshot_command_with(endpoint, || args.iter().map(|a| a.to_string()).collect()).await
}

/// Like [`snapshot_command`], but `args` runs under the lock, after any snapshot command that was already running.
pub(crate) async fn snapshot_command_with(endpoint: &str, args: impl FnOnce() -> Vec<String>) -> Result<String> {
    use anyhow::{ensure, Context};
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let _guard = OPERATION.lock().await;
        ensure!(owns(endpoint), "The built-in engine is no longer running");
        let args = args();
        let output = guest_command()?.arg("/usr/local/sbin/cd-snapshot").args(&args).output().await?;
        ensure!(output.status.success(), "Volume snapshot {} failed ({}): {}", args.first().map_or("command", String::as_str), output.status, String::from_utf8_lossy(&output.stderr).trim());
        Ok(String::from_utf8(output.stdout)?.trim().to_string())
    })
    .await
    .context("Volume snapshot command timed out")?
}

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
    imp::forget_probe();
    notify();
    result
}

// ----- status -----

/// `host_present`: what the VM needs is there (WSL on Windows, the bundled Lima on macOS).
fn derive_phase(host_present: bool, op: Option<Op>, alive: bool, engine_connected: bool) -> RdPhase {
    if !host_present {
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
