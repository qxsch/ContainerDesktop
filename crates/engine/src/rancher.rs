//! Starts, stops and inspects Rancher Desktop through its own `rdctl` CLI.

use anyhow::{anyhow, Result};
use cd_models::{RdPhase, RdStatus};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use tokio::process::Command;

#[derive(Default)]
struct Runtime {
    busy: Option<String>,
    last_error: Option<String>,
}

fn runtime() -> &'static Mutex<Runtime> {
    static RT: OnceLock<Mutex<Runtime>> = OnceLock::new();
    RT.get_or_init(|| Mutex::new(Runtime::default()))
}

fn set_busy(text: Option<&str>) {
    runtime().lock().unwrap().busy = text.map(|t| t.to_string());
}

fn set_error(text: Option<String>) {
    runtime().lock().unwrap().last_error = text;
}

fn env_dir(key: &str) -> Option<PathBuf> {
    std::env::var_os(key).map(PathBuf::from)
}

/// Directories Rancher Desktop is usually installed in (per machine and per user).
#[cfg(not(target_os = "macos"))]
fn install_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for key in ["ProgramFiles", "ProgramW6432"] {
        if let Some(d) = env_dir(key) {
            dirs.push(d.join("Rancher Desktop"));
        }
    }
    if let Some(d) = env_dir("LOCALAPPDATA") {
        dirs.push(d.join("Programs").join("Rancher Desktop"));
    }
    dirs.dedup();
    dirs
}

/// Where `rdctl` lives in the installed app, and in `~/.rd/bin`, where Rancher Desktop links it on macOS.
#[cfg(target_os = "macos")]
fn rdctl_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut apps = vec![PathBuf::from("/Applications")];
    if let Some(home) = env_dir("HOME") {
        apps.push(home.join("Applications"));
        out.push(home.join(".rd").join("bin").join("rdctl"));
    }
    for dir in apps {
        out.insert(0, dir.join("Rancher Desktop.app/Contents/Resources/resources/darwin/bin/rdctl"));
    }
    out
}

#[cfg(not(target_os = "macos"))]
fn rdctl_candidates() -> Vec<PathBuf> {
    let exe = if cfg!(windows) { "rdctl.exe" } else { "rdctl" };
    install_dirs().into_iter().map(|dir| dir.join("resources").join("resources").join("win32").join("bin").join(exe)).collect()
}

pub fn find_rdctl() -> Option<PathBuf> {
    let exe = if cfg!(windows) { "rdctl.exe" } else { "rdctl" };
    for candidate in rdctl_candidates() {
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(exe);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn rdctl_command(rdctl: &PathBuf) -> Command {
    let mut cmd = Command::new(rdctl);
    cmd.kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    cmd
}

async fn run_rdctl(rdctl: &PathBuf, args: &[&str], timeout: Duration) -> Result<String> {
    let name = args.first().copied().unwrap_or("");
    let output = tokio::time::timeout(timeout, rdctl_command(rdctl).args(args).output())
        .await
        .map_err(|_| anyhow!("rdctl {name} timed out"))??;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr).to_string();
        let out = String::from_utf8_lossy(&output.stdout).to_string();
        let detail = if err.trim().is_empty() { out } else { err };
        return Err(anyhow!("rdctl {name} failed: {}", detail.trim()));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

fn app_is_running() -> bool {
    use sysinfo::{ProcessesToUpdate, System};
    let Ok(mut sys) = System::new() else { return false };
    sys.refresh_processes(ProcessesToUpdate::All, true);
    let found = sys.processes().values().any(|p| {
        let name = p.name().to_string_lossy().to_ascii_lowercase();
        name == "rancher desktop.exe" || name == "rancher desktop"
    });
    found
}

fn parse_version(text: &str) -> String {
    text.split_whitespace()
        .map(|w| w.trim_matches(','))
        .find(|w| w.starts_with('v') && w.chars().any(|c| c.is_ascii_digit()))
        .map(|w| w.to_string())
        .unwrap_or_default()
}

/// Reads `containerEngine.name` from `rdctl list-settings` (only answers while the app runs).
pub fn parse_engine_name(json: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    v["containerEngine"]["name"].as_str().map(|s| s.to_string())
}

pub fn derive_phase(installed: bool, app_running: bool, engine_connected: bool, busy: Option<&str>) -> RdPhase {
    if !installed {
        return RdPhase::NotInstalled;
    }
    match busy {
        Some("starting") => return RdPhase::Starting,
        Some("stopping") => return RdPhase::Stopping,
        _ => {}
    }
    match (app_running, engine_connected) {
        (true, true) => RdPhase::Running,
        (true, false) => RdPhase::Starting,
        (false, _) => RdPhase::Stopped,
    }
}

pub async fn status(engine_connected: bool) -> RdStatus {
    let rdctl = find_rdctl();
    let app_running = tokio::task::spawn_blocking(app_is_running).await.unwrap_or(false);
    let (busy, last_error) = {
        let rt = runtime().lock().unwrap();
        (rt.busy.clone(), rt.last_error.clone())
    };
    let mut out = RdStatus {
        installed: rdctl.is_some(),
        path: rdctl.as_ref().map(|p| p.to_string_lossy().to_string()).unwrap_or_default(),
        app_running,
        busy: busy.clone(),
        last_error,
        ..Default::default()
    };
    if let Some(rdctl) = &rdctl {
        if let Ok(v) = run_rdctl(rdctl, &["version"], Duration::from_secs(5)).await {
            out.version = parse_version(&v);
        }
        if app_running {
            if let Ok(state) = run_rdctl(rdctl, &["api", "/v1/backend_state"], Duration::from_secs(5)).await {
                out.backend_state = serde_json::from_str::<serde_json::Value>(&state)
                    .ok()
                    .and_then(|v| v["vmState"].as_str().map(|s| s.to_string()));
            }
            if let Ok(settings) = run_rdctl(rdctl, &["list-settings"], Duration::from_secs(5)).await {
                out.container_engine = parse_engine_name(&settings);
            }
        }
    }
    out.phase = derive_phase(out.installed, app_running, engine_connected, busy.as_deref());
    out
}

async fn start_inner(rdctl: &PathBuf, engine_up: &impl Fn() -> bool) -> Result<()> {
    run_rdctl(rdctl, &["start", "--no-modal-dialogs"], Duration::from_secs(120)).await?;
    let started = std::time::Instant::now();
    while started.elapsed() < Duration::from_secs(300) {
        if engine_up() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    Err(anyhow!("Rancher Desktop did not become ready within 5 minutes"))
}

/// Starts the application and waits until `engine_up` reports the engine as reachable.
pub async fn start(on_change: impl Fn(), engine_up: impl Fn() -> bool) -> Result<()> {
    let rdctl = find_rdctl().ok_or_else(|| anyhow!("Rancher Desktop is not installed"))?;
    set_error(None);
    set_busy(Some("starting"));
    on_change();
    let result = start_inner(&rdctl, &engine_up).await;
    set_busy(None);
    if let Err(e) = &result {
        set_error(Some(e.to_string()));
    }
    on_change();
    result
}

/// Quits the application together with its virtual machine.
pub async fn stop(on_change: impl Fn()) -> Result<()> {
    let rdctl = find_rdctl().ok_or_else(|| anyhow!("Rancher Desktop is not installed"))?;
    set_error(None);
    set_busy(Some("stopping"));
    on_change();
    let result = run_rdctl(&rdctl, &["shutdown", "--wait"], Duration::from_secs(180)).await.map(|_| ());
    set_busy(None);
    if let Err(e) = &result {
        set_error(Some(e.to_string()));
    }
    on_change();
    result
}

async fn wsl_shutdown() -> Result<()> {
    // macOS has no WSL: Rancher Desktop's own VM picks up new limits when it starts again.
    if cfg!(target_os = "macos") {
        return Ok(());
    }
    let mut wsl = Command::new("wsl.exe");
    wsl.arg("--shutdown").kill_on_drop(true);
    #[cfg(windows)]
    wsl.creation_flags(0x0800_0000);
    tokio::time::timeout(Duration::from_secs(60), wsl.output())
        .await
        .map_err(|_| anyhow!("wsl --shutdown timed out"))??;
    Ok(())
}

/// Stops Rancher Desktop, shuts WSL down (so a new `.wslconfig` is picked up) and starts it again.
pub async fn restart_with_wsl_shutdown(on_change: impl Fn(), engine_up: impl Fn() -> bool) -> Result<()> {
    let rdctl = find_rdctl().ok_or_else(|| anyhow!("Rancher Desktop is not installed"))?;
    set_error(None);
    set_busy(Some("stopping"));
    on_change();
    let stopped = async {
        if tokio::task::spawn_blocking(app_is_running).await.unwrap_or(false) {
            run_rdctl(&rdctl, &["shutdown", "--wait"], Duration::from_secs(180)).await?;
        }
        wsl_shutdown().await
    }
    .await;
    if let Err(e) = stopped {
        set_busy(None);
        set_error(Some(e.to_string()));
        on_change();
        return Err(e);
    }
    set_busy(Some("starting"));
    on_change();
    let result = start_inner(&rdctl, &engine_up).await;
    set_busy(None);
    if let Err(e) = &result {
        set_error(Some(e.to_string()));
    }
    on_change();
    result
}

// ----- the VM's limits on macOS -----

/// Rancher Desktop's VM limits on macOS: `virtualMachine.memoryInGB` and `numberCPUs` of its settings.
pub fn parse_vm_limits(json: &str) -> Option<(Option<u64>, Option<u32>)> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let vm = v.get("virtualMachine")?;
    Some((vm["memoryInGB"].as_f64().map(|g| (g * 1024.0).round() as u64), vm["numberCPUs"].as_u64().map(|n| n as u32)))
}

/// Rancher Desktop's VM, its limits and disks, while it runs (it answers `rdctl list-settings` only then).
#[cfg(target_os = "macos")]
pub async fn vm_resources() -> Option<cd_models::WslResources> {
    let rdctl = find_rdctl()?;
    let (host_cpus, host_memory) = crate::wsl::host_resources();
    let settings = run_rdctl(&rdctl, &["list-settings"], Duration::from_secs(5)).await.ok();
    let (memory_mb, processors) = settings.as_deref().and_then(parse_vm_limits).unwrap_or((None, None));
    let version = run_rdctl(&rdctl, &["version"], Duration::from_secs(5)).await.map(|v| parse_version(&v)).unwrap_or_default();
    let base = env_dir("HOME").unwrap_or_default().join("Library/Application Support/rancher-desktop/lima/0");
    let disks = ["basedisk", "diffdisk"]
        .iter()
        .filter_map(|name| {
            use std::os::unix::fs::MetadataExt;
            let path = base.join(name);
            let size = std::fs::metadata(&path).ok()?.blocks() * 512;
            Some(cd_models::VmDisk { name: format!("rancher-desktop {name}"), path: path.to_string_lossy().to_string(), size })
        })
        .collect();
    let running = settings.is_some();
    Some(cd_models::WslResources {
        config_path: "Rancher Desktop preferences".to_string(),
        config_exists: running,
        settings: cd_models::WslSettings { memory_mb, processors, ..Default::default() },
        host_cpus,
        host_memory,
        disks,
        wsl_version: format!("Rancher Desktop {version}").trim().to_string(),
        editable: running,
        note: Some(if running {
            "Rancher Desktop keeps these limits in its preferences and restarts its VM to apply them.".to_string()
        } else {
            "Start Rancher Desktop to see and change its VM's limits.".to_string()
        }),
        auto_processors: None,
        auto_memory_mb: None,
    })
}

/// Sets Rancher Desktop's VM limits on macOS; Rancher Desktop restarts its VM to apply them. It takes whole GB.
#[cfg(target_os = "macos")]
pub async fn set_vm_limits(settings: &cd_models::WslSettings) -> Result<()> {
    let rdctl = find_rdctl().ok_or_else(|| anyhow!("Rancher Desktop is not installed, and this engine's limits are in its own settings"))?;
    let (cpus, memory) = crate::wsl::host_resources();
    crate::wsl::validate(settings, cpus, memory / (1 << 20))?;
    let mut args = vec!["set".to_string()];
    if let Some(mb) = settings.memory_mb {
        args.push(format!("--virtual-machine.memory-in-gb={}", mb.div_ceil(1024).max(1)));
    }
    if let Some(n) = settings.processors {
        args.push(format!("--virtual-machine.number-cpus={n}"));
    }
    if args.len() == 1 {
        return Ok(());
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    run_rdctl(&rdctl, &args, Duration::from_secs(60)).await.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_phase() {
        assert_eq!(derive_phase(false, false, false, None), RdPhase::NotInstalled);
        assert_eq!(derive_phase(true, false, false, None), RdPhase::Stopped);
        assert_eq!(derive_phase(true, true, false, None), RdPhase::Starting);
        assert_eq!(derive_phase(true, true, true, None), RdPhase::Running);
        assert_eq!(derive_phase(true, true, true, Some("stopping")), RdPhase::Stopping);
    }

    #[test]
    fn parses_cli_output() {
        assert_eq!(parse_version("rdctl client version: v1.25.0, targeting server version: v1"), "v1.25.0");
        assert_eq!(parse_engine_name(r#"{"containerEngine":{"name":"moby"}}"#).as_deref(), Some("moby"));
        assert_eq!(parse_vm_limits(r#"{"virtualMachine":{"memoryInGB":6,"numberCPUs":4}}"#), Some((Some(6144), Some(4))));
    }
}
