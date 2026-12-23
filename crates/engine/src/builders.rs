//! `docker buildx` integration. buildx is a CLI plugin, so we run the real CLI to stay
//! behaviour-compatible with whatever the user has installed.

use cd_models::{BuilderInfo, BuilderNode, BuildersReport};
use serde_json::Value;
use std::path::PathBuf;
use std::time::Duration;
use tokio::process::Command;

/// Finds the docker CLI: PATH first, then the usual install locations, so the app also works
/// when it was started from a shell that predates the engine's installer.
fn find_docker() -> PathBuf {
    let exe = if cfg!(windows) { "docker.exe" } else { "docker" };
    // The full edition carries its own CLI.
    if let Some(dir) = crate::backend::cli_dir() {
        return dir.join(exe);
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(exe);
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    #[cfg(windows)]
    {
        let var = |k: &str| std::env::var_os(k).map(PathBuf::from);
        let mut dirs: Vec<PathBuf> = Vec::new();
        if let Some(pf) = var("ProgramFiles") {
            dirs.push(pf.join(r"Rancher Desktop\resources\resources\win32\bin"));
            dirs.push(pf.join(r"Docker\Docker\resources\bin"));
        }
        if let Some(local) = var("LOCALAPPDATA") {
            dirs.push(local.join(r"Programs\Rancher Desktop\resources\resources\win32\bin"));
        }
        if let Some(home) = var("USERPROFILE") {
            dirs.push(home.join(r".rd\bin"));
        }
        for dir in dirs {
            let candidate = dir.join(exe);
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    PathBuf::from(exe)
}

pub fn docker_cmd(context: &str) -> Command {
    let mut cmd = Command::new(find_docker());
    cmd.env("DOCKER_CONTEXT", context).kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    cmd
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|s| s.as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

fn s(v: Option<&Value>) -> String {
    v.and_then(Value::as_str).unwrap_or_default().to_string()
}

pub async fn list(context: &str) -> BuildersReport {
    let mut cmd = docker_cmd(context);
    cmd.args(["buildx", "ls", "--format", "json"]);
    let output = match tokio::time::timeout(Duration::from_secs(20), cmd.output()).await {
        Err(_) => return unavailable("`docker buildx ls` timed out"),
        Ok(Err(e)) => return unavailable(&format!("could not run the docker CLI: {e}")),
        Ok(Ok(o)) => o,
    };
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return unavailable(if err.is_empty() { "`docker buildx ls` failed" } else { &err });
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut builders: Vec<BuilderInfo> = stdout
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line.trim()).ok())
        .map(|b| BuilderInfo {
            name: s(b.get("Name")),
            driver: s(b.get("Driver")),
            current: b.get("Current").and_then(Value::as_bool).unwrap_or(false),
            nodes: b
                .get("Nodes")
                .and_then(Value::as_array)
                .map(|nodes| {
                    nodes
                        .iter()
                        .map(|n| BuilderNode {
                            name: s(n.get("Name")),
                            endpoint: s(n.get("Endpoint")),
                            status: s(n.get("Status")),
                            buildkit: s(n.get("Version")),
                            platforms: strings(n.get("Platforms")),
                        })
                        .collect()
                })
                .unwrap_or_default(),
        })
        .collect();
    builders.sort_by(|a, b| b.current.cmp(&a.current).then(a.name.cmp(&b.name)));
    BuildersReport { available: true, error: None, builders }
}

fn unavailable(msg: &str) -> BuildersReport {
    BuildersReport { available: false, error: Some(msg.to_string()), builders: Vec::new() }
}
