//! `wsl.exe` operations on the backend's WSL 2 distribution.

use anyhow::{anyhow, Result};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

/// The WSL distribution that holds the engine, its images and its volumes.
pub const DISTRO: &str = "container-desktop";

/// Distributions of other engines. They share the WSL VM's network with this one, so only one runs at a time.
pub const OTHER_ENGINES: [(&str, &str); 2] = [("rancher-desktop", "Rancher Desktop"), ("docker-desktop", "Docker Desktop")];

/// Files and folders of the root file system that an update of the backend must leave alone.
const KEEP_ON_UPDATE: [&str; 15] = [
    "dev", "proc", "sys", "run", "tmp", "root", "var/lib/docker", "var/run", "etc/hostname", "etc/hosts", "etc/mtab",
    "etc/resolv.conf", "etc/passwd", "etc/shadow", "etc/docker/daemon.json",
];

fn wsl() -> Command {
    let mut cmd = Command::new("wsl.exe");
    cmd.kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    cmd
}

/// wsl.exe's own messages are UTF-16, what it runs in a distribution is UTF-8.
fn decode(bytes: &[u8]) -> String {
    crate::wsl::decode_console(bytes)
}

/// Runs `wsl.exe` with `args`; returns its exit code and what it printed.
async fn run(args: &[&str], timeout: Duration) -> Result<(i32, String)> {
    let name = args.first().copied().unwrap_or("");
    let output = tokio::time::timeout(timeout, wsl().args(args).output())
        .await
        .map_err(|_| anyhow!("wsl {name} timed out"))??;
    let mut text = decode(&output.stdout);
    text.push_str(&decode(&output.stderr));
    Ok((output.status.code().unwrap_or(-1), text.replace('\0', "").trim().to_string()))
}

async fn run_ok(args: &[&str], timeout: Duration) -> Result<String> {
    let (code, text) = run(args, timeout).await?;
    if code == 0 {
        Ok(text)
    } else {
        Err(anyhow!("wsl {} failed: {}", args.first().copied().unwrap_or(""), if text.is_empty() { format!("exit code {code}") } else { text }))
    }
}

/// Whether WSL itself is installed and works.
pub async fn available() -> bool {
    matches!(run(&["--status"], Duration::from_secs(15)).await, Ok((0, _)))
}

fn names(text: &str) -> Vec<String> {
    text.lines().map(|l| l.trim().trim_start_matches('\u{feff}').to_string()).filter(|l| !l.is_empty()).collect()
}

/// Every registered distribution.
pub async fn distros() -> Vec<String> {
    run(&["--list", "--quiet"], Duration::from_secs(15)).await.map(|(_, text)| names(&text)).unwrap_or_default()
}

pub async fn running() -> Vec<String> {
    run(&["--list", "--running", "--quiet"], Duration::from_secs(15)).await.map(|(_, text)| names(&text)).unwrap_or_default()
}

pub async fn is_registered(name: &str) -> bool {
    distros().await.iter().any(|d| d.eq_ignore_ascii_case(name))
}

/// The other engines' distributions that are running right now, by their product names.
pub async fn running_other_engines() -> Vec<&'static str> {
    let running = running().await;
    OTHER_ENGINES
        .iter()
        .filter(|(distro, _)| running.iter().any(|r| r.eq_ignore_ascii_case(distro)))
        .map(|(_, product)| *product)
        .collect()
}

/// Creates the distribution from the root file system tarball.
pub async fn import(name: &str, dir: &Path, rootfs: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).map_err(|e| anyhow!("could not create {}: {e}", dir.display()))?;
    let (dir, rootfs) = (dir.to_string_lossy().to_string(), rootfs.to_string_lossy().to_string());
    run_ok(&["--import", name, &dir, &rootfs, "--version", "2"], Duration::from_secs(600)).await.map(|_| ())
}

pub async fn terminate(name: &str) -> Result<()> {
    run_ok(&["--terminate", name], Duration::from_secs(60)).await.map(|_| ())
}

pub async fn unregister(name: &str) -> Result<()> {
    run_ok(&["--unregister", name], Duration::from_secs(300)).await.map(|_| ())
}

pub async fn shutdown() -> Result<()> {
    run_ok(&["--shutdown"], Duration::from_secs(60)).await.map(|_| ())
}

/// Runs a command inside the distribution as root; returns its exit code and output.
pub async fn exec(name: &str, args: &[&str], timeout: Duration) -> Result<(i32, String)> {
    let mut cmd = wsl();
    cmd.args(["-d", name, "--user", "root", "--exec"]).args(args);
    let output = tokio::time::timeout(timeout, cmd.output())
        .await
        .map_err(|_| anyhow!("{} timed out", args.first().copied().unwrap_or("the command")))??;
    let mut text = String::from_utf8_lossy(&output.stdout).to_string();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    Ok((output.status.code().unwrap_or(-1), text.trim().to_string()))
}

/// Replaces the distribution's system files with a newer root file system, keeping the engine's
/// data, the daemon configuration and the files WSL manages. The distribution must be stopped.
pub async fn update_system(name: &str, rootfs: &Path) -> Result<()> {
    let tarball = std::fs::File::open(rootfs).map_err(|e| anyhow!("could not open {}: {e}", rootfs.display()))?;
    let mut cmd = wsl();
    cmd.args(["-d", name, "--user", "root", "--exec", "tar", "-xzf", "-", "-C", "/"]);
    for keep in KEEP_ON_UPDATE {
        cmd.arg(format!("--exclude={keep}"));
    }
    cmd.stdin(Stdio::from(tarball));
    let output = tokio::time::timeout(Duration::from_secs(600), cmd.output())
        .await
        .map_err(|_| anyhow!("updating the backend timed out"))??;
    if output.status.success() {
        Ok(())
    } else {
        let text = format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
        Err(anyhow!("updating the backend failed: {}", text.trim()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_distribution_names() {
        assert_eq!(names("\u{feff}Ubuntu\r\ncontainer-desktop\r\n\r\n"), vec!["Ubuntu", "container-desktop"]);
        assert!(names("\r\n").is_empty());
    }
}
