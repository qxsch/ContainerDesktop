//! `wsl.exe` operations on the backend's WSL 2 distribution.

use anyhow::{anyhow, Result};
use std::path::Path;
use std::time::Duration;
use tokio::process::Command;

/// The WSL distribution with the engine. It holds only the system; the engine's data is on the data disk.
pub const DISTRO: &str = "container-desktop";

/// Distributions of other engines. They share the WSL VM's network with this one, so only one runs at a time.
pub const OTHER_ENGINES: [(&str, &str); 2] = [("rancher-desktop", "Rancher Desktop"), ("docker-desktop", "Docker Desktop")];

pub(super) fn wsl() -> Command {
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
pub(super) async fn run(args: &[&str], timeout: Duration) -> Result<(i32, String)> {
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

/// Registers the distribution with `disk`, an ext4 VHDX, which stays where it is. Unregistering deletes the disk
/// and its folder.
pub async fn import_in_place(name: &str, disk: &Path) -> Result<()> {
    let disk = disk.to_string_lossy().to_string();
    let (code, text) = run(&["--import-in-place", name, &disk], Duration::from_secs(300)).await?;
    match code {
        0 => Ok(()),
        _ if text.contains("Invalid command line option") => Err(anyhow!("This version of WSL is too old for the backend. Update it with: wsl --update")),
        _ => Err(anyhow!("wsl --import-in-place failed: {}", if text.is_empty() { format!("exit code {code}") } else { text })),
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_distribution_names() {
        assert_eq!(names("\u{feff}Ubuntu\r\ncontainer-desktop\r\n\r\n"), vec!["Ubuntu", "container-desktop"]);
        assert!(names("\r\n").is_empty());
    }
}
