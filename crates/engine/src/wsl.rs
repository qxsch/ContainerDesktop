//! Reads and edits `%USERPROFILE%\.wslconfig` (memory, CPU, swap, reclaim) without disturbing
//! comments or settings this app does not know about.
//!
//! On macOS there is no WSL: [`resources`] and [`save_limits`] work on the VM of the engine host instead, the full
//! edition's own Lima VM or Rancher Desktop's.

use anyhow::{anyhow, Result};
use cd_models::{VmDisk, WslResources, WslSettings};
use std::path::PathBuf;

const WSL2: &str = "wsl2";
const EXPERIMENTAL: &str = "experimental";

pub fn config_path() -> PathBuf {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".wslconfig")
}

// ---- parsing ----

fn section_header(line: &str) -> Option<String> {
    let t = line.trim();
    if t.starts_with('[') && t.ends_with(']') {
        Some(t[1..t.len() - 1].trim().to_ascii_lowercase())
    } else {
        None
    }
}

fn key_value(line: &str) -> Option<(String, String)> {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') || t.starts_with(';') || t.starts_with('[') {
        return None;
    }
    let (k, v) = t.split_once('=')?;
    let v = v.split(['#', ';']).next().unwrap_or("").trim().trim_matches('"');
    Some((k.trim().to_ascii_lowercase(), v.to_string()))
}

/// `8GB`, `512MB`, `4096` (bytes) → megabytes.
pub fn parse_size_mb(value: &str) -> Option<u64> {
    let v = value.trim().to_ascii_lowercase();
    let split = v.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(v.len());
    let number: f64 = v[..split].parse().ok()?;
    let mb = match v[split..].trim() {
        "tb" | "t" => number * 1024.0 * 1024.0,
        "gb" | "g" => number * 1024.0,
        "mb" | "m" => number,
        "kb" | "k" => number / 1024.0,
        "" | "b" => number / (1024.0 * 1024.0),
        _ => return None,
    };
    Some(mb.round() as u64)
}

pub fn format_size_mb(mb: u64) -> String {
    if mb == 0 {
        "0".to_string()
    } else if mb % 1024 == 0 {
        format!("{}GB", mb / 1024)
    } else {
        format!("{mb}MB")
    }
}

pub fn parse_settings(text: &str) -> WslSettings {
    let mut out = WslSettings::default();
    let mut section = String::new();
    for line in text.lines() {
        if let Some(name) = section_header(line) {
            section = name;
            continue;
        }
        let Some((key, value)) = key_value(line) else { continue };
        match (section.as_str(), key.as_str()) {
            (WSL2, "memory") => out.memory_mb = parse_size_mb(&value),
            (WSL2, "processors") => out.processors = value.parse().ok(),
            (WSL2, "swap") => out.swap_mb = parse_size_mb(&value),
            (EXPERIMENTAL, "automemoryreclaim") => out.auto_memory_reclaim = Some(value.to_ascii_lowercase()),
            (EXPERIMENTAL, "sparsevhd") => out.sparse_vhd = Some(value.eq_ignore_ascii_case("true")),
            _ => {}
        }
    }
    out
}

// ---- editing ----

/// Sets, replaces or removes `key` in `[section]`, keeping everything else untouched.
fn set_key(lines: &mut Vec<String>, section: &str, key: &str, value: Option<String>) {
    let mut start = None;
    let mut end = lines.len();
    for (i, line) in lines.iter().enumerate() {
        if let Some(name) = section_header(line) {
            if start.is_some() {
                end = i;
                break;
            }
            if name == section {
                start = Some(i + 1);
            }
        }
    }
    let Some(start) = start else {
        let Some(value) = value else { return };
        if lines.last().map(|l| !l.trim().is_empty()).unwrap_or(false) {
            lines.push(String::new());
        }
        lines.push(format!("[{section}]"));
        lines.push(format!("{key}={value}"));
        return;
    };

    let wanted = key.to_ascii_lowercase();
    let matches: Vec<usize> = (start..end)
        .filter(|&i| key_value(&lines[i]).map(|(k, _)| k == wanted).unwrap_or(false))
        .collect();
    match (matches.split_first(), value) {
        (Some((&first, rest)), Some(value)) => {
            lines[first] = format!("{key}={value}");
            for &i in rest.iter().rev() {
                lines.remove(i);
            }
        }
        (Some((_, _)), None) => {
            for &i in matches.iter().rev() {
                lines.remove(i);
            }
        }
        (None, Some(value)) => {
            let mut at = end;
            while at > start && lines[at - 1].trim().is_empty() {
                at -= 1;
            }
            lines.insert(at, format!("{key}={value}"));
        }
        (None, None) => {}
    }
}

pub fn apply_settings(text: &str, settings: &WslSettings) -> String {
    let crlf = text.contains("\r\n") || text.is_empty();
    let mut lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
    set_key(&mut lines, WSL2, "memory", settings.memory_mb.map(format_size_mb));
    set_key(&mut lines, WSL2, "processors", settings.processors.map(|p| p.to_string()));
    set_key(&mut lines, WSL2, "swap", settings.swap_mb.map(format_size_mb));
    set_key(&mut lines, EXPERIMENTAL, "autoMemoryReclaim", settings.auto_memory_reclaim.clone());
    set_key(&mut lines, EXPERIMENTAL, "sparseVhd", settings.sparse_vhd.map(|b| b.to_string()));
    // drop empty sections we may have emptied
    let mut i = 0;
    while i < lines.len() {
        let empty_section = section_header(&lines[i]).is_some()
            && lines[i + 1..].iter().take_while(|l| section_header(l).is_none()).all(|l| l.trim().is_empty())
            && [WSL2, EXPERIMENTAL].contains(&section_header(&lines[i]).unwrap_or_default().as_str());
        if empty_section {
            lines.remove(i);
            while i < lines.len() && section_header(&lines[i]).is_none() && lines[i].trim().is_empty() {
                lines.remove(i);
            }
        } else {
            i += 1;
        }
    }
    let sep = if crlf { "\r\n" } else { "\n" };
    if lines.is_empty() {
        return String::new();
    }
    let mut out = lines.join(sep);
    out.push_str(sep);
    out
}

pub fn validate(settings: &WslSettings, host_cpus: u32, host_memory_mb: u64) -> Result<()> {
    if let Some(p) = settings.processors {
        if p == 0 || p > host_cpus.max(1) {
            return Err(anyhow!("processors must be between 1 and {host_cpus}"));
        }
    }
    if let Some(m) = settings.memory_mb {
        if m < 512 {
            return Err(anyhow!("memory must be at least 512 MB"));
        }
        if m > host_memory_mb {
            return Err(anyhow!("memory cannot be more than the {host_memory_mb} MB this computer has"));
        }
    }
    if let Some(mode) = &settings.auto_memory_reclaim {
        if !["disabled", "gradual", "dropcache"].contains(&mode.as_str()) {
            return Err(anyhow!("autoMemoryReclaim must be disabled, gradual or dropcache"));
        }
    }
    Ok(())
}

// ---- host information ----

pub(crate) fn decode_console(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes.iter().skip(1).step_by(2).filter(|b| **b == 0).count() > bytes.len() / 4 {
        let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).to_string()
    }
}

pub fn parse_wsl_version(output: &str) -> String {
    output
        .lines()
        .map(|l| l.trim().trim_start_matches('\u{feff}'))
        .find(|l| l.chars().any(|c| c.is_ascii_digit()))
        .and_then(|l| l.rsplit([':', ' ']).find(|p| p.chars().any(|c| c.is_ascii_digit())))
        .unwrap_or("")
        .trim()
        .to_string()
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
async fn wsl_version() -> String {
    let mut cmd = tokio::process::Command::new("wsl.exe");
    cmd.arg("--version").kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000);
    match tokio::time::timeout(std::time::Duration::from_secs(5), cmd.output()).await {
        Ok(Ok(out)) if out.status.success() => parse_wsl_version(&decode_console(&out.stdout)),
        _ => String::new(),
    }
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
fn disks() -> Vec<VmDisk> {
    let Some(base) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) else { return Vec::new() };
    let root = base.join("rancher-desktop");
    let mut disks: Vec<VmDisk> = [("rancher-desktop", "distro"), ("rancher-desktop-data", "distro-data")]
        .iter()
        .filter_map(|(name, dir)| {
            let path = root.join(dir).join("ext4.vhdx");
            let size = std::fs::metadata(&path).ok()?.len();
            Some(VmDisk { name: name.to_string(), path: path.to_string_lossy().to_string(), size })
        })
        .collect();
    let own = crate::backend::distro_dir().join("ext4.vhdx");
    if let Some(size) = std::fs::metadata(&own).ok().map(|m| m.len()) {
        disks.push(VmDisk { name: crate::backend::DISTRO.to_string(), path: own.to_string_lossy().to_string(), size });
    }
    let data = crate::backend::data_disk_path();
    if let Some(size) = std::fs::metadata(&data).ok().map(|m| m.len()) {
        disks.push(VmDisk { name: format!("{}-data", crate::backend::DISTRO), path: data.to_string_lossy().to_string(), size });
    }
    disks
}

pub fn host_resources() -> (u32, u64) {
    use sysinfo::System;
    let cpus = std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(1);
    let Ok(mut sys) = System::new() else { return (cpus, 0) };
    sys.refresh_memory();
    (cpus, sys.total_memory())
}

pub async fn resources() -> WslResources {
    #[cfg(target_os = "macos")]
    return mac_resources().await;
    #[cfg(not(target_os = "macos"))]
    wsl_resources().await
}

#[cfg(target_os = "macos")]
async fn mac_resources() -> WslResources {
    if crate::backend::is_bundled() {
        return crate::backend::vm_resources().await;
    }
    if let Some(resources) = crate::rancher::vm_resources().await {
        return resources;
    }
    let (host_cpus, host_memory) = host_resources();
    WslResources {
        host_cpus,
        host_memory,
        editable: false,
        note: Some("Your engine (Docker Desktop, Colima, OrbStack or another) keeps the memory and CPU limits of its VM in its own settings.".to_string()),
        ..Default::default()
    }
}

/// Validates and saves the VM's limits: to `.wslconfig` on Windows; on macOS to the full edition's own VM, which takes
/// them at its next start, or to Rancher Desktop, which restarts to apply them.
pub async fn save_limits(settings: &WslSettings) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        if crate::backend::is_bundled() {
            return crate::backend::save_limits(settings);
        }
        return crate::rancher::set_vm_limits(settings).await;
    }
    #[cfg(not(target_os = "macos"))]
    save(settings)
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
async fn wsl_resources() -> WslResources {
    let path = config_path();
    let text = std::fs::read_to_string(&path);
    let (host_cpus, host_memory) = host_resources();
    WslResources {
        config_path: path.to_string_lossy().to_string(),
        config_exists: text.is_ok(),
        settings: parse_settings(text.as_deref().unwrap_or("")),
        host_cpus,
        host_memory,
        disks: disks(),
        wsl_version: wsl_version().await,
        ..Default::default()
    }
}

/// Validates and writes the settings, keeping a one-time backup of the original file.
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub fn save(settings: &WslSettings) -> Result<()> {
    let (cpus, memory) = host_resources();
    validate(settings, cpus, memory / (1024 * 1024))?;
    let path = config_path();
    let existing = std::fs::read_to_string(&path).unwrap_or_default();
    let updated = apply_settings(&existing, settings);
    if !existing.trim().is_empty() {
        let backup = path.with_file_name(".wslconfig.cd-backup");
        if !backup.exists() {
            std::fs::write(&backup, &existing)?;
        }
    }
    std::fs::write(&path, updated)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "# my settings\r\n[wsl2]\r\nmemory=8GB # keep\r\nkernelCommandLine = quiet\r\nswap=0\r\n\r\n[experimental]\r\nsparseVhd=true\r\n";

    #[test]
    fn reads_sizes_and_sections() {
        let s = parse_settings(SAMPLE);
        assert_eq!(s.memory_mb, Some(8192));
        assert_eq!(s.swap_mb, Some(0));
        assert_eq!(s.sparse_vhd, Some(true));
        assert_eq!(s.processors, None);
        assert_eq!(parse_size_mb("512MB"), Some(512));
        assert_eq!(parse_size_mb("1073741824"), Some(1024));
    }

    #[test]
    fn edits_keep_unknown_lines_and_comments() {
        let mut s = parse_settings(SAMPLE);
        s.memory_mb = Some(12 * 1024);
        s.processors = Some(6);
        s.sparse_vhd = None;
        s.auto_memory_reclaim = Some("gradual".into());
        let out = apply_settings(SAMPLE, &s);
        assert!(out.contains("# my settings"));
        assert!(out.contains("kernelCommandLine = quiet"));
        assert!(out.contains("memory=12GB"));
        assert!(out.contains("processors=6"));
        assert!(out.contains("autoMemoryReclaim=gradual"));
        assert!(!out.contains("sparseVhd"));
        assert!(out.contains("\r\n"));
        assert_eq!(parse_settings(&out), s);
    }

    #[test]
    fn creates_sections_and_removes_empty_ones() {
        let s = WslSettings { memory_mb: Some(4096), processors: Some(2), ..Default::default() };
        let out = apply_settings("", &s);
        assert_eq!(out, "[wsl2]\r\nmemory=4GB\r\nprocessors=2\r\n");
        let cleared = apply_settings(&out, &WslSettings::default());
        assert_eq!(cleared, "");
    }

    #[test]
    fn checks_limits() {
        let ok = WslSettings { memory_mb: Some(4096), processors: Some(4), ..Default::default() };
        assert!(validate(&ok, 8, 16 * 1024).is_ok());
        assert!(validate(&WslSettings { processors: Some(9), ..ok.clone() }, 8, 16 * 1024).is_err());
        assert!(validate(&WslSettings { memory_mb: Some(32 * 1024), ..ok }, 8, 16 * 1024).is_err());
    }

    #[test]
    fn reads_wsl_version_output() {
        assert_eq!(parse_wsl_version("WSL version: 3.1.0.0\nKernel version: 6.18"), "3.1.0.0");
    }
}
