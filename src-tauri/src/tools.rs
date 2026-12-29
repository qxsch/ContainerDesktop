//! Trivy, Grype and Syft on demand. The pinned release for this system is downloaded from the publisher's GitHub releases,
//! checked against the SHA-256 in backend/versions.json and kept in the app's local data folder, where scans find it
//! before anything on PATH.

use crate::update::{client, describe, hex};
use cd_models::{events, LocalToolStatus, ToolInstallProgress};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter as _, Manager as _};

const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_TOOL_BYTES: u64 = 512 * 1024 * 1024;

static INSTALLING: Mutex<Option<HashSet<String>>> = Mutex::new(None);

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Pin {
    pub version: String,
    pub sha256: String,
}

fn versions() -> &'static Value {
    static PINS: OnceLock<Value> = OnceLock::new();
    PINS.get_or_init(|| serde_json::from_str(include_str!("../../backend/versions.json")).unwrap_or(Value::Null))
}

/// The release archives of a system: its checksum in versions.json and what the publishers call it.
struct Platform {
    sha256: &'static str,
    trivy: Option<&'static str>,
    anchore: &'static str,
}

const WINDOWS: Platform = Platform { sha256: "windowsZipSha256", trivy: Some("windows-64bit.zip"), anchore: "windows_amd64.zip" };
const WINDOWS_ARM64: Platform = Platform { sha256: "windowsArm64ZipSha256", trivy: None, anchore: "windows_arm64.zip" };
const MAC_ARM64: Platform = Platform { sha256: "macArm64TarSha256", trivy: Some("macOS-ARM64.tar.gz"), anchore: "darwin_arm64.tar.gz" };
const MAC_X64: Platform = Platform { sha256: "macX64TarSha256", trivy: Some("macOS-64bit.tar.gz"), anchore: "darwin_amd64.tar.gz" };

const PLATFORM: Platform = if cfg!(all(windows, target_arch = "aarch64")) {
    WINDOWS_ARM64
} else if !cfg!(target_os = "macos") {
    WINDOWS
} else if cfg!(target_arch = "aarch64") {
    MAC_ARM64
} else {
    MAC_X64
};

fn pin_from(pins: &Value, name: &str, platform: &Platform) -> Option<Pin> {
    let entry = &pins["scanners"][name];
    let version = entry["version"].as_str()?.trim_start_matches('v').to_string();
    let sha256 = entry[platform.sha256].as_str()?.to_ascii_lowercase();
    (sha256.len() == 64 && sha256.bytes().all(|b| b.is_ascii_hexdigit())).then_some(Pin { version, sha256 })
}

/// The release Container Desktop installs, for the tools it can install.
pub(crate) fn pin(name: &str) -> Option<Pin> {
    if !cfg!(any(windows, target_os = "macos")) {
        return None;
    }
    pin_from(versions(), name, &PLATFORM)
}

fn download_url(name: &str, version: &str, platform: &Platform) -> Option<String> {
    let Platform { trivy, anchore, .. } = platform;
    Some(match name {
        "trivy" => format!("https://github.com/aquasecurity/trivy/releases/download/v{version}/trivy_{version}_{}", (*trivy)?),
        "syft" => format!("https://github.com/anchore/syft/releases/download/v{version}/syft_{version}_{anchore}"),
        "grype" => format!("https://github.com/anchore/grype/releases/download/v{version}/grype_{version}_{anchore}"),
        _ => return None,
    })
}

fn root(app: &AppHandle) -> Option<PathBuf> {
    // An x64 installation under emulation may have cached the same tool version.
    let folder = if cfg!(all(windows, target_arch = "aarch64")) { "tools-arm64" } else { "tools" };
    app.path().app_local_data_dir().ok().map(|dir| dir.join(folder))
}

fn exe_name(name: &str) -> String {
    if cfg!(windows) { format!("{name}.exe") } else { name.to_string() }
}

/// The installed copy and its version, the pinned release first.
pub(crate) fn managed(app: &AppHandle, name: &str) -> Option<(String, PathBuf)> {
    let dir = root(app)?.join(name);
    let exe = exe_name(name);
    if let Some(pin) = pin(name) {
        let path = dir.join(&pin.version).join(&exe);
        if path.is_file() {
            return Some((pin.version, path));
        }
    }
    let mut found: Vec<(String, PathBuf)> = std::fs::read_dir(&dir)
        .ok()?
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| {
            let version = e.file_name().to_string_lossy().to_string();
            let path = e.path().join(&exe);
            path.is_file().then_some((version, path))
        })
        .collect();
    found.sort_by(|a, b| compare_versions(&a.0, &b.0));
    found.pop()
}

fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let parts = |v: &str| v.split(['.', '-']).map(|p| p.parse::<u64>().unwrap_or(0)).collect::<Vec<_>>();
    parts(a).cmp(&parts(b))
}

struct Installing(String);

impl Installing {
    fn start(name: &str) -> Result<Installing, String> {
        let mut busy = INSTALLING.lock().map_err(|_| "The tool installer is unavailable.")?;
        if !busy.get_or_insert_with(HashSet::new).insert(name.to_string()) {
            return Err(format!("{name} is already being installed."));
        }
        Ok(Installing(name.to_string()))
    }
}

impl Drop for Installing {
    fn drop(&mut self) {
        if let Ok(mut busy) = INSTALLING.lock() {
            if let Some(set) = busy.as_mut() {
                set.remove(&self.0);
            }
        }
    }
}

/// Downloads, verifies and unpacks the pinned release, then removes older copies.
pub(crate) async fn install(app: &AppHandle, name: &str) -> Result<PathBuf, String> {
    let pin = pin(name).ok_or_else(|| format!("Container Desktop cannot install {name} on this system."))?;
    let url = download_url(name, &pin.version, &PLATFORM).ok_or("Unsupported tool.")?;
    let root = root(app).ok_or("The app data folder is not available.")?;
    let _busy = Installing::start(name)?;
    let report = |phase: &str, received: u64, total: u64, error: &str| {
        let _ = app.emit(
            events::TOOL_INSTALL,
            &ToolInstallProgress { name: name.into(), version: pin.version.clone(), phase: phase.into(), received, total, error: error.into() },
        );
    };
    let result = async {
        let tool_dir = root.join(name);
        std::fs::create_dir_all(&tool_dir).map_err(|e| format!("Could not create {}: {e}", tool_dir.display()))?;
        let archive = tool_dir.join(format!(".{}.archive.part", pin.version));
        let downloaded = download(&url, &archive, &pin.sha256, |received, total| report("download", received, total, "")).await;
        let size = match downloaded {
            Ok(size) => size,
            Err(e) => {
                let _ = std::fs::remove_file(&archive);
                return Err(e);
            }
        };
        report("extract", size, size, "");
        let target = tool_dir.join(&pin.version);
        let exe = exe_name(name);
        let unpacked = {
            let (archive, target, exe) = (archive.clone(), target.clone(), exe.clone());
            tokio::task::spawn_blocking(move || extract(&archive, &target, &exe)).await.map_err(|e| e.to_string())?
        };
        let _ = std::fs::remove_file(&archive);
        let path = unpacked?;
        if let Ok(entries) = std::fs::read_dir(&tool_dir) {
            for entry in entries.flatten() {
                if entry.file_name().to_string_lossy() != pin.version && entry.file_type().is_ok_and(|t| t.is_dir()) {
                    let _ = std::fs::remove_dir_all(entry.path());
                }
            }
        }
        Ok::<_, String>((path, size))
    }
    .await;
    match result {
        Ok((path, size)) => {
            report("done", size, size, "");
            Ok(path)
        }
        Err(error) => {
            report("failed", 0, 0, &error);
            Err(error)
        }
    }
}

async fn download(url: &str, part: &Path, expected: &str, mut progress: impl FnMut(u64, u64)) -> Result<u64, String> {
    let fail = |e: reqwest::Error| format!("The download from GitHub failed: {}", describe(&e));
    let mut response = client(None)?.get(url).send().await.and_then(|r| r.error_for_status()).map_err(fail)?;
    let total = response.content_length().unwrap_or(0);
    if total > MAX_ARCHIVE_BYTES {
        return Err("The release is much larger than expected, so it was not downloaded.".into());
    }
    let mut file = std::fs::File::create(part).map_err(|e| format!("Could not save the download: {e}"))?;
    let mut hasher = Sha256::new();
    let mut received = 0u64;
    let mut reported = Instant::now();
    while let Some(chunk) = response.chunk().await.map_err(fail)? {
        received += chunk.len() as u64;
        if received > MAX_ARCHIVE_BYTES {
            return Err("The release is much larger than expected, so the download stopped.".into());
        }
        hasher.update(&chunk);
        file.write_all(&chunk).map_err(|e| format!("Could not save the download: {e}"))?;
        if reported.elapsed() >= Duration::from_millis(120) {
            reported = Instant::now();
            progress(received, total.max(received));
        }
    }
    file.flush().map_err(|e| format!("Could not save the download: {e}"))?;
    progress(received, total.max(received));
    if hex(&hasher.finalize()) != expected {
        return Err("The download does not match the checksum Container Desktop expects, so it was deleted.".into());
    }
    Ok(received)
}

/// Unpacks only the tool's executable, wherever the archive keeps it: a zip on Windows, a gzipped tar on macOS.
fn extract(archive: &Path, target: &Path, exe: &str) -> Result<PathBuf, String> {
    if cfg!(target_os = "macos") { extract_tar(archive, target, exe) } else { extract_zip(archive, target, exe) }
}

#[cfg(not(target_os = "macos"))]
fn extract_tar(_: &Path, _: &Path, exe: &str) -> Result<PathBuf, String> {
    Err(format!("The release archive has no {exe}."))
}

#[cfg(target_os = "macos")]
fn extract_tar(archive: &Path, target: &Path, exe: &str) -> Result<PathBuf, String> {
    let unreadable = |e: std::io::Error| format!("The release archive cannot be read: {e}");
    let file = std::fs::File::open(archive).map_err(|e| e.to_string())?;
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(file));
    for entry in tar.entries().map_err(unreadable)? {
        let mut entry = entry.map_err(unreadable)?;
        let found = entry.header().entry_type().is_file() && entry.path().is_ok_and(|p| p.file_name().is_some_and(|n| n == exe));
        if found {
            let size = entry.size();
            return save(&mut entry, size, target, exe);
        }
    }
    Err(format!("The release archive has no {exe}."))
}

fn extract_zip(archive: &Path, target: &Path, exe: &str) -> Result<PathBuf, String> {
    let file = std::fs::File::open(archive).map_err(|e| e.to_string())?;
    let mut zip = zip::ZipArchive::new(file).map_err(|e| format!("The release archive cannot be read: {e}"))?;
    let index = (0..zip.len())
        .find(|i| {
            zip.by_index(*i).is_ok_and(|entry| {
                entry.is_file() && entry.enclosed_name().and_then(|p| p.file_name().map(|n| n.eq_ignore_ascii_case(exe))).unwrap_or(false)
            })
        })
        .ok_or_else(|| format!("The release archive has no {exe}."))?;
    let mut entry = zip.by_index(index).map_err(|e| e.to_string())?;
    let size = entry.size();
    save(&mut entry, size, target, exe)
}

/// Writes the executable under a temporary name first, so an interrupted copy is never run.
fn save(entry: &mut impl Read, size: u64, target: &Path, exe: &str) -> Result<PathBuf, String> {
    if size > MAX_TOOL_BYTES {
        return Err(format!("{exe} is much larger than expected."));
    }
    std::fs::create_dir_all(target).map_err(|e| format!("Could not create {}: {e}", target.display()))?;
    let part = target.join(format!("{exe}.part"));
    let written = (|| {
        let mut out = std::fs::File::create(&part)?;
        let copied = std::io::copy(&mut entry.take(MAX_TOOL_BYTES + 1), &mut out)?;
        out.flush()?;
        #[cfg(unix)]
        std::fs::set_permissions(&part, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
        Ok::<_, std::io::Error>(copied)
    })();
    match written {
        Ok(n) if n <= MAX_TOOL_BYTES => {}
        Ok(_) => {
            let _ = std::fs::remove_file(&part);
            return Err(format!("{exe} is much larger than expected."));
        }
        Err(e) => {
            let _ = std::fs::remove_file(&part);
            return Err(format!("Could not unpack {exe}: {e}"));
        }
    }
    let path = target.join(exe);
    let _ = std::fs::remove_file(&path);
    std::fs::rename(&part, &path).map_err(|e| format!("Could not unpack {exe}: {e}"))?;
    Ok(path)
}

/// Removes every copy Container Desktop installed; a copy on PATH stays.
pub(crate) fn remove(app: &AppHandle, name: &str) -> Result<(), String> {
    if pin(name).is_none() {
        return Err("Container Desktop does not manage this tool.".into());
    }
    let _busy = Installing::start(name)?;
    let Some(dir) = root(app).map(|r| r.join(name)) else { return Ok(()) };
    match std::fs::remove_dir_all(&dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Could not remove {name}: {e}. Close any scan that is still running and try again.")),
    }
}

#[tauri::command(rename_all = "snake_case")]
pub async fn tool_install(app: AppHandle, name: String) -> Result<LocalToolStatus, String> {
    install(&app, &name).await?;
    crate::insights::local_tool_status(app, name).await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn tool_remove(app: AppHandle, name: String) -> Result<LocalToolStatus, String> {
    remove(&app, &name)?;
    crate::insights::local_tool_status(app, name).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_scanner_is_pinned_with_a_checksum_and_a_release_url() {
        let pins = serde_json::from_str::<Value>(include_str!("../../backend/versions.json")).unwrap();
        for name in ["trivy", "syft", "grype"] {
            for (platform, extension) in [(WINDOWS, ".zip"), (MAC_ARM64, ".tar.gz"), (MAC_X64, ".tar.gz")] {
                let pin = pin_from(&pins, name, &platform).unwrap_or_else(|| panic!("{name} is not pinned"));
                assert!(pin.version.split('.').all(|p| p.parse::<u32>().is_ok()), "{name} {}", pin.version);
                let url = download_url(name, &pin.version, &platform).unwrap();
                assert!(url.starts_with("https://github.com/") && url.ends_with(extension) && url.contains(&pin.version), "{url}");
            }
        }
        assert_eq!(pin_from(&pins, "helm", &WINDOWS), None);
    }

    #[test]
    fn windows_arm64_uses_native_scanners_only() {
        let syft = pin_from(versions(), "syft", &WINDOWS_ARM64).unwrap();
        let url = download_url("syft", &syft.version, &WINDOWS_ARM64).unwrap();
        assert!(url.ends_with("_windows_arm64.zip"));
        assert_ne!(syft.sha256, pin_from(versions(), "syft", &WINDOWS).unwrap().sha256);
        for name in ["trivy", "grype"] {
            assert!(pin_from(versions(), name, &WINDOWS_ARM64).is_none());
        }
    }

    #[test]
    fn versions_compare_numerically() {
        assert_eq!(compare_versions("0.124.0", "0.99.1"), std::cmp::Ordering::Greater);
        assert_eq!(compare_versions("1.58.0", "1.58.0"), std::cmp::Ordering::Equal);
    }

    #[test]
    fn extract_takes_only_the_executable_from_a_nested_archive() {
        let dir = std::env::temp_dir().join(format!("cd-tools-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let archive = dir.join("tool.zip");
        {
            let mut zip = zip::ZipWriter::new(std::fs::File::create(&archive).unwrap());
            let options = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
            zip.start_file("LICENSE", options).unwrap();
            zip.write_all(b"license").unwrap();
            zip.start_file("bin/trivy.exe", options).unwrap();
            zip.write_all(b"MZ binary").unwrap();
            zip.finish().unwrap();
        }
        let target = dir.join("0.77.0");
        let path = extract_zip(&archive, &target, "trivy.exe").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"MZ binary");
        assert!(!target.join("LICENSE").exists());
        assert!(extract_zip(&archive, &target, "grype.exe").unwrap_err().contains("no grype.exe"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The real thing: downloads each pinned release for this system, checks it and runs the unpacked tool.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    #[ignore = "downloads about 100 MB from GitHub"]
    async fn the_pinned_scanners_download_and_run() {
        let dir = std::env::var_os("CD_TOOLS_DIR").map(PathBuf::from).unwrap_or_else(|| std::env::temp_dir().join("cd-tools-real"));
        for name in ["trivy", "syft", "grype"] {
            let pin = pin(name).unwrap();
            let tool = dir.join(name);
            std::fs::create_dir_all(&tool).unwrap();
            let archive = tool.join("archive.part");
            let url = download_url(name, &pin.version, &PLATFORM).unwrap();
            assert!(download(&url, &archive, &"0".repeat(64), |_, _| {}).await.unwrap_err().contains("checksum"));
            download(&url, &archive, &pin.sha256, |_, _| {}).await.unwrap();
            let path = extract(&archive, &tool.join(&pin.version), name).unwrap();
            std::fs::remove_file(&archive).unwrap();
            let out = std::process::Command::new(&path).arg("--version").output().unwrap();
            assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).contains(&pin.version), "{name}: {out:?}");
        }
    }
}
