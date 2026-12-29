//! Updates from the GitHub releases. By default the app checks shortly after it starts and then every
//! 22 hours plus up to two more. When the user agrees, it downloads the installer of its platform and edition (an
//! MSI on Windows, a disk image on macOS), checks it against the SHA-256 file published with the release and hands
//! it to a small helper, which installs it once the app has closed, deletes it and starts the app again.

use crate::{host, toast};
use cd_models::{events, UpdateOutcome, UpdatePhase, UpdateRelease, UpdateStatus};
use semver::Version;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter as _, Manager as _, State};
use tokio::sync::watch;

const LATEST_URL: &str = "https://api.github.com/repos/qxsch/ContainerDesktop/releases/latest";
const FIRST_CHECK_AFTER: Duration = Duration::from_secs(5);
const CHECK_EVERY: Duration = Duration::from_secs(22 * 3600);
const MAX_JITTER_SECS: u64 = 7200;
/// Waiting for the next check wakes up this often, so time the PC spent asleep counts too.
const WAIT_STEP: Duration = Duration::from_secs(600);
const MAX_INSTALLER_BYTES: u64 = 1024 * 1024 * 1024;
/// The helper starts the app again with this argument and msiexec's exit code.
const RESULT_ARG: &str = "--update-result";
const CANCELLED: &str = "cancelled";

/// The parts of a GitHub release the updater reads.
#[derive(Deserialize)]
struct GhRelease {
    tag_name: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    body: Option<String>,
    html_url: String,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

#[derive(Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

/// A release this app can install.
#[derive(Clone, Debug)]
struct Release {
    version: Version,
    info: UpdateRelease,
    msi_name: String,
    msi_url: String,
    checksum_url: String,
}

/// Which kind of installer this platform takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Platform {
    /// `-x64-<edition>.msi`
    WindowsX64,
    /// `-arm64-<edition>.msi`
    WindowsArm64,
    /// `-macos-<arm64|x64>-<edition>.dmg`
    Mac { arm: bool },
}

impl Platform {
    fn current() -> Platform {
        if cfg!(target_os = "macos") {
            Platform::Mac { arm: cfg!(target_arch = "aarch64") }
        } else if cfg!(target_arch = "aarch64") {
            Platform::WindowsArm64
        } else {
            Platform::WindowsX64
        }
    }
}

/// Which installer this installation updates to. The two editions share one release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Edition {
    /// The app alone, for an engine that is installed separately (`-ui`, or no tag in releases before 0.8.0).
    UiOnly,
    /// The app with its own WSL backend (`-full`).
    Full,
}

impl Edition {
    fn current() -> Edition {
        if cd_engine::backend::is_bundled() {
            Edition::Full
        } else {
            Edition::UiOnly
        }
    }
}

/// Only numeric MAJOR.MINOR[.PATCH] is stable, even if GitHub's pre-release flag is missing.
fn stable_version(text: &str) -> Option<Version> {
    if !text.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return None;
    }
    let mut parts = text.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    parts.next().is_none().then(|| Version::new(major, minor, patch))
}

/// Only GitHub's current Latest counts. A pre-release can later be promoted without changing its stable tag.
fn parse_release(json: &str, edition: Edition) -> Result<Option<Release>, String> {
    parse_release_for(json, edition, Platform::current())
}

fn parse_release_for(json: &str, edition: Edition, platform: Platform) -> Result<Option<Release>, String> {
    let gh: GhRelease = serde_json::from_str(json).map_err(|e| format!("GitHub sent an unexpected answer ({e})"))?;
    if gh.draft || gh.prerelease {
        return Ok(None);
    }
    let Some(version) = gh.tag_name.strip_prefix('v').and_then(stable_version) else {
        return Ok(None);
    };
    let Some(msi) = gh
        .assets
        .iter()
        .find(|a| installer_version_for(&a.name, edition, platform).as_ref() == Some(&version))
    else {
        return Ok(None);
    };
    let checksum_name = format!("{}.sha256", msi.name);
    let Some(checksum) = gh.assets.iter().find(|a| a.name == checksum_name) else {
        return Ok(None);
    };
    let version_text = version.to_string();
    Ok(Some(Release {
        info: UpdateRelease {
            title: gh.name.filter(|n| !n.trim().is_empty()).unwrap_or_else(|| format!("Container Desktop {version_text}")),
            version: version_text,
            notes: gh.body.unwrap_or_default(),
            url: gh.html_url,
            published: gh.published_at.unwrap_or_default(),
            size: msi.size,
        },
        version,
        msi_name: msi.name.clone(),
        msi_url: msi.browser_download_url.clone(),
        checksum_url: checksum.browser_download_url.clone(),
    }))
}

/// `ContainerDesktop-<version>-<arm64|x64>-ui.msi` (or, before 0.8.0, `ContainerDesktop-<version>-x64.msi`) for the UI-only
/// edition and `ContainerDesktop-<version>-<arm64|x64>-full.msi` for the full one, made of characters that are safe in a file
/// name. Updaters before 0.8.0 take the first `ContainerDesktop-*-x64.msi` of a release; neither edition's name ends
/// that way any more, so they cannot pick the full edition by mistake.
///
/// On macOS, `ContainerDesktop-<version>-macos-<arm64|x64>-<ui|full>.dmg`, for the Mac's processor.
#[cfg(test)]
fn installer_version(name: &str, edition: Edition) -> Option<Version> {
    installer_version_for(name, edition, Platform::WindowsX64)
}

fn installer_version_for(name: &str, edition: Edition, platform: Platform) -> Option<Version> {
    let lower = name.to_ascii_lowercase();
    let rest = lower.strip_prefix("containerdesktop-")?;
    let version = match (platform, edition) {
        (Platform::WindowsX64, Edition::UiOnly) => rest.strip_suffix("-x64-ui.msi").or_else(|| rest.strip_suffix("-x64.msi")),
        (Platform::WindowsX64, Edition::Full) => rest.strip_suffix("-x64-full.msi"),
        (Platform::WindowsArm64, Edition::UiOnly) => rest.strip_suffix("-arm64-ui.msi"),
        (Platform::WindowsArm64, Edition::Full) => rest.strip_suffix("-arm64-full.msi"),
        (Platform::Mac { arm }, edition) => {
            let arch = if arm { "arm64" } else { "x64" };
            let kind = if edition == Edition::Full { "full" } else { "ui" };
            rest.strip_suffix(format!("-macos-{arch}-{kind}.dmg").as_str())
        }
    }?;
    stable_version(version)
}

/// The release, if it is newer than the running version.
fn newer(current: &Version, release: Option<Release>) -> Option<Release> {
    release.filter(|r| r.version.cmp_precedence(current).is_gt())
}

/// The hash from the release's `<sha256>  <file name>` line, when the line is for `file`.
fn parse_checksum(text: &str, file: &str) -> Option<String> {
    let mut words = text.trim_start_matches('\u{feff}').split_whitespace();
    let hash = words.next()?.to_ascii_lowercase();
    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    match words.next() {
        Some(name) if !name.trim_start_matches('*').eq_ignore_ascii_case(file) => None,
        _ => Some(hash),
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 22 hours plus up to two more, so installs do not all ask GitHub at the same moment.
fn check_interval(random: u64) -> Duration {
    CHECK_EVERY + Duration::from_secs(random % (MAX_JITTER_SECS + 1))
}

fn random() -> u64 {
    use std::hash::BuildHasher as _;
    std::collections::hash_map::RandomState::new().hash_one(SystemTime::now())
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// What the installer helper's exit code means for the person who started the update.
fn outcome(code: i32, current: &str) -> UpdateOutcome {
    if cfg!(target_os = "macos") {
        mac_outcome(code, current)
    } else {
        msi_outcome(code, current)
    }
}

/// The exit codes of [`MAC_HELPER`].
fn mac_outcome(code: i32, current: &str) -> UpdateOutcome {
    let (ok, message) = match code {
        0 => (true, format!("Container Desktop was updated to {current}.")),
        10 => (false, "The downloaded disk image could not be opened, so Container Desktop is unchanged.".to_string()),
        12 => (false, "Container Desktop's folder cannot be changed without an administrator. The update's disk image is open in the Finder: drag Container Desktop to Applications to finish.".to_string()),
        _ => (false, format!("The update did not install (error {code}), so Container Desktop is unchanged.")),
    };
    UpdateOutcome { ok, message }
}

/// What msiexec's exit code means for the person who started the update.
fn msi_outcome(code: i32, current: &str) -> UpdateOutcome {
    let (ok, message) = match code {
        0 => (true, format!("Container Desktop was updated to {current}.")),
        3010 | 1641 => (true, format!("Container Desktop was updated to {current}. Restart Windows to finish the update.")),
        1602 | 1223 => (false, "The update was cancelled, so Container Desktop is unchanged.".to_string()),
        1618 => (false, "Another installation was running, so the update did not start. Try again in a moment.".to_string()),
        1625 | 1643 => (false, "A Windows policy does not allow this installation, so the update did not install.".to_string()),
        _ => (false, format!("The update did not install (Windows Installer error {code}).")),
    };
    UpdateOutcome { ok, message }
}

/// The exit code the installer helper passes when it starts the app again.
pub fn result_from_args(args: &[String]) -> Option<i32> {
    let at = args.iter().position(|a| a == RESULT_ARG)?;
    args.get(at + 1)?.trim().parse().ok()
}

/// The innermost cause of an HTTP error, which is the part that tells people what went wrong.
pub(crate) fn describe(err: &reqwest::Error) -> String {
    let mut cause: &dyn std::error::Error = err;
    while let Some(next) = cause.source() {
        cause = next;
    }
    if err.is_timeout() {
        "the request timed out".to_string()
    } else if let Some(status) = err.status() {
        format!("the server answered {status}")
    } else {
        cause.to_string()
    }
}

/// HTTPS through the system's certificate store and proxy settings, like the k3s release feed.
pub(crate) fn client(timeout: Option<Duration>) -> Result<reqwest::Client, String> {
    let builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .user_agent(concat!("ContainerDesktop/", env!("CARGO_PKG_VERSION")));
    let builder = match timeout {
        Some(timeout) => builder.timeout(timeout),
        None => builder.read_timeout(Duration::from_secs(30)),
    };
    builder.build().map_err(|e| format!("Could not set up HTTPS: {}", describe(&e)))
}

async fn latest() -> Result<Option<Release>, String> {
    let unreachable = |e: reqwest::Error| format!("GitHub is not reachable: {}", describe(&e));
    let response = client(Some(Duration::from_secs(20)))?
        .get(LATEST_URL)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send()
        .await
        .map_err(unreachable)?;
    let status = response.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if status == reqwest::StatusCode::FORBIDDEN || status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        return Err("GitHub has had too many requests from this network, the next check tries again".to_string());
    }
    if !status.is_success() {
        return Err(format!("GitHub answered {status}"));
    }
    parse_release(&response.text().await.map_err(unreachable)?, Edition::current())
}

/// Downloads the MSI next to `dir` and checks its size and SHA-256 against the release.
async fn fetch_installer(
    release: &Release,
    dir: &Path,
    cancel: &AtomicBool,
    mut progress: impl FnMut(u64, u64),
) -> Result<PathBuf, String> {
    let fail = |e: reqwest::Error| format!("The download from GitHub failed: {}", describe(&e));
    let client = client(None)?;
    let checksum = client
        .get(&release.checksum_url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(fail)?
        .text()
        .await
        .map_err(fail)?;
    let expected = parse_checksum(&checksum, &release.msi_name)
        .ok_or_else(|| "The checksum published with the release is not valid, so nothing was installed.".to_string())?;
    let mut response = client.get(&release.msi_url).send().await.and_then(|r| r.error_for_status()).map_err(fail)?;
    let total = response.content_length().unwrap_or(release.info.size);
    if total > MAX_INSTALLER_BYTES {
        return Err("The installer is much larger than expected, so it was not downloaded.".to_string());
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("Could not create {}: {e}", dir.display()))?;
    let part = dir.join(format!("{}.part", release.msi_name));
    let result = async {
        let mut file = std::fs::File::create(&part).map_err(|e| format!("Could not save the installer: {e}"))?;
        let mut hasher = Sha256::new();
        let mut received = 0u64;
        while let Some(chunk) = response.chunk().await.map_err(fail)? {
            if cancel.load(Ordering::SeqCst) {
                return Err(CANCELLED.to_string());
            }
            received += chunk.len() as u64;
            if received > MAX_INSTALLER_BYTES {
                return Err("The installer is much larger than expected, so the download stopped.".to_string());
            }
            hasher.update(&chunk);
            file.write_all(&chunk).map_err(|e| format!("Could not save the installer: {e}"))?;
            progress(received, total.max(received));
        }
        file.flush().map_err(|e| format!("Could not save the installer: {e}"))?;
        drop(file);
        if release.info.size > 0 && received != release.info.size {
            return Err("The download is incomplete. Try again.".to_string());
        }
        if hex(&hasher.finalize()) != expected {
            return Err("The downloaded installer does not match the checksum published with the release, so it was deleted.".to_string());
        }
        let msi = dir.join(&release.msi_name);
        let _ = std::fs::remove_file(&msi);
        std::fs::rename(&part, &msi).map_err(|e| format!("Could not save the installer: {e}"))?;
        Ok(msi)
    }
    .await;
    if result.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    result
}

/// Runs in a hidden `cmd.exe` that outlives the app: waits for msiexec, deletes the installer
/// and starts the app again with msiexec's exit code. The paths arrive in environment variables
/// that are expanded late (`!VAR!`), so no character in a path can change the command.
#[cfg_attr(not(windows), allow(dead_code))]
const HELPER: &str = r#"/d /v:on /s /c "start "" /wait "!CD_MSIEXEC!" /i "!CD_MSI!" /passive /norestart & set "CD_RC=!ERRORLEVEL!" & del /f /q "!CD_MSI!" & start "" /d "!CD_DIR!" "!CD_APP!" --update-result !CD_RC!""#;

#[cfg(windows)]
fn launch_installer(msi: &Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt as _;
    use std::process::{Command, Stdio};
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into())).join("System32");
    let app = std::env::current_exe().map_err(|e| format!("Could not find Container Desktop's program file: {e}"))?;
    let app_dir = app.parent().map(Path::to_path_buf).unwrap_or_else(|| system.clone());
    let start = |flags: u32| {
        Command::new(system.join("cmd.exe"))
            .raw_arg(HELPER)
            .env("CD_MSIEXEC", system.join("msiexec.exe"))
            .env("CD_MSI", msi)
            .env("CD_APP", &app)
            .env("CD_DIR", &app_dir)
            .current_dir(&system)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(flags)
            .spawn()
    };
    // Outside any job the app runs in, so closing the app cannot end the helper.
    start(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB)
        .or_else(|_| start(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP))
        .map(|_| ())
        .map_err(|e| format!("Could not start the installer: {e}"))
}

/// Runs in a detached `/bin/sh` that outlives the app: waits until the app has quit, copies the app from the disk
/// image over this installation (keeping the old one until the new one is in place), deletes the disk image and
/// starts the app again with its exit code. When the app's folder is not writable, it opens the disk image in the
/// Finder instead, so the user can drag the app to Applications. The paths arrive in environment variables.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const MAC_HELPER: &str = r#"
while kill -0 "$CD_PID" 2>/dev/null; do sleep 0.5; done
mnt=$(mktemp -d "${TMPDIR:-/tmp}/cd-update.XXXXXX") || exit 1
rc=0
if hdiutil attach -nobrowse -noautoopen -readonly -mountpoint "$mnt" "$CD_DMG" >/dev/null 2>&1; then
  src=$(find "$mnt" -maxdepth 1 -name '*.app' -print | head -n 1)
  dir=$(dirname "$CD_APP")
  if [ -z "$src" ]; then
    rc=10
  elif [ ! -w "$dir" ] || [ ! -w "$CD_APP" ]; then
    rc=12
  else
    staged="$CD_APP.cd-update"
    old="$CD_APP.cd-old"
    rm -rf "$staged" "$old"
    if ditto "$src" "$staged" && mv "$CD_APP" "$old"; then
      if mv "$staged" "$CD_APP"; then rm -rf "$old"; else mv "$old" "$CD_APP"; rc=11; fi
    else
      rc=11
    fi
    rm -rf "$staged"
  fi
  hdiutil detach -quiet "$mnt" >/dev/null 2>&1 || hdiutil detach -force -quiet "$mnt" >/dev/null 2>&1
else
  rc=10
fi
rmdir "$mnt" 2>/dev/null
if [ "$rc" = 12 ]; then open "$CD_DMG"; else rm -f "$CD_DMG"; fi
open -n "$CD_APP" --args --update-result "$rc"
"#;

/// The `.app` bundle this process runs from.
#[cfg(target_os = "macos")]
fn app_bundle() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    exe.ancestors().find(|p| p.extension().is_some_and(|e| e == "app")).map(Path::to_path_buf)
}

#[cfg(target_os = "macos")]
fn launch_installer(dmg: &Path) -> Result<(), String> {
    use std::os::unix::process::CommandExt as _;
    use std::process::{Command, Stdio};
    let app = app_bundle().ok_or_else(|| "Updates install into an installed Container Desktop.app only.".to_string())?;
    Command::new("/bin/sh")
        .args(["-c", MAC_HELPER])
        .env("CD_PID", std::process::id().to_string())
        .env("CD_DMG", dmg)
        .env("CD_APP", &app)
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        // Its own process group, so quitting the app does not end it.
        .process_group(0)
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Could not start the installer: {e}"))
}

#[cfg(not(any(windows, target_os = "macos")))]
fn launch_installer(_msi: &Path) -> Result<(), String> {
    Err("Updates install on Windows and macOS only.".to_string())
}

fn automatic_by_default() -> bool {
    #[cfg(windows)]
    {
        use winreg::{enums::HKEY_LOCAL_MACHINE, RegKey};
        let disabled = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey(r"Software\qxsch\Container Desktop")
            .and_then(|key| key.get_value::<u32, _>("DisableAutoUpdateCheck"));
        match disabled {
            Ok(value) => return value != 1,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => eprintln!("Cannot read the automatic update check default: {e}"),
        }
    }
    true
}

pub struct Updater {
    current: Version,
    status: Mutex<UpdateStatus>,
    release: Mutex<Option<Release>>,
    /// A check or an update is running.
    busy: AtomicBool,
    cancel: AtomicBool,
    /// None suspends the scheduler, including its first check.
    next: watch::Sender<Option<SystemTime>>,
}

impl Updater {
    /// `result` is the exit code of the installer that started this run, if one did.
    pub fn new(current: Version, result: Option<i32>) -> Self {
        Self::with_default(current, result, automatic_by_default())
    }

    fn with_default(current: Version, result: Option<i32>, automatic: bool) -> Self {
        let text = current.to_string();
        Updater {
            status: Mutex::new(UpdateStatus { outcome: result.map(|code| outcome(code, &text)), current: text, ..Default::default() }),
            current,
            release: Mutex::new(None),
            busy: AtomicBool::new(false),
            cancel: AtomicBool::new(false),
            next: watch::Sender::new(automatic.then(|| SystemTime::now() + FIRST_CHECK_AFTER)),
        }
    }

    fn snapshot(&self) -> UpdateStatus {
        let mut status = self.status.lock().unwrap().clone();
        status.automatic = self.next.borrow().is_some();
        status
    }

    fn set_automatic(&self, enabled: bool) {
        self.next.send_if_modified(|next| {
            if enabled == next.is_some() {
                return false;
            }
            *next = enabled.then(|| SystemTime::now() + FIRST_CHECK_AFTER);
            true
        });
    }

    /// Manual checks never turn scheduling on. Recheck the deadline atomically in case
    /// the user changed the schedule while the timer was waking up.
    fn start_check(&self, manual: bool) -> bool {
        let now = SystemTime::now();
        let scheduled = self.next.send_if_modified(|next| {
            let Some(due) = next else { return false };
            if !manual && *due > now {
                return false;
            }
            *due = now + check_interval(random());
            true
        });
        (manual || scheduled) && !self.busy.swap(true, Ordering::SeqCst)
    }

    fn update(&self, app: &AppHandle, change: impl FnOnce(&mut UpdateStatus)) {
        change(&mut self.status.lock().unwrap());
        let _ = app.emit(events::UPDATE, self.snapshot());
    }
}

fn updates_dir(app: &AppHandle) -> Option<PathBuf> {
    app.path().app_local_data_dir().ok().map(|d| d.join("updates"))
}

/// Removes what the helper could not, such as a download a crash interrupted.
pub fn sweep(app: &AppHandle) {
    let Some(entries) = updates_dir(app).and_then(|dir| std::fs::read_dir(dir).ok()) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        let partial = path.extension().is_some_and(|e| e == "part");
        let old = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age > Duration::from_secs(3600));
        if partial || old {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Asks GitHub for the latest release and, once it has the answer, shows whether there is an
/// update: in the window, the tray menu and a Windows notification. A check that cannot get the
/// answer changes nothing the user sees. A manual check also restarts the wait if enabled.
async fn check(app: &AppHandle, manual: bool) {
    let updater = app.state::<Updater>();
    if !updater.start_check(manual) {
        return;
    }
    let mut schedule = updater.next.subscribe();
    let result = tokio::select! {
        biased;
        _ = schedule.wait_for(Option::is_none), if !manual => None,
        result = latest() => result.ok(),
    };
    if let Some(release) = result {
        let found = newer(&updater.current, release);
        *updater.release.lock().unwrap() = found.clone();
        let available = found.map(|r| r.info);
        let version = available.as_ref().map(|r| r.version.clone());
        updater.update(app, |s| {
            s.checked = Some(now());
            s.available = available;
        });
        host::tray_update(app, version.as_deref());
        match version {
            Some(version) => toast::show_update(app, &version, &updater.current.to_string()),
            None => toast::clear_update(app),
        }
    }
    updater.busy.store(false, Ordering::SeqCst);
}

/// Wake on schedule changes, and periodically to account for time asleep.
pub fn schedule(app: AppHandle) {
    let mut schedule = app.state::<Updater>().next.subscribe();
    tauri::async_runtime::spawn(async move {
        loop {
            let due = match schedule.wait_for(Option::is_some).await {
                Ok(next) => next.unwrap(),
                Err(_) => break,
            };
            let left = due.duration_since(SystemTime::now()).unwrap_or_default();
            if left.is_zero() {
                check(&app, false).await;
            } else if let Ok(Err(_)) = tokio::time::timeout(left.min(WAIT_STEP), schedule.changed()).await {
                break;
            }
        }
    });
}

#[tauri::command(rename_all = "snake_case")]
pub fn update_status(updater: State<'_, Updater>) -> UpdateStatus {
    updater.snapshot()
}

#[tauri::command(rename_all = "snake_case")]
pub fn update_set_automatic(app: AppHandle, enabled: bool) -> Result<(), String> {
    let updater = app.state::<Updater>();
    updater.set_automatic(enabled);
    app.emit(events::UPDATE, updater.snapshot()).map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
pub async fn update_check(app: AppHandle) -> Result<UpdateStatus, String> {
    check(&app, true).await;
    Ok(app.state::<Updater>().snapshot())
}

#[tauri::command(rename_all = "snake_case")]
pub fn update_cancel(updater: State<'_, Updater>) {
    updater.cancel.store(true, Ordering::SeqCst);
}

/// Downloads and checks the update, starts the installer helper and closes the app, which the
/// helper starts again when the installer is done.
#[tauri::command(rename_all = "snake_case")]
pub async fn update_install(app: AppHandle) -> Result<(), String> {
    install(app).await
}

pub async fn install(app: AppHandle) -> Result<(), String> {
    let updater = app.state::<Updater>();
    let release = updater.release.lock().unwrap().clone().ok_or_else(|| "There is no update to install.".to_string())?;
    if updater.busy.swap(true, Ordering::SeqCst) {
        return Err("Container Desktop is already checking for or downloading an update.".to_string());
    }
    updater.cancel.store(false, Ordering::SeqCst);
    updater.update(&app, |s| {
        s.phase = UpdatePhase::Downloading;
        s.received = 0;
        s.total = release.info.size;
        s.install_error = None;
    });

    let result: Result<(), String> = async {
        let dir = updates_dir(&app).ok_or_else(|| "There is no folder to download the update to.".to_string())?;
        let mut reported = Instant::now();
        let msi = fetch_installer(&release, &dir, &updater.cancel, |received, total| {
            let done = received >= total;
            if done || reported.elapsed() >= Duration::from_millis(150) {
                reported = Instant::now();
                updater.update(&app, |s| {
                    s.received = received;
                    s.total = total;
                    if done {
                        s.phase = UpdatePhase::Verifying;
                    }
                });
            }
        })
        .await?;
        updater.update(&app, |s| s.phase = UpdatePhase::Installing);
        // The installer replaces files the backend's tools are started from, and the app has to close quickly
        // for it: stop the containers and the engine first.
        if cd_engine::backend::is_bundled() {
            let _ = cd_engine::backend::stop().await;
        }
        launch_installer(&msi).inspect_err(|_| {
            let _ = std::fs::remove_file(&msi);
        })?;
        Ok(())
    }
    .await;

    match result {
        Ok(()) => {
            toast::clear_update(&app);
            // A moment for the window to say what happens next, then close before the installer
            // would have to.
            tokio::time::sleep(Duration::from_millis(1500)).await;
            app.exit(0);
            Ok(())
        }
        Err(e) => {
            let cancelled = e == CANCELLED;
            updater.update(&app, |s| {
                s.phase = UpdatePhase::Idle;
                s.received = 0;
                s.install_error = (!cancelled).then(|| e.clone());
            });
            updater.busy.store(false, Ordering::SeqCst);
            if cancelled { Ok(()) } else { Err(e) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Windows installers, which most of these tests are about.
    fn parse_release(json: &str, edition: Edition) -> Result<Option<Release>, String> {
        parse_release_for(json, edition, Platform::WindowsX64)
    }

    #[test]
    fn windows_arm64_requires_its_own_edition_msi_and_checksum() {
        let assets = [
            "ContainerDesktop-1.2.0-x64.msi",
            "ContainerDesktop-1.2.0-x64.msi.sha256",
            "ContainerDesktop-1.2.0-x64-ui.msi",
            "ContainerDesktop-1.2.0-x64-ui.msi.sha256",
            "ContainerDesktop-1.2.0-arm64-full.msi",
            "ContainerDesktop-1.2.0-arm64-full.msi.sha256",
            "ContainerDesktop-1.2.0-arm64-ui.msi",
            "ContainerDesktop-1.2.0-arm64-ui.msi.sha256",
        ];
        let arm = |edition, files: &[&str]| parse_release_for(&release_json("v1.2", files), edition, Platform::WindowsArm64).unwrap();
        assert!(arm(Edition::UiOnly, &assets[..6]).is_none());
        assert!(arm(Edition::UiOnly, &assets[..7]).is_none());
        assert!(arm(Edition::Full, &assets[6..]).is_none());
        assert_eq!(arm(Edition::Full, &assets).unwrap().msi_name, assets[4]);
        let release = arm(Edition::UiOnly, &assets).unwrap();
        assert_eq!(release.msi_name, assets[6]);
        assert!(release.checksum_url.ends_with(assets[7]));
        for edition in [Edition::UiOnly, Edition::Full] {
            assert!(parse_release(&release_json("v1.2", &assets[4..]), edition).unwrap().is_none());
        }
    }

    #[test]
    fn macs_update_to_the_disk_image_of_their_processor_and_edition() {
        let assets = [
            "ContainerDesktop-0.9.0-x64-ui.msi",
            "ContainerDesktop-0.9.0-x64-ui.msi.sha256",
            "ContainerDesktop-0.9.0-macos-x64-ui.dmg",
            "ContainerDesktop-0.9.0-macos-x64-ui.dmg.sha256",
            "ContainerDesktop-0.9.0-macos-arm64-full.dmg",
            "ContainerDesktop-0.9.0-macos-arm64-full.dmg.sha256",
            "ContainerDesktop-0.9.0-macos-arm64-ui.dmg",
            "ContainerDesktop-0.9.0-macos-arm64-ui.dmg.sha256",
        ];
        let json = release_json("v0.9.0", &assets);
        let arm = Platform::Mac { arm: true };
        let intel = Platform::Mac { arm: false };
        assert_eq!(parse_release_for(&json, Edition::UiOnly, arm).unwrap().unwrap().msi_name, "ContainerDesktop-0.9.0-macos-arm64-ui.dmg");
        assert_eq!(parse_release_for(&json, Edition::Full, arm).unwrap().unwrap().msi_name, "ContainerDesktop-0.9.0-macos-arm64-full.dmg");
        assert_eq!(parse_release_for(&json, Edition::UiOnly, intel).unwrap().unwrap().msi_name, "ContainerDesktop-0.9.0-macos-x64-ui.dmg");
        assert!(parse_release_for(&json, Edition::Full, intel).unwrap().is_none());
        // A release with Windows installers only offers Macs nothing.
        let windows_only = release_json("v0.9.0", &assets[..2]);
        assert!(parse_release_for(&windows_only, Edition::UiOnly, arm).unwrap().is_none());
        assert!(installer_version_for("ContainerDesktop-1 & x-macos-arm64-ui.dmg", Edition::UiOnly, arm).is_none());
        assert!(mac_outcome(0, "0.9.0").ok);
        assert!(mac_outcome(12, "0.9.0").message.contains("drag"));
    }

    fn release_json(tag: &str, assets: &[&str]) -> String {
        let assets: Vec<String> = assets
            .iter()
            .map(|name| format!(r#"{{"name":"{name}","browser_download_url":"https://github.com/qxsch/ContainerDesktop/releases/download/{tag}/{name}","size":4690000}}"#))
            .collect();
        format!(
            r#"{{"tag_name":"{tag}","name":"Container Desktop {tag}","body":"Notes","html_url":"https://github.com/qxsch/ContainerDesktop/releases/tag/{tag}","published_at":"2026-12-20T11:00:00Z","draft":false,"prerelease":false,"assets":[{}]}}"#,
            assets.join(",")
        )
    }

    fn ui_release(tag: &str, version: &str) -> String {
        let msi = format!("ContainerDesktop-{version}-x64-ui.msi");
        release_json(tag, &[&msi, &format!("{msi}.sha256")])
    }

    #[test]
    fn reads_a_release_with_an_installer_and_its_checksum() {
        let json = release_json("v0.6.0", &["ContainerDesktop-0.6.0-x64.msi", "ContainerDesktop-0.6.0-x64.msi.sha256"]);
        let release = parse_release(&json, Edition::UiOnly).unwrap().unwrap();
        assert_eq!(release.version, Version::new(0, 6, 0));
        assert_eq!(release.info.version, "0.6.0");
        assert_eq!(release.info.title, "Container Desktop v0.6.0");
        assert_eq!(release.info.size, 4690000);
        assert_eq!(release.msi_name, "ContainerDesktop-0.6.0-x64.msi");
        assert!(release.checksum_url.ends_with("/v0.6.0/ContainerDesktop-0.6.0-x64.msi.sha256"));
    }

    #[test]
    fn skips_releases_that_cannot_be_installed_yet() {
        // Published, but the release workflow has not attached the MSI and its checksum yet.
        assert!(parse_release(&release_json("v0.6.0", &[]), Edition::UiOnly).unwrap().is_none());
        assert!(parse_release(&release_json("v0.6.0", &["ContainerDesktop-0.6.0-x64.msi"]), Edition::UiOnly).unwrap().is_none());
        assert!(parse_release(&release_json("nightly", &["ContainerDesktop-0.6.0-x64.msi", "ContainerDesktop-0.6.0-x64.msi.sha256"]), Edition::UiOnly).unwrap().is_none());
        let draft = release_json("v0.6.0", &["ContainerDesktop-0.6.0-x64.msi", "ContainerDesktop-0.6.0-x64.msi.sha256"]).replace(r#""draft":false"#, r#""draft":true"#);
        assert!(parse_release(&draft, Edition::UiOnly).unwrap().is_none());
        assert!(parse_release("<html>", Edition::UiOnly).is_err());
    }

    #[test]
    fn only_plain_installer_names_count() {
        let ui = |name| installer_version(name, Edition::UiOnly).is_some();
        let full = |name| installer_version(name, Edition::Full).is_some();
        assert!(ui("ContainerDesktop-1.2.3-x64-ui.msi"));
        assert!(ui("ContainerDesktop-1.2.3-x64.msi"));
        assert!(!ui("ContainerDesktop-1.2.3-4-x64.msi"));
        assert!(full("ContainerDesktop-1.2.3-x64-full.msi"));
        assert!(!ui("ContainerDesktop-1.2.3-x64-full.msi"));
        assert!(!full("ContainerDesktop-1.2.3-x64-ui.msi"));
        assert!(!full("ContainerDesktop-1.2.3-x64.msi"));
        assert!(!ui("ContainerDesktop-1.2.3-arm64.msi"));
        assert!(!ui("..\\ContainerDesktop-1.2.3-x64.msi"));
        assert!(!ui("ContainerDesktop-1 & calc-x64.msi"));
        assert!(!full("ContainerDesktop-1 & calc-x64-full.msi"));
    }

    #[test]
    fn each_edition_updates_to_its_own_installer() {
        // The full installer comes first, as GitHub may list it: each edition still finds its own.
        let assets = [
            "ContainerDesktop-0.8.0-x64-full.msi",
            "ContainerDesktop-0.8.0-x64-full.msi.sha256",
            "ContainerDesktop-0.8.0-x64-ui.msi",
            "ContainerDesktop-0.8.0-x64-ui.msi.sha256",
        ];
        let json = release_json("v0.8.0", &assets);
        let ui = parse_release(&json, Edition::UiOnly).unwrap().unwrap();
        let full = parse_release(&json, Edition::Full).unwrap().unwrap();
        assert_eq!(ui.msi_name, "ContainerDesktop-0.8.0-x64-ui.msi");
        assert!(ui.checksum_url.ends_with("-x64-ui.msi.sha256"));
        assert_eq!(full.msi_name, "ContainerDesktop-0.8.0-x64-full.msi");
        assert!(full.checksum_url.ends_with("-x64-full.msi.sha256"));

        // Updaters before 0.8.0 took the first `ContainerDesktop-*-x64.msi`; neither installer is named that way.
        assert!(!assets.iter().any(|a| a.to_ascii_lowercase().ends_with("-x64.msi")));

        // A release that has no full installer (yet, or any more) offers the full edition nothing.
        let ui_only = release_json("v0.6.0", &["ContainerDesktop-0.6.0-x64.msi", "ContainerDesktop-0.6.0-x64.msi.sha256"]);
        assert!(parse_release(&ui_only, Edition::Full).unwrap().is_none());
        assert!(parse_release(&ui_only, Edition::UiOnly).unwrap().is_some());
    }

    #[test]
    fn offers_only_newer_versions() {
        let json = release_json("v0.10.0", &["ContainerDesktop-0.10.0-x64.msi", "ContainerDesktop-0.10.0-x64.msi.sha256"]);
        let release = || parse_release(&json, Edition::UiOnly).unwrap();
        assert!(newer(&Version::new(0, 9, 9), release()).is_some());
        assert!(newer(&Version::new(0, 10, 0), release()).is_none());
        assert!(newer(&Version::new(1, 0, 0), release()).is_none());
    }

    #[test]
    fn compares_numeric_components_and_defaults_the_patch_to_zero() {
        for tag in ["v0.80", "v0.80.0"] {
            let release = parse_release(&ui_release(tag, "0.80.0"), Edition::UiOnly).unwrap();
            let found = newer(&Version::new(0, 8, 0), release).unwrap();
            assert_eq!(found.info.version, "0.80.0");
            assert!(newer(&Version::new(0, 80, 0), Some(found)).is_none());
        }
        for tag in ["v0", "v0.", "v0..0", "v0.80.", "v0.80.0.0", "v0.80.0+1", "vv0.80.0", "V0.80.0", "0.80.0"] {
            assert!(parse_release(&ui_release(tag, "0.80.0"), Edition::UiOnly).unwrap().is_none(), "{tag}");
        }
    }

    #[test]
    fn never_offers_a_pre_release() {
        assert!(parse_release(&ui_release("v1.3.0-rc.1", "1.3.0"), Edition::UiOnly).unwrap().is_none());
        for msi in ["1.3.0-rc.1", "1.4.0"] {
            assert!(parse_release(&ui_release("v1.3.0", msi), Edition::UiOnly).unwrap().is_none());
        }
    }

    #[test]
    fn promoted_release_is_offered_only_to_older_builds() {
        let stable = ui_release("v1.3", "1.3.0");
        let marked = stable.replace(r#""prerelease":false"#, r#""prerelease":true"#);
        assert!(parse_release(&marked, Edition::UiOnly).unwrap().is_none());

        let release = || parse_release(&stable, Edition::UiOnly).unwrap();
        assert!(newer(&Version::new(1, 2, 9), release()).is_some());
        assert!(newer(&Version::new(1, 3, 0), release()).is_none());
        assert!(newer(&Version::new(1, 4, 0), release()).is_none());
    }

    #[test]
    fn reads_the_published_checksum_line() {
        let hash = "a".repeat(64);
        let file = "ContainerDesktop-0.6.0-x64.msi";
        assert_eq!(parse_checksum(&format!("{hash}  {file}"), file), Some(hash.clone()));
        assert_eq!(parse_checksum(&format!("{}  *{file}\n", hash.to_uppercase()), file), Some(hash.clone()));
        assert_eq!(parse_checksum(&hash, file), Some(hash.clone()));
        assert_eq!(parse_checksum(&format!("{hash}  ContainerDesktop-0.5.0-x64.msi"), file), None);
        assert_eq!(parse_checksum("not-a-hash  ContainerDesktop-0.6.0-x64.msi", file), None);
        assert_eq!(parse_checksum("", file), None);
    }

    #[test]
    fn opt_out_skips_startup_and_manual_checks_do_not_enable_the_timer() {
        let updater = Updater::with_default(Version::new(1, 0, 0), None, false);
        assert!(!updater.snapshot().automatic);
        assert!(!updater.start_check(false));
        assert!(updater.start_check(true));
        assert!(!updater.snapshot().automatic);
        updater.busy.store(false, Ordering::SeqCst);
        assert!(!updater.start_check(false));
    }

    #[test]
    fn toggling_cancels_a_due_check_and_resumes_with_a_fresh_deadline() {
        let updater = Updater::with_default(Version::new(1, 0, 0), None, true);
        assert!(updater.snapshot().automatic);
        updater.next.send_replace(Some(UNIX_EPOCH));
        updater.set_automatic(false);
        assert!(!updater.start_check(false));
        let before = SystemTime::now();
        updater.set_automatic(true);
        assert!(updater.next.borrow().unwrap() >= before + FIRST_CHECK_AFTER);
        assert!(!updater.start_check(false));
        updater.next.send_replace(Some(UNIX_EPOCH));
        assert!(updater.start_check(false));
        assert!(updater.next.borrow().unwrap() >= before + CHECK_EVERY);
    }

    #[test]
    fn checks_every_22_to_24_hours() {
        assert_eq!(check_interval(0), Duration::from_secs(22 * 3600));
        assert_eq!(check_interval(7200), Duration::from_secs(24 * 3600));
        assert_eq!(check_interval(7201), Duration::from_secs(22 * 3600));
        for _ in 0..1000 {
            let wait = check_interval(random());
            assert!(wait >= Duration::from_secs(22 * 3600) && wait <= Duration::from_secs(24 * 3600));
        }
    }

    #[test]
    fn explains_the_installer_result() {
        assert!(msi_outcome(0, "0.6.0").ok);
        assert!(msi_outcome(0, "0.6.0").message.contains("0.6.0"));
        assert!(msi_outcome(3010, "0.6.0").message.contains("Restart Windows"));
        assert!(!msi_outcome(1602, "0.6.0").ok);
        assert!(msi_outcome(1602, "0.6.0").message.contains("cancelled"));
        assert!(msi_outcome(1603, "0.6.0").message.contains("1603"));
        assert!(outcome(0, "0.6.0").ok);
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(result_from_args(&args(&["app.exe", "--update-result", "1602"])), Some(1602));
        assert_eq!(result_from_args(&args(&["app.exe", "--update-result"])), None);
        assert_eq!(result_from_args(&args(&["app.exe"])), None);
    }

    /// Downloads a published installer and checks it, the way an update does. Needs the network:
    /// `cargo test -p containerdesktop -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn downloads_and_verifies_a_published_installer() {
        let json = client(Some(Duration::from_secs(20)))
            .unwrap()
            .get("https://api.github.com/repos/qxsch/ContainerDesktop/releases/tags/v0.5.0")
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let release = parse_release(&json, Edition::UiOnly).unwrap().expect("v0.5.0 has an installer");
        let dir = std::env::temp_dir().join(format!("cd-update-test-{}", std::process::id()));
        let mut calls = 0;
        let msi = fetch_installer(&release, &dir, &AtomicBool::new(false), |_, _| calls += 1).await.unwrap();
        assert_eq!(std::fs::metadata(&msi).unwrap().len(), release.info.size);
        assert!(calls > 0);
        assert!(!dir.join(format!("{}.part", release.msi_name)).exists());

        // A cancelled download leaves nothing behind.
        std::fs::remove_file(&msi).unwrap();
        let cancelled = fetch_installer(&release, &dir, &AtomicBool::new(true), |_, _| {}).await;
        assert_eq!(cancelled.unwrap_err(), CANCELLED);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        std::fs::remove_dir(&dir).unwrap();
    }
}
