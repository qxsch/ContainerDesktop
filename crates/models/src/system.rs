//! Kubernetes (opt-in k3s cluster), terminal sessions, Rancher Desktop control, WSL resources
//! and app preferences.

use serde::{Deserialize, Serialize};

// ----- terminal -----

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ExecOutput {
    pub session: String,
    /// Raw terminal bytes, base64 encoded.
    pub data: String,
    pub ended: bool,
    pub exit_code: Option<i64>,
}

// ----- Kubernetes -----

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum KubeState {
    /// No cluster container exists.
    #[default]
    Absent,
    Stopped,
    Starting,
    Running,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct KubeStatus {
    pub state: KubeState,
    pub version: String,
    pub image: String,
    pub api_endpoint: String,
    pub ingress_http: String,
    pub node_ready: bool,
    pub kubeconfig_path: String,
    pub kubeconfig_written: bool,
    pub kubeconfig_merged: bool,
    pub context_name: String,
    pub data_volume: bool,
    pub image_present: bool,
    /// Human readable step while the cluster is being created or started.
    pub progress: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct KubeNode {
    pub name: String,
    pub ready: bool,
    pub roles: String,
    pub version: String,
    pub cpu: String,
    pub memory: String,
    pub internal_ip: String,
    pub created: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct KubePod {
    pub namespace: String,
    pub name: String,
    pub ready: String,
    pub phase: String,
    pub restarts: u32,
    pub node: String,
    pub ip: String,
    pub created: String,
    pub containers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct KubeDeployment {
    pub namespace: String,
    pub name: String,
    pub desired: u32,
    pub ready: u32,
    pub available: u32,
    pub images: Vec<String>,
    pub created: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct KubeService {
    pub namespace: String,
    pub name: String,
    pub kind: String,
    pub cluster_ip: String,
    pub ports: String,
    pub node_ports: Vec<u16>,
    pub created: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct KubeOverview {
    pub nodes: Vec<KubeNode>,
    pub namespaces: Vec<String>,
    pub pods: Vec<KubePod>,
    pub deployments: Vec<KubeDeployment>,
    pub services: Vec<KubeService>,
}

// ----- k3s releases -----

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum KubeReleaseSource {
    /// The list compiled into the app, used when the release feed was never reachable.
    #[default]
    BuiltIn,
    /// Downloaded from the k3s release channel feed just now.
    Online,
    /// An earlier download, kept on disk.
    Cached,
}

/// Which k3s versions can be installed. Tags are Docker image tags such as `v1.37.4-k3s1`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct KubeReleases {
    /// The newest release of the k3s stable channel.
    pub recommended: String,
    /// Offered for new clusters: the newest release of the most recent minor versions, newest first.
    pub offered: Vec<String>,
    /// The newest release of every minor version the feed knows, newest first. Used for upgrades.
    pub latest_per_minor: Vec<String>,
    pub source: KubeReleaseSource,
    /// Unix seconds of the download the list comes from.
    pub fetched_at: Option<i64>,
    /// Why the release feed could not be read, when it could not.
    pub error: Option<String>,
}

/// A k3s release such as `v1.37.4-k3s1` (image tag) or `v1.37.4+k3s1` (release name).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct K3sVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    pub build: u32,
}

impl K3sVersion {
    /// Parses a release name or image tag. Release candidates and other pre-releases are rejected.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim().strip_prefix('v')?;
        let (core, build) = text.rsplit_once("k3s")?;
        let core = core.strip_suffix('-').or_else(|| core.strip_suffix('+'))?;
        let mut parts = core.split('.').map(|p| p.parse::<u32>().ok());
        let (major, minor, patch) = (parts.next()??, parts.next()??, parts.next()??);
        if parts.next().is_some() {
            return None;
        }
        Some(K3sVersion { major, minor, patch, build: build.parse().ok()? })
    }

    /// The Docker image tag, for example `v1.37.4-k3s1`.
    pub fn tag(&self) -> String {
        format!("v{}.{}.{}-k3s{}", self.major, self.minor, self.patch, self.build)
    }

    /// Short form for people, for example `1.37.4`.
    pub fn display(&self) -> String {
        if self.build > 1 {
            format!("{}.{}.{} (k3s{})", self.major, self.minor, self.patch, self.build)
        } else {
            format!("{}.{}.{}", self.major, self.minor, self.patch)
        }
    }

    pub fn same_minor(&self, other: &K3sVersion) -> bool {
        self.major == other.major && self.minor == other.minor
    }
}

/// Short form of a tag for people; falls back to the tag itself.
pub fn k3s_display(tag: &str) -> String {
    K3sVersion::parse(tag).map(|v| v.display()).unwrap_or_else(|| tag.to_string())
}

/// Whether a cluster on `current` may move to `target`. Kubernetes supports upgrading one minor
/// version at a time and never downgrading.
pub fn kube_check_upgrade(current: &str, target: &str) -> Result<(), String> {
    let cur = K3sVersion::parse(current).ok_or_else(|| format!("unknown cluster version {current}"))?;
    let new = K3sVersion::parse(target).ok_or_else(|| format!("unknown k3s version {target}"))?;
    if new == cur {
        return Err(format!("the cluster already runs {}", cur.display()));
    }
    if new < cur {
        return Err(format!("the cluster runs {}; downgrading to {} is not supported", cur.display(), new.display()));
    }
    if new.major != cur.major || new.minor > cur.minor + 1 {
        return Err(format!(
            "upgrade one minor version at a time: from {} go to {}.{} first",
            cur.display(),
            cur.major,
            cur.minor + 1
        ));
    }
    Ok(())
}

/// Versions a cluster on `current` can move to directly, newest last: the newest patch of its own
/// minor version and the newest release of the next minor version.
pub fn kube_upgrade_targets(current: &str, latest_per_minor: &[String]) -> Vec<String> {
    let Some(cur) = K3sVersion::parse(current) else { return Vec::new() };
    let known: Vec<K3sVersion> = latest_per_minor.iter().filter_map(|t| K3sVersion::parse(t)).collect();
    let newest = |minor: u32| known.iter().filter(|v| v.major == cur.major && v.minor == minor && **v > cur).max().copied();
    [newest(cur.minor), newest(cur.minor + 1)].into_iter().flatten().map(|v| v.tag()).collect()
}

// ----- Rancher Desktop -----

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum RdPhase {
    #[default]
    Unknown,
    /// Rancher Desktop is missing; for the bundled backend, WSL is missing.
    NotInstalled,
    /// The application is not running.
    Stopped,
    Starting,
    Running,
    Stopping,
}

/// Which engine host the app controls.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    /// Rancher Desktop (or another engine the user runs), started and stopped through `rdctl`.
    #[default]
    Rancher,
    /// The backend that the full installer ships: a WSL 2 distribution the app manages itself.
    Bundled,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct RdStatus {
    #[serde(default)]
    pub kind: BackendKind,
    pub installed: bool,
    pub path: String,
    pub version: String,
    pub phase: RdPhase,
    pub app_running: bool,
    /// Raw `vmState` reported by Rancher Desktop, when it answers.
    pub backend_state: Option<String>,
    pub container_engine: Option<String>,
    /// An operation started from this app is still in progress.
    pub busy: Option<String>,
    pub last_error: Option<String>,
    /// Bundled backend: WSL itself is not installed on this PC.
    #[serde(default)]
    pub needs_wsl: bool,
    /// Bundled backend: the `container-desktop` WSL distribution exists, with the images and volumes in it.
    #[serde(default)]
    pub distro_present: bool,
    /// Bundled backend: the data disk, once it exists.
    #[serde(default)]
    pub data_disk: Option<DataDisk>,
}

/// How close the bundled backend's data disk is to its limit, or the Windows drive under it to full.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Default)]
#[serde(rename_all = "snake_case")]
pub enum DiskLevel {
    #[default]
    Ok,
    /// Worth knowing: 80% of the limit used, or the Windows drive has less space left than the disk may still take.
    Notice,
    /// Act soon: 90% of the limit used or less than 5 GiB left on the disk, or less than 10 GiB on the Windows drive.
    Warn,
}

/// What a data disk warning is about: raising the limit helps with the first, only freeing space with the second
/// (`WindowsDrive` is the drive that holds the data disk, on macOS the Mac's disk; the name stays for the wire format).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DiskCause {
    DataDisk,
    WindowsDrive,
}

/// The data disk of the bundled backend: a dynamic VHDX that grows up to `limit` bytes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct DataDisk {
    pub path: String,
    /// The size the disk can grow to (its virtual size).
    pub limit: u64,
    /// The space its file takes on the Windows drive now.
    pub file_size: u64,
    /// Bytes in use and still free in its file system, known while the engine runs (and kept after it stops).
    pub used: Option<u64>,
    pub available: Option<u64>,
    /// Free space on the Windows drive that holds the disk.
    pub host_free: Option<u64>,
    #[serde(default)]
    pub level: DiskLevel,
    /// Why `level` is not `Ok`, in a sentence.
    pub reason: Option<String>,
    pub cause: Option<DiskCause>,
}

const GIB: u64 = 1 << 30;

/// The drive that holds the data disk, the way the backend's sentences name it.
pub const HOST_DRIVE: &str = if cfg!(target_os = "macos") { "Mac's disk" } else { "Windows drive" };

impl DataDisk {
    /// Rates how full the disk and the Windows drive are, see [`DiskLevel`].
    pub fn assess(&mut self) {
        let mut found: (DiskLevel, Option<(String, DiskCause)>) = (DiskLevel::Ok, None);
        let mut raise = |to: DiskLevel, why: String, cause: DiskCause| {
            if to > found.0 {
                found = (to, Some((why, cause)));
            }
        };
        if let (Some(used), Some(available)) = (self.used, self.available) {
            let total = used + available;
            let percent = if total == 0 { 0 } else { used * 100 / total };
            let why = format!("The data disk is {percent}% full: {} left of its {} limit.", gib(available), gib(self.limit));
            if percent >= 90 || available < 5 * GIB {
                raise(DiskLevel::Warn, why, DiskCause::DataDisk);
            } else if percent >= 80 {
                raise(DiskLevel::Notice, why, DiskCause::DataDisk);
            }
        }
        if let Some(free) = self.host_free {
            let headroom = self.limit.saturating_sub(self.file_size);
            if free < 10 * GIB {
                raise(DiskLevel::Warn, format!("Only {} are left on the {HOST_DRIVE} with the data disk.", gib(free)), DiskCause::WindowsDrive);
            } else if free < headroom {
                raise(
                    DiskLevel::Notice,
                    format!("The {HOST_DRIVE} has {} free, less than the {} the data disk may still grow by.", gib(free), gib(headroom)),
                    DiskCause::WindowsDrive,
                );
            }
        }
        self.level = found.0;
        (self.reason, self.cause) = match found.1 {
            Some((why, cause)) => (Some(why), Some(cause)),
            None => (None, None),
        };
    }
}

/// `12.3 GiB`, the way the disk warnings show sizes.
pub fn gib(bytes: u64) -> String {
    let value = (bytes as f64 / GIB as f64 * 10.0).round() / 10.0;
    if value >= 100.0 || value.fract() == 0.0 {
        format!("{value:.0} GiB")
    } else {
        format!("{value:.1} GiB")
    }
}

// ----- WSL resources -----

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct WslSettings {
    /// Unset means WSL picks (50% of host memory).
    pub memory_mb: Option<u64>,
    /// Unset means all logical processors.
    pub processors: Option<u32>,
    /// Unset means WSL picks (25% of host memory); `Some(0)` turns swap off.
    pub swap_mb: Option<u64>,
    /// `disabled`, `gradual` or `dropcache`.
    pub auto_memory_reclaim: Option<String>,
    pub sparse_vhd: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct VmDisk {
    pub name: String,
    pub path: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WslResources {
    pub config_path: String,
    pub config_exists: bool,
    pub settings: WslSettings,
    pub host_cpus: u32,
    pub host_memory: u64,
    pub disks: Vec<VmDisk>,
    /// What runs the VM and its version: WSL on Windows, Lima or Rancher Desktop on macOS.
    pub wsl_version: String,
    /// Whether this app can change the limits. On macOS it can for its own backend and for Rancher Desktop; other
    /// engines keep their limits in their own settings.
    #[serde(default = "yes")]
    pub editable: bool,
    /// Where the limits are kept and when they apply, when that differs from `.wslconfig`.
    #[serde(default)]
    pub note: Option<String>,
    /// What "automatic" means, when the app picks it rather than WSL.
    #[serde(default)]
    pub auto_processors: Option<u32>,
    #[serde(default)]
    pub auto_memory_mb: Option<u64>,
}

fn yes() -> bool {
    true
}

impl Default for WslResources {
    fn default() -> Self {
        Self {
            config_path: String::new(),
            config_exists: false,
            settings: WslSettings::default(),
            host_cpus: 0,
            host_memory: 0,
            disks: Vec::new(),
            wsl_version: String::new(),
            editable: true,
            note: None,
            auto_processors: None,
            auto_memory_mb: None,
        }
    }
}

// ----- app preferences kept by the shell -----

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AppPrefs {
    /// Closing the window keeps the app running in the tray.
    pub close_to_tray: bool,
    /// While the window is hidden in the tray, live statistics and periodic refreshes stop.
    pub pause_stats_in_tray: bool,
}

impl Default for AppPrefs {
    fn default() -> Self {
        Self { close_to_tray: true, pause_stats_in_tray: true }
    }
}

/// The app theme as the native window needs it, so the title bar matches the UI.
/// Colours are `#rrggbb`, resolved from the stylesheet's tokens.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct WindowTheme {
    /// `dark`, `light` or `system`.
    pub mode: String,
    /// Whether the resolved theme is dark.
    pub dark: bool,
    pub caption: String,
    pub text: String,
    pub border: String,
    pub background: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tags(list: &[&str]) -> Vec<String> {
        list.iter().map(|t| t.to_string()).collect()
    }

    #[test]
    fn prefs_saved_before_a_setting_existed_keep_their_values() {
        let prefs: AppPrefs = serde_json::from_str(r#"{ "close_to_tray": false }"#).unwrap();
        assert_eq!(prefs, AppPrefs { close_to_tray: false, pause_stats_in_tray: true });
    }

    #[test]
    fn parses_tags_and_release_names_but_not_prereleases() {
        let v = K3sVersion::parse("v1.37.4-k3s1").unwrap();
        assert_eq!(v, K3sVersion { major: 1, minor: 37, patch: 4, build: 1 });
        assert_eq!(K3sVersion::parse("v1.37.4+k3s1"), Some(v));
        assert_eq!(K3sVersion::parse("v1.30.14+k3s2").unwrap().tag(), "v1.30.14-k3s2");
        assert_eq!(K3sVersion::parse("v1.30.14+k3s2").unwrap().display(), "1.30.14 (k3s2)");
        assert_eq!(K3sVersion::parse("v1.18.2-rc3+k3s1"), None);
        assert_eq!(K3sVersion::parse("1.37.4-k3s1"), None);
        assert_eq!(K3sVersion::parse("latest"), None);
        assert!(K3sVersion::parse("v1.37.10-k3s1") > K3sVersion::parse("v1.37.9-k3s1"));
    }

    #[test]
    fn upgrades_move_forward_one_minor_at_a_time() {
        assert!(kube_check_upgrade("v1.36.8-k3s1", "v1.36.9-k3s1").is_ok());
        assert!(kube_check_upgrade("v1.36.8-k3s1", "v1.37.4-k3s1").is_ok());
        assert!(kube_check_upgrade("v1.36.8-k3s1", "v1.36.8-k3s2").is_ok());
        assert!(kube_check_upgrade("v1.35.12-k3s1", "v1.37.4-k3s1").unwrap_err().contains("1.36 first"));
        assert!(kube_check_upgrade("v1.37.4-k3s1", "v1.36.8-k3s1").unwrap_err().contains("downgrading"));
        assert!(kube_check_upgrade("v1.37.4-k3s1", "v1.37.4-k3s1").unwrap_err().contains("already runs"));
    }

    #[test]
    fn upgrade_targets_are_the_newest_patch_and_the_next_minor() {
        let feed = tags(&["v1.38.1-k3s1", "v1.37.5-k3s1", "v1.36.9-k3s1", "v1.35.12-k3s1"]);
        assert_eq!(kube_upgrade_targets("v1.36.8-k3s1", &feed), tags(&["v1.36.9-k3s1", "v1.37.5-k3s1"]));
        assert_eq!(kube_upgrade_targets("v1.37.5-k3s1", &feed), tags(&["v1.38.1-k3s1"]));
        assert!(kube_upgrade_targets("v1.38.1-k3s1", &feed).is_empty());
        assert!(kube_upgrade_targets("custom", &feed).is_empty());
    }

    #[test]
    fn rates_how_full_the_data_disk_and_the_windows_drive_are() {
        let rate = |used: u64, available: u64, file_size: u64, host_free: u64| {
            let mut disk = DataDisk {
                limit: 64 * GIB,
                file_size: file_size * GIB,
                used: Some(used * GIB),
                available: Some(available * GIB),
                host_free: Some(host_free * GIB),
                ..Default::default()
            };
            disk.assess();
            (disk.level, disk.reason.unwrap_or_default())
        };
        let cause = |used: u64, available: u64, host_free: u64| {
            let mut disk = DataDisk { limit: 64 * GIB, file_size: (used + 1) * GIB, used: Some(used * GIB), available: Some(available * GIB), host_free: Some(host_free * GIB), ..Default::default() };
            disk.assess();
            disk.cause
        };
        assert_eq!(cause(10, 53, 400), None);
        assert_eq!(cause(57, 6, 400), Some(DiskCause::DataDisk));
        assert_eq!(cause(10, 53, 8), Some(DiskCause::WindowsDrive));
        assert_eq!(rate(10, 53, 11, 400).0, DiskLevel::Ok);
        assert_eq!(rate(51, 12, 52, 400), (DiskLevel::Notice, "The data disk is 80% full: 12 GiB left of its 64 GiB limit.".into()));
        assert_eq!(rate(57, 6, 58, 400).0, DiskLevel::Warn);
        // A big limit, but less than 5 GiB left: a warning even below 90%.
        let mut big = DataDisk { limit: 64 * GIB, used: Some(30 * GIB), available: Some(4 * GIB), ..Default::default() };
        big.assess();
        assert_eq!(big.level, DiskLevel::Warn);
        // The Windows drive: less free than the disk may still grow by, then less than 10 GiB.
        assert_eq!(rate(10, 53, 11, 40), (DiskLevel::Notice, format!("The {HOST_DRIVE} has 40 GiB free, less than the 53 GiB the data disk may still grow by.")));
        assert_eq!(rate(10, 53, 11, 8), (DiskLevel::Warn, format!("Only 8 GiB are left on the {HOST_DRIVE} with the data disk.")));
        // The first pressing reason is the one shown.
        assert_eq!(rate(58, 5, 59, 8).0, DiskLevel::Warn);
        assert!(rate(58, 5, 59, 8).1.starts_with("The data disk is 92% full"));
        // Stopped since the app started: only the file and the drive are known.
        let mut stopped = DataDisk { limit: 64 * GIB, file_size: 3 * GIB, host_free: Some(300 * GIB), ..Default::default() };
        stopped.assess();
        assert_eq!(stopped.level, DiskLevel::Ok);
    }

    #[test]
    fn shows_sizes_in_gib() {
        assert_eq!(gib(64 * GIB), "64 GiB");
        assert_eq!(gib(GIB + GIB / 2), "1.5 GiB");
        assert_eq!(gib(64 * GIB - 1), "64 GiB");
        assert_eq!(gib(250 * GIB + GIB / 3), "250 GiB");
    }
}
