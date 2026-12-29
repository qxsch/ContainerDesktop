//! Volume safety: clones, save points, backups, schedules and the jobs that run them.
//!
//! Everything here is scoped to one engine. Save points live in the engine as labelled volumes, backups are
//! archives in the app's own folder (or a registry), policies are kept next to them.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Labels that mark an engine volume as a save point the app keeps. Only volumes with the marker label *and* a
/// matching name are ever changed or removed by save point or retention code.
pub mod labels {
    pub const SAVEPOINT: &str = "dev.containerdesktop.savepoint";
    pub const ID: &str = "dev.containerdesktop.savepoint.id";
    pub const SOURCE: &str = "dev.containerdesktop.savepoint.source";
    pub const KIND: &str = "dev.containerdesktop.savepoint.kind";
    pub const CREATED: &str = "dev.containerdesktop.savepoint.created";
    pub const NOTE: &str = "dev.containerdesktop.savepoint.note";
    pub const CONSISTENCY: &str = "dev.containerdesktop.savepoint.consistency";
    pub const FLUSHED: &str = "dev.containerdesktop.savepoint.flushed";
    pub const QUIESCED: &str = "dev.containerdesktop.savepoint.quiesced";
}

/// A text the app must never print: a passphrase or a secret key.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(text: impl Into<String>) -> Self {
        Secret(text.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(***)")
    }
}

// ---------------------------------------------------------------- consistency

/// Docker writer state at capture (the snapshot or, without one, the copy). Other writers and application-level consistency cannot be inferred.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Consistency {
    /// Writers may have been changing files at capture time.
    #[default]
    Live,
    /// Containers writing to the volume were paused (frozen) during capture.
    Paused,
    /// Containers writing to the volume were stopped during capture.
    Stopped,
    /// No active Docker writer was detected.
    Idle,
}

impl Consistency {
    pub fn key(self) -> &'static str {
        match self {
            Consistency::Live => "live",
            Consistency::Paused => "paused",
            Consistency::Stopped => "stopped",
            Consistency::Idle => "idle",
        }
    }

    pub fn from_key(key: &str) -> Self {
        match key {
            "paused" => Consistency::Paused,
            "stopped" => Consistency::Stopped,
            "idle" => Consistency::Idle,
            _ => Consistency::Live,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum QuiesceMode {
    /// Copy while everything keeps running.
    #[default]
    None,
    /// Freeze the containers that write to the volume during capture.
    Pause,
    /// Stop the containers that write to the volume, capture, then start them again.
    Stop,
}

/// Commands run inside a container that has the volume mounted, so the application writes out what it holds in
/// memory (`sync`, `redis-cli save`, `psql -c CHECKPOINT` …) before capture and resumes after it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct QuiesceHook {
    /// A container name or id from the volume's users.
    pub container: String,
    /// Run through `sh -c` before the volume is frozen or stopped. A failure cancels the whole operation.
    #[serde(default)]
    pub before: String,
    /// Run through `sh -c` after the containers are running again. A failure is reported as a warning.
    #[serde(default)]
    pub after: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct QuiesceSpec {
    #[serde(default)]
    pub mode: QuiesceMode,
    #[serde(default)]
    pub hooks: Vec<QuiesceHook>,
}

impl QuiesceSpec {
    pub fn is_live(&self) -> bool {
        self.mode == QuiesceMode::None && self.hooks.is_empty()
    }

    pub fn validate(&self) -> Result<(), String> {
        for hook in &self.hooks {
            if hook.container.trim().is_empty() {
                return Err("Every flush command needs a container.".to_string());
            }
            if hook.before.trim().is_empty() && hook.after.trim().is_empty() {
                return Err(format!("The flush command for {} is empty.", hook.container));
            }
            if hook.before.len() > 2000 || hook.after.len() > 2000 {
                return Err("A flush command is limited to 2000 characters.".to_string());
            }
        }
        if self.hooks.len() > 16 {
            return Err("At most 16 flush commands are supported.".to_string());
        }
        Ok(())
    }
}

/// What really happened to the containers while a copy was made.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct CaptureInfo {
    pub consistency: Consistency,
    /// Every writer had a successful before-command.
    #[serde(default)]
    pub flushed: bool,
    /// Containers that were paused or stopped during the copy.
    #[serde(default)]
    pub containers: Vec<String>,
}

impl CaptureInfo {
    /// Whether the workflow met the writer and flush requirements, not a guarantee about application data.
    pub fn application_consistent(&self) -> bool {
        match self.consistency {
            Consistency::Live => false,
            Consistency::Paused => self.flushed,
            Consistency::Stopped | Consistency::Idle => true,
        }
    }

    pub fn label(&self) -> &'static str {
        match self.consistency {
            Consistency::Live => "Live copy",
            Consistency::Paused if self.flushed => "Paused, flushed",
            Consistency::Paused => "Paused",
            Consistency::Stopped => "Stopped",
            Consistency::Idle => "No active writers",
        }
    }
}

// ---------------------------------------------------------------- save points and clones

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SavePointKind {
    #[default]
    Manual,
    /// Taken by a schedule; retention may remove it.
    Scheduled,
    BeforeRestore,
    BeforeImport,
    /// Before the first change made in the Files tab.
    BeforeEdit,
    BeforeDelete,
}

impl SavePointKind {
    pub fn key(self) -> &'static str {
        match self {
            SavePointKind::Manual => "manual",
            SavePointKind::Scheduled => "scheduled",
            SavePointKind::BeforeRestore => "before_restore",
            SavePointKind::BeforeImport => "before_import",
            SavePointKind::BeforeEdit => "before_edit",
            SavePointKind::BeforeDelete => "before_delete",
        }
    }

    pub fn from_key(key: &str) -> Self {
        match key {
            "scheduled" => SavePointKind::Scheduled,
            "before_restore" => SavePointKind::BeforeRestore,
            "before_import" => SavePointKind::BeforeImport,
            "before_edit" => SavePointKind::BeforeEdit,
            "before_delete" => SavePointKind::BeforeDelete,
            _ => SavePointKind::Manual,
        }
    }

    /// Taken without the user asking for this one; kept only for a while.
    pub fn automatic(self) -> bool {
        !matches!(self, SavePointKind::Manual | SavePointKind::Scheduled)
    }

    pub fn label(self) -> &'static str {
        match self {
            SavePointKind::Manual => "Manual",
            SavePointKind::Scheduled => "Scheduled",
            SavePointKind::BeforeRestore => "Before restore",
            SavePointKind::BeforeImport => "Before import",
            SavePointKind::BeforeEdit => "Before edit",
            SavePointKind::BeforeDelete => "Before delete",
        }
    }
}

/// A copy of a volume kept inside the engine, as a labelled volume that the volume list hides.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SavePoint {
    pub id: String,
    /// The engine volume that holds the copy (`cdsp-…`).
    pub volume: String,
    /// The volume it was taken from.
    pub source: String,
    pub kind: SavePointKind,
    /// Unix seconds.
    pub created: i64,
    pub note: String,
    pub capture: CaptureInfo,
    /// The source volume still exists.
    pub source_exists: bool,
    /// Size in bytes when the engine reports it.
    #[serde(default)]
    pub size: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SavePointRequest {
    pub volume: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub quiesce: QuiesceSpec,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct CloneRequest {
    pub source: String,
    /// The new volume. It must not exist.
    pub name: String,
    #[serde(default)]
    pub quiesce: QuiesceSpec,
}

/// A container that has a volume mounted.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct VolumeUser {
    pub id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub running: bool,
    pub read_only: bool,
}

impl VolumeUser {
    pub fn writer(&self) -> bool {
        !self.read_only && (self.running || matches!(self.state.as_str(), "running" | "restarting" | "paused"))
    }
}

// ---------------------------------------------------------------- backups

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum BackupCompression {
    None,
    #[default]
    Gzip,
}

impl BackupCompression {
    pub fn label(self) -> &'static str {
        match self {
            BackupCompression::None => "None",
            BackupCompression::Gzip => "gzip",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum EncryptionKind {
    #[default]
    None,
    /// age with a passphrase.
    Passphrase,
    /// age to a public key; only the owner of the secret key can open it.
    Recipient,
}

/// How an archive is protected. Passphrases are used once and never stored.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EncryptionSpec {
    #[default]
    None,
    Passphrase { passphrase: Secret },
    Recipient { recipient: String },
}

impl EncryptionSpec {
    pub fn kind(&self) -> EncryptionKind {
        match self {
            EncryptionSpec::None => EncryptionKind::None,
            EncryptionSpec::Passphrase { .. } => EncryptionKind::Passphrase,
            EncryptionSpec::Recipient { .. } => EncryptionKind::Recipient,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        match self {
            EncryptionSpec::None => Ok(()),
            EncryptionSpec::Passphrase { passphrase } => {
                if passphrase.expose().chars().count() < 8 {
                    Err("A passphrase needs at least 8 characters.".to_string())
                } else {
                    Ok(())
                }
            }
            EncryptionSpec::Recipient { recipient } => check_age_recipient(recipient),
        }
    }
}

/// A cheap shape check of an age public key (`age1…`); the backend parses it properly.
pub fn check_age_recipient(text: &str) -> Result<(), String> {
    let text = text.trim();
    let ok = text.len() == 62 && text.starts_with("age1") && text.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    if ok {
        Ok(())
    } else {
        Err("An age public key starts with age1 and has 62 characters. Create one with “Generate key”.".to_string())
    }
}

/// Where a backup goes. At least one place is needed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupTarget {
    /// Keep the archive in the app's backup folder.
    #[serde(default = "yes")]
    pub local: bool,
    /// A registry repository such as `ghcr.io/me/volume-backups`; empty to skip. Uses the desktop registry settings.
    #[serde(default)]
    pub registry: String,
}

fn yes() -> bool {
    true
}

impl Default for BackupTarget {
    fn default() -> Self {
        BackupTarget { local: true, registry: String::new() }
    }
}

impl BackupTarget {
    pub fn validate(&self) -> Result<(), String> {
        if !self.local && self.registry.trim().is_empty() {
            return Err("Choose where the backup goes: the backup folder, a registry, or both.".to_string());
        }
        if !self.registry.trim().is_empty() {
            let parsed = backup_reference(&self.registry)?;
            if parsed.tag.is_some() || parsed.digest.is_some() {
                return Err("Enter the registry repository without a tag or digest. Each backup gets its own tag.".into());
            }
        }
        Ok(())
    }
}

fn backup_reference(text: &str) -> Result<crate::ImageRef, String> {
    let parsed = crate::parse_reference(text)?;
    if let Some((prefix, _)) = parsed.repository.split_once('/') {
        if (prefix.contains(['.', ':']) || prefix.bytes().any(|b| b.is_ascii_uppercase())) && !crate::registry::valid_host(prefix) {
            return Err("Invalid registry host or port.".into());
        }
    }
    Ok(parsed)
}

/// Restoring must select an explicit backup rather than implicitly pulling `latest`.
pub fn check_registry_reference(text: &str) -> Result<(), String> {
    let parsed = backup_reference(text)?;
    if parsed.digest.as_deref().is_some_and(|digest| !crate::registry::valid_digest(digest)) {
        return Err("Use a sha256 digest with 64 lowercase hex digits.".into());
    }
    if parsed.tag.is_some() == parsed.digest.is_some() {
        return Err("Include the backup tag or digest, not both.".into());
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum BackupOrigin {
    #[default]
    Manual,
    Schedule,
}

/// One backup the app made and still tracks.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct BackupRecord {
    pub id: String,
    pub volume: String,
    /// Unix seconds.
    pub created: i64,
    #[serde(default)]
    pub origin: BackupOrigin,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub compression: BackupCompression,
    #[serde(default)]
    pub encryption: EncryptionKind,
    /// The age public key the archive is encrypted to (not a secret).
    #[serde(default)]
    pub recipient: String,
    #[serde(default)]
    pub capture: CaptureInfo,
    /// Size of the stored archive.
    #[serde(default)]
    pub bytes: u64,
    /// Size of the volume's tar stream before compression and encryption.
    #[serde(default)]
    pub raw_bytes: u64,
    /// SHA-256 of the stored archive, checked before it is restored.
    #[serde(default)]
    pub sha256: String,
    /// The archive is still in the backup folder (computed when listing).
    #[serde(default)]
    pub local: bool,
    /// The registry reference the archive was pushed to; empty when it was not.
    #[serde(default)]
    pub registry: String,
    /// Engine context the backup was made on.
    #[serde(default)]
    pub context: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct BackupRequest {
    pub volume: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub compression: BackupCompression,
    #[serde(default)]
    pub encryption: EncryptionSpec,
    #[serde(default)]
    pub target: BackupTarget,
    #[serde(default)]
    pub quiesce: QuiesceSpec,
}

/// Writes a volume to a file in a folder the user picked (the Downloads folder when `dir` is empty). The file is never
/// overwritten and is not tracked, so retention never touches it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ExportRequest {
    pub volume: String,
    #[serde(default)]
    pub dir: String,
    #[serde(default)]
    pub compression: BackupCompression,
    #[serde(default)]
    pub encryption: EncryptionSpec,
    #[serde(default)]
    pub quiesce: QuiesceSpec,
}

/// An age key pair made for unattended encrypted backups. The secret key is shown once and never stored.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct KeyPair {
    pub recipient: String,
    pub identity: Secret,
}

// ---------------------------------------------------------------- restore and import

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RestoreSource {
    /// A save point of this engine, by id.
    SavePoint { id: String },
    /// A backup the app tracks, by id.
    Backup { id: String },
    /// An archive on this machine (`.tar`, `.tar.gz`, optionally age encrypted), recognised by content.
    File { path: String },
    /// A registry reference holding a backup the app pushed.
    Registry { reference: String },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum RestoreMode {
    /// Into a volume that does not exist yet; nothing is overwritten.
    #[default]
    New,
    /// Wipe the existing volume first, then restore. A save point of the old state is taken first and used to roll
    /// back when the restore fails.
    Replace,
    /// Restore on top of the existing files; files of the same name are overwritten. A save point is taken first.
    Merge,
}

impl RestoreMode {
    pub fn overwrites(self) -> bool {
        !matches!(self, RestoreMode::New)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RestoreRequest {
    pub source: RestoreSource,
    /// The volume to restore into (created for `New`).
    pub target: String,
    #[serde(default)]
    pub mode: RestoreMode,
    /// Containers that write to the target are stopped for the restore and started again. Without it the restore
    /// refuses while any of them is running.
    #[serde(default)]
    pub stop_users: bool,
    /// Required for `Replace` and `Merge`: the caller has shown what is overwritten.
    #[serde(default)]
    pub confirm_overwrite: bool,
    /// The passphrase, or the age secret key (`AGE-SECRET-KEY-1…`), of an encrypted archive.
    #[serde(default)]
    pub secret: Option<Secret>,
}

// ---------------------------------------------------------------- policies

/// Which of the two schedules a policy runs.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PlanKind {
    SavePoints,
    Backups,
}

/// What retention may remove: only items this plan created, newest first, never fewer than `keep_last`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct Retention {
    /// How many of the newest items always stay (at least 1).
    pub keep_last: u32,
    /// Older items beyond `keep_last` are removed after this many days; 0 keeps them until `keep_last` pushes them out.
    #[serde(default)]
    pub max_age_days: u32,
}

impl Default for Retention {
    fn default() -> Self {
        Retention { keep_last: 7, max_age_days: 0 }
    }
}

impl Retention {
    pub fn validate(&self) -> Result<(), String> {
        if self.keep_last == 0 || self.keep_last > 1000 {
            return Err("Keep between 1 and 1000 items.".to_string());
        }
        if self.max_age_days > 3650 {
            return Err("The maximum age is limited to 3650 days.".to_string());
        }
        Ok(())
    }
}

pub const MAX_EVERY_HOURS: u32 = 24 * 90;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SavePointPlan {
    #[serde(default)]
    pub enabled: bool,
    /// Hours between runs, counted from the last successful one while the app runs.
    pub every_hours: u32,
    #[serde(default)]
    pub retention: Retention,
}

impl Default for SavePointPlan {
    fn default() -> Self {
        SavePointPlan { enabled: false, every_hours: 24, retention: Retention::default() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupPlan {
    #[serde(default)]
    pub enabled: bool,
    pub every_hours: u32,
    #[serde(default)]
    pub retention: Retention,
    #[serde(default)]
    pub compression: BackupCompression,
    /// An age public key: scheduled backups cannot ask for a passphrase. Empty means not encrypted.
    #[serde(default)]
    pub recipient: String,
    #[serde(default)]
    pub target: BackupTarget,
}

impl Default for BackupPlan {
    fn default() -> Self {
        BackupPlan {
            enabled: false,
            every_hours: 24,
            retention: Retention::default(),
            compression: BackupCompression::Gzip,
            recipient: String::new(),
            target: BackupTarget::default(),
        }
    }
}

/// Save points taken automatically before a change that cannot be undone by the engine.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct BeforeChange {
    /// Take one before the first change in the Files tab, before the volume is deleted, and (always) before a restore
    /// or import overwrites it.
    #[serde(default)]
    pub enabled: bool,
    /// How many automatic save points of this volume stay.
    pub keep: u32,
}

impl Default for BeforeChange {
    fn default() -> Self {
        BeforeChange { enabled: false, keep: 5 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct VolumePolicy {
    pub volume: String,
    #[serde(default)]
    pub savepoints: SavePointPlan,
    #[serde(default)]
    pub backups: BackupPlan,
    #[serde(default)]
    pub before_change: BeforeChange,
    /// How scheduled runs quiesce the containers.
    #[serde(default)]
    pub quiesce: QuiesceSpec,
}

impl VolumePolicy {
    pub fn new(volume: &str) -> Self {
        VolumePolicy { volume: volume.to_string(), ..Default::default() }
    }

    pub fn validate(&self) -> Result<(), String> {
        if !crate::valid_object_name(&self.volume) || self.volume.len() > 200 || is_save_point_volume(&self.volume) {
            return Err("Choose an ordinary volume for this policy.".to_string());
        }
        for (what, every) in [("save points", self.savepoints.every_hours), ("backups", self.backups.every_hours)] {
            if every == 0 || every > MAX_EVERY_HOURS {
                return Err(format!("Run {what} every 1 to {MAX_EVERY_HOURS} hours."));
            }
        }
        self.savepoints.retention.validate()?;
        self.backups.retention.validate()?;
        if self.before_change.keep == 0 || self.before_change.keep > 100 {
            return Err("Keep between 1 and 100 automatic save points.".to_string());
        }
        if !self.backups.recipient.trim().is_empty() {
            check_age_recipient(&self.backups.recipient)?;
        }
        self.backups.target.validate()?;
        self.quiesce.validate()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PlanStatus {
    /// Unix seconds of the last attempt.
    #[serde(default)]
    pub last_run: Option<i64>,
    #[serde(default)]
    pub last_ok: Option<i64>,
    /// Why the last attempt failed; empty after a success.
    #[serde(default)]
    pub last_error: String,
    /// When the next run is due (only while the plan is on).
    #[serde(default)]
    pub next_run: Option<i64>,
    #[serde(default)]
    pub running: bool,
    #[serde(default)]
    pub failures: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PolicyView {
    pub policy: VolumePolicy,
    pub savepoints: PlanStatus,
    pub backups: PlanStatus,
}

// ---------------------------------------------------------------- jobs

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum VolumeJobKind {
    #[default]
    Clone,
    SavePoint,
    Restore,
    Import,
    Export,
    Backup,
    /// Retention removing old save points or backups.
    Cleanup,
    /// Starting containers an interrupted quiesce left paused or stopped.
    Recovery,
}

impl VolumeJobKind {
    pub fn label(self) -> &'static str {
        match self {
            VolumeJobKind::Clone => "Clone",
            VolumeJobKind::SavePoint => "Save point",
            VolumeJobKind::Restore => "Restore",
            VolumeJobKind::Import => "Import",
            VolumeJobKind::Export => "Export",
            VolumeJobKind::Backup => "Backup",
            VolumeJobKind::Cleanup => "Cleanup",
            VolumeJobKind::Recovery => "Recovery",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum VolumeJobState {
    #[default]
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

/// A volume operation. It runs in the backend, so it goes on when the window navigates away; its state is pushed on
/// `events::VOLUME_JOB` and can be read again with `volume_jobs`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct VolumeJob {
    pub id: String,
    pub kind: VolumeJobKind,
    /// The volume it works on.
    pub volume: String,
    pub title: String,
    pub state: VolumeJobState,
    /// What it is doing now.
    pub phase: String,
    /// Bytes processed so far.
    pub bytes: u64,
    /// Expected total, when known.
    #[serde(default)]
    pub total: Option<u64>,
    /// Unix milliseconds.
    pub started_ms: i64,
    #[serde(default)]
    pub finished_ms: Option<i64>,
    /// Why it failed.
    #[serde(default)]
    pub error: String,
    /// Things that went wrong without failing the job, such as a container that did not start again.
    #[serde(default)]
    pub warnings: Vec<String>,
    /// What it produced: a path, a volume, an id.
    #[serde(default)]
    pub result: String,
    /// Started by a schedule.
    #[serde(default)]
    pub scheduled: bool,
    #[serde(default)]
    pub cancellable: bool,
    /// Steps taken, oldest first (the last 40).
    #[serde(default)]
    pub log: Vec<String>,
}

impl VolumeJob {
    pub fn running(&self) -> bool {
        self.state == VolumeJobState::Running
    }
}

/// Shows an engine volume as the user knows it: save point volumes are hidden from the volume list.
pub fn is_save_point_volume(name: &str) -> bool {
    name.strip_prefix("cdsp-").is_some_and(|id| id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_never_print() {
        let request = RestoreRequest {
            source: RestoreSource::File { path: "x.tar".into() },
            target: "data".into(),
            mode: RestoreMode::New,
            stop_users: false,
            confirm_overwrite: false,
            secret: Some(Secret::new("hunter2 hunter2")),
        };
        assert!(!format!("{request:?}").contains("hunter2"));
        let spec = EncryptionSpec::Passphrase { passphrase: Secret::new("correct horse battery") };
        assert!(!format!("{spec:?}").contains("correct horse"));
        let json = serde_json::to_string(&spec).unwrap();
        assert_eq!(serde_json::from_str::<EncryptionSpec>(&json).unwrap(), spec);
    }

    #[test]
    fn backups_need_a_repository_and_restore_needs_an_explicit_version() {
        let destination = |registry: &str| BackupTarget { local: false, registry: registry.into() }.validate();
        for repo in ["ghcr.io/me/volume-backups", "localhost:5000/backups", "registry.example.com:5443/a/b"] {
            assert!(destination(repo).is_ok(), "{repo}");
            assert!(check_registry_reference(repo).is_err());
            assert!(check_registry_reference(&format!("{repo}:tag")).is_ok());
            assert!(destination(&format!("{repo}:tag")).is_err());
        }
        assert!(check_registry_reference(&format!("me/backups@sha256:{}", "a".repeat(64))).is_ok());
        for bad in ["", "-v /:/host", "--help", "a b/c", "/abs/path", "GHCR.io/Me/x", "a//b", "a/../b", "x/y;rm", "../x", "a@b@c", "me/backups@sha256:abcd", "localhost:99999/a:v"] {
            assert!(destination(bad).is_err(), "{bad}");
            assert!(check_registry_reference(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn recipients_have_the_age_shape() {
        assert!(check_age_recipient("age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p").is_ok());
        assert!(check_age_recipient("age1short").is_err());
        assert!(check_age_recipient("AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ").is_err());
    }

    #[test]
    fn only_the_newest_policy_shape_validates() {
        let mut policy = VolumePolicy::new("data");
        assert!(policy.validate().is_ok());
        policy.savepoints.retention.keep_last = 0;
        assert!(policy.validate().unwrap_err().contains("1 and 1000"));
        policy.savepoints.retention.keep_last = 3;
        policy.backups.target = BackupTarget { local: false, registry: String::new() };
        assert!(policy.validate().unwrap_err().contains("where the backup goes"));
        policy.backups.target = BackupTarget::default();
        policy.backups.recipient = "not a key".into();
        assert!(policy.validate().is_err());
    }

    #[test]
    fn capture_tells_live_copies_from_quiesced_ones() {
        let live = CaptureInfo::default();
        assert!(!live.application_consistent());
        assert_eq!(live.label(), "Live copy");
        let frozen = CaptureInfo { consistency: Consistency::Paused, flushed: false, containers: vec!["db".into()] };
        assert!(!frozen.application_consistent());
        let flushed = CaptureInfo { flushed: true, ..frozen };
        assert!(flushed.application_consistent());
        assert!(CaptureInfo { consistency: Consistency::Stopped, ..Default::default() }.application_consistent());
        assert!(QuiesceSpec::default().is_live());
    }

    #[test]
    fn save_point_volumes_are_recognised_by_name() {
        assert!(is_save_point_volume("cdsp-0123456789abcdef"));
        assert!(!is_save_point_volume("cdsp-0123456789ABCDEF"));
        assert!(!is_save_point_volume("cdsp-short"));
        assert!(!is_save_point_volume("data"));
    }
}
