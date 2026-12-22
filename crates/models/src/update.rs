use serde::{Deserialize, Serialize};

/// A newer release on GitHub that has a Windows installer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct UpdateRelease {
    /// "0.6.0", without the tag's "v".
    pub version: String,
    pub title: String,
    /// Release notes as Markdown.
    pub notes: String,
    /// The release page on GitHub.
    pub url: String,
    /// ISO 8601 time the release was published.
    pub published: String,
    /// Size of the MSI in bytes.
    pub size: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum UpdatePhase {
    #[default]
    Idle,
    Downloading,
    Verifying,
    /// The installer has started and the app is about to close.
    Installing,
}

/// How the last update went, reported once when the app starts after the installer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct UpdateOutcome {
    pub ok: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct UpdateStatus {
    /// The running version.
    pub current: String,
    /// Automatic release checks for this app session only.
    pub automatic: bool,
    pub available: Option<UpdateRelease>,
    /// When the last check that got an answer from GitHub finished (unix seconds). A check that
    /// does not get one changes nothing here.
    pub checked: Option<i64>,
    pub phase: UpdatePhase,
    /// Bytes of the installer downloaded so far, and its size.
    pub received: u64,
    pub total: u64,
    pub install_error: Option<String>,
    pub outcome: Option<UpdateOutcome>,
}

impl UpdateStatus {
    /// Downloading, checking or starting the installer, so the update cannot be started again.
    pub fn installing(&self) -> bool {
        matches!(self.phase, UpdatePhase::Downloading | UpdatePhase::Verifying | UpdatePhase::Installing)
    }
}
