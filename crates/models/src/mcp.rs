//! The adapter can only send Call. Admin is exclusive to the desktop's Tauri bridge.
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MAX_REQUEST: usize = 64 * 1024;
pub const MAX_RESPONSE: usize = 512 * 1024;
pub const LOCAL: &str = "desktop";

/// The stdio adapter, next to the app's executable.
pub const ADAPTER: &str = if cfg!(target_os = "macos") {
    "cd-mcp"
} else {
    "cd-mcp.exe"
};

/// The broker's Unix socket, in the app's data folder.
#[cfg(target_os = "macos")]
pub fn pipe_name() -> String {
    let home = std::env::var("HOME").unwrap_or_default();
    format!("{home}/Library/Application Support/dev.qxsch.containerdesktop/mcp/{SOCKET}")
}

/// The socket's name in the broker's folder on macOS.
pub const SOCKET: &str = "mcp.sock";

#[cfg(not(target_os = "macos"))]
pub fn pipe_name() -> String {
    let user = std::env::var("USERNAME").unwrap_or_default();
    format!(
        r"\\.\pipe\dev.qxsch.containerdesktop.mcp.v1.{}",
        user.to_lowercase()
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "tool",
    content = "arguments",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Call {
    EnvironmentStatus {},
    ProjectList {},
    ProjectInspect {
        project: String,
    },
    ProjectDiagnose {
        project: String,
    },
    ProjectLogs {
        project: String,
        service: Option<String>,
        filter: Option<String>,
        tail: Option<u32>,
    },
    ImageAnalyze {
        project: String,
        image: String,
    },
    ProjectStats {
        project: String,
    },
    ProjectEvents {
        project: String,
        service: Option<String>,
        limit: Option<u32>,
        since: Option<u64>,
    },
    ProjectPreflight {
        project: String,
    },
    ProjectTopology {
        project: String,
    },
    ProjectNetworkFindings {
        project: String,
    },
    ProjectStorage {
        project: String,
    },
    ProjectBuilds {
        project: String,
    },
    BuildInspect {
        project: String,
        build: String,
    },
    ShowInDesktop {
        project: String,
        page: String,
    },
    ImagePackages {
        project: String,
        image: String,
    },
    ImageSbom {
        project: String,
        image: String,
    },
    ImageScanReport {
        project: String,
        image: String,
    },
    ImageCompare {
        project: String,
        image: String,
        other: String,
    },
    ImageEfficiency {
        project: String,
        image: String,
    },
    StorageReport {
        project: String,
    },
    RegistryManifest {
        project: String,
        image: String,
    },
    ContainerStart {
        project: String,
        container: String,
    },
    ContainerStop {
        project: String,
        container: String,
    },
    ContainerRestart {
        project: String,
        container: String,
    },
    ServiceRestart {
        project: String,
        service: String,
    },
    ComposePreview {
        project: String,
    },
    ComposeApply {
        project: String,
        preview: String,
    },
    ImagePull {
        project: String,
        image: String,
    },
    ImageBuild {
        project: String,
        image: String,
    },
    SandboxCreateFromProfile {
        project: String,
        profile: String,
    },
    SandboxCreate {
        project: String,
        profile: String,
    },
    SandboxStart {
        sandbox: String,
    },
    SandboxStop {
        sandbox: String,
    },
    SandboxCapabilities {
        sandbox: String,
    },
    SandboxStatus {
        sandbox: String,
    },
    SandboxUpload {
        sandbox: String,
        local: String,
        guest: String,
    },
    SandboxDownload {
        sandbox: String,
        guest: String,
        local: String,
    },
    SandboxNetworkStatus {
        sandbox: String,
    },
    SandboxNetworkEvents {
        sandbox: String,
        cursor: Option<u64>,
    },
    SandboxSnapshotCreate {
        sandbox: String,
    },
    SandboxSnapshotRestore {
        sandbox: String,
    },
    SandboxExec {
        sandbox: String,
        argv: Vec<String>,
        timeout: Option<u64>,
    },
    /// Forwarded guest MCP tools of a handed-over sandbox: `{"revision","tools":[..]}`.
    SandboxGuestTools {
        sandbox: String,
        /// Background polls set this so they never keep the sandbox busy: the guest is only
        /// contacted for its first listing after a start and for servers that announced changes.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        passive: bool,
    },
    /// Call one forwarded guest MCP tool. Returns the guest's `CallToolResult`.
    SandboxGuestCall {
        sandbox: String,
        server: String,
        tool: String,
        #[serde(default)]
        arguments: serde_json::Map<String, Value>,
    },
    SandboxInspect {
        sandbox: String,
    },
    SandboxDiff {
        sandbox: String,
    },
    SandboxDestroy {
        sandbox: String,
    },
    VerifyRun {
        project: String,
        recipe: String,
        source: Option<Source>,
    },
    VerifyStatus {
        job: String,
    },
    VerifyCompare {
        baseline: String,
        candidate: String,
    },
    VerifyCancel {
        job: String,
    },
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum Source {
    #[default]
    WorkingTree,
    Head,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Once,
    Session,
    Always,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Admin {
    Enable {
        enabled: bool,
    },
    Pair {
        name: String,
    },
    Forget {
        client: String,
    },
    Share {
        client: String,
        project: String,
        root: String,
        logs: bool,
        #[serde(default)]
        access: ProjectAccess,
    },
    Unshare {
        client: String,
        project: String,
    },
    ClearApprovals {
        client: String,
    },
    Decide {
        job: String,
        decision: Decision,
    },
    Run {
        project: String,
        recipe: String,
        source: Source,
    },
    Cancel {
        job: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Client {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub connections: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Share {
    pub client: String,
    pub project: String,
    pub root: String,
    pub endpoint: String,
    pub logs: bool,
    #[serde(default)]
    pub access: ProjectAccess,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ProjectAccess {
    pub reports: bool,
    pub operations: bool,
    pub registry: bool,
    pub run_recipes: bool,
    pub jobs_only: bool,
    /// Installed profile name to approved effective configuration and runtime identity.
    pub job_profiles: std::collections::BTreeMap<String, String>,
    pub idle_minutes: u32,
}

impl Default for ProjectAccess {
    fn default() -> Self {
        Self {
            reports: false,
            operations: false,
            registry: false,
            run_recipes: false,
            jobs_only: false,
            job_profiles: Default::default(),
            idle_minutes: 15,
        }
    }
}

impl ProjectAccess {
    pub fn validate(&self, root: &str) -> Result<(), &'static str> {
        if self.run_recipes && root.trim().is_empty() {
            return Err("Choose a Git root for verification recipes");
        }
        if self.jobs_only && (self.run_recipes || self.reports || self.registry || self.operations)
        {
            return Err("A disposable job grant cannot include project permissions");
        }
        if self.jobs_only && self.job_profiles.is_empty() {
            return Err("Choose at least one allowed profile");
        }
        if self.job_profiles.len() > 32 {
            return Err("Choose at most 32 profiles");
        }
        if !(1..=120).contains(&self.idle_minutes) {
            return Err("Idle timeout must be 1 to 120 minutes");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Job {
    pub id: String,
    pub client: String,
    pub project: String,
    pub kind: String,
    pub status: String,
    pub started: u64,
    pub plan: String,
    pub report: Value,
}

impl Job {
    pub fn active(&self) -> bool {
        matches!(
            self.status.as_str(),
            "pending" | "running" | "ready" | "stopping"
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Activity {
    pub time: u64,
    pub client: String,
    pub action: String,
    pub outcome: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Dashboard {
    pub adapter: String,
    pub enabled: bool,
    pub full: bool,
    pub error: Option<String>,
    pub clients: Vec<Client>,
    pub projects: Vec<Share>,
    pub jobs: Vec<Job>,
    pub activity: Vec<Activity>,
}
