//! The adapter can only send Call. Admin is exclusive to the desktop's Tauri bridge.
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MAX_REQUEST: usize = 64 * 1024;
pub const MAX_RESPONSE: usize = 512 * 1024;
pub const LOCAL: &str = "desktop";

/// The stdio adapter, next to the app's executable.
pub const ADAPTER: &str = if cfg!(target_os = "macos") { "cd-mcp" } else { "cd-mcp.exe" };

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
    SandboxCreate {
        project: String,
        profile: String,
        domains: Option<Vec<String>>,
    },
    SandboxStart {
        sandbox: String,
    },
    SandboxStop {
        sandbox: String,
    },
    SandboxExec {
        sandbox: String,
        argv: Vec<String>,
        timeout: Option<u64>,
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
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
