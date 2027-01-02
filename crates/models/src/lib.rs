//! Wire types shared by the backend and the UI. Keep this crate wasm-safe (serde only).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

mod insights;
pub use insights::*;
mod identity;
pub use identity::*;
mod kube;
pub use kube::*;
mod security;
pub use security::*;
mod image_analysis;
pub use image_analysis::*;
mod image_updates;
pub use image_updates::*;

pub mod mcp;
pub mod engine_network;
pub mod registry;
pub mod sandbox;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ContextInfo {
    pub name: String,
    pub endpoint: String,
    pub description: String,
    pub current: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct EngineInfo {
    pub context: String,
    pub endpoint: String,
    pub name: String,
    pub server_version: String,
    pub api_version: String,
    pub os: String,
    pub arch: String,
    pub kernel: String,
    pub operating_system: String,
    pub ncpu: u32,
    pub mem_total: u64,
    pub containers: u32,
    pub running: u32,
    pub paused: u32,
    pub stopped: u32,
    pub images: u32,
    pub storage_driver: String,
    pub containerd_store: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct EngineStatus {
    pub connected: bool,
    pub context: String,
    pub endpoint: String,
    pub error: Option<String>,
    pub info: Option<EngineInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct PortMapping {
    pub ip: String,
    pub private_port: u16,
    pub public_port: Option<u16>,
    pub proto: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ContainerSummary {
    pub id: String,
    pub name: String,
    pub image: String,
    pub image_id: String,
    pub command: String,
    pub created: i64,
    pub state: String,
    pub status: String,
    pub ports: Vec<PortMapping>,
    pub compose_project: Option<String>,
    pub compose_service: Option<String>,
    pub is_devcontainer: bool,
    #[serde(default)]
    pub is_s2s: bool,
}

impl ContainerSummary {
    pub fn is_running(&self) -> bool {
        self.state == "running"
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct MountInfo {
    pub kind: String,
    pub source: String,
    pub destination: String,
    pub read_write: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct NetworkAttachment {
    pub network: String,
    pub ip: String,
    pub gateway: String,
    pub mac: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ContainerDetail {
    pub id: String,
    pub name: String,
    pub image: String,
    pub created: String,
    pub started_at: String,
    pub state: String,
    pub restart_count: i64,
    pub restart_policy: String,
    pub entrypoint: String,
    pub command: String,
    pub working_dir: String,
    pub user: String,
    pub hostname: String,
    pub env: Vec<String>,
    pub ports: Vec<PortMapping>,
    pub mounts: Vec<MountInfo>,
    pub networks: Vec<NetworkAttachment>,
    pub labels: BTreeMap<String, String>,
    pub memory_limit: u64,
    pub nano_cpus: i64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ContainerAction {
    Start,
    Stop,
    Restart,
    Pause,
    Unpause,
    Kill,
    Remove,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ContainerStats {
    pub id: String,
    pub cpu_percent: f64,
    pub mem_usage: u64,
    pub mem_limit: u64,
    pub net_rx_bps: f64,
    pub net_tx_bps: f64,
    pub blk_read_bps: f64,
    pub blk_write_bps: f64,
    pub pids: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct StatsSnapshot {
    pub ts_ms: i64,
    pub containers: Vec<ContainerStats>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ImageSummary {
    pub id: String,
    pub repo_tags: Vec<String>,
    pub size: u64,
    pub created: i64,
    pub in_use: u32,
    pub dangling: bool,
}

/// What `docker image inspect` tells about an image: where it comes from and how its containers start.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ImageDetail {
    pub id: String,
    pub repo_tags: Vec<String>,
    pub repo_digests: Vec<String>,
    pub created: String,
    pub size: u64,
    pub os: String,
    pub architecture: String,
    pub variant: String,
    pub author: String,
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub working_dir: String,
    pub user: String,
    pub env: Vec<String>,
    pub exposed_ports: Vec<String>,
    pub volumes: Vec<String>,
    pub labels: BTreeMap<String, String>,
    /// The health check command, empty when the image has none.
    pub healthcheck: Vec<String>,
    pub stop_signal: String,
    /// Filesystem layers.
    pub layers: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct VolumeSummary {
    pub name: String,
    pub driver: String,
    pub mountpoint: String,
    pub created: String,
    pub size: Option<u64>,
    pub ref_count: Option<i64>,
    pub compose_project: Option<String>,
    /// A save point the app keeps (see [`SavePoint`]); the volume list hides these.
    #[serde(default)]
    pub managed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct NetworkSummary {
    pub id: String,
    pub name: String,
    pub driver: String,
    pub scope: String,
    pub internal: bool,
    pub subnet: String,
    pub gateway: String,
    pub containers: u32,
    pub created: String,
    pub builtin: bool,
    pub compose_project: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct DiskSection {
    pub count: u32,
    pub active: u32,
    pub size: u64,
    pub reclaimable: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct BuildCacheEntry {
    pub id: String,
    pub description: String,
    pub kind: String,
    pub size: u64,
    pub last_used: Option<String>,
    pub in_use: bool,
    pub shared: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct DiskUsage {
    pub images: DiskSection,
    pub containers: DiskSection,
    pub volumes: DiskSection,
    pub build_cache: DiskSection,
    pub volume_list: Vec<VolumeSummary>,
    pub build_cache_entries: Vec<BuildCacheEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct BuilderNode {
    pub name: String,
    pub endpoint: String,
    pub status: String,
    pub buildkit: String,
    pub platforms: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct BuilderInfo {
    pub name: String,
    pub driver: String,
    pub current: bool,
    pub nodes: Vec<BuilderNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct BuildersReport {
    pub available: bool,
    pub error: Option<String>,
    pub builders: Vec<BuilderInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct EngineEvent {
    pub ts: i64,
    pub kind: String,
    pub action: String,
    pub id: String,
    pub name: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct LogLine {
    pub ts: Option<String>,
    pub text: String,
    pub stderr: bool,
    /// The service or container a line came from, in a log that merges several containers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// One container of a merged log and the name its lines are tagged with.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct LogTarget {
    pub id: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct LogBatch {
    pub stream_id: String,
    pub lines: Vec<LogLine>,
    pub ended: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct PruneResult {
    pub reclaimed: u64,
    pub deleted: u32,
}

/// Names of the backend → UI events.
pub mod events {
    pub const MCP_PENDING: &str = "cd://mcp-pending";
    pub const MCP_NAVIGATE: &str = "cd://mcp-navigate";
    pub const STATS: &str = "cd://stats";
    /// A `ConnectionsSnapshot` after every sample of the containers' TCP connections.
    pub const CONNECTIONS: &str = "cd://connections";
    pub const STATUS: &str = "cd://status";
    pub const ENGINE_EVENT: &str = "cd://engine-event";
    pub const CHANGED: &str = "cd://changed";
    pub const LOGS: &str = "cd://logs";
    pub const EXEC: &str = "cd://exec";
    /// A `GpuSnapshot` every few seconds while a GPU view is open.
    pub const GPU: &str = "cd://gpu";
    pub const KUBE: &str = "cd://kube";
    /// A token request was answered or the managed identities changed.
    pub const IDENTITIES: &str = "cd://identities";
    pub const RD: &str = "cd://rd";
    /// `true` while live statistics are paused because the window is in the tray.
    pub const STATS_PAUSED: &str = "cd://stats-paused";
    /// An `UpdateStatus` whenever a check or an update moves on.
    pub const UPDATE: &str = "cd://update";
    /// The tray's update entry was chosen, so the window should show the update.
    pub const UPDATE_PROMPT: &str = "cd://update-prompt";
    /// An `S2sStatus` while an Azure connection is being set up, changed or removed.
    pub const S2S: &str = "cd://s2s";
    /// A `(request_id, PullProgress)` for a container dialog or debug helper.
    pub const PULL: &str = "cd://pull";
    /// An `ImageJob` snapshot whenever a pull, a save or a load of images moves on.
    pub const IMAGE_JOB: &str = "cd://image-job";
    /// A `ToolInstallProgress` while a scanner is downloaded and unpacked.
    pub const TOOL_INSTALL: &str = "cd://tool-install";
    /// An `OperationOutput` while a Compose or build command runs.
    pub const OPERATION: &str = "cd://operation";
    /// An `(endpoint, VolumeJob)` when a volume operation starts, progresses or ends.
    pub const VOLUME_JOB: &str = "cd://volume-job";
}

mod azure;
mod conn;
mod create;
mod debug;
mod fs;
mod gpu;
mod image_ops;
mod lifecycle;
mod net;
mod ops;
mod system;
mod update;
mod volumes;
pub use azure::*;
pub use conn::*;
pub use create::*;
pub use debug::*;
pub use fs::*;
pub use gpu::*;
pub use image_ops::*;
pub use lifecycle::*;
pub use net::*;
pub use ops::*;
pub use system::*;
pub use update::*;
pub use volumes::*;

pub fn short_id(id: &str) -> String {
    id.trim_start_matches("sha256:").chars().take(12).collect()
}
