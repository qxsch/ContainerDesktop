use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GraphNodeKind {
    Container,
    Network,
    Port,
    AzureGateway,
    Namespace,
    HelmRelease,
    Ingress,
    Service,
    Workload,
    Pod,
    Storage,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct GraphNode {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub detail: String,
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct GraphEdge {
    pub source: String,
    pub target: String,
    pub label: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ResourceGraph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct DiagnosticStep {
    pub name: String,
    pub status: String,
    pub duration_ms: u64,
    pub summary: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct NetworkDiagnostic {
    pub source: String,
    pub destination: String,
    pub steps: Vec<DiagnosticStep>,
    pub summary: String,
}

fn helm_revision<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Revision { Number(u32), Text(String) }
    match Revision::deserialize(d)? {
        Revision::Number(n) => Ok(n),
        Revision::Text(s) => s.parse().map_err(serde::de::Error::custom),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct HelmRelease {
    pub name: String,
    pub namespace: String,
    #[serde(deserialize_with = "helm_revision")]
    pub revision: u32,
    pub updated: String,
    pub status: String,
    pub chart: String,
    #[serde(default)]
    pub app_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct HelmReleaseRevision {
    #[serde(deserialize_with = "helm_revision")]
    pub revision: u32,
    pub updated: String,
    pub status: String,
    pub chart: String,
    #[serde(default)]
    pub app_version: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct HelmToolStatus {
    pub installed: bool,
    pub version: String,
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct SbomPackage {
    pub name: String,
    pub version: String,
    pub package_type: String,
    pub purl: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ImageSbom {
    pub image_id: String,
    pub image_name: String,
    pub format: String,
    pub generated: String,
    pub packages: Vec<SbomPackage>,
    pub document: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct MatchEvidence {
    pub package_type: String,
    pub severity_source: String,
    pub namespace: String,
    pub method: String,
    pub cvss: Vec<String>,
    pub fix_state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct VulnerabilityFinding {
    pub id: String,
    pub severity: String,
    pub package: String,
    pub installed_version: String,
    pub fixed_version: String,
    pub title: String,
    #[serde(default)]
    pub evidence: MatchEvidence,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct VulnerabilityReport {
    pub source: String,
    pub image_name: String,
    pub image_id: String,
    pub generated: String,
    pub findings: Vec<VulnerabilityFinding>,
    #[serde(default)]
    pub scanner_version: String,
    #[serde(default)]
    pub database_built: String,
    /// Explicit exclusions are not findings. Only use these keys to explain another scanner's results.
    #[serde(default)]
    pub ignored: Vec<(String, String)>,
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub identity_verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct SupportBundleOptions {
    pub include_networks: bool,
    pub include_kubernetes: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct DiagnosticEvent {
    pub timestamp: String,
    pub operation: String,
    pub status: String,
    pub duration_ms: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct DiagnosticsOverview {
    pub app_version: String,
    pub engine_connected: bool,
    pub engine_version: String,
    pub backend_status: String,
    pub events: Vec<DiagnosticEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct SupportBundleResult {
    pub path: String,
    pub files: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct TelemetryConfig {
    pub enabled: bool,
    pub endpoint: String,
    pub export_traces: bool,
    pub export_metrics: bool,
    pub export_logs: bool,
    pub sample_percent: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct TelemetryStatus {
    pub config: TelemetryConfig,
    pub exported: u64,
    pub dropped: u64,
    pub last_error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct LocalToolStatus {
    pub name: String,
    pub installed: bool,
    pub version: String,
    pub install_help: String,
    /// Installed by Container Desktop from its pinned release rather than found on PATH.
    #[serde(default)]
    pub managed: bool,
    /// The release Container Desktop installs; empty when it cannot install the tool itself.
    #[serde(default)]
    pub pinned: String,
    /// The installed release when it is not the pinned one, so an update is available.
    #[serde(default)]
    pub managed_version: String,
}

/// Sent on `events::TOOL_INSTALL` while Container Desktop downloads and unpacks a tool.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ToolInstallProgress {
    pub name: String,
    pub version: String,
    /// `download`, `verify`, `extract`, `done` or `failed`.
    pub phase: String,
    pub received: u64,
    pub total: u64,
    #[serde(default)]
    pub error: String,
}
