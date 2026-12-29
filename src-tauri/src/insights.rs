use crate::{telemetry, AppState};
use cd_models::{
    security_overview, DiagnosticsOverview, HelmRelease, HelmReleaseRevision, HelmToolStatus,
    ImageReports, ImageSbom, ImageSecurity, LocalToolStatus, MatchEvidence, NetworkDiagnostic, ResourceGraph,
    SbomPackage, SecurityOverview, SupportBundleOptions, SupportBundleResult, TelemetryConfig,
    TelemetryStatus, VulnerabilityFinding, VulnerabilityReport,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Manager, State};
use tokio::io::AsyncReadExt;

const REPORT_LIMIT: u64 = 32 * 1024 * 1024;
/// Images whose reports are kept; the ones scanned longest ago go first.
const KEEP_IMAGES: usize = 200;
static REPORTS: Mutex<()> = Mutex::new(());
const STDERR_LIMIT: u64 = 1024 * 1024;
static TEMP_ID: AtomicU64 = AtomicU64::new(1);

pub(crate) mod image_analysis;

#[tauri::command(rename_all = "snake_case")]
pub async fn network_topology(state: State<'_, AppState>) -> Result<ResourceGraph, String> {
    state
        .engine()?
        .network_topology()
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
pub async fn network_diagnose(
    state: State<'_, AppState>,
    source_id: String,
    destination: String,
    port: u16,
    probe_http: bool,
) -> Result<NetworkDiagnostic, String> {
    let started = Instant::now();
    let result = state
        .engine()?
        .network_diagnose(&source_id, &destination, port, probe_http)
        .await
        .map_err(|e| e.to_string());
    telemetry::record(
        "network.diagnose",
        if result.is_ok() { "ok" } else { "error" },
        started.elapsed().as_millis() as u64,
    );
    result
}

#[tauri::command(rename_all = "snake_case")]
pub async fn kube_graph(state: State<'_, AppState>) -> Result<ResourceGraph, String> {
    state
        .engine()?
        .kube_graph()
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
pub async fn helm_tool_status() -> HelmToolStatus {
    cd_engine::kube::helm::status().await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn helm_list(state: State<'_, AppState>, namespace: Option<String>) -> Result<Vec<HelmRelease>, String> {
    state.engine()?.helm_list(namespace.as_deref())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command(rename_all = "snake_case")]
pub async fn helm_history(
    state: State<'_, AppState>,
    name: String,
    namespace: String,
) -> Result<Vec<HelmReleaseRevision>, String> {
    state.engine()?.helm_history(&name, &namespace)
        .await
        .map_err(|e| e.to_string())
}

/// The copy Container Desktop installed comes first, then whatever is on PATH.
fn tool_command(app: &AppHandle, name: &str) -> Result<tokio::process::Command, String> {
    if !matches!(name, "helm" | "syft" | "trivy" | "grype") {
        return Err("Unsupported local tool.".into());
    }
    Ok(match crate::tools::managed(app, name) {
        Some((_, path)) => tokio::process::Command::new(path),
        None => tokio::process::Command::new(name),
    })
}

async fn run_bounded(
    command: &mut tokio::process::Command,
    output_limit: u64,
) -> Result<Vec<u8>, String> {
    run_with_status(command, output_limit, &[0]).await
}

async fn run_with_status(
    command: &mut tokio::process::Command,
    output_limit: u64,
    accepted: &[i32],
) -> Result<Vec<u8>, String> {
    use std::process::Stdio;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    command.creation_flags(0x0800_0000);
    let mut child = command.spawn().map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            "The optional tool is not installed or is not on PATH.".to_string()
        } else {
            error.to_string()
        }
    })?;
    let stdout = child
        .stdout
        .take()
        .ok_or("Could not capture tool output.")?;
    let stderr = child
        .stderr
        .take()
        .ok_or("Could not capture tool errors.")?;
    let out_task = tokio::spawn(async move {
        let mut bytes = Vec::new();
        stdout
            .take(output_limit + 1)
            .read_to_end(&mut bytes)
            .await
            .map_err(|e| e.to_string())?;
        Ok::<_, String>(bytes)
    });
    let err_task = tokio::spawn(async move {
        let mut bytes = Vec::new();
        stderr
            .take(STDERR_LIMIT)
            .read_to_end(&mut bytes)
            .await
            .map_err(|e| e.to_string())?;
        Ok::<_, String>(bytes)
    });
    let status =
        match tokio::time::timeout(std::time::Duration::from_secs(15 * 60), child.wait()).await {
            Ok(Ok(status)) => status,
            Ok(Err(error)) => return Err(error.to_string()),
            Err(_) => return Err("The optional tool exceeded the 15 minute time limit.".into()),
        };
    let output = out_task.await.map_err(|e| e.to_string())??;
    let error = err_task.await.map_err(|e| e.to_string())??;
    if output.len() as u64 > output_limit {
        return Err(format!("The tool output exceeds the {output_limit} byte safety limit."));
    }
    if !status.code().is_some_and(|code| accepted.contains(&code)) {
        let text = String::from_utf8_lossy(&error);
        if text.trim().is_empty() {
            return Err(format!("The optional tool failed ({status})."));
        }
        return Err(text.chars().take(4096).collect::<String>());
    }
    Ok(output)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn local_tool_status(app: AppHandle, name: String) -> Result<LocalToolStatus, String> {
    let help = match name.as_str() {
        "helm" => "https://helm.sh/docs/intro/install/",
        "syft" => "https://github.com/anchore/syft#installation",
        "trivy" => "https://trivy.dev/latest/getting-started/installation/",
        "grype" => "https://github.com/anchore/grype#installation",
        _ => return Err("Unsupported local tool.".into()),
    };
    let managed = crate::tools::managed(&app, &name);
    let pinned = crate::tools::pin(&name).map(|p| p.version).unwrap_or_default();
    let managed_version = managed.as_ref().map(|(v, _)| v.clone()).filter(|v| *v != pinned).unwrap_or_default();
    let mut command = tool_command(&app, &name)?;
    if name == "helm" {
        command.args(["version", "--short"]);
    } else {
        command.arg("--version");
    }
    match run_bounded(&mut command, 64 * 1024).await {
        Ok(output) => Ok(LocalToolStatus {
            name,
            installed: true,
            version: String::from_utf8_lossy(&output)
                .trim()
                .chars()
                .take(1024)
                .collect(),
            install_help: help.into(),
            managed: managed.is_some(),
            pinned,
            managed_version,
        }),
        Err(error) if error.contains("not installed") => Ok(LocalToolStatus {
            name,
            installed: false,
            version: String::new(),
            install_help: help.into(),
            managed: false,
            pinned,
            managed_version,
        }),
        Err(error) => Err(error),
    }
}

// ---------- Kept reports ----------
//
// Every image has a folder under the app's data with its last SBOM (the packages in sbom.json, the SPDX document in
// sbom.spdx.json), the last scan of each scanner (trivy.json, grype.json) and summary.json for lists.

fn reports_root(app: &AppHandle) -> Result<PathBuf, String> {
    Ok(app.path().app_local_data_dir().map_err(|e| e.to_string())?.join("insights"))
}

fn image_folder(app: &AppHandle, image_id: &str) -> Result<PathBuf, String> {
    let safe: String = image_id.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).take(96).collect();
    if safe.trim_matches('-').is_empty() {
        return Err("Unknown image.".into());
    }
    Ok(reports_root(app)?.join(safe))
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

fn load_reports(dir: &Path, image_id: &str, with_document: bool) -> ImageReports {
    let mut sbom: Option<ImageSbom> = read_json(&dir.join("sbom.json"));
    if with_document {
        if let Some(sbom) = sbom.as_mut() {
            sbom.document = std::fs::read_to_string(dir.join("sbom.spdx.json")).unwrap_or_default();
        }
    }
    let scans = ["trivy", "grype"].iter().filter_map(|s| read_json::<VulnerabilityReport>(&dir.join(format!("{s}.json")))).collect();
    ImageReports { image_id: image_id.to_string(), sbom, scans }
}

/// Keeps a new SBOM or scan of an image, and forgets the images scanned longest ago beyond [KEEP_IMAGES].
fn keep(app: &AppHandle, image_id: &str, store: impl FnOnce(&Path) -> std::io::Result<()>) -> Result<(), String> {
    let _guard = REPORTS.lock().unwrap();
    let dir = image_folder(app, image_id)?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    store(&dir).map_err(|e| e.to_string())?;
    let summary = load_reports(&dir, image_id, false).summary();
    std::fs::write(dir.join("summary.json"), serde_json::to_vec(&summary).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let mut folders: Vec<(SystemTime, PathBuf)> = std::fs::read_dir(reports_root(app)?)
        .map_err(|e| e.to_string())?
        .flatten()
        .filter(|e| e.path().is_dir())
        .map(|e| (e.metadata().and_then(|m| m.modified()).unwrap_or(UNIX_EPOCH), e.path()))
        .collect();
    if folders.len() > KEEP_IMAGES {
        folders.sort_by(|a, b| b.0.cmp(&a.0));
        for (_, old) in folders.drain(KEEP_IMAGES..) {
            let _ = std::fs::remove_dir_all(old);
        }
    }
    Ok(())
}

fn keep_sbom(app: &AppHandle, sbom: &ImageSbom) -> Result<(), String> {
    keep(app, &sbom.image_id, |dir| {
        std::fs::write(dir.join("sbom.spdx.json"), &sbom.document)?;
        let listed = ImageSbom { document: String::new(), ..sbom.clone() };
        std::fs::write(dir.join("sbom.json"), serde_json::to_vec(&listed)?)
    })
}

fn keep_scan(app: &AppHandle, report: &VulnerabilityReport) -> Result<(), String> {
    keep(app, &report.image_id, |dir| std::fs::write(dir.join(format!("{}.json", report.source)), serde_json::to_vec(report)?))
}

fn kept(app: &AppHandle) -> Vec<(PathBuf, ImageSecurity)> {
    let Ok(root) = reports_root(app) else { return Vec::new() };
    let Ok(entries) = std::fs::read_dir(root) else { return Vec::new() };
    entries.flatten().filter_map(|e| Some((e.path(), read_json::<ImageSecurity>(&e.path().join("summary.json"))?))).collect()
}

/// The last SBOM and scans of an image, with the SPDX document.
#[tauri::command(rename_all = "snake_case")]
pub fn image_reports(app: AppHandle, image_id: String) -> Result<ImageReports, String> {
    let dir = image_folder(&app, &image_id)?;
    Ok(load_reports(&dir, &image_id, true))
}

/// What is known about the security of every image that was scanned or catalogued.
#[tauri::command(rename_all = "snake_case")]
pub fn image_security(app: AppHandle) -> Vec<ImageSecurity> {
    kept(&app).into_iter().map(|(_, s)| s).collect()
}

/// The reports of the images on the engine, rolled up for the Security page.
#[tauri::command(rename_all = "snake_case")]
pub async fn image_security_overview(app: AppHandle, state: State<'_, AppState>) -> Result<SecurityOverview, String> {
    let present: Option<Vec<String>> = match state.engine() {
        Ok(engine) => engine.images().await.ok().map(|list| list.into_iter().map(|i| i.id).collect()),
        Err(_) => None,
    };
    let reports: Vec<ImageReports> = kept(&app)
        .into_iter()
        .filter(|(_, s)| present.as_ref().is_none_or(|ids| ids.contains(&s.image_id)))
        .map(|(dir, s)| load_reports(&dir, &s.image_id, false))
        .collect();
    Ok(security_overview(&reports))
}

fn report_time() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .to_string()
}

#[tauri::command(rename_all = "snake_case")]
pub async fn image_sbom_generate(
    app: AppHandle,
    state: State<'_, AppState>,
    image_id: String,
) -> Result<ImageSbom, String> {
    let started = Instant::now();
    let result = async {
        let engine = state.engine()?;
        let status = state.manager.status();
        let endpoint = status.endpoint;
        let images = engine.images().await.map_err(|e| e.to_string())?;
        let image = images
            .iter()
            .find(|image| image.id == image_id)
            .ok_or("The selected image is no longer available.")?;
        let name = image
            .repo_tags
            .first()
            .cloned()
            .unwrap_or_else(|| image_id.clone());
        let image_ref = format!("docker:{image_id}");
        let mut command = tool_command(&app, "syft")?;
        command
            .args([&image_ref, "--output", "spdx-json"])
            .env("DOCKER_HOST", endpoint);
        let bytes = run_bounded(&mut command, REPORT_LIMIT).await?;
        let document: Value = serde_json::from_slice(&bytes)
            .map_err(|e| format!("Syft returned invalid SPDX JSON: {e}"))?;
        let packages = document["packages"]
            .as_array()
            .or_else(|| document["artifacts"].as_array())
            .into_iter()
            .flatten()
            .map(|package| SbomPackage {
                name: package["name"].as_str().unwrap_or_default().to_string(),
                version: package["versionInfo"]
                    .as_str()
                    .or_else(|| package["version"].as_str())
                    .unwrap_or_default()
                    .to_string(),
                package_type: package["type"].as_str().unwrap_or_default().to_string(),
                purl: package["externalRefs"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|reference| reference["referenceType"].as_str() == Some("purl"))
                    .and_then(|reference| reference["referenceLocator"].as_str())
                    .or_else(|| package["purl"].as_str())
                    .unwrap_or_default()
                    .to_string(),
            })
            .collect();
        Ok::<_, String>(ImageSbom {
            image_id,
            image_name: name,
            format: "SPDX JSON".into(),
            generated: report_time(),
            packages,
            document: String::from_utf8(bytes).map_err(|e| e.to_string())?,
        })
    }
    .await;
    if let Ok(sbom) = &result {
        let _ = keep_sbom(&app, sbom);
    }
    telemetry::record(
        "image.sbom.generate",
        if result.is_ok() { "ok" } else { "error" },
        started.elapsed().as_millis() as u64,
    );
    result
}

#[tauri::command(rename_all = "snake_case")]
pub async fn image_scan(
    app: AppHandle,
    state: State<'_, AppState>,
    scanner: String,
    image_id: String,
) -> Result<VulnerabilityReport, String> {
    let started = Instant::now();
    let result = async {
        if !matches!(scanner.as_str(), "trivy" | "grype") {
            return Err("Choose Trivy or Grype.".into());
        }
        let engine = state.engine()?;
        let endpoint = state.manager.status().endpoint;
        let images = engine.images().await.map_err(|e| e.to_string())?;
        let image = images
            .iter()
            .find(|image| image.id == image_id)
            .ok_or("The selected image is no longer available.")?;
        let image_name = image
            .repo_tags
            .first()
            .cloned()
            .unwrap_or_else(|| image_id.clone());
        let image_ref = format!("docker:{image_id}");
        let mut command = tool_command(&app, &scanner)?;
        if scanner == "trivy" {
            command.args(["image", "--format", "json", "--quiet", &image_id]);
        } else {
            command.args([&image_ref, "--output", "json"]);
        }
        command.env("DOCKER_HOST", endpoint);
        let bytes = run_bounded(&mut command, REPORT_LIMIT).await?;
        let mut report = parse_vulnerability_report(&scanner, &image_name, &image_id, &bytes)?;
        if report.scanner_version.is_empty() {
            if let Some((version, _)) = crate::tools::managed(&app, &scanner) {
                report.scanner_version = version;
            }
        }
        Ok::<_, String>(report)
    }
    .await;
    if let Ok(report) = &result {
        let _ = keep_scan(&app, report);
    }
    telemetry::record(
        "image.vulnerability.scan",
        if result.is_ok() { "ok" } else { "error" },
        started.elapsed().as_millis() as u64,
    );
    result
}

fn field(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_string()
}

fn trivy_evidence(result: &Value, item: &Value) -> MatchEvidence {
    let mut cvss = Vec::new();
    for (vendor, scores) in item["CVSS"].as_object().into_iter().flatten() {
        for (version, key) in [("2", "V2Score"), ("3", "V3Score"), ("4", "V4Score")] {
            if let Some(score) = scores[key].as_f64() {
                cvss.push(format!("{vendor} · v{version} {score:.1}"));
            }
        }
    }
    let class = field(&result["Class"]);
    let package_type = item["PkgIdentifier"]["PURL"].as_str()
        .and_then(|p| p.strip_prefix("pkg:")?.split_once('/').map(|(kind, _)| kind))
        .unwrap_or(&class);
    MatchEvidence {
        package_type: package_type.into(),
        severity_source: field(&item["SeveritySource"]),
        namespace: field(&item["DataSource"]["ID"]),
        method: class,
        cvss,
        fix_state: field(&item["Status"]),
    }
}

fn grype_evidence(item: &Value) -> MatchEvidence {
    let v = &item["vulnerability"];
    let cvss = v["cvss"].as_array().into_iter().flatten().filter_map(|entry| {
        let score = entry["metrics"]["baseScore"].as_f64()?;
        let version = entry["version"].as_str().map(|s| format!("v{s} ")).unwrap_or_default();
        let source = entry["source"].as_str().map(|s| format!(" · {s}")).unwrap_or_default();
        Some(format!("{version}{score:.1}{source}"))
    }).collect();
    MatchEvidence {
        package_type: field(&item["artifact"]["type"]),
        severity_source: field(&v["severitySource"]),
        namespace: field(&v["namespace"]),
        method: item["matchDetails"].as_array().into_iter().flatten()
            .filter_map(|m| m["type"].as_str()).collect::<Vec<_>>().join(", "),
        cvss,
        fix_state: field(&v["fix"]["state"]),
    }
}

fn parse_vulnerability_report(
    source: &str,
    image_name: &str,
    image_id: &str,
    bytes: &[u8],
) -> Result<VulnerabilityReport, String> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|e| format!("The scanner returned invalid JSON: {e}"))?;
    let mut findings = Vec::new();
    let mut ignored = Vec::new();
    let (scanner_version, database_built);
    match source {
        "trivy" => {
            scanner_version = field(&value["TrivyVersion"]);
            database_built = field(&value["Metadata"]["VulnerabilityDB"]["UpdatedAt"]);
            for result in value["Results"].as_array().into_iter().flatten() {
                for item in result["Vulnerabilities"].as_array().into_iter().flatten() {
                    findings.push(VulnerabilityFinding {
                        evidence: trivy_evidence(result, item),
                        id: item["VulnerabilityID"].as_str().unwrap_or_default().into(),
                        severity: item["Severity"].as_str().unwrap_or("UNKNOWN").into(),
                        package: item["PkgName"].as_str().unwrap_or_default().into(),
                        installed_version: item["InstalledVersion"]
                            .as_str()
                            .unwrap_or_default()
                            .into(),
                        fixed_version: item["FixedVersion"].as_str().unwrap_or_default().into(),
                        title: item["Title"]
                            .as_str()
                            .unwrap_or_default()
                            .chars()
                            .take(2048)
                            .collect(),
                    });
                }
            }
        }
        "grype" => {
            let descriptor = &value["descriptor"];
            scanner_version = field(&descriptor["version"]);
            let db = &descriptor["db"];
            database_built = db["status"]["built"].as_str().or_else(|| db["built"].as_str()).unwrap_or_default().into();
            for item in value["ignoredMatches"].as_array().into_iter().flatten() {
                if let (Some(id), Some(package)) = (item["vulnerability"]["id"].as_str(), item["artifact"]["name"].as_str()) {
                    ignored.push((id.to_string(), package.to_string()));
                }
            }
            for item in value["matches"].as_array().into_iter().flatten() {
                findings.push(VulnerabilityFinding {
                    evidence: grype_evidence(item),
                    id: item["vulnerability"]["id"]
                        .as_str()
                        .unwrap_or_default()
                        .into(),
                    severity: item["vulnerability"]["severity"]
                        .as_str()
                        .unwrap_or("UNKNOWN")
                        .into(),
                    package: item["artifact"]["name"].as_str().unwrap_or_default().into(),
                    installed_version: item["artifact"]["version"]
                        .as_str()
                        .unwrap_or_default()
                        .into(),
                    fixed_version: item["vulnerability"]["fix"]["versions"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", "),
                    title: item["vulnerability"]["description"]
                        .as_str()
                        .unwrap_or_default()
                        .chars()
                        .take(2048)
                        .collect(),
                });
            }
        }
        _ => return Err("Unsupported scanner report.".into()),
    }
    if findings.len() + ignored.len() > 100_000 {
        return Err("The scanner report contains too many findings.".into());
    }
    let count = |severity: &str| {
        findings
            .iter()
            .filter(|item| item.severity.eq_ignore_ascii_case(severity))
            .count() as u32
    };
    Ok(VulnerabilityReport {
        source: source.into(),
        image_name: image_name.into(),
        image_id: image_id.into(),
        generated: report_time(),
        scanner_version,
        database_built,
        ignored,
        critical: count("critical"),
        high: count("high"),
        medium: count("medium"),
        low: count("low"),
        identity_verified: true,
        findings,
    })
}

#[tauri::command(rename_all = "snake_case")]
pub async fn image_sbom_export(
    app: AppHandle,
    document: String,
    name: String,
) -> Result<String, String> {
    if document.len() as u64 > REPORT_LIMIT {
        return Err("The SBOM exceeds the 32 MiB export limit.".into());
    }
    let value: Value =
        serde_json::from_str(&document).map_err(|e| format!("Invalid SBOM document: {e}"))?;
    if !value.is_object() {
        return Err("The SBOM must be a JSON document.".into());
    }
    let safe_name: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(100)
        .collect();
    if safe_name.is_empty() {
        return Err("Give the SBOM export a file name.".into());
    }
    let path = app
        .path()
        .download_dir()
        .map_err(|e| e.to_string())?
        .join(format!("{safe_name}.spdx.json"));
    tokio::fs::write(&path, document)
        .await
        .map_err(|e| e.to_string())?;
    Ok(path.to_string_lossy().into_owned())
}

#[tauri::command(rename_all = "snake_case")]
pub async fn diagnostics_overview(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<DiagnosticsOverview, String> {
    let status = state.manager.status();
    let backend_status = if cd_engine::backend::is_bundled() {
        if cfg!(target_os = "macos") { "Managed Lima backend" } else { "Managed WSL backend" }
    } else {
        "External engine"
    };
    Ok(DiagnosticsOverview {
        app_version: app.package_info().version.to_string(),
        engine_connected: status.connected,
        engine_version: status
            .info
            .map(|info| info.server_version)
            .unwrap_or_default(),
        backend_status: backend_status.into(),
        events: telemetry::events(),
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn telemetry_status() -> TelemetryStatus {
    telemetry::status()
}

#[tauri::command(rename_all = "snake_case")]
pub fn telemetry_configure(
    app: AppHandle,
    config: TelemetryConfig,
) -> Result<TelemetryStatus, String> {
    telemetry::configure(&app, config)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn telemetry_test(config: TelemetryConfig) -> Result<(), String> {
    telemetry::test_endpoint(&config).await
}

fn write_json(path: &PathBuf, value: &impl serde::Serialize) -> Result<(), String> {
    let data = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    std::fs::write(path, data).map_err(|e| e.to_string())
}

fn graph_summary(graph: &ResourceGraph) -> Value {
    let mut nodes_by_kind = BTreeMap::<String, usize>::new();
    for node in &graph.nodes {
        *nodes_by_kind.entry(node.kind.clone()).or_default() += 1;
    }
    serde_json::json!({
        "nodes_by_kind": nodes_by_kind,
        "edges": graph.edges.len(),
        "warnings": graph.warnings.len()
    })
}

#[tauri::command(rename_all = "snake_case")]
pub async fn diagnostics_export(
    app: AppHandle,
    state: State<'_, AppState>,
    options: SupportBundleOptions,
) -> Result<SupportBundleResult, String> {
    let root = app
        .path()
        .app_local_data_dir()
        .map_err(|e| e.to_string())?
        .join("diagnostics");
    tokio::fs::create_dir_all(&root)
        .await
        .map_err(|e| e.to_string())?;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let dir = root.join(format!(
        "support-{stamp}-{}",
        TEMP_ID.fetch_add(1, Ordering::Relaxed)
    ));
    tokio::fs::create_dir(&dir)
        .await
        .map_err(|e| e.to_string())?;
    let mut files = Vec::new();
    let mut warnings = Vec::new();
    let status = state.manager.status();
    let engine = serde_json::json!({
        "connected": status.connected,
        "server_version": status.info.as_ref().map(|info| info.server_version.as_str()).unwrap_or(""),
        "operating_system": status.info.as_ref().map(|info| info.operating_system.as_str()).unwrap_or(""),
        "architecture": status.info.as_ref().map(|info| info.arch.as_str()).unwrap_or("")
    });
    for (name, value) in [
        (
            "application.json",
            serde_json::json!({
                "version": app.package_info().version.to_string(),
                "platform": std::env::consts::OS,
                "architecture": std::env::consts::ARCH
            }),
        ),
        ("engine.json", engine),
        (
            "activity.json",
            serde_json::to_value(telemetry::events()).map_err(|e| e.to_string())?,
        ),
    ] {
        let path = dir.join(name);
        match write_json(&path, &value) {
            Ok(()) => files.push(name.to_string()),
            Err(error) => warnings.push(format!("Could not collect {name}: {error}")),
        }
    }
    if options.include_networks {
        match state.engine() {
            Ok(engine) => match engine.network_topology().await {
                Ok(graph) => {
                    let path = dir.join("networks.json");
                    match write_json(&path, &graph_summary(&graph)) {
                        Ok(()) => files.push("networks.json".into()),
                        Err(error) => {
                            warnings.push(format!("Could not write network summary: {error}"))
                        }
                    }
                }
                Err(error) => warnings.push(format!("Could not collect network summary: {error}")),
            },
            Err(error) => warnings.push(format!("Could not collect network summary: {error}")),
        }
    }
    if options.include_kubernetes {
        match state.engine() {
            Ok(engine) => match engine.kube_graph().await {
                Ok(graph) => {
                    let path = dir.join("kubernetes.json");
                    match write_json(&path, &graph_summary(&graph)) {
                        Ok(()) => files.push("kubernetes.json".into()),
                        Err(error) => {
                            warnings.push(format!("Could not write Kubernetes summary: {error}"))
                        }
                    }
                }
                Err(error) => {
                    warnings.push(format!("Could not collect Kubernetes summary: {error}"))
                }
            },
            Err(error) => warnings.push(format!("Could not collect Kubernetes summary: {error}")),
        }
    }
    let manifest = serde_json::json!({
        "format": 1, "created_unix_seconds": stamp, "files": files,
        "warnings": warnings, "secrets_included": false
    });
    write_json(&dir.join("manifest.json"), &manifest)?;
    let path = dir.to_string_lossy().into_owned();
    Ok(SupportBundleResult {
        path,
        files,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vulnerability_report_parsers_reduce_scanner_output_to_allowlisted_fields() {
        let trivy = br#"{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-2025-0001","Severity":"HIGH","PkgName":"lib","InstalledVersion":"1","FixedVersion":"2","Title":"issue","Secret":"never copy"}]}]}"#;
        let report =
            parse_vulnerability_report("trivy", "alpine:latest", "sha256:abc", trivy).unwrap();
        assert_eq!(report.high, 1);
        assert_eq!(report.findings[0].id, "CVE-2025-0001");
        assert!(!serde_json::to_string(&report)
            .unwrap()
            .contains("never copy"));

        let grype = br#"{"matches":[{"vulnerability":{"id":"GHSA-x","severity":"Critical","description":"issue","fix":{"versions":["2"]}},"artifact":{"name":"lib","version":"1"}}]}"#;
        let report =
            parse_vulnerability_report("grype", "alpine:latest", "sha256:abc", grype).unwrap();
        assert_eq!(report.critical, 1);
        assert_eq!(report.findings[0].fixed_version, "2");
    }

    #[test]
    fn preserves_ratings_and_fix_scope_without_inventing_a_severity_source() {
        let trivy = br#"{"Results":[{"Class":"os-pkgs","Vulnerabilities":[{"VulnerabilityID":"A","PkgName":"p","Severity":"MEDIUM","CVSS":{"vendor":{"V3Score":9.8}},"Status":"fix_deferred"},{"VulnerabilityID":"B","PkgName":"p","SeveritySource":"debian","FixedVersion":"3","PkgIdentifier":{"PURL":"pkg:deb/debian/p@1"}}]}]}"#;
        let t = parse_vulnerability_report("trivy", "test", "a", trivy).unwrap();
        assert!(t.findings[0].evidence.severity_source.is_empty());
        assert_eq!(t.findings[0].evidence.cvss, ["vendor · v3 9.8"]);
        assert_eq!(t.findings[0].fix_status(), cd_models::FixStatus::Deferred);
        assert_eq!(t.findings[1].evidence.severity_source, "debian");
        assert_eq!(t.findings[1].fix_status(), cd_models::FixStatus::Distribution);

        let grype = br#"{"descriptor":{"version":"1","db":{"status":{"built":"today"}}},"matches":[{"artifact":{"type":"binary","name":"p"},"matchDetails":[{"type":"cpe-match"}],"vulnerability":{"id":"A","namespace":"nvd:cpe","fix":{"state":"fixed","versions":["2"]},"cvss":[{"version":"3.1","metrics":{"baseScore":9.1}}]}}],"ignoredMatches":[{"artifact":{"name":"p"},"vulnerability":{"id":"B"}}]}"#;
        let g = parse_vulnerability_report("grype", "test", "a", grype).unwrap();
        assert_eq!(g.scanner_version, "1");
        assert_eq!(g.database_built, "today");
        assert_eq!(g.findings[0].evidence.method, "cpe-match");
        assert_eq!(g.findings[0].evidence.cvss, ["v3.1 9.1"]);
        assert_eq!(g.findings[0].fix_status(), cd_models::FixStatus::Upstream);
        assert_eq!(g.ignored, [("B".into(), "p".into())]);
        assert_eq!(g.findings.len(), 1);
    }

    #[test]
    fn support_bundle_graph_summary_contains_only_aggregate_data() {
        let graph = ResourceGraph {
            nodes: vec![cd_models::GraphNode {
                id: "container:private-id".into(),
                kind: "container".into(),
                title: "customer-api".into(),
                detail: "10.20.30.40".into(),
                state: "running".into(),
            }],
            edges: vec![],
            warnings: vec!["private warning".into()],
        };
        let summary = graph_summary(&graph).to_string();
        assert!(summary.contains("\"container\":1"));
        assert!(!summary.contains("private-id"));
        assert!(!summary.contains("customer-api"));
        assert!(!summary.contains("10.20.30.40"));
        assert!(!summary.contains("private warning"));
    }
}
