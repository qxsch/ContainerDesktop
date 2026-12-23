use cd_models::{DiagnosticEvent, TelemetryConfig, TelemetryStatus};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::Manager;
use tokio::sync::mpsc::{self, Sender};

const HISTORY_LIMIT: usize = 1000;
const QUEUE_LIMIT: usize = 128;
const EVENT_LIMIT: usize = 4 * 1024;

fn history() -> &'static Mutex<VecDeque<DiagnosticEvent>> {
    static HISTORY: OnceLock<Mutex<VecDeque<DiagnosticEvent>>> = OnceLock::new();
    HISTORY.get_or_init(|| Mutex::new(VecDeque::new()))
}

fn config() -> &'static RwLock<TelemetryConfig> {
    static CONFIG: OnceLock<RwLock<TelemetryConfig>> = OnceLock::new();
    CONFIG.get_or_init(|| RwLock::new(TelemetryConfig::default()))
}

fn counts() -> &'static (AtomicU64, AtomicU64, Mutex<String>) {
    static COUNTS: OnceLock<(AtomicU64, AtomicU64, Mutex<String>)> = OnceLock::new();
    COUNTS.get_or_init(|| {
        (
            AtomicU64::new(0),
            AtomicU64::new(0),
            Mutex::new(String::new()),
        )
    })
}

fn sender() -> &'static OnceLock<Sender<DiagnosticEvent>> {
    static SENDER: OnceLock<Sender<DiagnosticEvent>> = OnceLock::new();
    &SENDER
}

fn config_path(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    app.path()
        .app_local_data_dir()
        .map(|dir| dir.join("diagnostics").join("telemetry.json"))
        .map_err(|e| e.to_string())
}

pub fn init(app: &tauri::AppHandle) {
    if let Ok(path) = config_path(app) {
        if let Ok(text) = std::fs::read_to_string(path) {
            if let Ok(saved) = serde_json::from_str::<TelemetryConfig>(&text) {
                if let Ok(mut current) = config().write() {
                    *current = saved;
                }
            }
        }
    }
    let (tx, mut rx) = mpsc::channel::<DiagnosticEvent>(QUEUE_LIMIT);
    if sender().set(tx).is_ok() {
        tauri::async_runtime::spawn(async move {
            while let Some(event) = rx.recv().await {
                let settings = config().read().map(|v| v.clone()).unwrap_or_default();
                if !settings.enabled {
                    continue;
                }
                if export(&settings, &event).await {
                    counts().0.fetch_add(1, Ordering::Relaxed);
                    *counts().2.lock().unwrap_or_else(|e| e.into_inner()) = String::new();
                } else {
                    counts().1.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
    }
}

pub fn record(operation: &str, status: &str, duration_ms: u64) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let event = DiagnosticEvent {
        timestamp: now.as_secs().to_string(),
        operation: operation.chars().take(128).collect(),
        status: status.chars().take(32).collect(),
        duration_ms,
        detail: String::new(),
    };
    if let Ok(mut entries) = history().lock() {
        entries.push_back(event.clone());
        while entries.len() > HISTORY_LIMIT {
            entries.pop_front();
        }
    }
    let settings = config().read().map(|v| v.clone()).unwrap_or_default();
    if !settings.enabled || settings.sample_percent == 0 {
        return;
    }
    let sample = COUNTER.fetch_add(1, Ordering::Relaxed) % 100;
    if sample >= settings.sample_percent as u64 {
        return;
    }
    match sender().get().map(|tx| tx.try_send(event)) {
        Some(Ok(())) => {}
        _ => {
            counts().1.fetch_add(1, Ordering::Relaxed);
        }
    }
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn events() -> Vec<DiagnosticEvent> {
    history()
        .lock()
        .map(|items| items.iter().rev().take(200).cloned().collect())
        .unwrap_or_default()
}

pub fn status() -> TelemetryStatus {
    TelemetryStatus {
        config: config()
            .read()
            .map(|value| value.clone())
            .unwrap_or_default(),
        exported: counts().0.load(Ordering::Relaxed),
        dropped: counts().1.load(Ordering::Relaxed),
        last_error: counts()
            .2
            .lock()
            .map(|value| value.clone())
            .unwrap_or_default(),
    }
}

pub fn configure(
    app: &tauri::AppHandle,
    mut value: TelemetryConfig,
) -> Result<TelemetryStatus, String> {
    if value.sample_percent > 100 {
        return Err("Sampling must be between 0 and 100 percent.".into());
    }
    let endpoint = value.endpoint.trim();
    if value.enabled && !(endpoint.starts_with("https://") || endpoint.starts_with("http://")) {
        return Err("Use an HTTP or HTTPS OTLP endpoint.".into());
    }
    if value.enabled && !(value.export_traces || value.export_metrics || value.export_logs) {
        return Err("Choose at least one telemetry signal.".into());
    }
    value.endpoint = endpoint.to_string();
    let path = config_path(app)?;
    let parent = path
        .parent()
        .ok_or("Telemetry settings folder is unavailable.")?;
    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let json = serde_json::to_vec_pretty(&value).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, json).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())?;
    *config().write().map_err(|e| e.to_string())? = value;
    Ok(status())
}

pub async fn test_endpoint(settings: &TelemetryConfig) -> Result<(), String> {
    if !(settings.endpoint.starts_with("https://") || settings.endpoint.starts_with("http://")) {
        return Err("Use an HTTP or HTTPS OTLP endpoint.".into());
    }
    if !(settings.export_traces || settings.export_metrics || settings.export_logs) {
        return Err("Choose at least one telemetry signal.".into());
    }
    let event = DiagnosticEvent {
        timestamp: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            .to_string(),
        operation: "telemetry.connection_test".into(),
        status: "ok".into(),
        duration_ms: 0,
        detail: String::new(),
    };
    if export(settings, &event).await {
        *counts().2.lock().unwrap_or_else(|error| error.into_inner()) = String::new();
        Ok(())
    } else {
        Err(status().last_error)
    }
}

async fn export(settings: &TelemetryConfig, event: &DiagnosticEvent) -> bool {
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(2))
        .build()
    {
        Ok(client) => client,
        Err(_) => return fail("Could not initialize the OTLP exporter."),
    };
    let endpoint = settings.endpoint.trim_end_matches('/');
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut hash = Sha256::new();
    hash.update(nanos.to_be_bytes());
    hash.update(COUNTER.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    let digest = hash.finalize();
    let trace_id = hex(&digest[..16]);
    let span_id = hex(&digest[16..24]);
    let time = nanos.to_string();
    let start_time = nanos
        .saturating_sub(event.duration_ms as u128 * 1_000_000)
        .to_string();
    let attributes = serde_json::json!([
        {"key":"containerdesktop.operation","value":{"stringValue":event.operation}},
        {"key":"containerdesktop.status","value":{"stringValue":event.status}},
        {"key":"containerdesktop.duration_ms","value":{"intValue":event.duration_ms.to_string()}}
    ]);
    let span = serde_json::json!({
        "traceId": trace_id, "spanId": span_id, "name": event.operation,
        "kind": 1, "startTimeUnixNano": start_time, "endTimeUnixNano": time,
        "attributes": attributes, "status": {"code": if event.status == "ok" { 1 } else { 2 }}
    });
    let scope = serde_json::json!({"name":"ContainerDesktop","version":env!("CARGO_PKG_VERSION")});
    let resource = serde_json::json!({"attributes":[
        {"key":"service.name","value":{"stringValue":"Container Desktop"}},
        {"key":"service.version","value":{"stringValue":env!("CARGO_PKG_VERSION")}}
    ]});
    if settings.export_traces {
        let body = serde_json::json!({"resourceSpans":[{"resource":resource,"scopeSpans":[{"scope":scope,"spans":[span]}]}]});
        if !post(&client, endpoint, "traces", body).await {
            return false;
        }
    }
    if settings.export_logs {
        let body = serde_json::json!({"resourceLogs":[{"resource":resource,"scopeLogs":[{"scope":scope,"logRecords":[{
            "timeUnixNano":time, "severityNumber":9, "severityText":"INFO",
            "body":{"stringValue":format!("{} {}", event.operation, event.status)},
            "attributes":attributes, "traceId":trace_id, "spanId":span_id
        }]}]}]});
        if !post(&client, endpoint, "logs", body).await {
            return false;
        }
    }
    if settings.export_metrics {
        let body = serde_json::json!({"resourceMetrics":[{"resource":resource,"scopeMetrics":[{"scope":scope,"metrics":[{
            "name":"containerdesktop.operation.duration",
            "unit":"ms",
            "histogram":{"dataPoints":[{
                "startTimeUnixNano":start_time,
                "timeUnixNano":time,
                "count":"1",
                "sum":event.duration_ms,
                "bucketCounts":["1","0"],
                "explicitBounds":[event.duration_ms],
                "attributes":attributes
            }],"aggregationTemporality":2}
        }]}]}]});
        if !post(&client, endpoint, "metrics", body).await {
            return false;
        }
    }
    true
}

async fn post(
    client: &reqwest::Client,
    endpoint: &str,
    signal: &str,
    body: serde_json::Value,
) -> bool {
    let url = signal_url(endpoint, signal);
    match client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body.to_string())
        .send()
        .await
    {
        Ok(response) if response.status().is_success() => true,
        Ok(response) => fail(&format!(
            "OTLP collector returned HTTP {}.",
            response.status().as_u16()
        )),
        Err(_) => fail("OTLP collector could not be reached."),
    }
}

fn signal_url(endpoint: &str, signal: &str) -> String {
    let endpoint = endpoint.trim_end_matches('/');
    let endpoint = endpoint
        .strip_suffix("/v1/traces")
        .or_else(|| endpoint.strip_suffix("/v1/metrics"))
        .or_else(|| endpoint.strip_suffix("/v1/logs"))
        .unwrap_or(endpoint);
    if endpoint.ends_with("/v1") {
        format!("{endpoint}/{signal}")
    } else {
        format!("{endpoint}/v1/{signal}")
    }
}

fn fail(message: &str) -> bool {
    *counts().2.lock().unwrap_or_else(|e| e.into_inner()) =
        message.chars().take(EVENT_LIMIT).collect();
    false
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::signal_url;

    #[test]
    fn telemetry_signal_paths_support_base_and_signal_endpoints() {
        assert_eq!(
            signal_url("https://collector.example", "traces"),
            "https://collector.example/v1/traces"
        );
        assert_eq!(
            signal_url("https://collector.example/v1/", "metrics"),
            "https://collector.example/v1/metrics"
        );
        assert_eq!(
            signal_url("https://collector.example/v1/traces", "logs"),
            "https://collector.example/v1/logs"
        );
    }
}
