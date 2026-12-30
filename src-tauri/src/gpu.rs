//! Commands for GPUs: what the engine offers, what an existing container was given, and live measurements.
//!
//! Measuring runs only while a window asks for it (`gpu_watch` is a heartbeat), and only on an engine whose report says
//! a GPU is ready, so machines without GPUs never start anything. For a Mac's own engine it reads the Mac's GPU instead.

use crate::{err, AppState};
use cd_engine::gpu::Monitor;
use cd_models::{events, GpuReport, GpuRequest, GpuSnapshot};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tauri::Emitter as _;
use tauri::Manager as _;
use tauri::{AppHandle, State};

/// The meter stops this long after the last heartbeat.
const BEAT_TIMEOUT: Duration = Duration::from_secs(25);
const SAMPLE_EVERY: Duration = Duration::from_secs(2);
const ASSIGNMENTS_EVERY: Duration = Duration::from_secs(6);
/// After a failed sample, so that a broken GPU does not make the engine run `nvidia-smi` every moment.
const RETRY_AFTER: Duration = Duration::from_secs(8);

struct Meter {
    running: bool,
    beat: Instant,
    endpoint: String,
    last: Option<GpuSnapshot>,
}

fn meter() -> &'static Mutex<Meter> {
    static METER: OnceLock<Mutex<Meter>> = OnceLock::new();
    METER.get_or_init(|| Mutex::new(Meter { running: false, beat: Instant::now(), endpoint: String::new(), last: None }))
}

/// What the engine can do about GPUs. A recent report is reused; `force` runs the test container, which is how an
/// engine without a registered NVIDIA runtime is tried.
#[tauri::command(rename_all = "snake_case")]
pub async fn gpu_report(state: State<'_, AppState>, force: Option<bool>) -> Result<GpuReport, String> {
    Ok(state.engine()?.gpu_report(force.unwrap_or(false)).await)
}

/// The GPUs an existing container was given, to give the same ones to a duplicate or an edited copy.
#[tauri::command(rename_all = "snake_case")]
pub async fn container_gpu(state: State<'_, AppState>, id: String) -> Result<GpuRequest, String> {
    state.engine()?.container_gpus(&id).await.map_err(err)
}

/// The newest measurement, if any.
#[tauri::command(rename_all = "snake_case")]
pub fn gpu_snapshot(state: State<'_, AppState>) -> Option<GpuSnapshot> {
    let engine = state.manager.engine()?;
    meter().lock().unwrap().last.clone().filter(|s| s.endpoint == engine.endpoint)
}

/// Keeps the meter running for a while (call it about every ten seconds while GPU charts are shown) and returns the
/// newest measurement. Measurements arrive as `cd://gpu`.
#[tauri::command(rename_all = "snake_case")]
pub fn gpu_watch(app: AppHandle) -> Option<GpuSnapshot> {
    let engine = app.state::<AppState>().manager.engine()?;
    let mut meter = meter().lock().unwrap();
    meter.beat = Instant::now();
    if meter.endpoint != engine.endpoint {
        meter.endpoint.clone_from(&engine.endpoint);
        meter.last = None;
    }
    if !meter.running {
        meter.running = true;
        tauri::async_runtime::spawn(run(app));
    }
    meter.last.clone().filter(|s| s.endpoint == engine.endpoint)
}

fn publish(app: &AppHandle, endpoint: &str, mut snapshot: GpuSnapshot) {
    if app.state::<AppState>().manager.engine().is_none_or(|e| e.endpoint != endpoint) {
        return;
    }
    snapshot.endpoint = endpoint.to_string();
    meter().lock().unwrap().last = Some(snapshot.clone());
    let _ = app.emit(events::GPU, snapshot);
}

fn failed(message: impl Into<String>) -> GpuSnapshot {
    GpuSnapshot { ts_ms: cd_engine::stats::now_ms(), error: message.into(), ..Default::default() }
}

async fn run(app: AppHandle) {
    let mut current: Option<(String, Monitor)> = None;
    let mut assignments = Vec::new();
    let mut assigned_at: Option<Instant> = None;
    let mut pause = Duration::ZERO;
    loop {
        tokio::time::sleep(pause).await;
        pause = SAMPLE_EVERY;
        let watched = {
            let mut meter = meter().lock().unwrap();
            if meter.beat.elapsed() > BEAT_TIMEOUT {
                meter.running = false;
                break;
            }
            meter.endpoint.clone()
        };
        let manager = app.state::<AppState>().manager.clone();
        let Some(engine) = manager.engine().filter(|e| e.endpoint == watched) else {
            if let Some((_, mut old)) = current.take() {
                old.stop().await;
            }
            assignments.clear();
            assigned_at = None;
            continue;
        };
        if !manager.stats_active() {
            continue;
        }
        let key = format!("{}|{}", engine.context, engine.endpoint);
        if current.as_ref().is_some_and(|(k, _)| *k != key) {
            if let Some((_, mut old)) = current.take() {
                old.stop().await;
            }
            assignments.clear();
            assigned_at = None;
        }
        if current.is_none() {
            let report = engine.gpu_report(false).await;
            #[cfg(target_os = "macos")]
            if report.host {
                match cd_engine::mac_gpu::sample().await {
                    Ok(devices) => publish(&app, &engine.endpoint, GpuSnapshot { ts_ms: cd_engine::stats::now_ms(), devices, ..Default::default() }),
                    Err(e) => {
                        publish(&app, &engine.endpoint, failed(format!("The Mac's GPU could not be measured: {e}")));
                        pause = RETRY_AFTER;
                    }
                }
                continue;
            }
            if !report.ready() {
                publish(&app, &engine.endpoint, failed(report.summary));
                pause = RETRY_AFTER;
                continue;
            }
            current = Some((key, Monitor::new(engine.clone(), report.path)));
        }
        let Some((_, monitor)) = current.as_mut() else { continue };
        if assigned_at.is_none_or(|at| at.elapsed() >= ASSIGNMENTS_EVERY) {
            match monitor.assignments().await {
                Ok(list) => {
                    assignments = list;
                    assigned_at = Some(Instant::now());
                }
                Err(e) => {
                    publish(&app, &engine.endpoint, failed(format!("Could not determine GPU assignments: {e}")));
                    pause = RETRY_AFTER;
                    continue;
                }
            }
        }
        match monitor.sample().await {
            Ok(devices) => publish(&app, &engine.endpoint, GpuSnapshot { ts_ms: cd_engine::stats::now_ms(), devices, assignments: assignments.clone(), ..Default::default() }),
            Err(e) => {
                publish(&app, &engine.endpoint, failed(format!("The GPU could not be measured: {e}")));
                pause = RETRY_AFTER;
            }
        }
    }
    if let Some((_, mut monitor)) = current {
        monitor.stop().await;
    }
}
