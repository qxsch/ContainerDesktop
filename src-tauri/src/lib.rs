//! Tauri shell: wires the engine layer to the UI through commands and events.

use cd_engine::{builders, contexts, logs, Engine, EngineManager};
use cd_models::{
    events, BuildersReport, ContainerAction, ContainerDetail, ContainerSummary, ContextInfo,
    DiskUsage, EngineEvent, EngineInfo, EngineStatus, ImageSummary, LogBatch, NetworkSummary,
    PruneResult, StatsSnapshot,
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, State};
use tauri::Emitter as _;
use tauri::Manager as _;
use tauri_plugin_opener::OpenerExt;
use tokio::task::JoinHandle;

struct AppState {
    manager: Arc<EngineManager>,
    log_streams: Mutex<HashMap<String, JoinHandle<()>>>,
    next_stream: AtomicU64,
}

impl AppState {
    fn engine(&self) -> Result<Engine, String> {
        self.manager
            .engine()
            .ok_or_else(|| "The container engine is not connected".to_string())
    }
}

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

struct TauriEmitter(AppHandle);

impl cd_engine::Emitter for TauriEmitter {
    fn status(&self, status: &EngineStatus) {
        let _ = self.0.emit(events::STATUS, status);
    }
    fn stats(&self, snapshot: &StatsSnapshot) {
        let _ = self.0.emit(events::STATS, snapshot);
    }
    fn event(&self, event: &EngineEvent) {
        let _ = self.0.emit(events::ENGINE_EVENT, event);
    }
    fn changed(&self) {
        let _ = self.0.emit(events::CHANGED, ());
    }
}

#[tauri::command(rename_all = "snake_case")]
fn engine_status(state: State<'_, AppState>) -> EngineStatus {
    state.manager.status()
}

#[tauri::command(rename_all = "snake_case")]
fn list_contexts() -> Vec<ContextInfo> {
    contexts::list_contexts()
}

#[tauri::command(rename_all = "snake_case")]
fn selected_context(state: State<'_, AppState>) -> String {
    state.manager.context()
}

#[tauri::command(rename_all = "snake_case")]
fn select_context(state: State<'_, AppState>, name: String) {
    state.manager.select(name);
}

#[tauri::command(rename_all = "snake_case")]
async fn engine_info(state: State<'_, AppState>) -> Result<EngineInfo, String> {
    state.engine()?.info().await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
async fn list_containers(state: State<'_, AppState>) -> Result<Vec<ContainerSummary>, String> {
    state.engine()?.containers().await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
async fn inspect_container(state: State<'_, AppState>, id: String) -> Result<ContainerDetail, String> {
    state.engine()?.inspect(&id).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
async fn container_action(
    state: State<'_, AppState>,
    id: String,
    action: ContainerAction,
) -> Result<(), String> {
    state.engine()?.action(&id, action).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
async fn list_images(state: State<'_, AppState>) -> Result<Vec<ImageSummary>, String> {
    state.engine()?.images().await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
async fn remove_image(state: State<'_, AppState>, id: String, force: bool) -> Result<(), String> {
    state.engine()?.remove_image(&id, force).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
async fn prune_images(state: State<'_, AppState>, all_unused: bool) -> Result<PruneResult, String> {
    state.engine()?.prune_images(all_unused).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
async fn list_networks(state: State<'_, AppState>) -> Result<Vec<NetworkSummary>, String> {
    state.engine()?.networks().await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
async fn remove_network(state: State<'_, AppState>, id: String) -> Result<(), String> {
    state.engine()?.remove_network(&id).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
async fn disk_usage(state: State<'_, AppState>) -> Result<DiskUsage, String> {
    state.engine()?.disk_usage().await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
async fn remove_volume(state: State<'_, AppState>, name: String) -> Result<(), String> {
    state.engine()?.remove_volume(&name).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
async fn prune_volumes(state: State<'_, AppState>, all: bool) -> Result<PruneResult, String> {
    state.engine()?.prune_volumes(all).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
async fn prune_build_cache(state: State<'_, AppState>, all: bool) -> Result<PruneResult, String> {
    state.engine()?.prune_build_cache(all).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
async fn list_builders(state: State<'_, AppState>) -> Result<BuildersReport, String> {
    let context = state
        .manager
        .status()
        .context
        .clone();
    let context = if context.is_empty() { contexts::DEFAULT_CONTEXT.to_string() } else { context };
    Ok(builders::list(&context).await)
}

#[tauri::command(rename_all = "snake_case")]
async fn start_logs(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    tail: Option<u32>,
    timestamps: bool,
) -> Result<String, String> {
    let engine = state.engine()?;
    let stream_id = format!("log-{}", state.next_stream.fetch_add(1, Ordering::Relaxed));
    let handle = logs::spawn(engine, id, stream_id.clone(), tail, timestamps, move |batch: LogBatch| {
        let _ = app.emit(events::LOGS, batch);
    });
    state.log_streams.lock().unwrap().insert(stream_id.clone(), handle);
    Ok(stream_id)
}

#[tauri::command(rename_all = "snake_case")]
fn stop_logs(state: State<'_, AppState>, stream_id: String) {
    if let Some(handle) = state.log_streams.lock().unwrap().remove(&stream_id) {
        handle.abort();
    }
}

#[tauri::command(rename_all = "snake_case")]
fn open_url(app: AppHandle, url: String) -> Result<(), String> {
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err("only http(s) links can be opened".to_string());
    }
    app.opener().open_url(url, None::<&str>).map_err(err)
}

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            let manager = EngineManager::new(contexts::AUTO.to_string());
            app.manage(AppState {
                manager: manager.clone(),
                log_streams: Mutex::new(HashMap::new()),
                next_stream: AtomicU64::new(1),
            });
            let emitter: Arc<dyn cd_engine::Emitter> = Arc::new(TauriEmitter(app.handle().clone()));
            tauri::async_runtime::spawn(manager.run(emitter));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            engine_status,
            list_contexts,
            selected_context,
            select_context,
            engine_info,
            list_containers,
            inspect_container,
            container_action,
            list_images,
            remove_image,
            prune_images,
            list_networks,
            remove_network,
            disk_usage,
            remove_volume,
            prune_volumes,
            prune_build_cache,
            list_builders,
            start_logs,
            stop_logs,
            open_url,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Container Desktop");
}
