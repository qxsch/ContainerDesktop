//! Tauri shell: wires the engine layer to the UI through commands and events.

mod automation;
mod azure;
mod cluster;
mod create;
mod debug;
mod files;
mod gpu;
mod host;
mod identity;
mod image_ops;
mod image_updates;
mod insights;
mod login;
mod ops;
mod registry;
mod telemetry;
mod toast;
mod tools;
mod update;
mod volumes;

use cd_engine::exec::Terminal;
use cd_engine::{backend, builders, contexts, logs, Engine, EngineManager};
use cd_models::{
    events, AppPrefs, BuildersReport, ConnectionsSnapshot, ContainerAction, ContainerConnections, ContainerDetail,
    ContainerSummary, ContextInfo, DiskUsage, EngineEvent, EngineInfo, EngineStatus, ImageDetail, ImageSummary, LogBatch,
    LogTarget, NetworkSummary, PruneResult, StatsSnapshot,
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::{AppHandle, State};
use tauri::Emitter as _;
use tauri::Manager as _;
use tauri_plugin_opener::OpenerExt;
use tokio::task::JoinHandle;

struct AppState {
    manager: Arc<EngineManager>,
    log_streams: Mutex<HashMap<String, JoinHandle<()>>>,
    forwards: cd_engine::kube::Forwards,
    next_stream: AtomicU64,
    terminals: Mutex<HashMap<String, Arc<Terminal>>>,
    #[cfg(feature = "sandbox")]
    agent_terminals: Mutex<HashMap<String, std::sync::mpsc::Sender<cd_automation::AgentInput>>>,
    prefs: Mutex<AppPrefs>,
    tray_status: Mutex<Option<tauri::menu::MenuItem<tauri::Wry>>>,
    tray_menu: Mutex<Option<tauri::menu::Menu<tauri::Wry>>>,
    tray_update: Mutex<Option<tauri::menu::MenuItem<tauri::Wry>>>,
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
        if !status.connected {
            self.0.state::<AppState>().forwards.clear();
        }
        let _ = self.0.emit(events::STATUS, status);
        host::tray_for_status(&self.0, status);
    }
    fn stats(&self, snapshot: &StatsSnapshot) {
        let _ = self.0.emit(events::STATS, snapshot);
        host::tray_for_stats(&self.0, snapshot);
    }
    fn connections(&self, snapshot: &ConnectionsSnapshot) {
        let _ = self.0.emit(events::CONNECTIONS, snapshot);
    }
    fn event(&self, event: &EngineEvent) {
        if let Ok(broker) = &self.0.state::<automation::Automation>().0 {
            broker.event(event);
        }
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
    state.forwards.clear();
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

/// The TCP connections seen in a container during the last 48 hours; also known while the engine is away.
#[tauri::command(rename_all = "snake_case")]
fn container_connections(state: State<'_, AppState>, id: String) -> ContainerConnections {
    state.manager.connections().container(&id)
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
async fn inspect_image(state: State<'_, AppState>, id: String) -> Result<ImageDetail, String> {
    state.engine()?.inspect_image(&id).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
async fn remove_image(app: AppHandle, state: State<'_, AppState>, id: String, force: bool) -> Result<(), String> {
    let engine = state.engine()?;
    engine.remove_image(&id, force).await.map_err(err)?;
    image_ops::drop_stale_pins(&app, &engine).await;
    Ok(())
}

/// Honours the pins: pinned images are never removed, and without pins this is the engine's own prune.
#[tauri::command(rename_all = "snake_case")]
async fn prune_images(app: AppHandle, state: State<'_, AppState>, all_unused: bool) -> Result<cd_models::ImagePrune, String> {
    image_ops::prune(&app, &state.engine()?, all_unused).await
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

/// One stream for several containers, such as the services of a Compose project; stopped like any log stream.
#[tauri::command(rename_all = "snake_case")]
async fn start_merged_logs(
    app: AppHandle,
    state: State<'_, AppState>,
    targets: Vec<LogTarget>,
    tail: Option<u32>,
    timestamps: bool,
) -> Result<String, String> {
    let engine = state.engine()?;
    let stream_id = format!("log-{}", state.next_stream.fetch_add(1, Ordering::Relaxed));
    let handle = logs::spawn_merged(engine, targets, stream_id.clone(), tail, timestamps, move |batch: LogBatch| {
        let _ = app.emit(events::LOGS, batch);
    });
    state.log_streams.lock().unwrap().insert(stream_id.clone(), handle);
    Ok(stream_id)
}

#[tauri::command(rename_all = "snake_case")]
fn open_url(app: AppHandle, url: String) -> Result<(), String> {
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err("only http(s) links can be opened".to_string());
    }
    app.opener().open_url(url, None::<&str>).map_err(err)
}

fn cleanup(app: &AppHandle) {
    // First: running volume jobs stop and the containers they paused or stopped are started again.
    volumes::shutdown(app);
    if let Ok(broker) = &app.state::<automation::Automation>().0 {
        broker.shutdown();
    }
    let state = app.state::<AppState>();
    state.forwards.clear();
    state.terminals.lock().unwrap().clear();
    #[cfg(feature = "sandbox")]
    state.agent_terminals.lock().unwrap().clear();
    cd_engine::fs::clear_image_cache();
    state.manager.connections().save();
    identity::shutdown(app);
    if let Some(engine) = state.manager.engine() {
        tauri::async_runtime::block_on(async {
            let _ = tokio::time::timeout(Duration::from_secs(4), cd_engine::fs::sweep_helpers(&engine, Duration::ZERO)).await;
        });
    }
    // The bundled backend belongs to the app: quitting it stops the engine and the containers.
    backend::shutdown_blocking();
}

pub fn run() {
    // Before any thread starts: the Finder gives apps a minimal PATH, without the docker CLI and friends.
    cd_engine::platform::augment_path();
    let builder = tauri::Builder::default();
    #[cfg(target_os = "macos")]
    let builder = builder.plugin(tauri_plugin_notification::init());
    builder
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| host::show_main_window(app)))
        .plugin(tauri_plugin_opener::init())
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let to_tray = window.app_handle().state::<AppState>().prefs.lock().unwrap().close_to_tray;
                if to_tray {
                    api.prevent_close();
                    let _ = window.hide();
                    host::sync_stats(window.app_handle(), true);
                }
            }
        })
        .setup(|app| {
            let started = cd_engine::stats::now_ms() / 1000;
            telemetry::init(app.handle());
            // The full edition has its own engine: the CLI context is registered up front, so the app finds the
            // pipe as soon as the backend is up.
            let initial_context = if backend::is_bundled() {
                let _ = backend::prepare_cli(false);
                backend::CONTEXT.to_string()
            } else {
                contexts::AUTO.to_string()
            };
            let manager = EngineManager::new(initial_context);
            if let Ok(dir) = app.path().app_local_data_dir() {
                manager.connections().load(dir.join("connections.json"));
            }
            automation::setup(app.handle(), manager.clone());
            let prefs = host::load_prefs(app.handle());
            app.manage(AppState {
                manager: manager.clone(),
                log_streams: Mutex::new(HashMap::new()),
                forwards: Default::default(),
                next_stream: AtomicU64::new(1),
                terminals: Mutex::new(HashMap::new()),
                #[cfg(feature = "sandbox")]
                agent_terminals: Mutex::new(HashMap::new()),
                prefs: Mutex::new(prefs),
                tray_status: Mutex::new(None),
                tray_menu: Mutex::new(None),
                tray_update: Mutex::new(None),
            });
            let installer_result = update::result_from_args(&std::env::args().collect::<Vec<_>>());
            app.manage(update::Updater::new(app.package_info().version.clone(), installer_result));
            host::setup_tray(app.handle())?;
            #[cfg(target_os = "macos")]
            toast::setup(app.handle());
            volumes::setup(app.handle());
            volumes::schedule(app.handle());
            if let (Some(window), Some(theme)) = (app.get_webview_window("main"), host::load_window_theme(app.handle())) {
                host::apply_window_theme(&window, &theme);
            }
            cd_engine::fs::clear_image_cache();

            let emitter: Arc<dyn cd_engine::Emitter> = Arc::new(TauriEmitter(app.handle().clone()));
            tauri::async_runtime::spawn(manager.clone().run(emitter));

            identity::setup(app.handle(), manager.clone());

            host::watch_backend(app.handle());
            host::autostart_backend();

            update::sweep(app.handle());
            update::schedule(app.handle().clone());

            // Later sweeps only remove idle volume helpers, never live sessions.
            tauri::async_runtime::spawn(async move {
                let mut first = true;
                loop {
                    tokio::time::sleep(Duration::from_secs(if first { 5 } else { 120 })).await;
                    if let Some(engine) = manager.engine() {
                        if first {
                            cd_engine::fs::sweep_previous_helpers(&engine, started).await;
                            first = false;
                        } else {
                            cd_engine::fs::sweep_helpers(&engine, Duration::from_secs(600)).await;
                        }
                    }
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            identity::identities_status,
            identity::identity_applications,
            identity::identity_create,
            identity::identity_delete,
            identity::identity_renew,
            identity::identity_assign,
            registry::registry_action,
            automation::mcp_dashboard,
            automation::mcp_admin,
            automation::mcp_recipes,
            automation::sandbox_inventory,
            automation::sandbox_supported,
            automation::sandbox_manage,
            automation::sandbox_agent,
            automation::sandbox_mcp,
            automation::sandbox_logs,
            automation::sandbox_credentials,
            engine_status,
            list_contexts,
            selected_context,
            select_context,
            engine_info,
            list_containers,
            inspect_container,
            container_connections,
            inspect_image,
            container_action,
            list_images,
            remove_image,
            prune_images,
            image_ops::image_pull,
            image_ops::image_save,
            image_ops::image_load,
            image_ops::image_jobs,
            image_ops::image_job_cancel,
            image_ops::image_job_dismiss,
            image_ops::image_retag,
            image_ops::image_pins,
            image_ops::image_pin,
            image_updates::image_updates_check,
            image_updates::image_updates,
            image_updates::image_verify,
            image_updates::image_signatures,
            image_updates::image_signers,
            image_updates::image_signers_save,
            image_updates::image_rollbacks,
            image_updates::image_rollback,
            list_networks,
            remove_network,
            disk_usage,
            remove_volume,
            prune_volumes,
            prune_build_cache,
            list_builders,
            start_logs,
            stop_logs,
            start_merged_logs,
            open_url,
            ops::operation_cancel,
            ops::compose_projects,
            ops::compose_files,
            ops::compose_action,
            ops::compose_forget,
            ops::compose_preview,
            ops::compose_deploy,
            ops::dockerfile_info,
            ops::build_start,
            ops::build_history,
            ops::build_history_remove,
            ops::pick_path,
            files::image_layers,
            insights::image_analysis::image_efficiency,
            insights::image_analysis::image_compare,
            insights::image_analysis::image_path_history,
            insights::image_analysis::image_text_pair,
            insights::image_analysis::image_analysis_tool,
            files::fs_list,
            files::fs_read,
            files::fs_write,
            files::fs_upload,
            files::fs_mkdir,
            files::fs_delete,
            files::fs_rename,
            files::fs_download,
            files::fs_close,
            files::reveal_path,
            files::exec_start,
            files::exec_write,
            files::exec_resize,
            files::exec_stop,
            debug::debug_shell_check,
            debug::debug_shell_start,
            gpu::gpu_report,
            gpu::gpu_watch,
            gpu::gpu_snapshot,
            gpu::container_gpu,
            create::list_volumes,
            create::create_volume,
            create::create_container,
            create::container_template,
            create::edit_container,
            create::commit_container,
            create::export_container,
            volumes::volume_users,
            volumes::volume_jobs,
            volumes::volume_job_cancel,
            volumes::volume_job_dismiss,
            volumes::volume_clone,
            volumes::volume_savepoint_create,
            volumes::volume_savepoints,
            volumes::volume_savepoint_delete,
            volumes::volume_restore,
            volumes::volume_export,
            volumes::volume_backup_create,
            volumes::volume_backups,
            volumes::volume_backup_delete,
            volumes::volume_backup_dir,
            volumes::volume_policies,
            volumes::volume_policy_get,
            volumes::volume_policy_set,
            volumes::volume_policy_delete,
            volumes::volume_policy_run,
            volumes::volume_keypair,
            cluster::create_network,
            cluster::inspect_network,
            cluster::connect_network,
            cluster::disconnect_network,
            cluster::prune_networks,
            insights::network_topology,
            insights::network_diagnose,
            azure::az_contexts,
            azure::az_open_shell,
            azure::az_subscriptions,
            azure::az_hubs,
            azure::az_relays,
            azure::s2s_public_ip,
            azure::s2s_status,
            azure::s2s_connect,
            azure::s2s_update,
            azure::s2s_restart,
            azure::s2s_disconnect,
            cluster::kube_status,
            cluster::kube_releases,
            cluster::kube_upgrade,
            cluster::kube_enable,
            cluster::kube_start,
            cluster::kube_stop,
            cluster::kube_disable,
            cluster::kube_overview,
            cluster::kube_discover,
            cluster::kube_browse,
            cluster::kube_inspect,
            cluster::kube_metrics,
            cluster::kube_terminal,
            cluster::kube_forward_start,
            cluster::kube_forward_list,
            cluster::kube_forward_stop,
            insights::kube_graph,
            insights::helm_tool_status,
            insights::helm_list,
            insights::helm_history,
            cluster::helm_repos,
            cluster::helm_search,
            cluster::helm_repo_change,
            cluster::helm_change,
            cluster::kube_delete,
            cluster::kube_restart,
            cluster::kube_scale,
            cluster::kube_pod_logs,
            cluster::kube_apply,
            cluster::kube_load_image,
            cluster::kube_kubeconfig,
            insights::local_tool_status,
            tools::tool_install,
            tools::tool_remove,
            insights::image_sbom_generate,
            insights::image_sbom_export,
            insights::image_scan,
            insights::image_reports,
            insights::image_security,
            insights::image_security_overview,
            insights::diagnostics_overview,
            insights::diagnostics_export,
            insights::telemetry_status,
            insights::telemetry_configure,
            insights::telemetry_test,
            host::rd_status,
            host::engine_network,
            host::engine_certificates_parse,
            host::rd_start,
            host::rd_stop,
            host::wsl_install,
            host::backend_reset,
            host::backend_grow_data_disk,
            host::wsl_resources,
            host::wsl_save,
            host::wsl_apply,
            host::get_prefs,
            host::set_prefs,
            login::get_launch_at_login,
            login::set_launch_at_login,
            host::window_theme,
            update::update_status,
            update::update_check,
            update::update_set_automatic,
            update::update_install,
            update::update_cancel,
        ])
        .build(tauri::generate_context!())
        .expect("error while building Container Desktop")
        .run(|app, event| match event {
            tauri::RunEvent::Exit => cleanup(app),
            // A click on the Dock icon brings back a window that was closed to the menu bar.
            #[cfg(target_os = "macos")]
            tauri::RunEvent::Reopen { .. } => host::show_main_window(app),
            _ => {}
        });
}
