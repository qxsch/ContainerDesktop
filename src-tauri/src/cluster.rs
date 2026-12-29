//! Commands for network management and the opt-in Kubernetes cluster.

use crate::{err, AppState};
use cd_engine::Engine;
use cd_models::*;
use std::sync::{atomic::Ordering, Arc};
use tauri::Emitter as _;
use tauri::Manager as _;
use tauri::{AppHandle, State};

// ----- networks -----

#[tauri::command(rename_all = "snake_case")]
pub async fn create_network(state: State<'_, AppState>, request: NetworkCreate) -> Result<String, String> {
    state.engine()?.network_create(&request).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn inspect_network(state: State<'_, AppState>, id: String) -> Result<NetworkDetail, String> {
    state.engine()?.network_inspect(&id).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn connect_network(
    state: State<'_, AppState>,
    network: String,
    container: String,
    aliases: Vec<String>,
    ipv4: String,
) -> Result<(), String> {
    state.engine()?.network_connect(&network, &container, aliases, &ipv4).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn disconnect_network(
    state: State<'_, AppState>,
    network: String,
    container: String,
    force: bool,
) -> Result<(), String> {
    state.engine()?.network_disconnect(&network, &container, force).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn prune_networks(state: State<'_, AppState>) -> Result<PruneResult, String> {
    state.engine()?.prune_networks().await.map_err(err)
}

// ----- Kubernetes -----

async fn publish(app: &AppHandle, engine: &Engine) {
    let status = engine.kube_status().await;
    if app.state::<AppState>().manager.engine().is_some_and(|e| e.endpoint == engine.endpoint) {
        let _ = app.emit(events::KUBE, status);
    }
}

fn publish_soon(app: AppHandle, engine: Engine) {
    tauri::async_runtime::spawn(async move { publish(&app, &engine).await });
}

#[tauri::command(rename_all = "snake_case")]
pub async fn kube_status(state: State<'_, AppState>) -> Result<KubeStatus, String> {
    Ok(state.engine()?.kube_status().await)
}

/// The installable k3s versions, from the k3s release feed (cached for a day) or the built-in list.
#[tauri::command(rename_all = "snake_case")]
pub async fn kube_releases(app: AppHandle, refresh: bool) -> Result<KubeReleases, String> {
    let cache_dir = app.path().app_cache_dir().ok();
    Ok(cd_engine::kube_releases::kube_releases(cache_dir.as_deref(), refresh).await)
}

/// Moves the cluster to a newer k3s version in the background, reporting through `cd://kube`.
#[tauri::command(rename_all = "snake_case")]
pub async fn kube_upgrade(app: AppHandle, state: State<'_, AppState>, version: String) -> Result<(), String> {
    let engine = state.engine()?;
    let status = engine.kube_status().await;
    if status.progress.is_some() {
        return Err("the cluster is busy, try again in a moment".to_string());
    }
    cd_models::kube_check_upgrade(&status.version, &version)?;
    state.forwards.clear();
    tauri::async_runtime::spawn(async move {
        let (progress_app, progress_engine) = (app.clone(), engine.clone());
        let _ = engine
            .kube_upgrade(&version, move || publish_soon(progress_app.clone(), progress_engine.clone()))
            .await;
        publish(&app, &engine).await;
    });
    Ok(())
}

/// Creating the cluster pulls an image and waits for the node, so it runs in the background
/// and reports progress through `cd://kube` events.
#[tauri::command(rename_all = "snake_case")]
pub async fn kube_enable(app: AppHandle, state: State<'_, AppState>, version: String) -> Result<(), String> {
    let engine = state.engine()?;
    if engine.kube_status().await.progress.is_some() {
        return Err("the cluster is already being set up".to_string());
    }
    tauri::async_runtime::spawn(async move {
        let (progress_app, progress_engine) = (app.clone(), engine.clone());
        let _ = engine
            .kube_enable(&version, move || publish_soon(progress_app.clone(), progress_engine.clone()))
            .await;
        publish(&app, &engine).await;
    });
    Ok(())
}

#[tauri::command(rename_all = "snake_case")]
pub async fn kube_start(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let engine = state.engine()?;
    tauri::async_runtime::spawn(async move {
        let (progress_app, progress_engine) = (app.clone(), engine.clone());
        let _ = engine
            .kube_start(move || publish_soon(progress_app.clone(), progress_engine.clone()))
            .await;
        publish(&app, &engine).await;
    });
    Ok(())
}

#[tauri::command(rename_all = "snake_case")]
pub async fn kube_stop(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let engine = state.engine()?;
    state.forwards.clear();
    let result = engine.kube_stop().await.map_err(err);
    publish(&app, &engine).await;
    result
}

/// Removes the cluster container, its data volume and the kubeconfig entries.
#[tauri::command(rename_all = "snake_case")]
pub async fn kube_disable(app: AppHandle, state: State<'_, AppState>, remove_images: bool) -> Result<(), String> {
    let engine = state.engine()?;
    state.forwards.clear();
    let result = engine.kube_disable(remove_images).await.map_err(err);
    publish(&app, &engine).await;
    result
}

#[tauri::command(rename_all = "snake_case")]
pub async fn kube_overview(state: State<'_, AppState>) -> Result<KubeOverview, String> {
    state.engine()?.kube_overview().await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn kube_delete(state: State<'_, AppState>, kind: String, namespace: String, name: String) -> Result<(), String> {
    state.engine()?.kube_delete(&kind, &namespace, &name).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn kube_restart(state: State<'_, AppState>, namespace: String, name: String) -> Result<(), String> {
    state.engine()?.kube_restart_deployment(&namespace, &name).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn kube_scale(state: State<'_, AppState>, namespace: String, name: String, replicas: u32) -> Result<(), String> {
    state.engine()?.kube_scale(&namespace, &name, replicas).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn kube_pod_logs(state: State<'_, AppState>, namespace: String, pod: String, tail: u32) -> Result<String, String> {
    state.engine()?.kube_pod_logs(&namespace, &pod, tail).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn kube_apply(state: State<'_, AppState>, target: Option<KubeObject>, yaml: String, preview: bool) -> Result<String, String> {
    state.engine()?.kube_manifest(target.as_ref(), &yaml, preview).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn kube_discover(state: State<'_, AppState>) -> Result<Vec<KubeResource>, String> {
    state.engine()?.kube_discover().await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn kube_browse(state: State<'_, AppState>, resource: String, namespace: String) -> Result<Vec<KubeRow>, String> {
    state.engine()?.kube_browse(&resource, &namespace).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn kube_inspect(state: State<'_, AppState>, target: KubeObject, view: KubeView) -> Result<String, String> {
    state.engine()?.kube_inspect(&target, view).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn kube_metrics(state: State<'_, AppState>) -> Result<Vec<KubeUsage>, String> {
    state.engine()?.kube_metrics().await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn kube_terminal(app: AppHandle, state: State<'_, AppState>, target: PodShell, cols: u16, rows: u16) -> Result<String, String> {
    let session = format!("pod-{}", state.next_stream.fetch_add(1, Ordering::Relaxed));
    let terminal = state.engine()?.kube_terminal(&target, session.clone(), cols, rows, move |output| {
        let _ = app.emit(events::EXEC, output);
    }).await.map_err(err)?;
    state.terminals.lock().unwrap().insert(session.clone(), Arc::new(terminal));
    Ok(session)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn kube_forward_start(state: State<'_, AppState>, request: KubeForward) -> Result<(), String> {
    state.forwards.start(&state.engine()?, request).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub fn kube_forward_list(state: State<'_, AppState>) -> Result<Vec<ForwardStatus>, String> {
    state.forwards.list().map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub fn kube_forward_stop(state: State<'_, AppState>, local: u16) -> Result<(), String> {
    state.forwards.stop(local).map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn helm_repos() -> Result<Vec<HelmRepo>, String> {
    cd_engine::kube::helm::repos().await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn helm_search(query: String) -> Result<Vec<HelmChart>, String> {
    cd_engine::kube::helm::search(&query).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn helm_repo_change(change: HelmRepoChange) -> Result<(), String> {
    cd_engine::kube::helm::change_repo(&change).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn helm_change(state: State<'_, AppState>, name: String, namespace: String, change: HelmChange) -> Result<(), String> {
    state.engine()?.helm_change(&name, &namespace, &change).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn kube_load_image(state: State<'_, AppState>, image: String) -> Result<String, String> {
    state.engine()?.kube_load_image(&image).await.map_err(err)
}

/// Adds or removes the cluster in the default kubeconfig (`~/.kube/config`).
#[tauri::command(rename_all = "snake_case")]
pub async fn kube_kubeconfig(app: AppHandle, state: State<'_, AppState>, merge: bool, make_current: bool) -> Result<(), String> {
    let engine = state.engine()?;
    engine.kube_merge_kubeconfig(merge, make_current).map_err(err)?;
    publish(&app, &engine).await;
    Ok(())
}
