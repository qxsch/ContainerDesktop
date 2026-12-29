//! Commands that create volumes and containers.

use crate::{err, AppState};
use cd_models::{events, ContainerCreate, ContainerCreated, ContainerEdit, ContainerTemplate, VolumeCreate, VolumeSummary};
use tauri::Emitter as _;
use tauri::{AppHandle, Manager, State};

#[tauri::command(rename_all = "snake_case")]
pub async fn list_volumes(state: State<'_, AppState>) -> Result<Vec<VolumeSummary>, String> {
    state.engine()?.volumes().await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn create_volume(state: State<'_, AppState>, request: VolumeCreate) -> Result<String, String> {
    state.engine()?.volume_create(&request).await.map_err(err)
}

/// Pulls the image first when needed, telling the window how far the pull is.
#[tauri::command(rename_all = "snake_case")]
pub async fn create_container(app: AppHandle, state: State<'_, AppState>, request: ContainerCreate, request_id: u32) -> Result<ContainerCreated, String> {
    let engine = state.engine()?;
    engine
        .container_create(&request, move |progress| {
            let _ = app.emit(events::PULL, (request_id, progress));
        })
        .await
        .map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn container_template(state: State<'_, AppState>, id: String) -> Result<ContainerTemplate, String> {
    state.engine()?.container_template(&id).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn edit_container(app: AppHandle, state: State<'_, AppState>, request: ContainerEdit, request_id: u32) -> Result<ContainerCreated, String> {
    state.engine()?.edit_container(&request, move |progress| {
        let _ = app.emit(events::PULL, (request_id, progress));
    }).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn commit_container(state: State<'_, AppState>, id: String, reference: String) -> Result<String, String> {
    state.engine()?.commit_container(&id, &reference).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn export_container(app: AppHandle, state: State<'_, AppState>, id: String) -> Result<String, String> {
    let dir = app.path().download_dir().map_err(err)?;
    let path = state.engine()?.export_container(&id, &dir).await.map_err(err)?;
    Ok(path.to_string_lossy().into_owned())
}
