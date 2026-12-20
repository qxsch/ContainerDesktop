//! Commands that create volumes and containers.

use crate::{err, AppState};
use cd_models::{events, ContainerCreate, ContainerCreated, VolumeCreate, VolumeSummary};
use tauri::Emitter as _;
use tauri::{AppHandle, State};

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
pub async fn create_container(app: AppHandle, state: State<'_, AppState>, request: ContainerCreate) -> Result<ContainerCreated, String> {
    let engine = state.engine()?;
    engine
        .container_create(&request, move |progress| {
            let _ = app.emit(events::PULL, progress);
        })
        .await
        .map_err(err)
}
