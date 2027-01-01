//! Commands and lifecycle for the managed identities offered to containers.

use crate::{err, AppState};
use cd_engine::identity::Identities;
use cd_engine::EngineManager;
use cd_models::{events, AzApplication, IdentitiesStatus, Identity, NewIdentity};
use std::sync::Arc;
use std::time::Duration;
use tauri::{AppHandle, Emitter as _, Manager as _, State};

pub fn setup(app: &AppHandle, manager: Arc<EngineManager>) {
    let handle = app.clone();
    let identities = Identities::new(app.path().app_local_data_dir().ok(), move || {
        let _ = handle.emit(events::IDENTITIES, ());
    });
    app.manage(identities.clone());
    tauri::async_runtime::spawn(identities.run(manager));
}

/// Removes the endpoint, and with it the redirect rules, before the engine goes away.
pub fn shutdown(app: &AppHandle) {
    let identities = app.state::<Arc<Identities>>().inner().clone();
    tauri::async_runtime::block_on(async move {
        let _ = tokio::time::timeout(Duration::from_secs(6), identities.shutdown()).await;
    });
}

type Ids<'a> = State<'a, Arc<Identities>>;

#[tauri::command(rename_all = "snake_case")]
pub async fn identities_status(state: State<'_, AppState>, identities: Ids<'_>) -> Result<IdentitiesStatus, String> {
    identities.status(state.manager.engine().as_ref()).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn identity_applications(identities: Ids<'_>, context: String, search: String) -> Result<Vec<AzApplication>, String> {
    identities.applications(&context, &search).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn identity_create(identities: Ids<'_>, request: NewIdentity) -> Result<Identity, String> {
    identities.create(request).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn identity_delete(identities: Ids<'_>, id: String, delete_app: bool) -> Result<(), String> {
    identities.delete(&id, delete_app).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn identity_renew(identities: Ids<'_>, id: String) -> Result<(), String> {
    identities.renew(&id).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn identity_assign(
    state: State<'_, AppState>,
    identities: Ids<'_>,
    container: String,
    identity: Option<String>,
) -> Result<(), String> {
    identities.assign(&state.engine()?, &container, identity.as_deref()).await.map_err(err)
}
