use crate::{err, AppState};
use cd_models::registry::{Request, Response};
use tauri::State;

#[tauri::command]
pub async fn registry_action(state: State<'_, AppState>, host: String, request: Request) -> Result<Response, String> {
    cd_engine::registry::execute(state.manager.engine(), &host, request).await.map_err(err)
}
