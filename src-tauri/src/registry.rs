use crate::{err, AppState};
use cd_models::{
    events,
    registry::{Request, Response},
};
use tauri::{AppHandle, Emitter, State};

#[tauri::command]
pub async fn registry_action(app: AppHandle, state: State<'_, AppState>, host: String, request: Request) -> Result<Response, String> {
    cd_engine::registry::execute(state.manager.engine(), &host, request, move |progress| {
        let _ = app.emit(events::PULL, progress);
    })
    .await
    .map_err(err)
}
