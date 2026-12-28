//! Commands for the debug shell: a temporary helper container joins a container that has no shell, and the terminal is
//! the one every other terminal uses (`exec_write`, `exec_resize` and `exec_stop` work on its session).

use crate::{err, AppState};
use cd_models::{events, DebugShellCheck};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tauri::Emitter as _;
use tauri::{AppHandle, State};

/// Whether a debug shell can open on the container, and what it would do. Creates nothing.
#[tauri::command(rename_all = "snake_case")]
pub async fn debug_shell_check(state: State<'_, AppState>, id: String, image: Option<String>) -> Result<DebugShellCheck, String> {
    let engine = state.engine()?;
    cd_engine::debug::check(&engine, &id, image.as_deref().unwrap_or_default()).await.map_err(err)
}

/// Starts the helper and opens a terminal in it; returns the terminal session. The helper image is pulled first when the
/// engine does not have it, reported as `cd://pull`. The helper is removed when the session ends.
#[tauri::command(rename_all = "snake_case")]
pub async fn debug_shell_start(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    image: Option<String>,
    request_id: u32,
    cols: u16,
    rows: u16,
) -> Result<String, String> {
    let engine = state.engine()?;
    let session = format!("term-{}", state.next_stream.fetch_add(1, Ordering::Relaxed));
    let pulls = app.clone();
    let output = app.clone();
    let terminal = cd_engine::debug::start(
        &engine,
        &id,
        image.as_deref().unwrap_or_default(),
        session.clone(),
        cols,
        rows,
        move |progress| {
            let _ = pulls.emit(events::PULL, (request_id, progress));
        },
        move |chunk| {
            let _ = output.emit(events::EXEC, chunk);
        },
    )
    .await
    .map_err(err)?;
    state.terminals.lock().unwrap().insert(session.clone(), Arc::new(terminal));
    Ok(session)
}
