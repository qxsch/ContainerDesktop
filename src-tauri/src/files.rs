//! Commands for the file browser (containers, volumes, images) and container terminals.

use crate::{err, AppState};
use base64::Engine as _;
use cd_engine::exec::Terminal;
use cd_models::{events, FsFile, FsListing, FsTarget, ImageLayers};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tauri::Emitter as _;
use tauri::Manager as _;
use tauri::{AppHandle, State};

/// Uploads travel through the IPC bridge as base64; this keeps a single transfer reasonable.
const MAX_UPLOAD_BYTES: usize = 96 * 1024 * 1024;

#[tauri::command(rename_all = "snake_case")]
pub async fn image_layers(state: State<'_, AppState>, id: String) -> Result<ImageLayers, String> {
    state.engine()?.image_layers(&id).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn fs_list(state: State<'_, AppState>, target: FsTarget, path: String) -> Result<FsListing, String> {
    state.engine()?.fs_list(&target, &path).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn fs_read(state: State<'_, AppState>, target: FsTarget, path: String) -> Result<FsFile, String> {
    state.engine()?.fs_read(&target, &path).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn fs_write(state: State<'_, AppState>, target: FsTarget, path: String, text: String) -> Result<(), String> {
    state.engine()?.fs_write(&target, &path, &text).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn fs_upload(
    state: State<'_, AppState>,
    target: FsTarget,
    dir: String,
    name: String,
    base64: String,
) -> Result<(), String> {
    let data = base64::engine::general_purpose::STANDARD.decode(base64.as_bytes()).map_err(err)?;
    if data.len() > MAX_UPLOAD_BYTES {
        return Err(format!("files larger than {} MB are not supported for upload", MAX_UPLOAD_BYTES / (1024 * 1024)));
    }
    state.engine()?.fs_upload(&target, &dir, &name, &data).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn fs_mkdir(state: State<'_, AppState>, target: FsTarget, path: String) -> Result<(), String> {
    state.engine()?.fs_mkdir(&target, &path).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn fs_delete(state: State<'_, AppState>, target: FsTarget, path: String) -> Result<(), String> {
    state.engine()?.fs_delete(&target, &path).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn fs_rename(state: State<'_, AppState>, target: FsTarget, from: String, to: String) -> Result<(), String> {
    state.engine()?.fs_rename(&target, &from, &to).await.map_err(err)
}

/// Saves a file or folder into the user's Downloads folder and returns where it ended up.
#[tauri::command(rename_all = "snake_case")]
pub async fn fs_download(app: AppHandle, state: State<'_, AppState>, target: FsTarget, path: String) -> Result<String, String> {
    let dir = app.path().download_dir().map_err(err)?;
    let saved = state.engine()?.fs_download(&target, &path, &dir).await.map_err(err)?;
    Ok(saved.to_string_lossy().to_string())
}

#[tauri::command(rename_all = "snake_case")]
pub async fn fs_close(state: State<'_, AppState>, target: FsTarget) -> Result<(), String> {
    if let Ok(engine) = state.engine() {
        engine.fs_close(&target).await;
    }
    Ok(())
}

#[tauri::command(rename_all = "snake_case")]
pub fn reveal_path(path: String) -> Result<(), String> {
    tauri_plugin_opener::reveal_item_in_dir(path).map_err(err)
}

// ----- terminals -----

#[tauri::command(rename_all = "snake_case")]
pub async fn exec_start(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    cols: u16,
    rows: u16,
) -> Result<String, String> {
    let engine = state.engine()?;
    let session = format!("term-{}", state.next_stream.fetch_add(1, Ordering::Relaxed));
    let emitter = app.clone();
    let terminal = Terminal::start(&engine, &id, session.clone(), cols, rows, move |output| {
        let _ = emitter.emit(events::EXEC, output);
    })
    .await
    .map_err(err)?;
    state.terminals.lock().unwrap().insert(session.clone(), Arc::new(terminal));
    Ok(session)
}

#[tauri::command(rename_all = "snake_case")]
pub fn exec_write(state: State<'_, AppState>, session: String, data: String) -> Result<(), String> {
    let terminal = state.terminals.lock().unwrap().get(&session).cloned();
    match terminal {
        Some(t) => {
            t.write(data.into_bytes());
            Ok(())
        }
        None => Err("the terminal session has ended".to_string()),
    }
}

#[tauri::command(rename_all = "snake_case")]
pub async fn exec_resize(state: State<'_, AppState>, session: String, cols: u16, rows: u16) -> Result<(), String> {
    let terminal = state.terminals.lock().unwrap().get(&session).cloned();
    if let Some(t) = terminal {
        t.resize(cols, rows).await;
    }
    Ok(())
}

#[tauri::command(rename_all = "snake_case")]
pub fn exec_stop(state: State<'_, AppState>, session: String) {
    if let Some(t) = state.terminals.lock().unwrap().remove(&session) {
        t.close();
    }
}
