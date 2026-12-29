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
    let engine = state.engine()?;
    let data = base64::engine::general_purpose::STANDARD.decode(base64.as_bytes()).map_err(err)?;
    if data.len() > MAX_UPLOAD_BYTES {
        return Err(format!("files larger than {} MB are not supported for upload", MAX_UPLOAD_BYTES / (1024 * 1024)));
    }
    engine.fs_upload(&target, &dir, &name, &data).await.map_err(err)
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
pub async fn fs_close(state: State<'_, AppState>, target: FsTarget, endpoint: String) -> Result<(), String> {
    if let Some(engine) = state.manager.engine().filter(|e| e.endpoint == endpoint) {
        engine.fs_close(&target).await.map_err(err)?;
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
    sandbox_id: Option<String>,
    cols: u16,
    rows: u16,
) -> Result<String, String> {
    #[cfg(feature = "sandbox")]
    if let Some(expected) = sandbox_id {
        let broker = app.state::<crate::automation::Automation>().0.clone()?;
        let session = format!("agent-{}",state.next_stream.fetch_add(1,Ordering::Relaxed));
        let (tx,rx)=std::sync::mpsc::channel();
        state.agent_terminals.lock().unwrap().insert(session.clone(),tx);
        let key=session.clone();
        tauri::async_runtime::spawn_blocking(move || {
            let emit = |bytes: &[u8], ended: bool, exit_code: Option<i64>| {
                app.emit(events::EXEC, cd_models::ExecOutput {
                    session:key.clone(),data:base64::engine::general_purpose::STANDARD.encode(bytes),ended,exit_code
                })
            };
            let result=broker.launch_agent(&id,&expected,(cols,rows),rx,|bytes|Ok(emit(bytes,false,None)?));
            let (message,code)=match result {
                Ok(code)=>(String::new(),Some(i64::from(code))),
                Err(e)=>(format!("\r\nUnable to run profile command: {e:#}\r\n"),None),
            };
            if let Err(e)=emit(message.as_bytes(),true,code) {
                eprintln!("Agent terminal: {e}");
            }
            app.state::<AppState>().agent_terminals.lock().unwrap().remove(&key);
        });
        return Ok(session);
    }
    #[cfg(not(feature = "sandbox"))]
    if sandbox_id.is_some() {
        return Err("Agent terminals require the full edition".into());
    }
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
    #[cfg(feature = "sandbox")]
    if let Some(tx) = state.agent_terminals.lock().unwrap().get(&session) {
        return tx.send(cd_automation::AgentInput::Keys(data.into_bytes())).map_err(err);
    }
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
    #[cfg(feature = "sandbox")]
    if let Some(tx) = state.agent_terminals.lock().unwrap().get(&session) {
        return tx.send(cd_automation::AgentInput::Resize(cols,rows)).map_err(err);
    }
    let terminal = state.terminals.lock().unwrap().get(&session).cloned();
    if let Some(t) = terminal {
        t.resize(cols, rows).await;
    }
    Ok(())
}

#[tauri::command(rename_all = "snake_case")]
pub fn exec_stop(state: State<'_, AppState>, session: String) {
    #[cfg(feature = "sandbox")]
    state.agent_terminals.lock().unwrap().remove(&session);
    if let Some(t) = state.terminals.lock().unwrap().remove(&session) {
        t.close();
    }
}
