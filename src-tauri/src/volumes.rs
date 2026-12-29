//! Commands for volume safety: clones, save points, restores, exports, backups and schedules. The work itself lives
//! in `cd_engine::volumes`; jobs run in the backend and report through `events::VOLUME_JOB`, so they go on while the
//! window shows another page.

use crate::{err, AppState};
use cd_engine::volumes::{util, Volumes};
use cd_engine::Engine;
use cd_models::{
    events, BackupRecord, BackupRequest, CloneRequest, ExportRequest, KeyPair, PlanKind, PolicyView, RestoreRequest, SavePoint,
    SavePointRequest, VolumeJob, VolumePolicy, VolumeUser,
};
use std::sync::Arc;
use std::time::Duration;
use tauri::Emitter as _;
use tauri::Manager as _;
use tauri::{AppHandle, State};

/// The volume service, or why there is none (no data folder to keep backups in).
pub struct VolumeSafety(pub Result<Volumes, String>);

impl VolumeSafety {
    fn get(&self) -> Result<Volumes, String> {
        self.0.clone()
    }
}

/// Creates the service and makes the engine's own guards (before-edit and before-delete save points) use it.
pub fn setup(app: &AppHandle) {
    let service = match app.path().app_local_data_dir() {
        Ok(dir) => {
            let handle = app.clone();
            let emit: cd_engine::volumes::jobs::Emit = Arc::new(move |scope, job| {
                // Only the selected engine's jobs reach the window; the list is reloaded when the engine changes.
                let current = handle.state::<AppState>().manager.engine();
                if let Some(engine) = current.filter(|e| util::scope_of(e) == scope) {
                    let _ = handle.emit(events::VOLUME_JOB, (&engine.endpoint, job));
                }
            });
            Ok(Volumes::new(dir.join("volumes"), emit))
        }
        Err(e) => Err(format!("Volume safety needs the app data folder: {e}")),
    };
    cd_engine::volumes::install(service.clone());
    app.manage(VolumeSafety(service));
}

/// Runs due schedules while the app is open: shortly after start, then once a minute.
pub fn schedule(app: &AppHandle) {
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_secs(30)).await;
        loop {
            let service = handle.state::<VolumeSafety>().0.clone();
            let engine = handle.state::<AppState>().manager.engine();
            if let (Ok(volumes), Some(engine)) = (service, engine) {
                if let Err(e) = volumes.tick(&engine).await {
                    eprintln!("Cannot run volume schedules: {e:#}");
                }
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });
}

/// Called when the app quits: stops running jobs and puts back containers they had paused or stopped.
pub fn shutdown(app: &AppHandle) {
    let Ok(volumes) = app.state::<VolumeSafety>().0.clone() else { return };
    let engine = app.state::<AppState>().manager.engine();
    tauri::async_runtime::block_on(async {
        let _ = tokio::time::timeout(Duration::from_secs(25), volumes.shutdown(engine.as_ref(), Duration::from_secs(20))).await;
    });
}

fn context(state: &State<'_, AppState>, safety: &State<'_, VolumeSafety>) -> Result<(Volumes, Engine), String> {
    Ok((safety.get()?, state.engine()?))
}

#[tauri::command(rename_all = "snake_case")]
pub async fn volume_users(state: State<'_, AppState>, safety: State<'_, VolumeSafety>, volume: String) -> Result<Vec<VolumeUser>, String> {
    let (volumes, engine) = context(&state, &safety)?;
    volumes.users(&engine, &volume).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub fn volume_jobs(state: State<'_, AppState>, safety: State<'_, VolumeSafety>) -> Result<Vec<VolumeJob>, String> {
    let (volumes, engine) = context(&state, &safety)?;
    Ok(volumes.jobs(&engine))
}

#[tauri::command(rename_all = "snake_case")]
pub fn volume_job_cancel(state: State<'_, AppState>, safety: State<'_, VolumeSafety>, id: String) -> Result<(), String> {
    let (volumes, engine) = context(&state, &safety)?;
    volumes.cancel(&engine, &id).map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub fn volume_job_dismiss(state: State<'_, AppState>, safety: State<'_, VolumeSafety>, id: String) -> Result<(), String> {
    let (volumes, engine) = context(&state, &safety)?;
    volumes.dismiss(&engine, &id).map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn volume_clone(state: State<'_, AppState>, safety: State<'_, VolumeSafety>, request: CloneRequest) -> Result<String, String> {
    let (volumes, engine) = context(&state, &safety)?;
    volumes.clone_volume(&engine, request).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn volume_savepoint_create(state: State<'_, AppState>, safety: State<'_, VolumeSafety>, request: SavePointRequest) -> Result<String, String> {
    let (volumes, engine) = context(&state, &safety)?;
    volumes.savepoint_create(&engine, request).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn volume_savepoints(state: State<'_, AppState>, safety: State<'_, VolumeSafety>) -> Result<Vec<SavePoint>, String> {
    let (volumes, engine) = context(&state, &safety)?;
    volumes.savepoints(&engine).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn volume_savepoint_delete(state: State<'_, AppState>, safety: State<'_, VolumeSafety>, id: String) -> Result<(), String> {
    let (volumes, engine) = context(&state, &safety)?;
    volumes.savepoint_delete(&engine, &id).await.map_err(err)
}

/// Restore, import (a file source) and restoring a backup all come through here.
#[tauri::command(rename_all = "snake_case")]
pub async fn volume_restore(state: State<'_, AppState>, safety: State<'_, VolumeSafety>, request: RestoreRequest) -> Result<String, String> {
    let (volumes, engine) = context(&state, &safety)?;
    volumes.restore(&engine, request).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn volume_export(
    app: AppHandle,
    state: State<'_, AppState>,
    safety: State<'_, VolumeSafety>,
    mut request: ExportRequest,
) -> Result<String, String> {
    let (volumes, engine) = context(&state, &safety)?;
    if request.dir.trim().is_empty() {
        request.dir = app.path().download_dir().map_err(err)?.to_string_lossy().to_string();
    }
    volumes.export(&engine, request).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn volume_backup_create(state: State<'_, AppState>, safety: State<'_, VolumeSafety>, request: BackupRequest) -> Result<String, String> {
    let (volumes, engine) = context(&state, &safety)?;
    volumes.backup_create(&engine, request).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn volume_backups(state: State<'_, AppState>, safety: State<'_, VolumeSafety>) -> Result<Vec<BackupRecord>, String> {
    let (volumes, engine) = context(&state, &safety)?;
    volumes.backups(&engine).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn volume_backup_delete(state: State<'_, AppState>, safety: State<'_, VolumeSafety>, id: String) -> Result<(), String> {
    let (volumes, engine) = context(&state, &safety)?;
    volumes.backup_delete(&engine, &id).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn volume_backup_dir(state: State<'_, AppState>, safety: State<'_, VolumeSafety>) -> Result<String, String> {
    let (volumes, engine) = context(&state, &safety)?;
    Ok(volumes.backup_dir(&engine).await.map_err(err)?.to_string_lossy().to_string())
}

#[tauri::command(rename_all = "snake_case")]
pub async fn volume_policies(state: State<'_, AppState>, safety: State<'_, VolumeSafety>) -> Result<Vec<PolicyView>, String> {
    let (volumes, engine) = context(&state, &safety)?;
    volumes.policies(&engine).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn volume_policy_get(state: State<'_, AppState>, safety: State<'_, VolumeSafety>, volume: String) -> Result<PolicyView, String> {
    let (volumes, engine) = context(&state, &safety)?;
    volumes.policy_get(&engine, &volume).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn volume_policy_set(state: State<'_, AppState>, safety: State<'_, VolumeSafety>, policy: VolumePolicy) -> Result<PolicyView, String> {
    let (volumes, engine) = context(&state, &safety)?;
    volumes.policy_set(&engine, policy).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn volume_policy_delete(state: State<'_, AppState>, safety: State<'_, VolumeSafety>, volume: String) -> Result<(), String> {
    let (volumes, engine) = context(&state, &safety)?;
    volumes.policy_delete(&engine, &volume).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn volume_policy_run(state: State<'_, AppState>, safety: State<'_, VolumeSafety>, volume: String, plan: PlanKind) -> Result<String, String> {
    let (volumes, engine) = context(&state, &safety)?;
    volumes.policy_run(&engine, &volume, plan).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub fn volume_keypair(safety: State<'_, VolumeSafety>) -> Result<KeyPair, String> {
    Ok(safety.get()?.keypair())
}
