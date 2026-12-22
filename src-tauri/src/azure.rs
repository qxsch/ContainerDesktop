//! Commands for Azure site-to-site connections of Docker networks.

use crate::{err, AppState};
use cd_engine::{azure, Engine};
use cd_models::{events, AzContexts, AzHub, AzSubscription, S2sPublicIp, S2sRequest, S2sStatus, S2sUpdate};
use tauri::Emitter as _;
use tauri::{AppHandle, State};

async fn publish(app: &AppHandle, engine: &Engine) {
    let _ = app.emit(events::S2S, engine.s2s_status().await);
}

fn publish_soon(app: AppHandle, engine: Engine) {
    tauri::async_runtime::spawn(async move { publish(&app, &engine).await });
}

#[tauri::command(rename_all = "snake_case")]
pub async fn az_contexts() -> AzContexts {
    azure::contexts().await
}

/// Opens PowerShell to sign in (`Connect-AzAccount`) or to install the Az module.
#[tauri::command(rename_all = "snake_case")]
pub fn az_open_shell(install: bool) -> Result<(), String> {
    azure::open_shell(install).map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn az_subscriptions(context: String) -> Result<Vec<AzSubscription>, String> {
    azure::Arm::new(&context).await.map_err(err)?.subscriptions().await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn az_hubs(context: String, subscription_id: String) -> Result<Vec<AzHub>, String> {
    azure::Arm::new(&context).await.map_err(err)?.hubs(&subscription_id).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn az_relays(context: String, subscription_id: String) -> Result<Vec<AzHub>, String> {
    azure::Arm::new(&context).await.map_err(err)?.relays(&subscription_id).await.map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn s2s_public_ip() -> S2sPublicIp {
    azure::detect_public_ip().await
}

#[tauri::command(rename_all = "snake_case")]
pub async fn s2s_status(state: State<'_, AppState>) -> Result<S2sStatus, String> {
    Ok(state.engine()?.s2s_status().await)
}

/// Connecting talks to Azure and may build the tunnel image, so it runs in the background and
/// reports through `cd://s2s` events.
#[tauri::command(rename_all = "snake_case")]
pub async fn s2s_connect(app: AppHandle, state: State<'_, AppState>, request: S2sRequest) -> Result<(), String> {
    let engine = state.engine()?;
    if engine.s2s_status().await.progress.is_some() {
        return Err("another Azure change is still running".to_string());
    }
    tauri::async_runtime::spawn(async move {
        let (progress_app, progress_engine) = (app.clone(), engine.clone());
        let _ = engine.s2s_connect(&request, move || publish_soon(progress_app.clone(), progress_engine.clone())).await;
        publish(&app, &engine).await;
    });
    Ok(())
}

#[tauri::command(rename_all = "snake_case")]
pub async fn s2s_update(app: AppHandle, state: State<'_, AppState>, update: S2sUpdate) -> Result<(), String> {
    let engine = state.engine()?;
    if engine.s2s_status().await.progress.is_some() {
        return Err("another Azure change is still running".to_string());
    }
    tauri::async_runtime::spawn(async move {
        let (progress_app, progress_engine) = (app.clone(), engine.clone());
        let _ = engine.s2s_update(&update, move || publish_soon(progress_app.clone(), progress_engine.clone())).await;
        publish(&app, &engine).await;
    });
    Ok(())
}

#[tauri::command(rename_all = "snake_case")]
pub async fn s2s_restart(app: AppHandle, state: State<'_, AppState>, network: String) -> Result<(), String> {
    let engine = state.engine()?;
    if engine.s2s_status().await.progress.is_some() {
        return Err("another Azure change is still running".to_string());
    }
    tauri::async_runtime::spawn(async move {
        let (progress_app, progress_engine) = (app.clone(), engine.clone());
        let _ = engine.s2s_restart(&network, move || publish_soon(progress_app.clone(), progress_engine.clone())).await;
        publish(&app, &engine).await;
    });
    Ok(())
}

#[tauri::command(rename_all = "snake_case")]
pub async fn s2s_disconnect(app: AppHandle, state: State<'_, AppState>, network: String, update_azure: bool) -> Result<(), String> {
    let engine = state.engine()?;
    if engine.s2s_status().await.progress.is_some() {
        return Err("another Azure change is still running".to_string());
    }
    tauri::async_runtime::spawn(async move {
        let (progress_app, progress_engine) = (app.clone(), engine.clone());
        let _ = engine
            .s2s_disconnect(&network, update_azure, move || publish_soon(progress_app.clone(), progress_engine.clone()))
            .await;
        publish(&app, &engine).await;
    });
    Ok(())
}
