use cd_automation::Broker;
use cd_engine::EngineManager;
use cd_models::mcp::{Admin, Dashboard};
use cd_models::sandbox::{
    AgentAction, CredentialAction, Credentials, Inventory, Logged, Logs, Manage, McpAction,
    McpInventory, Review,
};
use std::sync::Arc;
use tauri::{AppHandle, Manager, State};

pub struct Automation(pub Result<Arc<Broker>, String>);

pub fn setup(app: &AppHandle, manager: Arc<EngineManager>) {
    let broker = app
        .path()
        .app_local_data_dir()
        .map_err(super::err)
        .and_then(|dir| {
            let app = std::env::current_exe().map_err(super::err)?;
            // The app bundle keeps the runtime with its other resources: Contents/Resources/bin.
            #[cfg(target_os = "macos")]
            let bin = app.with_file_name("../Resources/bin");
            #[cfg(not(target_os = "macos"))]
            let bin = app.with_file_name("bin");
            let runtime = bin.join("cdsbx-runtime");
            #[cfg(debug_assertions)]
            let runtime = std::env::var_os("CDSBX_RUNTIME")
                .map(std::path::PathBuf::from)
                .unwrap_or(runtime);
            Broker::open(dir.join("mcp"), manager, runtime).map_err(super::err)
        });
    if let Ok(service) = &broker {
        {
            use tauri::Emitter;
            let mut navigation = service.navigation();
            let main = app.clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    match navigation.recv().await {
                        Ok(page) => {
                            super::host::show_main_window(&main);
                            if let Err(e) = main.emit(cd_models::events::MCP_NAVIGATE, page) {
                                eprintln!("MCP navigation: {e}");
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            });
            let mut pending = service.pending();
            let handle = app.clone();
            tauri::async_runtime::spawn(async move {
                while pending.changed().await.is_ok() {
                    let count = *pending.borrow_and_update();
                    if let Err(e) = handle.emit(cd_models::events::MCP_PENDING, count) {
                        eprintln!("MCP approval notification: {e}");
                    }
                }
            });
        }
        tauri::async_runtime::spawn(service.clone().serve());
    }
    app.manage(Automation(broker));
}

#[tauri::command]
pub fn mcp_dashboard(state: State<'_, Automation>) -> Result<Dashboard, String> {
    state
        .0
        .as_ref()
        .map(|b| b.dashboard())
        .map_err(Clone::clone)
}

/// Whether this build runs sandboxes: only the full edition carries the microVM runtime.
#[tauri::command]
pub fn sandbox_supported() -> bool {
    cfg!(feature = "sandbox")
}

#[tauri::command]
pub async fn sandbox_inventory(state: State<'_, Automation>) -> Result<Inventory, String> {
    #[cfg(feature = "sandbox")]
    {
        let broker = state.0.clone()?;
        tauri::async_runtime::spawn_blocking(move || broker.inventory().map_err(super::err))
            .await
            .map_err(super::err)?
    }
    #[cfg(not(feature = "sandbox"))]
    {
        let _ = state;
        Ok(Inventory::default())
    }
}

#[tauri::command]
pub async fn sandbox_agent(
    app: AppHandle,
    state: State<'_, Automation>,
    command: AgentAction,
) -> Result<Option<String>, String> {
    #[cfg(feature = "sandbox")]
    {
        let broker = state.0.clone()?;
        let dir = app.path().download_dir().map_err(super::err)?;
        let adapter = std::env::current_exe()
            .map_err(super::err)?
            .with_file_name(cd_models::mcp::ADAPTER);
        tauri::async_runtime::spawn_blocking(move || {
            broker
                .sandbox_agent(command, &dir, &adapter)
                .map(|p| p.map(|p| p.to_string_lossy().into_owned()))
                .map_err(super::err)
        })
        .await
        .map_err(super::err)?
    }
    #[cfg(not(feature = "sandbox"))]
    {
        let _ = (app, state, command);
        Err("Sandboxes require the full edition".into())
    }
}

#[tauri::command]
pub async fn sandbox_manage(
    state: State<'_, Automation>,
    command: Manage,
) -> Result<Review, String> {
    #[cfg(feature = "sandbox")]
    {
        let broker = state.0.clone()?;
        tauri::async_runtime::spawn_blocking(move || broker.manage(command).map_err(super::err))
            .await
            .map_err(super::err)?
    }
    #[cfg(not(feature = "sandbox"))]
    {
        let _ = (state, command);
        Err("Sandboxes require the full edition".into())
    }
}

/// Lists and configures the MCP servers forwarded from inside a sandbox.
#[tauri::command]
pub async fn sandbox_mcp(
    state: State<'_, Automation>,
    command: McpAction,
) -> Result<McpInventory, String> {
    #[cfg(feature = "sandbox")]
    {
        let broker = state.0.clone()?;
        tauri::async_runtime::spawn_blocking(move || broker.guest_mcp(command).map_err(super::err))
            .await
            .map_err(super::err)?
    }
    #[cfg(not(feature = "sandbox"))]
    {
        let _ = (state, command);
        Err("Sandboxes require the full edition".into())
    }
}

/// Reads the network log, the VM log or the audit journal of a sandbox.
#[tauri::command]
pub async fn sandbox_logs(state: State<'_, Automation>, command: Logs) -> Result<Logged, String> {
    #[cfg(feature = "sandbox")]
    {
        let broker = state.0.clone()?;
        tauri::async_runtime::spawn_blocking(move || broker.logs(command).map_err(super::err))
            .await
            .map_err(super::err)?
    }
    #[cfg(not(feature = "sandbox"))]
    {
        let _ = (state, command);
        Err("Sandboxes require the full edition".into())
    }
}

/// Lists and changes the credentials that sandbox rules name. A secret goes in and is never sent back.
#[tauri::command]
pub async fn sandbox_credentials(
    state: State<'_, Automation>,
    command: CredentialAction,
) -> Result<Credentials, String> {
    #[cfg(feature = "sandbox")]
    {
        let broker = state.0.clone()?;
        tauri::async_runtime::spawn_blocking(move || broker.credentials(command).map_err(super::err))
            .await
            .map_err(super::err)?
    }
    #[cfg(not(feature = "sandbox"))]
    {
        let _ = (state, command);
        Err("Sandboxes require the full edition".into())
    }
}

#[tauri::command]
pub async fn mcp_admin(
    state: State<'_, Automation>,
    command: Admin,
) -> Result<Option<String>, String> {
    let broker = state.0.clone()?;
    tauri::async_runtime::spawn_blocking(move || broker.admin(command).map_err(super::err))
        .await
        .map_err(super::err)?
}

#[tauri::command]
pub async fn mcp_recipes(
    state: State<'_, Automation>,
    project: String,
) -> Result<Vec<String>, String> {
    let broker = state.0.clone()?;
    tauri::async_runtime::spawn_blocking(move || broker.recipes(&project).map_err(super::err))
        .await
        .map_err(super::err)?
}
