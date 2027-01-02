//! Engine host control (Rancher Desktop, or the bundled backend of the full edition), WSL resources, app preferences and the tray icon.

use crate::{err, toast, AppState};
use cd_engine::{backend, rancher, wsl};
use cd_models::{events, AppPrefs, EngineStatus, RdStatus, StatsSnapshot, WindowTheme, WslResources, WslSettings};
use std::path::PathBuf;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::Emitter as _;
use tauri::Manager as _;
use tauri::{AppHandle, State, Wry};

const TRAY_ID: &str = "main";

// ----- engine host: Rancher Desktop or the bundled backend -----

async fn host_status(connected: bool) -> RdStatus {
    if backend::is_bundled() {
        backend::status(connected).await
    } else {
        rancher::status(connected).await
    }
}

fn publish_rd(app: &AppHandle) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let connected = app.state::<AppState>().manager.status().connected;
        let status = host_status(connected).await;
        if backend::is_bundled() && status.busy.is_none() {
            toast::sync_disk(&app, status.data_disk.as_ref());
        }
        let _ = app.emit(events::RD, status);
    });
}

/// The bundled backend reports changes of its own, for example when the engine stops by itself.
pub fn watch_backend(app: &AppHandle) {
    if backend::is_bundled() {
        let app = app.clone();
        backend::on_change(move || publish_rd(&app));
    }
}

/// Starts the bundled backend (full edition) when the app starts.
pub fn autostart_backend() {
    if backend::is_bundled() {
        tauri::async_runtime::spawn(async {
            let _ = backend::start().await;
        });
    }
}

#[tauri::command(rename_all = "snake_case")]
pub async fn rd_status(state: State<'_, AppState>) -> Result<RdStatus, String> {
    Ok(host_status(state.manager.status().connected).await)
}

/// The built-in engine's proxies and CA certificates; `save` writes them first. They apply at the next engine start.
#[tauri::command(rename_all = "snake_case")]
pub async fn engine_network(
    state: State<'_, AppState>,
    save: Option<cd_models::engine_network::EngineNetwork>,
) -> Result<cd_models::engine_network::EngineNetwork, String> {
    let engine = state.engine()?;
    backend::network::configure(&engine.endpoint, save).await.map_err(err)
}

/// Describes pasted or imported PEM certificates without saving them.
#[tauri::command(rename_all = "snake_case")]
pub async fn engine_certificates_parse(pem: String) -> Result<Vec<cd_models::engine_network::CaCertificate>, String> {
    backend::network::parse_certificates(&pem).map(|list| list.into_iter().map(|(c, _)| c).collect()).map_err(err)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn rd_start(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let manager = state.manager.clone();
    tauri::async_runtime::spawn(async move {
        if backend::is_bundled() {
            let _ = backend::start().await;
        } else {
            let notify = app.clone();
            let _ = rancher::start(move || publish_rd(&notify), move || manager.status().connected).await;
        }
    });
    Ok(())
}

#[tauri::command(rename_all = "snake_case")]
pub async fn rd_stop(app: AppHandle) -> Result<(), String> {
    tauri::async_runtime::spawn(async move {
        if backend::is_bundled() {
            let _ = backend::stop().await;
        } else {
            let notify = app.clone();
            let _ = rancher::stop(move || publish_rd(&notify)).await;
        }
    });
    Ok(())
}

/// Installs WSL itself (bundled backend). Windows asks for consent.
#[tauri::command(rename_all = "snake_case")]
pub async fn wsl_install() -> Result<(), String> {
    if !backend::is_bundled() {
        return Err("this edition does not manage WSL".to_string());
    }
    tauri::async_runtime::spawn(async {
        let _ = backend::install_wsl().await;
    });
    Ok(())
}

/// Resets the bundled backend: `everything` deletes the WSL distribution and the data disk with all images, containers
/// and volumes; otherwise only the system is replaced and the backend started again, keeping the data disk.
#[tauri::command(rename_all = "snake_case")]
pub async fn backend_reset(everything: bool) -> Result<(), String> {
    if !backend::is_bundled() {
        return Err("this edition has no bundled backend".to_string());
    }
    tauri::async_runtime::spawn(async move {
        let _ = backend::reset(everything).await;
    });
    Ok(())
}

/// Raises the limit of the bundled backend's data disk to `gib` GiB; it is never lowered. A running engine restarts
/// for it, and the progress and any error arrive with the status.
#[tauri::command(rename_all = "snake_case")]
pub async fn backend_grow_data_disk(gib: u64) -> Result<(), String> {
    if !backend::is_bundled() {
        return Err("this edition has no bundled backend".to_string());
    }
    let bytes = gib.checked_mul(1 << 30).ok_or("that limit is too large")?;
    tauri::async_runtime::spawn(async move {
        let _ = backend::grow_data_disk(bytes).await;
    });
    Ok(())
}

// ----- WSL resources -----

#[tauri::command(rename_all = "snake_case")]
pub async fn wsl_resources() -> Result<WslResources, String> {
    Ok(wsl::resources().await)
}

/// Saves the VM's limits: to `.wslconfig` on Windows; on macOS for the full edition's own VM, or to Rancher Desktop.
#[tauri::command(rename_all = "snake_case")]
pub async fn wsl_save(settings: WslSettings) -> Result<(), String> {
    wsl::save_limits(&settings).await.map_err(err)
}

/// Saves the settings, then restarts the engine host so they take effect: with a WSL shutdown on Windows; on macOS
/// the full edition restarts its VM, and Rancher Desktop restarts by itself when its limits change.
#[tauri::command(rename_all = "snake_case")]
pub async fn wsl_apply(app: AppHandle, state: State<'_, AppState>, settings: WslSettings) -> Result<(), String> {
    wsl::save_limits(&settings).await.map_err(err)?;
    let manager = state.manager.clone();
    tauri::async_runtime::spawn(async move {
        if backend::is_bundled() {
            let _ = backend::restart_with_wsl_shutdown().await;
        } else if cfg!(target_os = "macos") {
            let _ = (app, manager);
        } else {
            let notify = app.clone();
            let _ = rancher::restart_with_wsl_shutdown(move || publish_rd(&notify), move || manager.status().connected).await;
        }
    });
    Ok(())
}

// ----- preferences -----

fn window_theme_path(app: &AppHandle) -> Option<PathBuf> {
    app.path().app_config_dir().ok().map(|d| d.join("window-theme.json"))
}

pub fn load_window_theme(app: &AppHandle) -> Option<WindowTheme> {
    let text = std::fs::read_to_string(window_theme_path(app)?).ok()?;
    serde_json::from_str(&text).ok()
}

/// `#rrggbb` as red, green and blue.
fn rgb(hex: &str) -> Option<(u8, u8, u8)> {
    let hex = hex.trim().strip_prefix('#')?;
    if hex.len() != 6 {
        return None;
    }
    let v = u32::from_str_radix(hex, 16).ok()?;
    Some(((v >> 16) as u8, (v >> 8) as u8, v as u8))
}

/// Win32 COLORREF, which stores blue in the high byte: `0x00bbggrr`.
#[cfg_attr(not(windows), allow(dead_code))]
fn colorref(hex: &str) -> Option<u32> {
    rgb(hex).map(|(r, g, b)| u32::from(r) | (u32::from(g) << 8) | (u32::from(b) << 16))
}

/// Makes the native window follow the app theme: light or dark caption buttons, and on Windows 11
/// the caption, title text and border in the app's own colours. Windows 10 ignores the colours
/// and keeps a plain light or dark caption. On macOS the title bar gets the caption's colour.
pub fn apply_window_theme(window: &tauri::WebviewWindow, theme: &WindowTheme) {
    let native = match theme.mode.as_str() {
        "system" => None,
        _ if theme.dark => Some(tauri::Theme::Dark),
        _ => Some(tauri::Theme::Light),
    };
    let _ = window.set_theme(native);
    // On macOS the title bar is transparent and shows the window's own colour; the page covers the rest.
    #[cfg(target_os = "macos")]
    let _ = window.set_title_bar_style(tauri::TitleBarStyle::Transparent);
    let background = if cfg!(target_os = "macos") { &theme.caption } else { &theme.background };
    if let Some((r, g, b)) = rgb(background) {
        let _ = window.set_background_color(Some(tauri::window::Color(r, g, b, 255)));
    }
    #[cfg(windows)]
    if let Ok(hwnd) = window.hwnd() {
        use windows::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_BORDER_COLOR, DWMWA_CAPTION_COLOR, DWMWA_TEXT_COLOR};
        for (attribute, color) in [(DWMWA_CAPTION_COLOR, &theme.caption), (DWMWA_TEXT_COLOR, &theme.text), (DWMWA_BORDER_COLOR, &theme.border)] {
            if let Some(value) = colorref(color) {
                let _ = unsafe { DwmSetWindowAttribute(hwnd, attribute, &value as *const u32 as *const _, std::mem::size_of::<u32>() as u32) };
            }
        }
    }
}

/// Applies the theme to the window and remembers it, so the next start opens in the same colours.
#[tauri::command(rename_all = "snake_case")]
pub fn window_theme(app: AppHandle, window: tauri::WebviewWindow, theme: WindowTheme) -> Result<(), String> {
    apply_window_theme(&window, &theme);
    if let Some(path) = window_theme_path(&app) {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(err)?;
        }
        std::fs::write(path, serde_json::to_string_pretty(&theme).map_err(err)?).map_err(err)?;
    }
    Ok(())
}

fn prefs_path(app: &AppHandle) -> Option<PathBuf> {
    app.path().app_config_dir().ok().map(|d| d.join("prefs.json"))
}

pub fn load_prefs(app: &AppHandle) -> AppPrefs {
    prefs_path(app)
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

#[tauri::command(rename_all = "snake_case")]
pub fn get_prefs(state: State<'_, AppState>) -> AppPrefs {
    state.prefs.lock().unwrap().clone()
}

#[tauri::command(rename_all = "snake_case")]
pub fn set_prefs(app: AppHandle, state: State<'_, AppState>, prefs: AppPrefs) -> Result<(), String> {
    if let Some(path) = prefs_path(&app) {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(err)?;
        }
        std::fs::write(path, serde_json::to_string_pretty(&prefs).map_err(err)?).map_err(err)?;
    }
    *state.prefs.lock().unwrap() = prefs;
    sync_stats(&app, window_in_tray(&app));
    Ok(())
}

fn window_in_tray(app: &AppHandle) -> bool {
    app.get_webview_window("main").and_then(|w| w.is_visible().ok()).is_some_and(|visible| !visible)
}

/// Pauses the live statistics while the window sits in the tray, if the user asked for that,
/// and resumes them otherwise.
pub fn sync_stats(app: &AppHandle, in_tray: bool) {
    let state = app.state::<AppState>();
    let active = !(in_tray && state.prefs.lock().unwrap().pause_stats_in_tray);
    if state.manager.set_stats_active(active) {
        let _ = app.emit(events::STATS_PAUSED, !active);
        if !active {
            tray_for_status(app, &state.manager.status());
        }
    }
}

// ----- tray -----

pub fn show_main_window(app: &AppHandle) {
    sync_stats(app, false);
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

pub fn setup_tray(app: &AppHandle) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "open", "Open Container Desktop", true, None::<&str>)?;
    let status = MenuItem::with_id(app, "status", "Connecting to the engine…", false, None::<&str>)?;
    let start = MenuItem::with_id(app, "s2s-start", "Start all S2S gateways", true, None::<&str>)?;
    let stop = MenuItem::with_id(app, "s2s-stop", "Stop all S2S gateways", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &status, &PredefinedMenuItem::separator(app)?, &start, &stop, &PredefinedMenuItem::separator(app)?, &quit])?;
    *app.state::<AppState>().tray_status.lock().unwrap() = Some(status);
    *app.state::<AppState>().tray_menu.lock().unwrap() = Some(menu.clone());

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .tooltip("Container Desktop")
        .menu(&menu)
        // The menu bar of macOS opens a status item's menu on a click; Windows opens the window and keeps the menu for
        // a right click.
        .show_menu_on_left_click(cfg!(target_os = "macos"))
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => show_main_window(app),
            "s2s-start" | "s2s-stop" => {
                let start = event.id().as_ref() == "s2s-start";
                let app = app.clone();
                tauri::async_runtime::spawn(async move {
                    if let Ok(engine) = app.state::<AppState>().engine() {
                        let mut status = engine.s2s_status().await;
                        if let Err(e) = engine.s2s_power(start).await {
                            status.error = Some(e.to_string());
                            show_main_window(&app);
                        } else {
                            status = engine.s2s_status().await;
                        }
                        let _ = app.emit(events::S2S, status);
                    } else {
                        show_main_window(&app);
                    }
                });
            }
            "update" => {
                show_main_window(app);
                let _ = app.emit(events::UPDATE_PROMPT, ());
            }
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if cfg!(target_os = "macos") {
                return;
            }
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                show_main_window(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    Ok(())
}

/// Shows "Update to version …" under the engine status while an update is available.
pub fn tray_update(app: &AppHandle, version: Option<&str>) {
    let state = app.state::<AppState>();
    let Some(menu) = state.tray_menu.lock().unwrap().clone() else { return };
    let mut slot = state.tray_update.lock().unwrap();
    match (version, slot.as_ref()) {
        (Some(version), Some(item)) => {
            let _ = item.set_text(format!("Update to version {version}…"));
        }
        (Some(version), None) => {
            if let Ok(item) = MenuItem::with_id(app, "update", format!("Update to version {version}…"), true, None::<&str>) {
                if menu.insert(&item, 2).is_ok() {
                    *slot = Some(item);
                }
            }
        }
        (None, Some(item)) => {
            let _ = menu.remove(item);
            *slot = None;
        }
        (None, None) => {}
    }
}

fn set_tray_text(app: &AppHandle, line: &str) {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_tooltip(Some(format!("Container Desktop\n{line}")));
    }
    let item: Option<MenuItem<Wry>> = app.state::<AppState>().tray_status.lock().unwrap().clone();
    if let Some(item) = item {
        let _ = item.set_text(line);
    }
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit >= 2 { format!("{value:.1} {}", UNITS[unit]) } else { format!("{value:.0} {}", UNITS[unit]) }
}

pub fn tray_for_status(app: &AppHandle, status: &EngineStatus) {
    let mut line = if status.connected {
        format!("Connected to {}", if status.context.is_empty() { "the engine" } else { status.context.as_str() })
    } else {
        "Engine not reachable".to_string()
    };
    if status.connected && !app.state::<AppState>().manager.stats_active() {
        line.push_str(" · statistics paused");
    }
    set_tray_text(app, &line);
}

pub fn tray_for_stats(app: &AppHandle, snapshot: &StatsSnapshot) {
    if !app.state::<AppState>().manager.stats_active() {
        return;
    }
    let running = snapshot.containers.len();
    let cpu: f64 = snapshot.containers.iter().map(|c| c.cpu_percent).sum();
    let mem: u64 = snapshot.containers.iter().map(|c| c.mem_usage).sum();
    let line = if running == 0 {
        "No containers running".to_string()
    } else {
        format!("{running} running · CPU {cpu:.0}% · {}", format_bytes(mem))
    };
    set_tray_text(app, &line);
}

#[cfg(test)]
mod tests {
    use super::{colorref, format_bytes};

    #[test]
    fn formats_sizes() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.0 MB");
        assert_eq!(format_bytes(3 * 1024 * 1024 * 1024), "3.0 GB");
    }

    #[test]
    fn css_colours_become_colorrefs_with_blue_in_the_high_byte() {
        assert_eq!(colorref("#0b101a"), Some(0x001a100b));
        assert_eq!(colorref(" #FBFCFD "), Some(0x00fdfcfb));
        assert_eq!(colorref("rgba(1, 2, 3, 0.5)"), None);
        assert_eq!(colorref("#fff"), None);
    }
}
