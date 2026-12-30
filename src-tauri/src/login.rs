//! Per-user login registration belongs to the OS, not the app's saved preferences.

#[tauri::command]
pub fn get_launch_at_login() -> Result<bool, String> {
    configure(None)
}

#[tauri::command]
pub fn set_launch_at_login(enabled: bool) -> Result<bool, String> {
    configure(Some(enabled))
}

#[cfg(windows)]
fn configure(enabled: Option<bool>) -> Result<bool, String> {
    use std::io::{self, ErrorKind};
    use winreg::{enums::HKEY_CURRENT_USER, RegKey};

    const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const APPROVED: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
    const NAME: &str = "Container Desktop";

    fn optional<T>(value: io::Result<T>) -> Result<Option<T>, String> {
        match value {
            Ok(value) => Ok(Some(value)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("Could not access Windows startup settings: {e}")),
        }
    }

    let user = RegKey::predef(HKEY_CURRENT_USER);
    let path = std::env::current_exe().map_err(crate::err)?;
    let command = format!("\"{}\"", path.display());
    if let Some(enabled) = enabled {
        let (key, _) = user.create_subkey(RUN).map_err(crate::err)?;
        if enabled {
            key.set_value(NAME, &command).map_err(crate::err)?;
        } else {
            optional(key.delete_value(NAME))?;
        }
    }
    let saved = optional(user.open_subkey(RUN).and_then(|key| key.get_value::<String, _>(NAME)))?;
    // Task Manager can disable a Run entry without removing it. Never override that decision.
    let approval = optional(user.open_subkey(APPROVED).and_then(|key| key.get_raw_value(NAME)))?;
    let active = windows_enabled(&command, saved.as_deref(), approval.as_ref().map(|value| &value.bytes[..]));
    if enabled == Some(true) && !active {
        return Err("Allow Container Desktop in Windows Settings > Apps > Startup.".into());
    }
    Ok(active)
}

#[cfg(any(windows, test))]
fn windows_enabled(command: &str, saved: Option<&str>, approval: Option<&[u8]>) -> bool {
    saved.is_some_and(|value| value.eq_ignore_ascii_case(command)) && matches!(approval, None | Some([2 | 6, ..]))
}

#[cfg(target_os = "macos")]
fn configure(enabled: Option<bool>) -> Result<bool, String> {
    use objc2_service_management::{SMAppService, SMAppServiceStatus as Status};

    // SAFETY: the main app service and these selectors are available from macOS 13,
    // our deployment target. Only the current app's own login item is addressed.
    unsafe {
        let service = SMAppService::mainAppService();
        match (enabled, service.status()) {
            // macOS says "not found" about an app that was never registered, not only about a broken one.
            (Some(true), Status::NotRegistered | Status::NotFound) => service.registerAndReturnError().map_err(crate::err)?,
            (Some(false), Status::Enabled | Status::RequiresApproval) => service.unregisterAndReturnError().map_err(crate::err)?,
            _ => {}
        }
        match service.status() {
            Status::Enabled => Ok(true),
            Status::RequiresApproval if enabled == Some(true) => {
                Err("Allow Container Desktop in System Settings > General > Login Items.".into())
            }
            Status::NotRegistered | Status::RequiresApproval => Ok(false),
            Status::NotFound if enabled != Some(true) => Ok(false),
            _ => Err("Could not find the login item. Run the signed Container Desktop app from Applications.".into()),
        }
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
fn configure(_: Option<bool>) -> Result<bool, String> {
    Err("Launch at login is available on Windows and macOS.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_requires_this_executable_and_respects_startup_apps() {
        let command = r#""C:\Program Files\Container Desktop\containerdesktop.exe""#;
        assert!(!windows_enabled(command, None, None));
        assert!(!windows_enabled(command, Some(r#""C:\old\containerdesktop.exe""#), None));
        assert!(windows_enabled(command, Some(command), None));
        assert!(windows_enabled(command, Some(command), Some(&[2, 0, 0, 0])));
        assert!(!windows_enabled(command, Some(command), Some(&[3, 0, 0, 0])));
        assert!(!windows_enabled(command, Some(command), Some(&[7, 0, 0, 0])));
    }
}
