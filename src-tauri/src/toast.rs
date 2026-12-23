//! Notifications for updates and low disk space. On Windows they carry the app's name and icon through the
//! AppUserModelID that the MSI's Start menu shortcut registers (the bundle identifier), and the update has Update now
//! and What's new buttons. On macOS they are plain notifications of the app; the window and the menu bar icon offer
//! the update.

use cd_models::{DataDisk, DiskCause, DiskLevel, HOST_DRIVE};
use tauri::AppHandle;

/// Shows (or replaces) the update notification. Errors are ignored: without a registered
/// shortcut, for example in a portable copy, Windows has nowhere to show it.
pub fn show_update(app: &AppHandle, version: &str, current: &str) {
    #[cfg(windows)]
    let _ = imp::show(app, version, current);
    #[cfg(target_os = "macos")]
    {
        use tauri_plugin_notification::NotificationExt as _;
        let _ = app
            .notification()
            .builder()
            .title(format!("Container Desktop {version} is available"))
            .body(format!("You have {current}. Open Container Desktop to update or to see what's new."))
            .show();
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    let _ = (app, version, current);
}

/// Takes the notification out of the notification center once it no longer applies.
pub fn clear_update(app: &AppHandle) {
    #[cfg(windows)]
    let _ = imp::clear(app);
    #[cfg(not(windows))]
    let _ = app;
}

pub fn sync_disk(app: &AppHandle, disk: Option<&DataDisk>) {
    #[cfg(windows)]
    if let Err(e) = imp::sync_disk(app, disk) {
        eprintln!("Cannot update the disk space notification: {e}");
    }
    #[cfg(target_os = "macos")]
    {
        use std::sync::Mutex;
        use tauri_plugin_notification::NotificationExt as _;
        static SHOWN: Mutex<Option<(DiskCause, String)>> = Mutex::new(None);
        let mut shown = SHOWN.lock().unwrap();
        let previous = shown.as_ref().map(|(cause, reason)| (*cause, reason.as_str()));
        match disk_action(previous, disk) {
            DiskAction::Keep => {}
            DiskAction::Clear => *shown = None,
            DiskAction::Show { cause, reason, silent } => {
                // A notification cannot be replaced quietly here, so only a new cause shows one.
                if !silent {
                    let _ = app.notification().builder().title(disk_title(cause)).body(reason).show();
                }
                *shown = Some((cause, reason.to_owned()));
            }
        }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    let _ = (app, disk);
}

fn disk_title(cause: DiskCause) -> String {
    match cause {
        DiskCause::DataDisk => "The data disk is almost full".to_string(),
        DiskCause::WindowsDrive => format!("The {HOST_DRIVE} is almost full"),
    }
}

#[derive(Debug, PartialEq)]
enum DiskAction<'a> {
    Keep,
    Clear,
    Show { cause: DiskCause, reason: &'a str, silent: bool },
}

fn disk_action<'a>(previous: Option<(DiskCause, &str)>, disk: Option<&'a DataDisk>) -> DiskAction<'a> {
    let Some(DataDisk { level: DiskLevel::Warn, cause: Some(cause), reason: Some(reason), .. }) = disk else {
        return if previous.is_some() { DiskAction::Clear } else { DiskAction::Keep };
    };
    if previous == Some((*cause, reason)) {
        return DiskAction::Keep;
    }
    DiskAction::Show { cause: *cause, reason, silent: previous.is_some_and(|(old, _)| old == *cause) }
}

/// What a click on the notification or one of its buttons asks for.
#[derive(Debug, PartialEq, Eq)]
pub enum Choice {
    Install,
    Show,
}

pub fn choice(arguments: &str) -> Choice {
    if arguments == "install" { Choice::Install } else { Choice::Show }
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

fn disk_xml(cause: DiskCause, reason: &str) -> String {
    format!(
        r#"<toast><visual><binding template="ToastGeneric"><text>{}</text><text>{}</text></binding></visual></toast>"#,
        escape(&disk_title(cause)),
        escape(reason)
    )
}

fn update_xml(version: &str, current: &str) -> String {
    format!(
        concat!(
            r#"<toast launch="show" activationType="foreground">"#,
            r#"<visual><binding template="ToastGeneric">"#,
            r#"<text>Container Desktop {version} is available</text>"#,
            r#"<text>You have {current}. Update now, or open Container Desktop to see what's new.</text>"#,
            r#"</binding></visual>"#,
            r#"<actions>"#,
            r#"<action content="Update now" arguments="install" activationType="foreground"/>"#,
            r#"<action content="What's new" arguments="show" activationType="foreground"/>"#,
            r#"</actions>"#,
            r#"</toast>"#
        ),
        version = escape(version),
        current = escape(current),
    )
}

#[cfg(windows)]
mod imp {
    use super::{choice, disk_action, disk_xml, update_xml, Choice, DataDisk, DiskAction, DiskCause};
    use std::sync::Mutex;
    use tauri::{AppHandle, Emitter as _};
    use windows::core::{Interface as _, HSTRING};
    use windows::Data::Xml::Dom::XmlDocument;
    use windows::Foundation::TypedEventHandler;
    use windows::UI::Notifications::{ToastActivatedEventArgs, ToastNotification, ToastNotificationManager};

    const UPDATE: (&str, &str) = ("update", "updates");
    const DISK: (&str, &str) = ("disk", "storage");

    /// Clicks only reach the app while it holds on to the notification.
    static CURRENT: Mutex<Option<ToastNotification>> = Mutex::new(None);
    static DISK_WARNING: Mutex<Option<(DiskCause, String, ToastNotification)>> = Mutex::new(None);

    fn app_id(app: &AppHandle) -> HSTRING {
        HSTRING::from(app.config().identifier.as_str())
    }

    fn notification((tag, group): (&str, &str), body: String) -> windows::core::Result<ToastNotification> {
        let xml = XmlDocument::new()?;
        xml.LoadXml(&HSTRING::from(body))?;
        let toast = ToastNotification::CreateToastNotification(&xml)?;
        toast.SetTag(&HSTRING::from(tag))?;
        toast.SetGroup(&HSTRING::from(group))?;
        Ok(toast)
    }

    #[test]
    fn windows_accepts_disk_and_update_notifications_as_distinct() -> windows::core::Result<()> {
        let disk = notification(DISK, disk_xml(DiskCause::DataDisk, "Space < 5 GiB & falling"))?;
        let update = notification(UPDATE, update_xml("0.6.0", "0.5.1"))?;
        assert_ne!((disk.Tag()?, disk.Group()?), (update.Tag()?, update.Group()?));
        Ok(())
    }

    fn remove(app: &AppHandle, (tag, group): (&str, &str)) -> windows::core::Result<()> {
        ToastNotificationManager::History()?.RemoveGroupedTagWithId(&HSTRING::from(tag), &HSTRING::from(group), &app_id(app))
    }

    pub fn sync_disk(app: &AppHandle, disk: Option<&DataDisk>) -> windows::core::Result<()> {
        let mut current = DISK_WARNING.lock().unwrap();
        let previous = current.as_ref().map(|(cause, reason, _)| (*cause, reason.as_str()));
        match disk_action(previous, disk) {
            DiskAction::Keep => {}
            DiskAction::Clear => {
                remove(app, DISK)?;
                *current = None;
            }
            DiskAction::Show { cause, reason, silent } => {
                let toast = notification(DISK, disk_xml(cause, reason))?;
                toast.SetSuppressPopup(silent)?;
                let handle = app.clone();
                toast.Activated(&TypedEventHandler::<ToastNotification, windows::core::IInspectable>::new(move |_, _| {
                    crate::host::show_main_window(&handle);
                    Ok(())
                }))?;
                ToastNotificationManager::CreateToastNotifierWithId(&app_id(app))?.Show(&toast)?;
                *current = Some((cause, reason.to_owned(), toast));
            }
        }
        Ok(())
    }

    pub fn show(app: &AppHandle, version: &str, current: &str) -> windows::core::Result<()> {
        let toast = notification(UPDATE, update_xml(version, current))?;
        let handle = app.clone();
        toast.Activated(&TypedEventHandler::<ToastNotification, windows::core::IInspectable>::new(move |_, args| {
            let arguments = args
                .ok()
                .ok()
                .and_then(|a| a.cast::<ToastActivatedEventArgs>().ok())
                .and_then(|a| a.Arguments().ok())
                .map(|a| a.to_string())
                .unwrap_or_default();
            activated(&handle, choice(&arguments));
            Ok(())
        }))?;
        ToastNotificationManager::CreateToastNotifierWithId(&app_id(app))?.Show(&toast)?;
        *CURRENT.lock().unwrap() = Some(toast);
        Ok(())
    }

    pub fn clear(app: &AppHandle) -> windows::core::Result<()> {
        CURRENT.lock().unwrap().take();
        remove(app, UPDATE)
    }

    fn activated(app: &AppHandle, choice: Choice) {
        crate::host::show_main_window(app);
        let _ = app.emit(cd_models::events::UPDATE_PROMPT, ());
        if choice == Choice::Install {
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                let _ = crate::update::install(app).await;
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_warnings_alert_once_per_cause_and_clear_on_recovery() {
        let gib = 1 << 30;
        let mut disk = DataDisk { limit: 32 * gib, used: Some(29 * gib), available: Some(3 * gib), host_free: Some(40 * gib), ..Default::default() };
        disk.assess();
        let first = disk.reason.clone().unwrap();
        let previous = Some((DiskCause::DataDisk, first.as_str()));
        assert_eq!(disk_action(None, Some(&disk)), DiskAction::Show { cause: DiskCause::DataDisk, reason: &first, silent: false });
        assert_eq!(disk_action(previous, Some(&disk)), DiskAction::Keep);
        disk.available = Some(2 * gib);
        disk.assess();
        assert!(matches!(disk_action(previous, Some(&disk)), DiskAction::Show { silent: true, .. }));
        disk.used = Some(26 * gib);
        disk.available = Some(6 * gib);
        disk.assess();
        assert_eq!(disk.level, DiskLevel::Notice);
        assert_eq!(disk_action(previous, Some(&disk)), DiskAction::Clear);
        assert_eq!(disk_action(None, Some(&disk)), DiskAction::Keep);
        disk.host_free = Some(8 * gib);
        disk.assess();
        assert!(matches!(disk_action(previous, Some(&disk)), DiskAction::Show { cause: DiskCause::WindowsDrive, silent: false, .. }));
    }

    #[test]
    fn disk_notifications_have_no_update_actions() {
        let xml = disk_xml(DiskCause::DataDisk, "Space < 5 GiB & falling");
        assert!(xml.contains("The data disk is almost full"));
        assert!(xml.contains("Space &lt; 5 GiB &amp; falling"));
        assert!(!xml.contains("<actions>"));
        assert!(disk_xml(DiskCause::WindowsDrive, "Low space").contains(&format!("The {} is almost full", escape(HOST_DRIVE))));
    }

    #[test]
    fn the_notification_offers_the_update_and_escapes_text() {
        let xml = update_xml("0.6.0", "0.5.1");
        assert!(xml.contains("<text>Container Desktop 0.6.0 is available</text>"));
        assert!(xml.contains("You have 0.5.1."));
        assert!(xml.contains(r#"arguments="install""#));
        assert!(update_xml("1<2&3", "x").contains("1&lt;2&amp;3"));
        assert_eq!(choice("install"), Choice::Install);
        assert_eq!(choice("show"), Choice::Show);
        assert_eq!(choice(""), Choice::Show);
    }
}
