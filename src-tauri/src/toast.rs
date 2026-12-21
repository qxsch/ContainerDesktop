//! The notification for a pending update. On Windows it carries the app's name and icon through the
//! AppUserModelID that the MSI's Start menu shortcut registers (the bundle identifier), with Update now and
//! What's new buttons. On macOS it is a plain notification of the app; the window and the menu bar icon offer
//! the update.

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
    use super::{choice, update_xml, Choice};
    use std::sync::Mutex;
    use tauri::{AppHandle, Emitter as _};
    use windows::core::{Interface as _, HSTRING};
    use windows::Data::Xml::Dom::XmlDocument;
    use windows::Foundation::TypedEventHandler;
    use windows::UI::Notifications::{ToastActivatedEventArgs, ToastNotification, ToastNotificationManager};

    const TAG: &str = "update";
    const GROUP: &str = "updates";

    /// Clicks only reach the app while it holds on to the notification.
    static CURRENT: Mutex<Option<ToastNotification>> = Mutex::new(None);

    fn app_id(app: &AppHandle) -> HSTRING {
        HSTRING::from(app.config().identifier.as_str())
    }

    pub fn show(app: &AppHandle, version: &str, current: &str) -> windows::core::Result<()> {
        let xml = XmlDocument::new()?;
        xml.LoadXml(&HSTRING::from(update_xml(version, current)))?;
        let toast = ToastNotification::CreateToastNotification(&xml)?;
        // The same tag and group replace the previous notification instead of adding one a day.
        toast.SetTag(&HSTRING::from(TAG))?;
        toast.SetGroup(&HSTRING::from(GROUP))?;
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
        ToastNotificationManager::History()?.RemoveGroupedTagWithId(&HSTRING::from(TAG), &HSTRING::from(GROUP), &app_id(app))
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
