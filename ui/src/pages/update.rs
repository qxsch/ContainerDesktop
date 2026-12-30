//! Updates: the banner when a newer release is out, the dialog with its notes and the download,
//! and the update row in Settings.

use crate::api;
use crate::components::*;
use crate::fmt;
use crate::markdown;
use crate::store::*;
use cd_models::{BackendKind, UpdatePhase, UpdateStatus};
use leptos::prelude::*;

/// Downloads and installs the available update; the dialog shows how it goes.
pub fn install(store: Store) {
    store.update_open.set(true);
    leptos::task::spawn_local(async move {
        if let Err(e) = api::update_install().await {
            store.update.update(|s| {
                if s.install_error.is_none() {
                    s.install_error = Some(e);
                }
            });
        }
    });
}

/// Checks now. An answer shows up like a scheduled check's: the banner and the system
/// notification for an update, a toast when there is none. No answer changes nothing.
pub fn check_now(store: Store, checking: RwSignal<bool>) {
    let before = store.update.with_untracked(|s| s.checked);
    checking.set(true);
    leptos::task::spawn_local(async move {
        if let Ok(status) = api::update_check().await {
            // Unchanged when the check got no answer, or when another check was already running
            // (its answer arrives as an event).
            if status.checked != before {
                if status.available.is_none() {
                    store.toast(ToastKind::Ok, format!("Container Desktop {} is the latest version", status.current));
                }
                store.update.set(status);
            }
        }
        checking.try_set(false);
    });
}

/// Hides the banner until the next check that gets an answer.
fn later(store: Store) {
    store.update_later.set(store.update.with_untracked(|s| s.checked));
    store.update_open.set(false);
}

fn percent(s: &UpdateStatus) -> f64 {
    match s.phase {
        UpdatePhase::Downloading if s.total > 0 => (s.received as f64 / s.total as f64 * 100.0).clamp(0.0, 100.0),
        UpdatePhase::Downloading => 0.0,
        _ => 100.0,
    }
}

fn progress_line(s: &UpdateStatus) -> String {
    match s.phase {
        UpdatePhase::Downloading => format!(
            "Downloading the installer · {} of {}",
            fmt::bytes_si(s.received as f64),
            fmt::bytes_si(s.total as f64)
        ),
        UpdatePhase::Verifying => "Checking the installer against its published checksum…".to_string(),
        UpdatePhase::Installing => "Closing Container Desktop to install the update…".to_string(),
        _ => String::new(),
    }
}

fn released(published: &str) -> Option<String> {
    (!published.is_empty()).then(|| format!("released {}", fmt::ago_iso(published)))
}

/// The notes usually open with the release title, which the dialog already shows.
fn notes_without_title<'a>(notes: &'a str, version: &str) -> &'a str {
    let notes = notes.trim_start();
    match notes.lines().next() {
        Some(first) if first.starts_with('#') && first.contains(version) => notes[first.len()..].trim_start(),
        _ => notes,
    }
}

#[component]
pub fn UpdateBanner() -> impl IntoView {
    let store = expect_context::<Store>();
    move || {
        let s = store.update.get();
        let release = s.available.clone()?;
        let busy = s.installing();
        if !busy && store.update_later.get() == s.checked {
            return None;
        }
        let detail = if busy {
            progress_line(&s)
        } else {
            let mut facts = vec![format!("You have {}", s.current)];
            facts.extend(released(&release.published));
            facts.join(" · ")
        };
        let pct = percent(&s);
        Some(view! {
            <div class="banner update">
                <span class="update-mark"><Icon name="download" size=18/></span>
                <div class="banner-body">
                    <strong>{format!("Container Desktop {} is available", release.version)}</strong>
                    <span>{detail}</span>
                </div>
                {if busy {
                    view! {
                        <button class="btn" on:click=move |_| store.update_open.set(true)>"Show progress"</button>
                        <div class="banner-progress"><span style=format!("width:{pct:.1}%")></span></div>
                    }
                    .into_any()
                } else {
                    view! {
                        <button class="btn" on:click=move |_| store.update_open.set(true)>"What's new"</button>
                        <button class="btn primary" on:click=move |_| install(store)><Icon name="download" size=15/>"Update now"</button>
                        <button class="btn ghost icon-only" title="Remind me later" on:click=move |_| later(store)><Icon name="x" size=16/></button>
                    }
                    .into_any()
                }}
            </div>
        })
    }
}

#[component]
pub fn UpdateDialog() -> impl IntoView {
    let store = expect_context::<Store>();
    let release = Memo::new(move |_| store.update.with(|s| s.available.clone()));
    let busy = Memo::new(move |_| store.update.with(|s| s.installing()));
    // Nothing to show any more, for example when a later check finds no newer release.
    Effect::new(move |_| {
        if store.update_open.get() && release.get().is_none() && !busy.get() {
            store.update_open.set(false);
        }
    });
    let close = move || {
        if !busy.get_untracked() {
            store.update_open.set(false);
        }
    };

    move || {
        let r = release.get().filter(|_| store.update_open.get())?;
        let mut facts = vec![format!("You have {}", store.update.with_untracked(|s| s.current.clone()))];
        facts.extend(released(&r.published));
        if r.size > 0 {
            facts.push(fmt::bytes_si(r.size as f64));
        }
        let notes = notes_without_title(&r.notes, &r.version);
        let notes = if notes.is_empty() {
            view! { <p class="muted">"This release has no notes."</p> }.into_any()
        } else {
            markdown::render(notes).into_any()
        };
        let url = r.url.clone();
        Some(view! {
            <div class="modal-wrap" on:click=move |_| close()>
                <div class="modal mid update-modal" on:click=|ev| ev.stop_propagation()>
                    <div class="modal-head">
                        <div class="update-head">
                            <span class="update-mark big"><Icon name="download" size=22/></span>
                            <span class="names">
                                <strong>{r.title.clone()}</strong>
                                <span class="faint">{facts.join(" · ")}</span>
                            </span>
                        </div>
                        <button class="btn ghost icon-only" title="Close (Esc)" disabled=move || busy.get() on:click=move |_| close()><Icon name="x" size=18/></button>
                    </div>
                    <div class="modal-body pad">
                        {move || store.update.with(|s| {
                            if s.installing() {
                                let pct = percent(s);
                                Some(view! {
                                    <div class="update-progress">
                                        <div class="row-between"><span>{progress_line(s)}</span><span class="mono">{format!("{pct:.0}%")}</span></div>
                                        <div class="update-bar"><span style=format!("width:{pct:.1}%")></span></div>
                                    </div>
                                }.into_any())
                            } else {
                                s.install_error.clone().map(|e| view! {
                                    <div class="update-error"><Icon name="alert" size=16/><span>{e}</span></div>
                                }.into_any())
                            }
                        })}
                        <div class="release-notes">{notes}</div>
                        <p class="update-how">{if crate::platform::is_mac() {
                            "The disk image comes from the GitHub release and is checked against the SHA-256 checksum published with it. Container Desktop then closes, replaces itself with the new version and starts again."
                        } else {
                            "The installer comes from the GitHub release and is checked against the SHA-256 checksum published with it. Container Desktop then closes, Windows asks for permission to install, and the app starts again when the update is done."
                        }}
                        // Quitting the app stops its own engine; engines of other apps are not touched.
                        {move || if store.rd.with(|r| r.kind == BackendKind::Bundled) {
                            " The built-in engine restarts too: its containers stop, and those with a restart policy start again."
                        } else {
                            " Running containers keep running."
                        }}</p>
                    </div>
                    <div class="modal-actions pad">
                        <button class="btn ghost" on:click=move |_| {
                            let url = url.clone();
                            leptos::task::spawn_local(async move {
                                let _ = api::open_url(&url).await;
                            });
                        }><Icon name="external" size=15/>"Release page"</button>
                        <span class="grow"></span>
                        {move || match store.update.with(|s| s.phase) {
                            UpdatePhase::Downloading => view! {
                                <button class="btn" on:click=move |_| leptos::task::spawn_local(async {
                                    let _ = api::update_cancel().await;
                                })>"Cancel"</button>
                            }.into_any(),
                            UpdatePhase::Verifying | UpdatePhase::Installing => view! {
                                <button class="btn primary spinning" disabled=true><Icon name="refresh" size=15/>"Installing…"</button>
                            }.into_any(),
                            _ => view! {
                                <button class="btn" on:click=move |_| later(store)>"Later"</button>
                                <button class="btn primary" on:click=move |_| install(store)><Icon name="download" size=15/>"Update now"</button>
                            }.into_any(),
                        }}
                    </div>
                </div>
            </div>
        })
    }
}

/// Version, update state and "Check for updates" for the About card in Settings.
#[component]
pub fn UpdateSettings() -> impl IntoView {
    let store = expect_context::<Store>();
    let checking = RwSignal::new(false);
    let open = move |_| store.update_open.set(true);
    let check = move |_| check_now(store, checking);
    let toggle = move |_| {
        let enabled = store.update.with_untracked(|s| !s.automatic);
        leptos::task::spawn_local(async move {
            if let Err(e) = api::update_set_automatic(enabled).await {
                store.toast(ToastKind::Bad, e);
            }
        });
    };
    move || {
        let s = store.update.get();
        let checked = s.checked.map(|at| format!("checked {}", fmt::ago_unix(at)));
        let (title, detail) = if s.installing() {
            let version = s.available.as_ref().map(|r| r.version.clone()).unwrap_or_default();
            (format!("Updating to {version}"), progress_line(&s))
        } else if let Some(r) = &s.available {
            let released = (!r.published.is_empty()).then(|| format!("Released {}", fmt::ago_iso(&r.published)));
            (
                format!("Version {} is available", r.version),
                [released, checked].into_iter().flatten().collect::<Vec<_>>().join(" · "),
            )
        } else if let Some(at) = s.checked {
            ("Up to date".to_string(), format!("Checked {}", fmt::ago_unix(at)))
        } else {
            let detail = if s.automatic { "Checked at startup and about once a day" } else { "Automatic checks are off" };
            ("Updates".to_string(), detail.to_string())
        };
        let action = if s.installing() {
            view! { <button class="btn" on:click=open>"Show progress"</button> }.into_any()
        } else {
            view! {
                <button class="btn" class:spinning=move || checking.get() disabled=move || checking.get() on:click=check>
                    <Icon name="refresh" size=15/>{move || if checking.get() { "Checking…" } else { "Check for updates" }}
                </button>
                <button class="btn" class:danger=s.automatic class:success=!s.automatic on:click=toggle>
                    {if s.automatic { "Disable update check" } else { "Enable update check" }}
                </button>
                {s.available.is_some().then(|| view! {
                    <button class="btn primary" on:click=open><Icon name="download" size=15/>"Update…"</button>
                })}
            }.into_any()
        };
        let tip = detail.clone();
        view! {
            <div class="update-state">
                <span class="names">
                    <strong>{title}</strong>
                    <span class="faint" title=tip>{detail}</span>
                </span>
                {action}
            </div>
        }
    }
}

#[cfg(test)]
mod tests {
    use super::notes_without_title;

    #[test]
    fn drops_the_title_line_from_the_notes() {
        assert_eq!(notes_without_title("## Container Desktop 0.5.1\n\nA fix release.", "0.5.1"), "A fix release.");
        assert_eq!(notes_without_title("\n# 0.5.1\nText", "0.5.1"), "Text");
        assert_eq!(notes_without_title("## Highlights\n- one", "0.5.1"), "## Highlights\n- one");
        assert_eq!(notes_without_title("Plain notes 0.5.1", "0.5.1"), "Plain notes 0.5.1");
    }
}
