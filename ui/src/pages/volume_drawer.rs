//! The volume drawer: the files of a volume, its save points and backups, and the schedule that makes them. It also
//! hosts the dialogs that start a copy, a restore or an import.

use crate::components::*;
use crate::fmt;
use crate::pages::drawer::drawer_resizer;
use crate::pages::files::FileBrowser;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;

mod backups;
pub mod common;
mod dialogs;
pub mod jobs;
mod restore;
mod savepoints;
mod schedule;

pub use restore::start_import;
pub use savepoints::orphans;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Files,
    SavePoints,
    Backups,
    Schedule,
}

#[component]
pub fn VolumeDrawer() -> impl IntoView {
    let store = expect_context::<Store>();
    move || store.files.get().map(|FilesSubject::Volume(name)| view! { <VolumeDrawerBody name=name/> })
}

/// Hosts whichever volume dialog is open.
#[component]
pub fn VolumeDialogs() -> impl IntoView {
    let store = expect_context::<Store>();
    let dialog = Memo::new(move |_| store.volume_dialog.get());
    move || {
        dialog.get().map(|dialog| match dialog {
            VolumeDialog::Clone(volume) => view! { <dialogs::CloneDialog volume=volume/> }.into_any(),
            VolumeDialog::SavePoint(volume) => view! { <dialogs::SavePointDialog volume=volume/> }.into_any(),
            VolumeDialog::Export(volume) => view! { <dialogs::ExportDialog volume=volume/> }.into_any(),
            VolumeDialog::Backup(volume) => view! { <dialogs::BackupDialog volume=volume/> }.into_any(),
            VolumeDialog::Restore(intent) => view! { <restore::RestoreDialog intent=intent/> }.into_any(),
            VolumeDialog::Orphans => view! { <savepoints::OrphanDialog/> }.into_any(),
            VolumeDialog::Backups => view! { <backups::BackupCatalog/> }.into_any(),
        })
    }
}

#[component]
fn VolumeDrawerBody(name: String) -> impl IntoView {
    let store = expect_context::<Store>();
    let tab = RwSignal::new(match store.volume_drawer_tab.get_untracked() {
        Some("savepoints") => Tab::SavePoints,
        Some("backups") => Tab::Backups,
        Some("schedule") => Tab::Schedule,
        _ => Tab::Files,
    });
    store.volume_drawer_tab.set(None);
    // The schedule form stays mounted once it was opened, so edits survive a look at another tab.
    let schedule_opened = RwSignal::new(tab.get_untracked() == Tab::Schedule);
    Effect::new(move |_| {
        if tab.get() == Tab::Schedule {
            schedule_opened.set(true);
        }
    });

    let summary = {
        let name = name.clone();
        Memo::new(move |_| store.disk.with(|d| d.as_ref().map(|d| d.volume_list.iter().find(|v| v.name == name).cloned())))
    };
    // The volume went away (deleted here or elsewhere): nothing left to show.
    let seen = StoredValue::new(false);
    Effect::new(move |_| match summary.get() {
        Some(Some(_)) => seen.set_value(true),
        Some(None) if seen.get_value() => store.files.set(None),
        _ => {}
    });

    let sub = move || match summary.get().flatten() {
        Some(v) => {
            let mut parts = vec![common::size_text(v.size)];
            if let Some(n) = v.ref_count.filter(|n| *n > 0) {
                parts.push(format!("used by {}", fmt::count(n as u64, "container")));
            }
            parts.join(" · ")
        }
        None => String::new(),
    };
    let busy = {
        let name = name.clone();
        Memo::new(move |_| store.volume_jobs.with(|jobs| jobs::busy_volume(jobs, &name)))
    };
    let point_count = {
        let name = name.clone();
        Memo::new(move |_| store.volume_savepoints.with(|p| p.as_ref()?.as_ref().ok().map(|p| p.iter().filter(|p| p.source == name).count())))
    };

    let (title, files_name, points_name, backups_name, schedule_name, jobs_name) = (name.clone(), name.clone(), name.clone(), name.clone(), name.clone(), name.clone());
    let ask = move |make: fn(String) -> VolumeDialog| {
        let name = name.clone();
        move |_| store.volume_dialog.set(Some(make(name.clone())))
    };
    let tab_button = move |t: Tab, label: &'static str, count: Option<usize>| {
        view! {
            <button class=move || if tab.get() == t { "on" } else { "" } on:click=move |_| tab.set(t)>
                {label}
                {count.filter(|n| *n > 0).map(|n| view! { <span class="tab-count">{n}</span> })}
            </button>
        }
    };

    let close = move |_| store.files.set(None);
    let dragging = RwSignal::new(false);
    let clone_action = ask(VolumeDialog::Clone);
    let save_action = ask(VolumeDialog::SavePoint);
    let export_action = ask(VolumeDialog::Export);
    let backup_action = ask(VolumeDialog::Backup);

    view! {
        <div class="scrim" on:click=close></div>
        <aside class=move || if dragging.get() { "drawer image-drawer dragging" } else { "drawer image-drawer" } style=move || format!("width:min({}px,96vw)", store.drawer_width.get())>
            {drawer_resizer(store, dragging)}
            <div class="drawer-head">
                <span class="drawer-glyph"><Icon name="database" size=18/></span>
                <div class="titles">
                    <h2 title=title.clone()>{title.clone()}</h2>
                    <div class="sub">{sub}</div>
                </div>
                <span class="drawer-actions">
                    <button class="btn sm" disabled=busy title="Take a save point" on:click=save_action><Icon name="save" size=14/>"Save point"</button>
                    <button class="btn sm" disabled=busy title="Copy into a new volume" on:click=clone_action><Icon name="copy" size=14/>"Clone"</button>
                    <button class="btn sm" disabled=busy title="Write the volume to a file" on:click=export_action><Icon name="download" size=14/>"Export"</button>
                    <button class="btn sm" disabled=busy title="Make a backup archive" on:click=backup_action><Icon name="database" size=14/>"Back up"</button>
                </span>
                <button class="btn ghost icon-only" title="Close (Esc)" on:click=close><Icon name="x" size=18/></button>
            </div>
            <div class="tabs">
                {tab_button(Tab::Files, "Files", None)}
                {move || tab_button(Tab::SavePoints, "Save points", point_count.get())}
                {tab_button(Tab::Backups, "Backups", None)}
                {tab_button(Tab::Schedule, "Schedule", None)}
            </div>
            <div class="vd-jobs"><jobs::JobList volume=jobs_name/></div>
            <div class=move || if tab.get() == Tab::Files { "drawer-body flush" } else { "drawer-body" }>
                {move || match tab.get() {
                    Tab::Files => view! {
                        <div class="fb-banner"><Icon name="info" size=15/>"Changes are written straight into the volume. A hidden helper container gives access and is removed when you close this window."</div>
                        <div class="fb-tabbody"><FileBrowser base=FsTarget::Volume { name: files_name.clone() }/></div>
                    }.into_any(),
                    Tab::SavePoints => view! { <savepoints::SavePointsTab volume=points_name.clone()/> }.into_any(),
                    Tab::Backups => view! { <backups::BackupsTab volume=backups_name.clone()/> }.into_any(),
                    Tab::Schedule => ().into_any(),
                }}
                {move || schedule_opened.get().then(|| view! {
                    <div hidden=move || tab.get() != Tab::Schedule><schedule::ScheduleTab volume=schedule_name.clone()/></div>
                })}
            </div>
        </aside>
    }
}
