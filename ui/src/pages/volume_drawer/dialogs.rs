//! The dialogs that start a copy of a volume: clone, save point, export and backup.

use super::common::*;
use crate::api;
use crate::components::*;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;

/// The names of the volumes the user knows (save point storage left out).
pub fn volume_names(store: Store) -> Vec<String> {
    store.disk.with_untracked(|d| d.as_ref().map(|d| d.volume_list.iter().filter(|v| !v.managed).map(|v| v.name.clone()).collect()).unwrap_or_default())
}

#[component]
pub fn CloneDialog(volume: String) -> impl IntoView {
    let store = expect_context::<Store>();
    let name = RwSignal::new(format!("{volume}-copy"));
    let quiesce = QuiesceState::new(&QuiesceSpec::default());
    let busy = RwSignal::new(false);
    let error: RwSignal<Option<String>> = RwSignal::new(None);

    let source = volume.clone();
    let submit = Callback::new(move |_: ()| {
        let request = check_new_volume_name(&name.get_untracked(), &volume_names(store))
            .and_then(|name| quiesce.checked().map(|quiesce| CloneRequest { source: source.clone(), name, quiesce }));
        match request {
            Ok(request) => submit_job(store, busy, error, async move { api::volume_clone(&request).await }),
            Err(e) => error.set(Some(e)),
        }
    });
    view! {
        <DialogFrame title=format!("Clone {volume}")>
            <div class="modal-body pad">
                <div class="field">
                    <label class="field-label">"Name of the new volume"</label>
                    <input class="input" spellcheck="false" prop:value=move || name.get() on:input=move |ev| name.set(event_target_value(&ev))/>
                    <p class="field-hint">"The clone is an independent volume with a copy of all files. Changes to one never reach the other."</p>
                </div>
                <QuiescePicker state=quiesce volume=volume.clone()/>
                <FormError error=error/>
            </div>
            <DialogActions label="Clone volume" working="Starting…" busy=busy on_submit=submit/>
        </DialogFrame>
    }
}

#[component]
pub fn SavePointDialog(volume: String) -> impl IntoView {
    let store = expect_context::<Store>();
    let note = RwSignal::new(String::new());
    let quiesce = QuiesceState::new(&QuiesceSpec::default());
    let busy = RwSignal::new(false);
    let error: RwSignal<Option<String>> = RwSignal::new(None);

    let source = volume.clone();
    let submit = Callback::new(move |_: ()| match quiesce.checked() {
        Ok(quiesce) => {
            let request = SavePointRequest { volume: source.clone(), note: note.get_untracked().trim().to_string(), quiesce };
            submit_job(store, busy, error, async move { api::volume_savepoint_create(&request).await });
        }
        Err(e) => error.set(Some(e)),
    });
    view! {
        <DialogFrame title=format!("New save point of {volume}")>
            <div class="modal-body pad">
                <div class="field">
                    <label class="field-label">"Note (optional)"</label>
                    <input class="input" placeholder="Before the schema migration" prop:value=move || note.get() on:input=move |ev| note.set(event_target_value(&ev))/>
                    <p class="field-hint">"A save point is a copy kept inside the engine. It is quick to take and quick to go back to. It is not a backup: it is lost with the engine's data."</p>
                </div>
                <QuiescePicker state=quiesce volume=volume.clone()/>
                <FormError error=error/>
            </div>
            <DialogActions label="Create save point" working="Starting…" busy=busy on_submit=submit/>
        </DialogFrame>
    }
}

#[component]
pub fn ExportDialog(volume: String) -> impl IntoView {
    let store = expect_context::<Store>();
    let dir = RwSignal::new(String::new());
    let compression = RwSignal::new(BackupCompression::Gzip);
    let encryption = EncryptionState::new();
    let quiesce = QuiesceState::new(&QuiesceSpec::default());
    let busy = RwSignal::new(false);
    let error: RwSignal<Option<String>> = RwSignal::new(None);
    on_cleanup(move || encryption.wipe());

    let browse = move |_| {
        let start = dir.get_untracked();
        leptos::task::spawn_local(async move {
            match api::pick_path(true, "Choose where to save the export", (!start.is_empty()).then_some(start.as_str()), &[]).await {
                Ok(Some(path)) => {
                    dir.try_set(path);
                }
                Ok(None) => {}
                Err(e) => store.toast(ToastKind::Bad, e),
            }
        });
    };
    let source = volume.clone();
    let submit = Callback::new(move |_: ()| {
        let request = quiesce.checked().and_then(|quiesce| {
            encryption.spec().map(|encryption| ExportRequest {
                volume: source.clone(),
                dir: dir.get_untracked().trim().to_string(),
                compression: compression.get_untracked(),
                encryption,
                quiesce,
            })
        });
        match request {
            Ok(request) => submit_job(store, busy, error, async move { api::volume_export(&request).await }),
            Err(e) => error.set(Some(e)),
        }
    });
    view! {
        <DialogFrame title=format!("Export {volume}")>
            <div class="modal-body pad">
                <div class="field">
                    <label class="field-label">"Save in folder"</label>
                    <div class="vd-inline">
                        <input class="input" placeholder="Downloads folder" spellcheck="false" prop:value=move || dir.get() on:input=move |ev| dir.set(event_target_value(&ev))/>
                        <button class="btn" on:click=browse><Icon name="folder" size=15/>"Browse…"</button>
                    </div>
                    <p class="field-hint">"The archive is a tar file you can keep anywhere or import on another machine. An existing file is never overwritten, and Container Desktop does not track or delete exported files."</p>
                </div>
                <CompressionPicker value=compression/>
                <EncryptionPicker state=encryption/>
                <QuiescePicker state=quiesce volume=volume.clone()/>
                <FormError error=error/>
            </div>
            <DialogActions label="Export volume" working="Starting…" busy=busy on_submit=submit/>
        </DialogFrame>
    }
}

#[component]
pub fn BackupDialog(volume: String) -> impl IntoView {
    let store = expect_context::<Store>();
    let note = RwSignal::new(String::new());
    let compression = RwSignal::new(BackupCompression::Gzip);
    let encryption = EncryptionState::new();
    let target = TargetState::new(&BackupTarget::default());
    let quiesce = QuiesceState::new(&QuiesceSpec::default());
    let busy = RwSignal::new(false);
    let error: RwSignal<Option<String>> = RwSignal::new(None);
    on_cleanup(move || encryption.wipe());

    let source = volume.clone();
    let submit = Callback::new(move |_: ()| {
        let request = quiesce.checked().and_then(|quiesce| {
            let encryption = encryption.spec()?;
            let target = target.checked()?;
            Ok(BackupRequest { volume: source.clone(), note: note.get_untracked().trim().to_string(), compression: compression.get_untracked(), encryption, target, quiesce })
        });
        match request {
            Ok(request) => submit_job(store, busy, error, async move { api::volume_backup_create(&request).await }),
            Err(e) => error.set(Some(e)),
        }
    });
    view! {
        <DialogFrame title=format!("Back up {volume}")>
            <div class="modal-body pad">
                <div class="field">
                    <label class="field-label">"Note (optional)"</label>
                    <input class="input" placeholder="Before upgrading Postgres" prop:value=move || note.get() on:input=move |ev| note.set(event_target_value(&ev))/>
                </div>
                <TargetPicker state=target/>
                <CompressionPicker value=compression/>
                <EncryptionPicker state=encryption/>
                <QuiescePicker state=quiesce volume=volume.clone()/>
                <FormError error=error/>
            </div>
            <DialogActions label="Create backup" working="Starting…" busy=busy on_submit=submit/>
        </DialogFrame>
    }
}
