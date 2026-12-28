//! The Backups tab: archives the app made of a volume, kept in the backup folder and optionally in a registry.

use super::common::*;
use super::jobs::busy_volume;
use crate::api;
use crate::components::*;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;

/// The backups of `volume`, newest first.
pub fn backups_of(list: Vec<BackupRecord>, volume: &str) -> Vec<BackupRecord> {
    let mut list: Vec<BackupRecord> = list.into_iter().filter(|b| b.volume == volume).collect();
    list.sort_by(|a, b| b.created.cmp(&a.created));
    list
}

pub fn origin_label(origin: BackupOrigin) -> &'static str {
    match origin {
        BackupOrigin::Manual => "Manual",
        BackupOrigin::Schedule => "Schedule",
    }
}

/// A backup whose only copy is in a registry: restoring pulls it.
pub fn registry_only(backup: &BackupRecord) -> bool {
    !backup.local && !backup.registry.trim().is_empty()
}

fn restore_intent(backup: &BackupRecord) -> RestoreIntent {
    RestoreIntent {
        source: RestoreSource::Backup { id: backup.id.clone() },
        label: format!("backup of {}, {}", backup.volume, datetime(backup.created)),
        volume: backup.volume.clone(),
        encrypted: backup.encryption != EncryptionKind::None,
        import: false,
        only_new: false,
    }
}

fn confirm_delete(store: Store, backup: BackupRecord, reload: Callback<()>) {
    let id = backup.id.clone();
    let message = if backup.registry.trim().is_empty() {
        format!("The backup of {} from {} is deleted for good.", backup.volume, datetime(backup.created))
    } else {
        format!(
            "The archive in the backup folder and its record are deleted. The copy in the registry ({}) stays: delete it there if you do not need it.",
            backup.registry
        )
    };
    store.confirm("Delete this backup?", message, "Delete backup", true, move || {
        let id = id.clone();
        leptos::task::spawn_local(async move {
            match api::volume_backup_delete(&id).await {
                Ok(()) => {
                    store.toast(ToastKind::Ok, "Backup deleted");
                    reload.run(());
                }
                Err(e) => store.toast(ToastKind::Bad, e),
            }
        });
    });
}

fn reveal_folder(store: Store) {
    leptos::task::spawn_local(async move {
        let shown = match api::volume_backup_dir().await {
            Ok(dir) => api::reveal_path(&dir).await,
            Err(e) => Err(e),
        };
        if let Err(e) = shown {
            store.toast(ToastKind::Bad, e);
        }
    });
}

#[component]
pub fn BackupsTab(volume: String) -> impl IntoView {
    let store = expect_context::<Store>();
    let backups: RwSignal<Option<Result<Vec<BackupRecord>, String>>> = RwSignal::new(None);
    let load = Callback::new(move |_: ()| {
        leptos::task::spawn_local(async move {
            backups.try_set(Some(api::volume_backups().await));
        });
    });
    // Runs once, and again whenever a job finishes (a backup, a deletion, a scheduled run).
    Effect::new(move |_| {
        store.volume_rev.track();
        load.run(());
    });

    let name = volume.clone();
    let rows = Memo::new(move |_| backups.get().map(|r| r.map(|list| backups_of(list, &name))));
    let busy = {
        let volume = volume.clone();
        move || store.volume_jobs.with(|jobs| busy_volume(jobs, &volume))
    };
    let create_for = volume.clone();
    view! {
        <div class="vd-toolbar">
            <p class="muted">"A backup is an archive file kept outside the engine, so it survives a reset or reinstall. It can be compressed, encrypted and copied to a registry."</p>
            <div class="vd-toolbar-actions">
                <button class="btn" title="Show the backup folder" on:click=move |_| reveal_folder(store)><Icon name="folder" size=15/>"Backup folder"</button>
                <button class="btn primary" disabled=busy on:click=move |_| store.volume_dialog.set(Some(VolumeDialog::Backup(create_for.clone())))>
                    <Icon name="database" size=15/>"New backup"
                </button>
            </div>
        </div>
        {move || match rows.get() {
            None => view! { <Spinner label="Loading backups…"/> }.into_any(),
            Some(Err(e)) => note("warn", "alert", format!("Cannot list the backups: {e}")).into_any(),
            Some(Ok(list)) if list.is_empty() => view! {
                <div class="drawer-empty">
                    <Icon name="database" size=26/>
                    <strong>"No backups yet"</strong>
                    <span class="muted">"Create one now, or turn on a schedule."</span>
                </div>
            }.into_any(),
            Some(Ok(list)) => view! { <BackupTable backups=list reload=load/> }.into_any(),
        }}
    }
}

#[component]
fn BackupTable(backups: Vec<BackupRecord>, reload: Callback<()>) -> impl IntoView {
    let store = expect_context::<Store>();
    view! {
        <div class="vd-list">
            {backups.into_iter().map(|b| {
                let (restore, delete) = (b.clone(), b.clone());
                let busy = {
                    let volume = b.volume.clone();
                    move || store.volume_jobs.with(|jobs| busy_volume(jobs, &volume))
                };
                let only_registry = registry_only(&b);
                view! {
                    <div class="vd-item">
                        <div class="vd-item-head">
                            <div class="vd-item-title">
                                <strong>{when(b.created)}</strong>
                                <span class="faint">{origin_label(b.origin)}{(!b.note.is_empty()).then(|| format!(" · {}", b.note))}</span>
                            </div>
                            <div class="row-actions">
                                <button class="btn sm" disabled=busy title=if only_registry { "Pull the archive from the registry and restore it" } else { "Restore this backup" } on:click=move |_| store.volume_dialog.set(Some(VolumeDialog::Restore(restore_intent(&restore))))>
                                    <Icon name="history" size=14/>"Restore"
                                </button>
                                <button class="btn sm ghost icon-only" title="Delete backup" on:click=move |_| confirm_delete(store, delete.clone(), reload)>
                                    <Icon name="trash" size=14/>
                                </button>
                            </div>
                        </div>
                        <div class="vd-item-meta">
                            <span>{backup_size(&b)}</span>
                            <span>{b.compression.label()}</span>
                            <span class=if b.encryption == EncryptionKind::None { "faint" } else { "vd-enc" }>
                                {(b.encryption != EncryptionKind::None).then(|| view! { <Icon name="shield" size=13/> })}
                                {encryption_label(b.encryption)}
                            </span>
                            {capture_badge(&b.capture)}
                        </div>
                        <div class=if only_registry { "vd-where registry" } else { "vd-where" }>{backup_where(&b)}</div>
                    </div>
                }
            }).collect_view()}
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn backup(id: &str, volume: &str, created: i64) -> BackupRecord {
        BackupRecord { id: id.to_string(), volume: volume.to_string(), created, local: true, ..Default::default() }
    }

    #[test]
    fn a_volume_lists_its_own_backups_newest_first() {
        let all = vec![backup("a", "data", 10), backup("b", "logs", 50), backup("c", "data", 30)];
        let ids: Vec<_> = backups_of(all, "data").into_iter().map(|b| b.id).collect();
        assert_eq!(ids, ["c", "a"]);
    }

    #[test]
    fn a_backup_without_a_local_archive_but_with_a_registry_copy_is_registry_only() {
        let mut b = backup("a", "data", 1);
        assert!(!registry_only(&b));
        b.local = false;
        assert!(!registry_only(&b));
        b.registry = "ghcr.io/me/backups:data".to_string();
        assert!(registry_only(&b));
    }
}
