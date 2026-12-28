//! Save points: the tab of one volume, and the dialog that lists the ones whose volume was deleted.

use super::common::*;
use super::jobs::{busy_volume, refresh_savepoints};
use crate::api;
use crate::components::*;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;

/// The save points taken from `volume`, newest first.
pub fn points_of(points: &[SavePoint], volume: &str) -> Vec<SavePoint> {
    let mut list: Vec<SavePoint> = points.iter().filter(|p| p.source == volume).cloned().collect();
    list.sort_by(|a, b| b.created.cmp(&a.created));
    list
}

/// The save points whose volume no longer exists, newest first.
pub fn orphans(points: &[SavePoint]) -> Vec<SavePoint> {
    let mut list: Vec<SavePoint> = points.iter().filter(|p| !p.source_exists).cloned().collect();
    list.sort_by(|a, b| b.created.cmp(&a.created));
    list
}

fn intent(point: &SavePoint, only_new: bool) -> RestoreIntent {
    RestoreIntent {
        source: RestoreSource::SavePoint { id: point.id.clone() },
        label: format!("{} of {}, {}", point.kind.label().to_lowercase(), point.source, datetime(point.created)),
        volume: point.source.clone(),
        encrypted: false,
        import: false,
        only_new,
    }
}

fn confirm_delete(store: Store, point: SavePoint) {
    let id = point.id.clone();
    store.confirm(
        "Delete this save point?",
        format!("The save point of {} from {} is deleted for good. The volume itself is not changed.", point.source, datetime(point.created)),
        "Delete save point",
        true,
        move || {
            let id = id.clone();
            leptos::task::spawn_local(async move {
                match api::volume_savepoint_delete(&id).await {
                    Ok(()) => {
                        store.toast(ToastKind::Ok, "Save point deleted");
                        store.volume_rev.update(|n| *n += 1);
                        refresh_savepoints(store).await;
                        store.reload();
                    }
                    Err(e) => store.toast(ToastKind::Bad, e),
                }
            });
        },
    );
}

#[component]
pub fn SavePointsTab(volume: String) -> impl IntoView {
    let store = expect_context::<Store>();
    leptos::task::spawn_local(refresh_savepoints(store));
    let name = volume.clone();
    let rows = Memo::new(move |_| store.volume_savepoints.with(|p| p.as_ref().map(|r| r.as_ref().map(|p| points_of(p, &name)).map_err(Clone::clone))));
    let busy = {
        let volume = volume.clone();
        move || store.volume_jobs.with(|jobs| busy_volume(jobs, &volume))
    };
    let create_for = volume.clone();
    view! {
        <div class="vd-toolbar">
            <p class="muted">"A save point is a copy kept inside the engine, quick to take and quick to go back to. It is not a backup: it is lost together with the engine's data."</p>
            <button class="btn primary" disabled=busy on:click=move |_| store.volume_dialog.set(Some(VolumeDialog::SavePoint(create_for.clone())))>
                <Icon name="save" size=15/>"New save point"
            </button>
        </div>
        {move || match rows.get() {
            None => view! { <Spinner label="Loading save points…"/> }.into_any(),
            Some(Err(e)) => note("warn", "alert", format!("Cannot list save points: {e}")).into_any(),
            Some(Ok(list)) if list.is_empty() => view! {
                <div class="drawer-empty">
                    <Icon name="history" size=26/>
                    <strong>"No save points yet"</strong>
                    <span class="muted">"Take one before a risky change, or let a schedule take them for you."</span>
                </div>
            }.into_any(),
            Some(Ok(list)) => view! { <SavePointTable points=list show_source=false/> }.into_any(),
        }}
    }
}

#[component]
pub fn SavePointTable(points: Vec<SavePoint>, show_source: bool) -> impl IntoView {
    let store = expect_context::<Store>();
    view! {
        <div class="vd-list">
            {points.into_iter().map(|p| {
                let size = store.disk.with(|d| savepoint_size(&p, d.as_ref().map(|d| d.volume_list.as_slice()).unwrap_or_default()));
                let (restore, clone, delete) = (p.clone(), p.clone(), p.clone());
                let busy = {
                    let source = p.source.clone();
                    move || store.volume_jobs.with(|jobs| busy_volume(jobs, &source))
                };
                let busy_clone = busy.clone();
                view! {
                    <div class="vd-item">
                        <div class="vd-item-head">
                            <div class="vd-item-title">
                                <strong>{when(p.created)}</strong>
                                <span class="faint">{p.kind.label()}{(!p.note.is_empty()).then(|| format!(" · {}", p.note))}</span>
                            </div>
                            <div class="row-actions">
                                <button class="btn sm" disabled=busy title="Restore this save point into a volume" on:click=move |_| store.volume_dialog.set(Some(VolumeDialog::Restore(intent(&restore, false))))>
                                    <Icon name="history" size=14/>"Restore"
                                </button>
                                <button class="btn sm" disabled=busy_clone title="Make a new volume from this save point" on:click=move |_| store.volume_dialog.set(Some(VolumeDialog::Restore(intent(&clone, true))))>
                                    <Icon name="copy" size=14/>"Clone"
                                </button>
                                <button class="btn sm ghost icon-only" title="Delete save point" on:click=move |_| confirm_delete(store, delete.clone())>
                                    <Icon name="trash" size=14/>
                                </button>
                            </div>
                        </div>
                        <div class="vd-item-meta">
                            {show_source.then(|| view! { <span class="mono">{p.source.clone()}</span> })}
                            <span>{size_text(size)}</span>
                            {capture_badge(&p.capture)}
                        </div>
                    </div>
                }
            }).collect_view()}
        </div>
    }
}

/// Save points of deleted volumes: the way to bring such a volume back as a new one.
#[component]
pub fn OrphanDialog() -> impl IntoView {
    let store = expect_context::<Store>();
    leptos::task::spawn_local(refresh_savepoints(store));
    let rows = Memo::new(move |_| store.volume_savepoints.with(|p| p.as_ref().map(|r| r.as_ref().map(|p| orphans(p)).map_err(Clone::clone))));
    view! {
        <DialogFrame title="Save points of deleted volumes".to_string()>
            <div class="modal-body pad">
                <p class="muted">"These save points were taken from volumes that no longer exist. Clone one to get the volume back under a new name."</p>
                {move || match rows.get() {
                    None => view! { <Spinner label="Loading save points…"/> }.into_any(),
                    Some(Err(e)) => note("warn", "alert", format!("Cannot list save points: {e}")).into_any(),
                    Some(Ok(list)) if list.is_empty() => view! { <div class="drawer-empty"><Icon name="history" size=26/><strong>"No save points of deleted volumes"</strong></div> }.into_any(),
                    Some(Ok(list)) => view! { <SavePointTable points=list show_source=true/> }.into_any(),
                }}
            </div>
            <div class="modal-actions pad"><button class="btn" on:click=move |_| close_dialog(store)>"Close"</button></div>
        </DialogFrame>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn point(id: &str, source: &str, created: i64, exists: bool) -> SavePoint {
        SavePoint { id: id.to_string(), source: source.to_string(), created, source_exists: exists, ..Default::default() }
    }

    #[test]
    fn a_volume_lists_its_own_save_points_newest_first() {
        let all = vec![point("a", "data", 10, true), point("b", "logs", 30, true), point("c", "data", 20, true)];
        let ids: Vec<_> = points_of(&all, "data").into_iter().map(|p| p.id).collect();
        assert_eq!(ids, ["c", "a"]);
    }

    #[test]
    fn orphans_are_the_save_points_of_deleted_volumes() {
        let all = vec![point("a", "data", 10, true), point("b", "gone", 30, false), point("c", "old", 40, false)];
        let ids: Vec<_> = orphans(&all).into_iter().map(|p| p.id).collect();
        assert_eq!(ids, ["c", "b"]);
    }
}
