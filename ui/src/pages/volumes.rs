use crate::api;
use crate::components::*;
use crate::fmt;
use crate::pages::volume_drawer::jobs::{busy_volume, JobList};
use crate::pages::volume_drawer::{orphans, start_import};
use crate::store::*;
use cd_models::VolumeSummary;
use leptos::prelude::*;

/// Asks once, then deletes the volumes one after another and reports once.
pub(crate) fn delete_volumes(store: Store, picked: Vec<VolumeSummary>) {
    let n = picked.len();
    if n == 0 {
        return;
    }
    let used = picked.iter().filter(|v| v.ref_count.unwrap_or(0) > 0).count();
    let title = if n == 1 { format!("Delete volume {}?", picked[0].name) } else { format!("Delete {n} volumes?") };
    let mut message = if n == 1 {
        "The volume and all of its data are removed. This cannot be undone.".to_string()
    } else {
        "The volumes and all of their data are removed. This cannot be undone.".to_string()
    };
    match (n, used) {
        (_, 0) => {}
        (1, _) => message.push_str(" A container still uses it: delete the container first, or the engine keeps the volume."),
        (_, 1) => message.push_str(" A container still uses one of them, which the engine keeps until that container is deleted."),
        (_, u) => message.push_str(&format!(" Containers still use {u} of them, which the engine keeps until those containers are deleted.")),
    }
    let names = picked.iter().map(|v| v.name.clone()).collect();
    store.confirm_list(title, message, names, if n == 1 { "Delete".to_string() } else { format!("Delete {n}") }, true, move || {
        let jobs = picked
            .iter()
            .map(|v| {
                let name = v.name.clone();
                (v.name.clone(), v.name.clone(), job(async move { api::remove_volume(&name).await }))
            })
            .collect();
        store.delete_many("volume", jobs);
    });
}

#[component]
pub fn Volumes() -> impl IntoView {
    let store = expect_context::<Store>();
    let query = RwSignal::new(String::new());

    // Save point storage is not a volume of the user's, so it never shows up here, in a selection or in a prune.
    let rows = Memo::new(move |_| {
        let q = query.get().to_lowercase();
        let mut list = store
            .disk
            .with(|d| d.as_ref().map(|d| d.volume_list.clone()).unwrap_or_default())
            .into_iter()
            .filter(|v| !v.managed)
            .filter(|v| q.is_empty() || v.name.to_lowercase().contains(&q) || v.compose_project.as_deref().unwrap_or("").to_lowercase().contains(&q))
            .collect::<Vec<_>>();
        list.sort_by(|a, b| b.size.unwrap_or(0).cmp(&a.size.unwrap_or(0)));
        list
    });
    let summary = move || {
        store.disk.with(|d| match d {
            Some(d) => {
                let mut text = format!("{} volumes · {} · {} reclaimable", d.volumes.count, fmt::bytes_si(d.volumes.size as f64), fmt::bytes_si(d.volumes.reclaimable as f64));
                if let Some(points) = store.volume_savepoints.with(|p| p.as_ref()?.as_ref().ok().map(Vec::len)).filter(|n| *n > 0) {
                    text.push_str(&format!(" · {}", fmt::count(points as u64, "save point")));
                }
                text
            }
            None => "Loading…".to_string(),
        })
    };
    let orphan_count = Memo::new(move |_| store.volume_savepoints.with(|p| p.as_ref().and_then(|r| r.as_ref().ok()).map_or(0, |p| orphans(p).len())));
    // Memos, so the table (and a column drag) is only rebuilt when it switches between loading, empty and filled.
    let loading = Memo::new(move |_| store.disk.with(|d| d.is_none()) && store.connected());
    let no_rows = Memo::new(move |_| rows.with(|r| r.is_empty()));
    // Preferred and minimum widths: name (also takes any spare room), driver, size, status, created, actions.
    let cols = ColumnSizes::new(&[(360.0, 160.0), (100.0, 80.0), (100.0, 80.0), (140.0, 112.0), (130.0, 100.0), (154.0, 154.0)]);
    let selection = Selection::new(move || rows.with(|r| r.iter().map(|v| v.name.clone()).collect()));
    let delete_selected = move || {
        let names = selection.keys();
        delete_volumes(store, rows.with_untracked(|r| names.iter().filter_map(|n| r.iter().find(|v| &v.name == n).cloned()).collect()));
    };

    let prune = move |_| {
        store.confirm(
            "Remove all unused volumes?",
            "Unused local volumes and their data are deleted. Save points are kept, and volumes with before-delete protection are copied first. Other deletions cannot be undone.",
            "Remove unused",
            true,
            move || {
                store.run(async move {
                    api::prune_volumes(true).await.map(|r| format!("Volumes: removed {}, reclaimed {}", r.deleted, fmt::bytes_si(r.reclaimed as f64)))
                });
            },
        );
    };

    view! {
        <div class="page fill">
            {page_head(
                "Volumes",
                summary,
                view! {
                    <button class="btn" title="Bring a volume archive in as a volume" on:click=move |_| start_import(store)><Icon name="upload" size=15/>"Import"</button>
                    <button class="btn" title="Save points of volumes that are gone" on:click=move |_| store.volume_dialog.set(Some(VolumeDialog::Orphans))>
                        <Icon name="history" size=15/>"Save points"
                        {move || (orphan_count.get() > 0).then(|| view! { <span class="tab-count">{orphan_count.get()}</span> })}
                    </button>
                    <button class="btn" title="All backups, including those of deleted volumes" on:click=move |_| store.volume_dialog.set(Some(VolumeDialog::Backups))><Icon name="database" size=15/>"Backups"</button>
                    <button class="btn primary" on:click=move |_| store.volume_create.set(Some(VolumeTarget::default()))><Icon name="plus" size=15/>"New volume"</button>
                },
            )}
            <div class="page-actions vd-tools">
                <div class="input-wrap">
                    <Icon name="search" size=16/>
                    <input class="input" placeholder="Search volumes…" prop:value=move || query.get() on:input=move |ev| query.set(event_target_value(&ev))/>
                </div>
                <button class="btn danger" on:click=prune disabled=move || store.volume_jobs.with(|jobs| jobs.iter().any(|j| j.running()))><Icon name="trash" size=15/>"Prune unused"</button>
            </div>
            <JobList/>
            <div class="table-wrap" node_ref=cols.wrap()>
                {move || {
                    if loading.get() {
                        return skeleton_rows(4).into_any();
                    }
                    if no_rows.get() {
                        return empty_state("database", "No volumes", view! {
                            "Named volumes created by Compose, docker volume create or the button below appear here."
                            <div class="empty-action"><button class="btn primary" on:click=move |_| store.volume_create.set(Some(VolumeTarget::default()))><Icon name="plus" size=15/>"New volume"</button></div>
                        }).into_any();
                    }
                    view! {
                        <table class=cols.table_class() style=cols.table_style()>
                            {cols.colgroup()}
                            <thead><tr>
                                <th>{tick_box(move || selection.tick_all(), "Select all listed volumes".to_string(), move |_| selection.toggle_all())}"Name"{cols.handle(0)}</th>
                                <th>"Driver"{cols.handle(1)}</th>
                                <th>"Size"{cols.handle(2)}</th>
                                <th>"Status"{cols.handle(3)}</th>
                                <th>"Created"{cols.handle(4)}</th>
                                <th class="right">"Actions"</th>
                            </tr></thead>
                            <tbody>
                                <For each=move || rows.get() key=|v| format!("{}|{:?}|{:?}", v.name, v.size, v.ref_count) let:volume>
                                    {
                                        let name = volume.name.clone();
                                        let (open_name, browse_name, clone_name, work_name) = (volume.name.clone(), volume.name.clone(), volume.name.clone(), volume.name.clone());
                                        let in_use = volume.ref_count.unwrap_or(0) > 0;
                                        let (row_name, tick_name, click_name) = (volume.name.clone(), volume.name.clone(), volume.name.clone());
                                        let row_class = move || {
                                            if store.busy.with(|b| b.contains(&row_name)) {
                                                "row busy"
                                            } else if selection.has(&row_name) {
                                                "row selected"
                                            } else {
                                                "row"
                                            }
                                        };
                                        let delete_one = volume.clone();
                                        view! {
                                            <tr class=row_class>
                                                <td>
                                                    <div class="cell-main">
                                                        {tick_box(
                                                            move || if selection.has(&tick_name) { Tick::All } else { Tick::None },
                                                            format!("Select {name}"),
                                                            move |shift| selection.click(&click_name, shift),
                                                        )}
                                                        <Icon name="database" size=18/>
                                                        <span class="names" title=name.clone()><strong>{name.clone()}</strong>{volume.compose_project.clone().map(|p| view! { <span>{format!("compose · {p}")}</span> })}</span>
                                                        {move || store.volume_jobs.with(|jobs| busy_volume(jobs, &work_name)).then(|| view! { <span class="badge info vd-working"><Icon name="refresh" size=12/>"Working"</span> })}
                                                    </div>
                                                </td>
                                                <td class="muted">{volume.driver.clone()}</td>
                                                <td class="num">{volume.size.map(|s| fmt::bytes_si(s as f64)).unwrap_or_else(|| "—".to_string())}</td>
                                                <td>{if in_use { view! { <span class="badge ok">{fmt::count(volume.ref_count.unwrap_or(0) as u64, "container")}</span> }.into_any() } else { view! { <span class="badge warn">"Unused"</span> }.into_any() }}</td>
                                                <td class="muted">{fmt::ago_iso(&volume.created)}</td>
                                                <td class="right"><span class="row-actions">
                                                    <button class="btn ghost icon-only sm" title="Save points, backups and schedule" on:click=move |_| store.open_volume(open_name.clone(), Some("savepoints"))><Icon name="history" size=15/></button>
                                                    <button class="btn ghost icon-only sm" title="Browse files" on:click=move |_| store.open_volume(browse_name.clone(), Some("files"))><Icon name="folder" size=15/></button>
                                                    <button class="btn ghost icon-only sm" title="Clone into a new volume" on:click=move |_| store.volume_dialog.set(Some(VolumeDialog::Clone(clone_name.clone())))><Icon name="copy" size=15/></button>
                                                    <button class="btn ghost icon-only sm" title="Delete" on:click=move |_| delete_volumes(store, vec![delete_one.clone()])><Icon name="trash" size=15/></button>
                                                </span></td>
                                            </tr>
                                        }
                                    }
                                </For>
                            </tbody>
                        </table>
                    }.into_any()
                }}
            </div>
            {bulk_bar(selection, "volume", delete_selected)}
        </div>
    }
}
