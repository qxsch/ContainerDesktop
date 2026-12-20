use crate::api;
use crate::components::*;
use crate::fmt;
use crate::store::*;
use leptos::prelude::*;

#[component]
pub fn Volumes() -> impl IntoView {
    let store = expect_context::<Store>();
    let query = RwSignal::new(String::new());

    let rows = Memo::new(move |_| {
        let q = query.get().to_lowercase();
        let mut list = store
            .disk
            .with(|d| d.as_ref().map(|d| d.volume_list.clone()).unwrap_or_default())
            .into_iter()
            .filter(|v| q.is_empty() || v.name.to_lowercase().contains(&q) || v.compose_project.as_deref().unwrap_or("").to_lowercase().contains(&q))
            .collect::<Vec<_>>();
        list.sort_by(|a, b| b.size.unwrap_or(0).cmp(&a.size.unwrap_or(0)));
        list
    });
    let summary = move || {
        store.disk.with(|d| match d {
            Some(d) => format!("{} volumes · {} · {} reclaimable", d.volumes.count, fmt::bytes_si(d.volumes.size as f64), fmt::bytes_si(d.volumes.reclaimable as f64)),
            None => "Loading…".to_string(),
        })
    };
    // Memos, so the table (and a column drag) is only rebuilt when it switches between loading, empty and filled.
    let loading = Memo::new(move |_| store.disk.with(|d| d.is_none()) && store.connected());
    let no_rows = Memo::new(move |_| rows.with(|r| r.is_empty()));
    // Preferred and minimum widths: name (also takes any spare room), driver, size, status, created, actions.
    let cols = ColumnSizes::new(&[(360.0, 160.0), (100.0, 80.0), (100.0, 80.0), (140.0, 112.0), (130.0, 100.0), (96.0, 96.0)]);

    let prune = move |_| {
        store.confirm(
            "Remove all unused volumes?",
            "Volumes that no container references are deleted together with their data. This cannot be undone.",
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
                    <div class="input-wrap">
                        <Icon name="search" size=16/>
                        <input class="input" placeholder="Search volumes…" prop:value=move || query.get() on:input=move |ev| query.set(event_target_value(&ev))/>
                    </div>
                    <button class="btn danger" on:click=prune><Icon name="trash" size=15/>"Prune unused"</button>
                },
            )}
            <div class="table-wrap" node_ref=cols.wrap()>
                {move || {
                    if loading.get() {
                        return skeleton_rows(4).into_any();
                    }
                    if no_rows.get() {
                        return empty_state("database", "No volumes", "Named volumes created by Compose or docker volume create appear here.").into_any();
                    }
                    view! {
                        <table class=cols.table_class() style=cols.table_style()>
                            {cols.colgroup()}
                            <thead><tr>
                                <th>"Name"{cols.handle(0)}</th>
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
                                        let del_name = volume.name.clone();
                                        let browse_name = volume.name.clone();
                                        let in_use = volume.ref_count.unwrap_or(0) > 0;
                                        view! {
                                            <tr class="row">
                                                <td>
                                                    <div class="cell-main">
                                                        <Icon name="database" size=18/>
                                                        <span class="names" title=name.clone()><strong>{name.clone()}</strong>{volume.compose_project.clone().map(|p| view! { <span>{format!("compose · {p}")}</span> })}</span>
                                                    </div>
                                                </td>
                                                <td class="muted">{volume.driver.clone()}</td>
                                                <td class="num">{volume.size.map(|s| fmt::bytes_si(s as f64)).unwrap_or_else(|| "—".to_string())}</td>
                                                <td>{if in_use { view! { <span class="badge ok">{fmt::count(volume.ref_count.unwrap_or(0) as u64, "container")}</span> }.into_any() } else { view! { <span class="badge warn">"Unused"</span> }.into_any() }}</td>
                                                <td class="muted">{fmt::ago_iso(&volume.created)}</td>
                                                <td class="right"><span class="row-actions">
                                                    <button class="btn ghost icon-only sm" title="Browse files" on:click=move |_| store.files.set(Some(FilesSubject::Volume(browse_name.clone())))><Icon name="folder" size=15/></button>
                                                    <button class="btn ghost icon-only sm" title="Delete" on:click=move |_| {
                                                        let del_name = del_name.clone();
                                                        store.confirm(
                                                            format!("Delete volume {name}?"),
                                                            "The volume and all of its data are removed. This cannot be undone.",
                                                            "Delete",
                                                            true,
                                                            move || {
                                                                let n = del_name.clone();
                                                                store.run(async move { api::remove_volume(&n).await.map(|_| "Volume deleted".to_string()) });
                                                            },
                                                        );
                                                    }><Icon name="trash" size=15/></button>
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
        </div>
    }
}
