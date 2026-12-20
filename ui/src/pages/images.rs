use crate::api;
use crate::components::*;
use crate::fmt;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Filter {
    All,
    InUse,
    Unused,
}

fn display_name(i: &ImageSummary) -> (String, Vec<String>) {
    match i.repo_tags.split_first() {
        Some((first, rest)) => (first.clone(), rest.to_vec()),
        None => ("<untagged>".to_string(), Vec::new()),
    }
}

fn prune_message(prefix: &str, r: &PruneResult) -> String {
    format!("{prefix}: removed {}, reclaimed {}", fmt::count(r.deleted as u64, "item"), fmt::bytes_si(r.reclaimed as f64))
}

#[component]
pub fn Images() -> impl IntoView {
    let store = expect_context::<Store>();
    let filter = RwSignal::new(Filter::All);
    let query = RwSignal::new(String::new());

    let rows = Memo::new(move |_| {
        let q = query.get().to_lowercase();
        let mut list: Vec<ImageSummary> = store.images.with(|l| {
            l.iter()
                .filter(|i| match filter.get() {
                    Filter::All => true,
                    Filter::InUse => i.in_use > 0,
                    Filter::Unused => i.in_use == 0,
                })
                .filter(|i| q.is_empty() || i.repo_tags.iter().any(|t| t.to_lowercase().contains(&q)) || i.id.contains(&q))
                .cloned()
                .collect()
        });
        list.sort_by(|a, b| b.created.cmp(&a.created));
        list
    });
    let summary = move || store.images.with(|l| format!("{} images · {}", l.len(), fmt::bytes_si(l.iter().map(|i| i.size).sum::<u64>() as f64)));
    let unused_count = move || store.images.with(|l| l.iter().filter(|i| i.in_use == 0).count());
    // Memos, so the table (and a column drag) is only rebuilt when it switches between loading, empty and filled.
    let loading = Memo::new(move |_| !store.images_loaded.get() && store.connected());
    let no_rows = Memo::new(move |_| rows.with(|r| r.is_empty()));
    // Preferred and minimum widths: image (also takes any spare room), ID, size, created, used by, actions.
    let cols = ColumnSizes::new(&[(320.0, 160.0), (140.0, 134.0), (100.0, 80.0), (130.0, 100.0), (140.0, 112.0), (120.0, 120.0)]);

    let prune = move |all_unused: bool| {
        let (title, text, label) = if all_unused {
            ("Remove all unused images?", "Every image that no container uses is deleted, tagged or not. They can be pulled or rebuilt later.", "Remove unused")
        } else {
            ("Remove dangling images?", "Untagged leftover layers are deleted. Tagged images are untouched.", "Remove dangling")
        };
        store.confirm(title, text, label, true, move || {
            store.run(async move {
                api::prune_images(all_unused).await.map(|r| prune_message("Images", &r))
            });
        });
    };

    view! {
        <div class="page fill">
            {page_head(
                "Images",
                summary,
                view! {
                    <div class="input-wrap">
                        <Icon name="search" size=16/>
                        <input class="input" placeholder="Search images…" prop:value=move || query.get() on:input=move |ev| query.set(event_target_value(&ev))/>
                    </div>
                    <div class="seg">
                        <button class=move || if filter.get() == Filter::All { "on" } else { "" } on:click=move |_| filter.set(Filter::All)>"All"</button>
                        <button class=move || if filter.get() == Filter::InUse { "on" } else { "" } on:click=move |_| filter.set(Filter::InUse)>"In use"</button>
                        <button class=move || if filter.get() == Filter::Unused { "on" } else { "" } on:click=move |_| filter.set(Filter::Unused)>"Unused"<span class="count">{unused_count}</span></button>
                    </div>
                    <button class="btn" on:click=move |_| prune(false)><Icon name="trash" size=15/>"Prune dangling"</button>
                    <button class="btn danger" on:click=move |_| prune(true)><Icon name="trash" size=15/>"Prune unused"</button>
                },
            )}
            <div class="table-wrap" node_ref=cols.wrap()>
                {move || {
                    if loading.get() {
                        return skeleton_rows(5).into_any();
                    }
                    if no_rows.get() {
                        return empty_state("layers", "No images", "Pull one with docker pull, or build with docker buildx build.").into_any();
                    }
                    view! {
                        <table class=cols.table_class() style=cols.table_style()>
                            {cols.colgroup()}
                            <thead><tr>
                                <th>"Image"{cols.handle(0)}</th>
                                <th>"ID"{cols.handle(1)}</th>
                                <th>"Size"{cols.handle(2)}</th>
                                <th>"Created"{cols.handle(3)}</th>
                                <th>"Used by"{cols.handle(4)}</th>
                                <th class="right">"Actions"</th>
                            </tr></thead>
                            <tbody>
                                <For each=move || rows.get() key=|i| format!("{}|{}|{}", i.id, i.repo_tags.join(","), i.in_use) let:image>
                                    {
                                        let (name, extra) = display_name(&image);
                                        let id = image.id.clone();
                                        let browse_id = image.id.clone();
                                        let browse_name = name.clone();
                                        let kube_image = image.repo_tags.first().cloned();
                                        let in_use = image.in_use;
                                        let label = name.clone();
                                        let full_name = std::iter::once(name.clone()).chain(extra.iter().cloned()).collect::<Vec<_>>().join("\n");
                                        view! {
                                            <tr class="row">
                                                <td>
                                                    <div class="cell-main">
                                                        <Icon name="layers" size=18/>
                                                        <span class="names" title=full_name><strong>{name}</strong>
                                                            {(!extra.is_empty()).then(|| view! { <span>{extra.join(" · ")}</span> })}
                                                        </span>
                                                        {image.dangling.then(|| view! { <span class="badge warn">"dangling"</span> })}
                                                    </div>
                                                </td>
                                                <td><span class="chip tone-violet">{short_id(&image.id)}</span></td>
                                                <td class="num">{fmt::bytes_si(image.size as f64)}</td>
                                                <td class="muted">{fmt::ago_unix(image.created)}</td>
                                                <td>{if in_use > 0 { view! { <span class="badge ok">{format!("{}", fmt::count(in_use as u64, "container"))}</span> }.into_any() } else { view! { <span class="faint">"Unused"</span> }.into_any() }}</td>
                                                <td class="right"><span class="row-actions">
                                                    {kube_image.map(|reference| view! {
                                                        <button class="btn ghost icon-only sm" title="Load into the Kubernetes cluster" disabled=move || store.kube.with(|k| k.state != KubeState::Running) on:click=move |_| {
                                                            let reference = reference.clone();
                                                            store.toast(ToastKind::Info, format!("Loading {reference} into the cluster…"));
                                                            store.run(async move { api::kube_load_image(&reference).await.map(|_| format!("{reference} is available in the cluster")) });
                                                        }><Icon name="kube" size=15/></button>
                                                    })}
                                                    <button class="btn ghost icon-only sm" title="Browse files and layers" on:click=move |_| store.files.set(Some(FilesSubject::Image { id: browse_id.clone(), name: browse_name.clone() }))><Icon name="folder" size=15/></button>
                                                    <button class="btn ghost icon-only sm" title="Delete" on:click=move |_| {
                                                        let id = id.clone();
                                                        let force = in_use > 0;
                                                        store.confirm(
                                                            format!("Delete {label}?"),
                                                            if force { "Containers still use this image. Deleting it forces removal." } else { "The image is removed from the engine." },
                                                            "Delete",
                                                            true,
                                                            move || {
                                                                let id = id.clone();
                                                                store.run(async move { api::remove_image(&id, force).await.map(|_| "Image deleted".to_string()) });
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
