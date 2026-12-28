use crate::api;
use crate::pages::scanners;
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

/// The engine refuses to delete an image that containers use or that has several tags unless forced.
fn needs_force(i: &ImageSummary) -> bool {
    i.in_use > 0 || i.repo_tags.len() > 1
}

/// The name to list and report an image by.
pub(crate) fn image_label(i: &ImageSummary) -> String {
    match i.repo_tags.first() {
        Some(tag) => tag.clone(),
        None => format!("<untagged> {}", short_id(&i.id)),
    }
}

/// Asks once, then deletes the images one after another, newest first so an image goes before the
/// one it was built from, and reports once.
pub(crate) fn delete_images(store: Store, picked: Vec<ImageSummary>) {
    let n = picked.len();
    if n == 0 {
        return;
    }
    let used = picked.iter().filter(|i| i.in_use > 0).count();
    let title = if n == 1 { format!("Delete {}?", image_label(&picked[0])) } else { format!("Delete {n} images?") };
    let mut message = if n == 1 { "The image is removed from the engine.".to_string() } else { "The images are removed from the engine.".to_string() };
    if picked.iter().any(|i| i.repo_tags.len() > 1) {
        message.push_str(" Every tag goes with its image.");
    }
    match (n, used) {
        (_, 0) => {}
        (1, _) => message.push_str(" Containers still use it, so it is removed by force."),
        (_, 1) => message.push_str(" Containers still use one of them, so it is removed by force."),
        (_, u) => message.push_str(&format!(" Containers still use {u} of them, so they are removed by force.")),
    }
    let mut picked = picked;
    picked.sort_by(|a, b| b.created.cmp(&a.created));
    let names = picked.iter().map(image_label).collect();
    store.confirm_list(title, message, names, if n == 1 { "Delete".to_string() } else { format!("Delete {n}") }, true, move || {
        let jobs = picked
            .iter()
            .map(|i| {
                let (id, force) = (i.id.clone(), needs_force(i));
                (i.id.clone(), image_label(i), job(async move { api::remove_image(&id, force).await }))
            })
            .collect();
        store.delete_many("image", jobs);
    });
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
    // Preferred and minimum widths: image (also takes any spare room), ID, size, created, used by, security, actions.
    let cols = ColumnSizes::new(&[(300.0, 160.0), (134.0, 124.0), (92.0, 76.0), (112.0, 92.0), (124.0, 104.0), (186.0, 150.0), (218.0, 218.0)]);
    let selection = Selection::new(move || rows.with(|r| r.iter().map(|i| i.id.clone()).collect()));
    let delete_selected = move || {
        let ids = selection.keys();
        delete_images(store, store.images.with_untracked(|l| ids.iter().filter_map(|id| l.iter().find(|i| &i.id == id).cloned()).collect()));
    };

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
                    <button class="btn" title="Charts and reports from Syft, Trivy and Grype across all images" on:click=move |_| store.go(Page::Security)><Icon name="shield" size=15/>"Security report"</button>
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
                                <th>{tick_box(move || selection.tick_all(), "Select all listed images".to_string(), move |_| selection.toggle_all())}"Image"{cols.handle(0)}</th>
                                <th>"ID"{cols.handle(1)}</th>
                                <th>"Size"{cols.handle(2)}</th>
                                <th>"Created"{cols.handle(3)}</th>
                                <th>"Used by"{cols.handle(4)}</th>
                                <th title="Combined Trivy and Grype findings of the last scans">"Security"{cols.handle(5)}</th>
                                <th class="right">"Actions"</th>
                            </tr></thead>
                            <tbody>
                                <For each=move || rows.get() key=|i| format!("{}|{}|{}", i.id, i.repo_tags.join(","), i.in_use) let:image>
                                    {
                                        let (name, extra) = display_name(&image);
                                        let (open_id, files_id, shield_id, sec_id) = (image.id.clone(), image.id.clone(), image.id.clone(), image.id.clone());
                                        let kube_image = image.repo_tags.first().cloned();
                                        let run_image = image.repo_tags.first().cloned();
                                        let in_use = image.in_use;
                                        let full_name = std::iter::once(name.clone()).chain(extra.iter().cloned()).collect::<Vec<_>>().join("\n");
                                        let (row_id, tick_id, click_id) = (image.id.clone(), image.id.clone(), image.id.clone());
                                        let row_class = move || {
                                            let open = store.image_drawer.with(|d| d.as_deref() == Some(row_id.as_str()));
                                            if store.busy.with(|b| b.contains(&row_id)) {
                                                "row clickable busy"
                                            } else if selection.has(&row_id) || open {
                                                "row clickable selected"
                                            } else {
                                                "row clickable"
                                            }
                                        };
                                        let delete_one = image.clone();
                                        view! {
                                            <tr class=row_class on:click=move |_| store.open_image(open_id.clone(), None)>
                                                <td>
                                                    <div class="cell-main">
                                                        {tick_box(
                                                            move || if selection.has(&tick_id) { Tick::All } else { Tick::None },
                                                            format!("Select {name}"),
                                                            move |shift| selection.click(&click_id, shift),
                                                        )}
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
                                                <td>{scanners::security_cell(store, sec_id)}</td>
                                                <td class="right"><span class="row-actions" on:click=|ev| ev.stop_propagation()>
                                                    <crate::pages::registries::PushButton image=image.clone()/>
                                                    {run_image.map(|reference| view! {
                                                        <button class="btn ghost icon-only sm" title="Run a container from this image" on:click=move |_| store.container_create.set(Some(ContainerDialog::New(reference.clone())))><Icon name="play" size=15/></button>
                                                    })}
                                                    {kube_image.map(|reference| view! {
                                                        <button class="btn ghost icon-only sm" title="Load into the Kubernetes cluster" disabled=move || store.kube.with(|k| k.state != KubeState::Running) on:click=move |_| {
                                                            let reference = reference.clone();
                                                            store.toast(ToastKind::Info, format!("Loading {reference} into the cluster…"));
                                                            store.run(async move { api::kube_load_image(&reference).await.map(|_| format!("{reference} is available in the cluster")) });
                                                        }><Icon name="kube" size=15/></button>
                                                    })}
                                                    <button class="btn ghost icon-only sm" title="Vulnerabilities: scan with Trivy or Grype" on:click=move |_| store.open_image(shield_id.clone(), Some("vulnerabilities"))><Icon name="shield" size=15/></button>
                                                    <button class="btn ghost icon-only sm" title="Browse files and layers" on:click=move |_| store.open_image(files_id.clone(), Some("files"))><Icon name="folder" size=15/></button>
                                                    <button class="btn ghost icon-only sm" title="Delete" on:click=move |_| delete_images(store, vec![delete_one.clone()])><Icon name="trash" size=15/></button>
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
            {bulk_bar(selection, "image", delete_selected)}
        </div>
    }
}
