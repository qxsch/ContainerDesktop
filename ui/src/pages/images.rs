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
fn image_label(i: &ImageSummary) -> String {
    match i.repo_tags.first() {
        Some(tag) => tag.clone(),
        None => format!("<untagged> {}", short_id(&i.id)),
    }
}

#[derive(Clone)]
enum ImageInsight {
    Sbom(ImageSbom),
    Scan(VulnerabilityReport),
}

/// Asks once, then deletes the images one after another, newest first so an image goes before the
/// one it was built from, and reports once.
fn delete_images(store: Store, picked: Vec<ImageSummary>) {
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
    let insight_target: RwSignal<Option<(String, String)>> = RwSignal::new(None);
    let insight_result: RwSignal<Option<ImageInsight>> = RwSignal::new(None);
    let insight_busy = RwSignal::new(false);
    let insight_error = RwSignal::new(String::new());
    let insight_phase = RwSignal::new(String::new());
    let insight_tool = RwSignal::new(String::new());
    let tool_status: RwSignal<Vec<LocalToolStatus>> = RwSignal::new(Vec::new());
    let load_tools = move || {
        leptos::task::spawn_local(async move {
            let mut found = Vec::new();
            for name in ["syft", "trivy", "grype"] {
                if let Ok(status) = api::local_tool_status(name).await {
                    found.push(status);
                }
            }
            tool_status.set(found);
        });
    };
    Effect::new(move |_| {
        if insight_target.with(Option::is_some) {
            load_tools();
        }
    });
    let run_insight = move |kind: &'static str, tool: &'static str| {
        let Some((image_id, _)) = insight_target.get_untracked() else { return };
        insight_busy.set(true);
        insight_error.set(String::new());
        insight_result.set(None);
        insight_tool.set(tool.to_string());
        insight_phase.set(format!("Getting {} ready…", scanners::title(tool)));
        leptos::task::spawn_local(async move {
            match scanners::ensure(tool).await {
                Ok(status) => tool_status.update(|list| {
                    if let Some(t) = list.iter_mut().find(|t| t.name == status.name) {
                        *t = status;
                    }
                }),
                Err(message) => {
                    insight_error.set(message);
                    insight_busy.set(false);
                    return;
                }
            }
            insight_phase.set(match tool {
                "syft" => "Cataloguing the packages in the image with Syft…".to_string(),
                name => format!("Scanning with {}. The first scan also downloads its vulnerability database, which can take a minute.", scanners::title(name)),
            });
            if kind == "sbom" {
                match api::image_sbom_generate(&image_id).await {
                    Ok(report) => insight_result.set(Some(ImageInsight::Sbom(report))),
                    Err(message) => insight_error.set(message),
                }
            } else {
                match api::image_scan(tool, &image_id).await {
                    Ok(report) => insight_result.set(Some(ImageInsight::Scan(report))),
                    Err(message) => insight_error.set(message),
                }
            }
            insight_busy.set(false);
        });
    };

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
    let cols = ColumnSizes::new(&[(320.0, 160.0), (140.0, 134.0), (100.0, 80.0), (130.0, 100.0), (140.0, 112.0), (152.0, 152.0)]);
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
                                <th class="right">"Actions"</th>
                            </tr></thead>
                            <tbody>
                                <For each=move || rows.get() key=|i| format!("{}|{}|{}", i.id, i.repo_tags.join(","), i.in_use) let:image>
                                    {
                                        let (name, extra) = display_name(&image);
                                        let browse_id = image.id.clone();
                                        let browse_name = name.clone();
                                        let kube_image = image.repo_tags.first().cloned();
                                        let run_image = image.repo_tags.first().cloned();
                                        let in_use = image.in_use;
                                        let full_name = std::iter::once(name.clone()).chain(extra.iter().cloned()).collect::<Vec<_>>().join("\n");
                                        let (row_id, tick_id, click_id) = (image.id.clone(), image.id.clone(), image.id.clone());
                                        let row_class = move || {
                                            if store.busy.with(|b| b.contains(&row_id)) {
                                                "row busy"
                                            } else if selection.has(&row_id) {
                                                "row selected"
                                            } else {
                                                "row"
                                            }
                                        };
                                        let delete_one = image.clone();
                                        let insight_id = image.id.clone();
                                        let insight_name = image_label(&image);
                                        view! {
                                            <tr class=row_class>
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
                                                <td class="right"><span class="row-actions">
                                                    {run_image.map(|reference| view! {
                                                        <button class="btn ghost icon-only sm" title="Run a container from this image" on:click=move |_| store.container_create.set(Some(reference.clone()))><Icon name="play" size=15/></button>
                                                    })}
                                                    {kube_image.map(|reference| view! {
                                                        <button class="btn ghost icon-only sm" title="Load into the Kubernetes cluster" disabled=move || store.kube.with(|k| k.state != KubeState::Running) on:click=move |_| {
                                                            let reference = reference.clone();
                                                            store.toast(ToastKind::Info, format!("Loading {reference} into the cluster…"));
                                                            store.run(async move { api::kube_load_image(&reference).await.map(|_| format!("{reference} is available in the cluster")) });
                                                        }><Icon name="kube" size=15/></button>
                                                    })}
                                                    <button class="btn ghost icon-only sm" title="Browse files and layers" on:click=move |_| store.files.set(Some(FilesSubject::Image { id: browse_id.clone(), name: browse_name.clone() }))><Icon name="folder" size=15/></button>
                                                    <button class="btn ghost icon-only sm" title="Generate SBOM or scan vulnerabilities" disabled=move || insight_busy.get() on:click=move |_| {
                                                        insight_result.set(None);
                                                        insight_error.set(String::new());
                                                        insight_target.set(Some((insight_id.clone(), insight_name.clone())));
                                                    }><Icon name="activity" size=15/></button>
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
            {move || insight_target.get().map(|(_image_id, image_name)| view! {
                <section class="card image-insights">
                    <div class="card-head">
                        <h3>{format!("Image insights · {image_name}")}</h3>
                        <button class="btn ghost icon-only sm" title="Close image insights" on:click=move |_| {
                            insight_target.set(None);
                            insight_result.set(None);
                        }><Icon name="x" size=15/></button>
                    </div>
                    <p class="muted">"Scans run on this machine against this exact image ID. Container Desktop downloads the pinned Syft, Trivy and Grype releases the first time they are needed and checks every download's SHA-256; a copy on PATH works too."</p>
                    <div class="scanner-tiles">
                        {[("sbom", "syft", "Generate SBOM", "list"), ("scan", "trivy", "Scan with Trivy", "shield"), ("scan", "grype", "Scan with Grype", "shield")].into_iter().map(|(kind, tool, label, icon)| view! {
                            <button class=move || if insight_busy.get() && insight_tool.get() == tool { "scanner-tile running" } else { "scanner-tile" } disabled=move || insight_busy.get() on:click=move |_| run_insight(kind, tool)>
                                <span class="scanner-icon"><Icon name=icon size=18/></span>
                                <span class="names">
                                    <strong>{label}</strong>
                                    <span>{move || tool_status.with(|list| list.iter().find(|s| s.name == tool).map(scanners::status_line)).unwrap_or_else(|| "Checking…".into())}</span>
                                </span>
                            </button>
                        }).collect_view()}
                    </div>
                    {move || insight_busy.get().then(|| {
                        let tool = insight_tool.get();
                        view! {
                            <div class="scanner-phase">
                                {move || {
                                    let installing = store.tool_installs.with(|m| m.contains_key(&insight_tool.get()));
                                    (!installing).then(|| view! {
                                        <div class="tool-progress">
                                            <span class="pull-title">{move || insight_phase.get()}</span>
                                            <div class="bar wait"><i></i></div>
                                        </div>
                                    })
                                }}
                                {scanners::install_progress(store, tool)}
                            </div>
                        }
                    })}
                    {move || (!insight_error.get().is_empty()).then(|| view! { <div class="diagnostic-error">{insight_error.get()}</div> })}
                    {move || insight_result.get().map(|report| match report {
                        ImageInsight::Sbom(sbom) => view! {
                            <div class="image-insight-result">
                                <div class="row-between"><strong>{format!("{} packages · {}", sbom.packages.len(), sbom.format)}</strong>
                                    <button class="btn sm" on:click=move |_| {
                                        let document = sbom.document.clone();
                                        let name = sbom.image_name.clone();
                                        leptos::task::spawn_local(async move {
                                            match api::image_sbom_export(&document, &name).await {
                                                Ok(path) => { if let Err(message) = api::reveal_path(&path).await { store.toast(ToastKind::Bad, message); } }
                                                Err(message) => store.toast(ToastKind::Bad, message),
                                            }
                                        });
                                    }>"Export SPDX JSON"</button>
                                </div>
                                <div class="table-wrap"><table class="table"><thead><tr><th>"Package"</th><th>"Version"</th><th>"Type"</th><th>"PURL"</th></tr></thead>
                                <tbody>{sbom.packages.into_iter().take(200).map(|package| view! {
                                    <tr class="row"><td>{package.name}</td><td class="mono">{package.version}</td><td>{package.package_type}</td><td class="mono">{package.purl}</td></tr>
                                }).collect_view()}</tbody></table></div>
                            </div>
                        }.into_any(),
                        ImageInsight::Scan(report) => view! {
                            <div class="image-insight-result">
                                <div class="diagnostic-controls">
                                    <span class="badge bad">{format!("{} critical", report.critical)}</span>
                                    <span class="badge warn">{format!("{} high", report.high)}</span>
                                    <span class="badge">{format!("{} medium", report.medium)}</span>
                                    <span class="badge">{format!("{} low", report.low)}</span>
                                    <span class="muted">{format!("{} · identity verified: {}", report.source, report.identity_verified)}</span>
                                </div>
                                {if report.findings.is_empty() {
                                    view! { <p class="muted diagnostic-empty">"No vulnerability findings reported."</p> }.into_any()
                                } else {
                                    view! { <div class="table-wrap"><table class="table"><thead><tr><th>"Severity"</th><th>"ID"</th><th>"Package"</th><th>"Installed"</th><th>"Fixed"</th><th>"Details"</th></tr></thead>
                                    <tbody>{report.findings.into_iter().take(200).map(|finding| view! {
                                        <tr class="row"><td><span class=severity_class(&finding.severity)>{finding.severity.clone()}</span></td><td class="mono">{finding.id}</td><td>{finding.package}</td><td class="mono">{finding.installed_version}</td><td class="mono">{finding.fixed_version}</td><td>{finding.title}</td></tr>
                                    }).collect_view()}</tbody></table></div> }.into_any()
                                }}
                            </div>
                        }.into_any(),
                    })}
                </section>
            })}
            {bulk_bar(selection, "image", delete_selected)}
        </div>
    }
}

fn severity_class(severity: &str) -> &'static str {
    match severity.to_ascii_uppercase().as_str() {
        "CRITICAL" => "badge bad",
        "HIGH" => "badge warn",
        "MEDIUM" => "badge info",
        _ => "badge",
    }
}
