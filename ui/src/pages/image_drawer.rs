//! The image drawer: where an image comes from and how its containers start, its layers and files, the packages
//! Syft finds in it and the vulnerabilities Trivy and Grype report.

use crate::api;
use crate::charts;
use crate::components::*;
use crate::fmt;
use crate::pages::drawer::{drawer_resizer, mini_stat};
use crate::pages::files::FileBrowser;
use crate::pages::images::{delete_images, image_label};
use crate::pages::scanners::{self, advisory_url, scan_activity, scan_button, sev_class, severity_bar, severity_legend, severity_pills};
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Layers,
    Files,
    Packages,
    Vulnerabilities,
}

type Loaded<T> = RwSignal<Option<Result<T, String>>>;

/// Rows shown at once in the package and vulnerability lists; the search narrows them down.
const PACKAGE_ROWS: usize = 400;
const FINDING_ROWS: usize = 300;

#[component]
pub fn ImageDrawer() -> impl IntoView {
    let store = expect_context::<Store>();
    move || store.image_drawer.get().map(|id| view! { <ImageDrawerBody id=id/> })
}

pub fn vulnerability_count(n: u32) -> String {
    if n == 1 { "1 known vulnerability".to_string() } else { format!("{n} known vulnerabilities") }
}

#[component]
fn ImageDrawerBody(id: String) -> impl IntoView {
    let store = expect_context::<Store>();
    let tab = RwSignal::new(match store.image_drawer_tab.get_untracked() {
        Some("layers") => Tab::Layers,
        Some("files") => Tab::Files,
        Some("packages") => Tab::Packages,
        Some("vulnerabilities") => Tab::Vulnerabilities,
        _ => Tab::Overview,
    });
    store.image_drawer_tab.set(None);
    let detail: Loaded<ImageDetail> = RwSignal::new(None);
    let layers: Loaded<ImageLayers> = RwSignal::new(None);
    let layer: RwSignal<Option<u32>> = RwSignal::new(None);
    let reports_loaded = RwSignal::new(false);

    let summary = {
        let id = id.clone();
        Memo::new(move |_| store.images.with(|l| l.iter().find(|i| i.id == id).cloned()))
    };
    let reports = {
        let id = id.clone();
        Memo::new(move |_| store.image_reports.with(|m| m.get(&id).cloned()))
    };

    {
        let id = id.clone();
        leptos::task::spawn_local(async move {
            let result = api::inspect_image(&id).await;
            detail.try_set(Some(result));
        });
    }
    {
        let id = id.clone();
        leptos::task::spawn_local(async move {
            let result = api::image_reports(&id).await;
            if store.image_drawer.get_untracked().as_deref() == Some(id.as_str()) {
                match result {
                    Ok(r) => store.image_reports.update(|m| {
                        m.insert(id.clone(), r);
                    }),
                    Err(e) => store.toast(ToastKind::Bad, format!("Cannot read the kept reports: {e}")),
                }
            }
            reports_loaded.try_set(true);
        });
    }
    {
        // Layers are read from an export of the image, so only when a tab needs them.
        let id = id.clone();
        let requested = StoredValue::new(false);
        Effect::new(move |_| {
            if matches!(tab.get(), Tab::Layers | Tab::Files) && !requested.get_value() {
                requested.set_value(true);
                let id = id.clone();
                leptos::task::spawn_local(async move {
                    let result = api::image_layers(&id).await;
                    layers.try_set(Some(result));
                });
            }
        });
    }
    // The image went away (deleted here or elsewhere): nothing left to show.
    let seen = StoredValue::new(false);
    Effect::new(move |_| {
        if summary.with(Option::is_some) {
            seen.set_value(true);
        } else if seen.get_value() {
            store.image_drawer.set(None);
        }
    });
    {
        let id = id.clone();
        on_cleanup(move || {
            if store.image_drawer.get_untracked().as_deref() != Some(id.as_str()) {
                store.image_reports.update(|m| {
                    m.remove(&id);
                });
            }
        });
    }

    let name = {
        let id = id.clone();
        Memo::new(move |_| {
            summary
                .with(|s| s.as_ref().map(image_label))
                .or_else(|| detail.with(|d| d.as_ref().and_then(|d| d.as_ref().ok()).and_then(|d| d.repo_tags.first().cloned())))
                .or_else(|| reports.with(|r| r.as_ref().map(ImageReports::image_name).filter(|n| !n.is_empty())))
                .unwrap_or_else(|| short_id(&id))
        })
    };
    let sub = {
        let id = id.clone();
        move || match summary.get() {
            Some(s) => format!("{} · {} · created {}", short_id(&s.id), fmt::bytes_si(s.size as f64), fmt::ago_unix(s.created)),
            None => short_id(&id),
        }
    };
    let scan_id = id.clone();
    let actions = move || {
        let run = summary.with(|s| s.as_ref().and_then(|s| s.repo_tags.first().cloned()));
        let busy = summary.with(|s| s.as_ref().is_some_and(|s| store.busy.with(|b| b.contains(&s.id))));
        if busy {
            return view! { <button class="btn sm spinning" disabled=true><Icon name="refresh" size=14/>"Working…"</button> }.into_any();
        }
        view! {
            {run.map(|reference| view! {
                <button class="btn sm" title="Run a container from this image" on:click=move |_| store.container_create.set(Some(reference.clone()))><Icon name="play" size=14/>"Run"</button>
            })}
            {scanners::full_scan_button(store, scan_id.clone())}
            <button class="btn sm danger" disabled=move || summary.with(Option::is_none) on:click=move |_| {
                if let Some(s) = summary.get_untracked() {
                    delete_images(store, vec![s]);
                }
            }><Icon name="trash" size=14/>"Delete"</button>
        }
        .into_any()
    };

    let layer_count = Signal::derive(move || detail.with(|d| d.as_ref().and_then(|d| d.as_ref().ok()).map(|d| (d.layers.to_string(), ""))));
    let package_count = Signal::derive(move || reports.with(|r| r.as_ref().and_then(|r| r.sbom.as_ref()).map(|s| (s.packages.len().to_string(), ""))));
    let finding_count = Signal::derive(move || {
        reports.with(|r| {
            r.as_ref().filter(|r| !r.scans.is_empty()).map(|r| {
                let counts = SeverityCounts::of(&r.combined());
                (counts.total().to_string(), counts.worst().map(sev_class).unwrap_or("clean"))
            })
        })
    });
    let tab_button = move |t: Tab, label: &'static str, count: Option<Signal<Option<(String, &'static str)>>>| {
        view! {
            <button class=move || if tab.get() == t { "on" } else { "" } on:click=move |_| tab.set(t)>
                {label}
                {move || count.and_then(|c| c.get()).map(|(n, class)| view! { <span class=format!("tab-count {class}")>{n}</span> })}
            </button>
        }
    };

    let close = move |_| store.image_drawer.set(None);
    let dragging = RwSignal::new(false);
    let (id_overview, id_files, id_packages, id_vulns) = (id.clone(), id.clone(), id.clone(), id.clone());

    view! {
        <div class="scrim" on:click=close></div>
        <aside class=move || if dragging.get() { "drawer image-drawer dragging" } else { "drawer image-drawer" } style=move || format!("width:min({}px,96vw)", store.drawer_width.get())>
            {drawer_resizer(store, dragging)}
            <div class="drawer-head">
                <span class="drawer-glyph"><Icon name="layers" size=18/></span>
                <div class="titles">
                    <h2 title=move || name.get()>{move || name.get()}</h2>
                    <div class="sub">{sub}</div>
                </div>
                <span style="display:inline-flex;gap:6px;flex-wrap:wrap;justify-content:flex-end">{actions}</span>
                <button class="btn ghost icon-only" title="Close (Esc)" on:click=close><Icon name="x" size=18/></button>
            </div>
            <div class="tabs">
                {tab_button(Tab::Overview, "Overview", None)}
                {tab_button(Tab::Layers, "Layers", Some(layer_count))}
                {tab_button(Tab::Files, "Files", None)}
                {tab_button(Tab::Packages, "Packages", Some(package_count))}
                {tab_button(Tab::Vulnerabilities, "Vulnerabilities", Some(finding_count))}
            </div>
            <div class=move || if tab.get() == Tab::Files { "drawer-body flush" } else { "drawer-body" }>
                {move || match tab.get() {
                    Tab::Overview => view! { <OverviewTab id=id_overview.clone() summary=summary detail=detail reports=reports tab=tab/> }.into_any(),
                    Tab::Layers => view! { <LayersTab layers=layers layer=layer tab=tab/> }.into_any(),
                    Tab::Files => view! { <FilesTab id=id_files.clone() layers=layers layer=layer/> }.into_any(),
                    Tab::Packages => view! { <PackagesTab id=id_packages.clone() reports=reports loaded=reports_loaded tab=tab/> }.into_any(),
                    Tab::Vulnerabilities => view! { <VulnerabilitiesTab id=id_vulns.clone() reports=reports loaded=reports_loaded/> }.into_any(),
                }}
            </div>
        </aside>
    }
}

// ---------------------------------------------------------------- overview

fn platform_of(d: &ImageDetail) -> String {
    let mut p = format!("{}/{}", if d.os.is_empty() { "linux" } else { &d.os }, if d.architecture.is_empty() { "?" } else { &d.architecture });
    if !d.variant.is_empty() {
        p = format!("{p}/{}", d.variant);
    }
    p
}

/// `["CMD-SHELL", "curl -f localhost"]` reads better as `curl -f localhost`.
fn healthcheck_text(test: &[String]) -> String {
    match test.split_first() {
        Some((kind, rest)) if kind == "CMD-SHELL" || kind == "CMD" => rest.join(" "),
        _ => test.join(" "),
    }
}

fn is_url(text: &str) -> bool {
    text.starts_with("https://") || text.starts_with("http://")
}

pub(crate) fn open_external(store: Store, url: String) {
    leptos::task::spawn_local(async move {
        if let Err(e) = api::open_url(&url).await {
            store.toast(ToastKind::Bad, e);
        }
    });
}

#[component]
fn OverviewTab(id: String, summary: Memo<Option<ImageSummary>>, detail: Loaded<ImageDetail>, reports: Memo<Option<ImageReports>>, tab: RwSignal<Tab>) -> impl IntoView {
    let store = expect_context::<Store>();
    let security = {
        let id = id.clone();
        Memo::new(move |_| reports.with(|r| r.as_ref().map(ImageReports::summary)).or_else(|| store.image_security.with(|m| m.get(&id).cloned())))
    };
    let info = Memo::new(move |_| detail.with(|d| d.as_ref().and_then(|d| d.as_ref().ok()).cloned()));
    let tags = Memo::new(move |_| summary.with(|s| s.as_ref().map(|s| s.repo_tags.clone())).or_else(|| info.with(|d| d.as_ref().map(|d| d.repo_tags.clone()))).unwrap_or_default());
    let used_by = {
        let id = id.clone();
        Memo::new(move |_| {
            let tags = tags.get();
            store.containers.with(|cs| {
                cs.iter()
                    .filter(|c| c.image_id == id || tags.iter().any(|t| *t == c.image || t.strip_suffix(":latest") == Some(c.image.as_str())))
                    .map(|c| (c.id.clone(), c.name.clone(), c.state.clone()))
                    .collect::<Vec<_>>()
            })
        })
    };

    let hero_id = id.clone();
    let hero = move || {
        let s = security.get();
        let scanned = s.as_ref().is_some_and(ImageSecurity::scanned);
        let counts = s.as_ref().map(|s| s.combined).unwrap_or_default();
        let class = match (scanned, counts.worst()) {
            (false, _) => "sec-hero unscanned".to_string(),
            (true, None) => "sec-hero clean".to_string(),
            (true, Some(rank)) => format!("sec-hero {}", sev_class(rank)),
        };
        let headline = match (scanned, counts.total()) {
            (false, _) => "Not scanned for vulnerabilities yet".to_string(),
            (true, 0) => "No known vulnerabilities".to_string(),
            (true, n) => vulnerability_count(n),
        };
        let mut lines = Vec::new();
        match s.as_ref().filter(|s| s.scanned()) {
            Some(s) => {
                lines.push(scanners::scanned_line(s));
                if counts.total() > 0 {
                    lines.push(format!("{} with a fix available", s.fixable));
                }
            }
            None => lines.push("Trivy and Grype check the packages in this image against vulnerability databases, right on this machine.".to_string()),
        }
        if let Some((n, when)) = s.as_ref().and_then(|s| s.packages.map(|n| (n, s.sbom_generated.clone()))) {
            lines.push(format!("Syft listed {} {}", fmt::count(n as u64, "package"), fmt::ago_unix(when.parse().unwrap_or_default())));
        }
        let has_sbom = s.as_ref().is_some_and(|s| s.packages.is_some());
        let id = hero_id.clone();
        view! {
            <section class=class>
                <div class="sec-hero-icon"><Icon name=if scanned && counts.total() == 0 { "check-circle" } else { "shield" } size=22/></div>
                <div class="sec-hero-main">
                    <strong>{headline}</strong>
                    <span class="sec-hero-sub">{lines.join(" · ")}</span>
                    {(counts.total() > 0).then(|| view! {
                        {severity_bar(counts)}
                        <div class="sev-legend">{severity_legend(counts)}</div>
                    })}
                    <div class="sec-hero-actions">
                        {scan_button(store, id.clone(), "trivy", if scanned { "Rescan with Trivy" } else { "Scan with Trivy" }, !scanned)}
                        {scan_button(store, id.clone(), "grype", "Grype", false)}
                        {scan_button(store, id.clone(), "syft", if has_sbom { "Refresh SBOM" } else { "SBOM" }, false)}
                        {scanned.then(|| view! { <button class="btn sm ghost" on:click=move |_| tab.set(Tab::Vulnerabilities)>"Vulnerabilities"<Icon name="chevron-right" size=14/></button> })}
                        {has_sbom.then(|| view! { <button class="btn sm ghost" on:click=move |_| tab.set(Tab::Packages)>"Packages"<Icon name="chevron-right" size=14/></button> })}
                    </div>
                </div>
            </section>
        }
    };

    let size = move || summary.with(|s| s.as_ref().map(|s| s.size)).or_else(|| info.with(|d| d.as_ref().map(|d| d.size))).map(|n| fmt::bytes_si(n as f64)).unwrap_or_else(|| "—".into());
    let layer_line = move || info.with(|d| d.as_ref().map(|d| fmt::count(d.layers as u64, "layer"))).unwrap_or_default();
    let platform = move || info.with(|d| d.as_ref().map(platform_of)).unwrap_or_else(|| "—".into());
    let author = move || info.with(|d| d.as_ref().map(|d| d.author.clone())).unwrap_or_default();
    let created = move || info.with(|d| d.as_ref().map(|d| fmt::ago_iso(&d.created))).unwrap_or_else(|| "—".into());
    let created_day = move || info.with(|d| d.as_ref().map(|d| d.created.chars().take(10).collect::<String>())).unwrap_or_default();
    let containers = move || used_by.with(Vec::len).to_string();
    let running = move || {
        let n = used_by.with(|u| u.iter().filter(|c| c.2 == "running").count());
        format!("{n} running")
    };

    view! {
        {hero}
        {scan_activity(store, id.clone())}
        <div class="img-stats">
            {mini_stat("Size", size, layer_line)}
            {mini_stat("Platform", platform, author)}
            {mini_stat("Created", created, created_day)}
            {mini_stat("Containers", containers, running)}
        </div>
        {move || match detail.get() {
            None => skeleton_rows(5).into_any(),
            Some(Err(e)) => empty_state("alert", "Cannot inspect this image", e).into_any(),
            Some(Ok(d)) => details_view(store, d, used_by).into_any(),
        }}
    }
}

fn details_view(store: Store, d: ImageDetail, used_by: Memo<Vec<(String, String, String)>>) -> impl IntoView {
    let id_copy = d.id.clone();
    let runtime: Vec<(&'static str, String)> = [
        ("Entrypoint", d.entrypoint.join(" ")),
        ("Command", d.cmd.join(" ")),
        ("Working dir", if d.working_dir.is_empty() { "/".to_string() } else { d.working_dir.clone() }),
        ("User", if d.user.is_empty() { "root".to_string() } else { d.user.clone() }),
        ("Health check", healthcheck_text(&d.healthcheck)),
        ("Stop signal", d.stop_signal.clone()),
    ]
    .into_iter()
    .filter(|(_, v)| !v.is_empty())
    .collect();
    let created = format!("{} · {}", fmt::ago_iso(&d.created), d.created.chars().take(19).collect::<String>().replace('T', " "));
    view! {
        <div class="section-title">"Details"</div>
        <dl class="kv">
            <dt>"ID"</dt>
            <dd class="mono" style="font-size:12px">{short_id(&d.id)}" "<button class="chip link" on:click=move |_| { api::copy_text(&id_copy); store.toast(ToastKind::Info, "Image ID copied"); }>"copy full id"</button></dd>
            <dt>"Tags"</dt>
            <dd>{if d.repo_tags.is_empty() {
                view! { <span class="faint">"Untagged"</span> }.into_any()
            } else {
                view! { <span class="chip-wrap">{d.repo_tags.iter().map(|t| view! { <span class="chip tone-blue">{t.clone()}</span> }).collect_view()}</span> }.into_any()
            }}</dd>
            {(!d.repo_digests.is_empty()).then(|| view! { <dt>"Digest"</dt><dd class="mono digest">{d.repo_digests.join("\n")}</dd> })}
            <dt>"Platform"</dt><dd>{platform_of(&d)}</dd>
            <dt>"Created"</dt><dd>{created}</dd>
            {(!d.author.is_empty()).then(|| view! { <dt>"Author"</dt><dd>{d.author.clone()}</dd> })}
            <dt>"Used by"</dt>
            <dd>{move || {
                let list = used_by.get();
                if list.is_empty() {
                    return view! { <span class="faint">"No containers"</span> }.into_any();
                }
                view! {
                    <span class="chip-wrap">
                        {list.into_iter().map(|(id, name, state)| view! {
                            <button class="chip link" title="Open the container" on:click=move |_| store.open_container(id.clone(), None)>
                                <span class=format!("dot {state}")></span>{name}
                            </button>
                        }).collect_view()}
                    </span>
                }
                .into_any()
            }}</dd>
        </dl>

        <div class="section-title">"How its containers start"</div>
        <dl class="kv">
            {runtime.into_iter().map(|(k, v)| view! { <dt>{k}</dt><dd class="mono" style="font-size:12px">{v}</dd> }).collect_view()}
            <dt>"Exposed ports"</dt>
            <dd>{if d.exposed_ports.is_empty() {
                view! { <span class="faint">"None"</span> }.into_any()
            } else {
                view! { <span class="chip-wrap">{d.exposed_ports.iter().map(|p| view! { <span class="chip tone-green">{p.clone()}</span> }).collect_view()}</span> }.into_any()
            }}</dd>
            {(!d.volumes.is_empty()).then(|| view! {
                <dt>"Volumes"</dt>
                <dd><span class="chip-wrap">{d.volumes.iter().map(|v| view! { <span class="chip tone-amber">{v.clone()}</span> }).collect_view()}</span></dd>
            })}
        </dl>

        <div class="section-title">"Environment"</div>
        {if d.env.is_empty() {
            view! { <span class="faint">"No environment variables"</span> }.into_any()
        } else {
            view! { <div class="pre">{d.env.join("\n")}</div> }.into_any()
        }}

        <div class="section-title">"Labels"</div>
        {if d.labels.is_empty() {
            view! { <span class="faint">"No labels"</span> }.into_any()
        } else {
            view! {
                <dl class="kv" style="grid-template-columns:fit-content(45%) 1fr;font-size:12px">
                    {d.labels.iter().map(|(k, v)| {
                        let value = if is_url(v) {
                            let url = v.clone();
                            view! { <button class="ext-link" title="Open in the browser" on:click=move |_| open_external(store, url.clone())>{v.clone()}<Icon name="external" size=12/></button> }.into_any()
                        } else {
                            view! { <span>{v.clone()}</span> }.into_any()
                        };
                        view! { <dt class="mono">{k.clone()}</dt><dd class="mono">{value}</dd> }
                    }).collect_view()}
                </dl>
            }
            .into_any()
        }}
    }
}

// ---------------------------------------------------------------- layers and files

/// Dockerfile steps are noisy: drop the shell wrapper the builder adds.
fn clean_step(text: &str) -> String {
    let t = text.trim();
    let t = t.strip_prefix("/bin/sh -c #(nop) ").unwrap_or(t);
    let t = t.strip_prefix("/bin/sh -c ").map(|rest| format!("RUN {rest}")).unwrap_or_else(|| t.to_string());
    let t = t.replace("&&", "&&\n    ");
    if t.is_empty() { "(no command recorded)".to_string() } else { t }
}

fn short_step(text: &str) -> String {
    let one_line = clean_step(text).replace("\n    ", " ");
    if one_line.chars().count() > 64 { format!("{}…", one_line.chars().take(64).collect::<String>()) } else { one_line }
}

fn layers_loading() -> impl IntoView {
    view! {
        <div class="fb-banner"><Icon name="info" size=15/>"Reading the image layers… The image is exported once and cached while the app runs, so large images take a moment the first time."</div>
        {skeleton_rows(6)}
    }
}

#[component]
fn LayersTab(layers: Loaded<ImageLayers>, layer: RwSignal<Option<u32>>, tab: RwSignal<Tab>) -> impl IntoView {
    move || match layers.get() {
        None => layers_loading().into_any(),
        Some(Err(e)) => empty_state("alert", "Cannot read this image", e).into_any(),
        Some(Ok(info)) => {
            let fs: Vec<ImageLayer> = info.layers.iter().filter(|l| l.index.is_some()).cloned().collect();
            let total = fs.iter().map(|l| l.size).sum::<u64>().max(1);
            let biggest = fs.iter().map(|l| l.size).max().unwrap_or(1).max(1);
            let headline = format!(
                "{} · {} in {} from {} build steps",
                info.platform,
                fmt::bytes_si(info.total_size as f64),
                fmt::count(fs.len() as u64, "filesystem layer"),
                info.layers.len()
            );
            view! {
                <p class="muted img-layers-head">{headline}</p>
                <div class="layer-stack" title="Each filesystem layer's share of the image">
                    {fs.iter().map(|l| {
                        let i = l.index.unwrap_or(0) as usize;
                        let share = l.size as f64 / total as f64 * 100.0;
                        view! {
                            <i
                                style=format!("flex-grow:{:.3};background:{}", share.max(0.2), charts::color(i))
                                title=format!("Layer {} · {} · {:.1}%", i + 1, fmt::bytes_si(l.size as f64), share)
                            ></i>
                        }
                    }).collect_view()}
                </div>
                <div class="img-layers">
                    {info.layers.into_iter().enumerate().map(|(n, step)| {
                        let index = step.index;
                        let pct = step.size as f64 / biggest as f64 * 100.0;
                        view! {
                            <div class=if index.is_some() { "img-layer" } else { "img-layer meta" }>
                                <div class="layer-no">{match index {
                                    Some(i) => view! { <span class="layer-swatch" style=format!("background:{}", charts::color(i as usize))></span><span class="num">{format!("L{}", i + 1)}</span> }.into_any(),
                                    None => view! { <span class="chip tone-slate">"meta"</span> }.into_any(),
                                }}</div>
                                <div class="layer-main">
                                    <pre class="layer-cmd">{clean_step(&step.created_by)}</pre>
                                    <div class="faint layer-meta">
                                        {format!("step {}", n + 1)}
                                        {(!step.created.is_empty()).then(|| format!(" · {}", fmt::ago_iso(&step.created)))}
                                        {index.map(|_| format!(" · {} in {}", fmt::bytes_si(step.size as f64), fmt::count(step.files as u64, "file")))}
                                    </div>
                                    {index.map(|i| view! { <div class="layer-size"><i style=format!("width:{:.1}%;background:{}", pct.max(0.5), charts::color(i as usize))></i></div> })}
                                </div>
                                {index.map(|i| view! {
                                    <button class="btn sm" title="Browse the files this layer adds or changes" on:click=move |_| {
                                        layer.set(Some(i));
                                        tab.set(Tab::Files);
                                    }><Icon name="folder" size=14/>"Browse"</button>
                                })}
                            </div>
                        }
                    }).collect_view()}
                </div>
            }
            .into_any()
        }
    }
}

#[component]
fn FilesTab(id: String, layers: Loaded<ImageLayers>, layer: RwSignal<Option<u32>>) -> impl IntoView {
    let base = FsTarget::Image { id, layer: None };
    move || match layers.get() {
        None => view! { <div style="padding:14px 18px">{layers_loading()}</div> }.into_any(),
        Some(Err(e)) => empty_state("alert", "Cannot read this image", e).into_any(),
        Some(Ok(info)) => {
            let base = base.clone();
            let options = info
                .layers
                .iter()
                .filter_map(|l| l.index.map(|i| (i, l)))
                .map(|(i, l)| view! { <option value=i.to_string()>{format!("Layer {} · {} · {}", i + 1, fmt::bytes_si(l.size as f64), short_step(&l.created_by))}</option> })
                .collect_view();
            view! {
                <div class="fb-subtabs">
                    <Icon name="layers" size=15/>
                    <select
                        class="input"
                        style="height:30px;flex:1;min-width:0"
                        on:change=move |ev| layer.set(event_target_value(&ev).parse::<u32>().ok())
                        prop:value=move || layer.get().map(|l| l.to_string()).unwrap_or_default()
                    >
                        <option value="">"Merged filesystem (what a container sees)"</option>
                        {options}
                    </select>
                    {move || layer.get().is_some().then(|| view! { <span class="faint" style="font-size:12px;white-space:nowrap">"Changes of this layer are marked"</span> })}
                </div>
                <div class="fb-tabbody"><FileBrowser base=base layer=layer/></div>
            }
            .into_any()
        }
    }
}

// ---------------------------------------------------------------- packages

fn empty_with_actions(title: &'static str, text: &'static str, icon: &'static str, actions: impl IntoView + 'static, activity: impl IntoView + 'static) -> impl IntoView {
    view! {
        <div class="drawer-empty">
            {empty_state(icon, title, text)}
            <div class="drawer-empty-actions">{actions}</div>
            {activity}
        </div>
    }
}

#[derive(Clone, PartialEq)]
struct PackageRow {
    package: SbomPackage,
    counts: SeverityCounts,
}

#[component]
fn PackagesTab(id: String, reports: Memo<Option<ImageReports>>, loaded: RwSignal<bool>, tab: RwSignal<Tab>) -> impl IntoView {
    let store = expect_context::<Store>();
    let kind = RwSignal::new(String::new());
    let vulnerable_only = RwSignal::new(false);
    let query = RwSignal::new(String::new());

    let packages = Memo::new(move |_| reports.with(|r| r.as_ref().and_then(|r| r.sbom.as_ref()).map(|s| s.packages.clone())));
    let meta = Memo::new(move |_| reports.with(|r| r.as_ref().and_then(|r| r.sbom.as_ref()).map(|s| (s.format.clone(), s.generated.clone()))));
    let scanned = Memo::new(move |_| reports.with(|r| r.as_ref().is_some_and(|r| !r.scans.is_empty())));
    let vulns = Memo::new(move |_| {
        reports.with(|r| {
            let mut m: HashMap<String, SeverityCounts> = HashMap::new();
            if let Some(r) = r {
                for f in r.combined() {
                    m.entry(f.package.clone()).or_default().add(severity_rank(&f.severity));
                }
            }
            m
        })
    });
    let types = Memo::new(move |_| {
        packages.with(|p| {
            let mut m: BTreeMap<String, u32> = BTreeMap::new();
            for pkg in p.iter().flatten() {
                *m.entry(if pkg.package_type.is_empty() { "other".to_string() } else { pkg.package_type.clone() }).or_default() += 1;
            }
            let mut list: Vec<(String, u32)> = m.into_iter().collect();
            list.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            list
        })
    });
    let rows = Memo::new(move |_| {
        let q = query.get().to_lowercase();
        let k = kind.get();
        let only = vulnerable_only.get();
        vulns.with(|v| {
            packages.with(|p| {
                let mut list: Vec<PackageRow> = p
                    .iter()
                    .flatten()
                    .filter(|pkg| k.is_empty() || pkg.package_type == k || (k == "other" && pkg.package_type.is_empty()))
                    .filter(|pkg| q.is_empty() || pkg.name.to_lowercase().contains(&q) || pkg.version.to_lowercase().contains(&q) || pkg.purl.to_lowercase().contains(&q))
                    .map(|pkg| PackageRow { package: pkg.clone(), counts: v.get(&pkg.name).copied().unwrap_or_default() })
                    .filter(|row| !only || row.counts.total() > 0)
                    .collect();
                list.sort_by(|a, b| b.counts.risk().cmp(&a.counts.risk()).then(a.package.name.to_lowercase().cmp(&b.package.name.to_lowercase())));
                list
            })
        })
    });
    let vulnerable = Memo::new(move |_| vulns.with(|v| packages.with(|p| p.iter().flatten().filter(|pkg| v.contains_key(&pkg.name)).count())));
    let has_sbom = Memo::new(move |_| packages.with(Option::is_some));
    let cols = ColumnSizes::new(&[(240.0, 150.0), (150.0, 100.0), (124.0, 104.0), (140.0, 120.0)]);

    let export = move |_| {
        let Some((document, name)) = reports.with_untracked(|r| r.as_ref().and_then(|r| r.sbom.as_ref()).map(|s| (s.document.clone(), s.image_name.clone()))) else {
            return;
        };
        if document.trim().is_empty() {
            store.toast(ToastKind::Bad, "The SPDX document was not kept. Refresh the SBOM to export it.");
            return;
        }
        leptos::task::spawn_local(async move {
            match api::image_sbom_export(&document, &name).await {
                Ok(path) => {
                    store.toast(ToastKind::Ok, format!("Saved {path}"));
                    if let Err(message) = api::reveal_path(&path).await {
                        store.toast(ToastKind::Bad, message);
                    }
                }
                Err(message) => store.toast(ToastKind::Bad, message),
            }
        });
    };

    let (id_empty, id_head) = (id.clone(), id.clone());
    view! {
        {move || {
            if !loaded.get() {
                return skeleton_rows(6).into_any();
            }
            if !has_sbom.get() {
                return empty_with_actions(
                    "No package list yet",
                    "Syft catalogues every OS package and language library in the image: a software bill of materials (SBOM) you can export as SPDX.",
                    "list",
                    scan_button(store, id_empty.clone(), "syft", "Generate SBOM with Syft", true),
                    scan_activity(store, id_empty.clone()),
                )
                .into_any();
            }
            ().into_any()
        }}
        <div class="pkg-view" style=move || if has_sbom.get() { "" } else { "display:none" }>
            <div class="pane-head">
                <div class="pane-title">
                    <strong>{move || fmt::count(packages.with(|p| p.as_ref().map(Vec::len).unwrap_or(0)) as u64, "package")}</strong>
                    <span class="faint">{move || meta.get().map(|(format, when)| format!("{} · Syft {}", format, fmt::ago_unix(when.parse().unwrap_or_default()))).unwrap_or_default()}</span>
                    {move || {
                        let n = vulnerable.get();
                        (n > 0).then(|| view! { <button class="badge bad as-button" title="Show the vulnerable packages" on:click=move |_| vulnerable_only.set(true)>{format!("{n} vulnerable")}</button> })
                    }}
                </div>
                <span class="pane-actions">
                    {scan_button(store, id_head.clone(), "syft", "Refresh", false)}
                    <button class="btn sm" title="Save the SBOM as SPDX JSON" on:click=export><Icon name="download" size=14/>"Export SPDX"</button>
                </span>
            </div>
            {scan_activity(store, id.clone())}
            {move || (!scanned.get()).then(|| view! {
                <div class="fb-banner pkg-hint">
                    <Icon name="info" size=15/>
                    <span>"Scan the image with Trivy or Grype to see which of these packages have known vulnerabilities."</span>
                    <button class="btn sm ghost" on:click=move |_| tab.set(Tab::Vulnerabilities)>"Vulnerabilities"<Icon name="chevron-right" size=14/></button>
                </div>
            })}
            <div class="pane-filters">
                <div class="input-wrap">
                    <Icon name="search" size=15/>
                    <input class="input" placeholder="Search name, version or purl…" prop:value=move || query.get() on:input=move |ev| query.set(event_target_value(&ev))/>
                </div>
                <button class=move || if vulnerable_only.get() { "chip-toggle on" } else { "chip-toggle" } on:click=move |_| vulnerable_only.update(|v| *v = !*v)>
                    <Icon name="shield" size=13/>"Vulnerable only"
                </button>
            </div>
            <div class="chip-toggles pkg-types">
                <button class=move || if kind.with(String::is_empty) { "chip-toggle on" } else { "chip-toggle" } on:click=move |_| kind.set(String::new())>"All types"</button>
                {move || types.get().into_iter().map(|(t, n)| {
                    let key = t.clone();
                    let on = t.clone();
                    view! {
                        <button class=move || if kind.with(|k| *k == on) { "chip-toggle on" } else { "chip-toggle" } on:click=move |_| kind.set(key.clone())>
                            {t}<span class="count">{n}</span>
                        </button>
                    }
                }).collect_view()}
            </div>
            <div class="table-wrap pkg-table" node_ref=cols.wrap()>
                <table class=cols.table_class() style=cols.table_style()>
                    {cols.colgroup()}
                    <thead><tr>
                        <th>"Package"{cols.handle(0)}</th>
                        <th>"Version"{cols.handle(1)}</th>
                        <th>"Type"{cols.handle(2)}</th>
                        <th>"Vulnerabilities"</th>
                    </tr></thead>
                    <tbody>
                        {move || rows.with(|list| list.iter().take(PACKAGE_ROWS).map(|row| {
                            let p = &row.package;
                            let class = if row.counts.total() == 0 { "row" } else { "row vulnerable" };
                            view! {
                                <tr class=class>
                                    <td><span class="pkg-name" title=p.purl.clone()><strong>{p.name.clone()}</strong></span></td>
                                    <td class="mono ellipsis">{p.version.clone()}</td>
                                    <td><span class="chip tone-slate">{if p.package_type.is_empty() { "other".to_string() } else { p.package_type.clone() }}</span></td>
                                    <td>{if row.counts.total() > 0 {
                                        view! { <span class="sec-pills">{severity_pills(row.counts, 5)}</span> }.into_any()
                                    } else {
                                        view! { <span class="faint">"—"</span> }.into_any()
                                    }}</td>
                                </tr>
                            }
                        }).collect_view())}
                    </tbody>
                </table>
                {move || rows.with(Vec::is_empty).then(|| view! { <p class="muted table-note">"No package matches the filters."</p> })}
                {move || {
                    let n = rows.with(Vec::len);
                    (n > PACKAGE_ROWS).then(|| view! { <p class="muted table-note">{format!("Showing {PACKAGE_ROWS} of {n}. Search to narrow the list.")}</p> })
                }}
            </div>
        </div>
    }
}

// ---------------------------------------------------------------- vulnerabilities

#[component]
fn VulnerabilitiesTab(id: String, reports: Memo<Option<ImageReports>>, loaded: RwSignal<bool>) -> impl IntoView {
    let store = expect_context::<Store>();
    let source = RwSignal::new("combined".to_string());
    let severities = RwSignal::new([false; 5]);
    let fix_only = RwSignal::new(false);
    let query = RwSignal::new(String::new());
    // Finding shown with its details, by advisory and package.
    let open = RwSignal::new(None::<String>);
    // Advisory (takes the spare room), severity, package, installed, fixed in.
    let cols = ColumnSizes::new(&[(300.0, 180.0), (104.0, 92.0), (190.0, 120.0), (130.0, 96.0), (130.0, 96.0)]);

    let sources = Memo::new(move |_| reports.with(|r| r.as_ref().map(|r| r.scans.iter().map(|s| (s.source.clone(), s.generated.clone(), s.findings.len())).collect::<Vec<_>>()).unwrap_or_default()));
    let findings = Memo::new(move |_| {
        let src = source.get();
        reports.with(|r| {
            let Some(r) = r else { return Vec::new() };
            match r.scan(&src) {
                Some(scan) if src != "combined" => {
                    let mut list = scan.findings.clone();
                    list.sort_by(|a, b| severity_rank(&a.severity).cmp(&severity_rank(&b.severity)).then(a.id.cmp(&b.id)));
                    list
                }
                _ => r.combined(),
            }
        })
    });
    let reported_by = Memo::new(move |_| {
        reports.with(|r| {
            let mut m: HashMap<(String, String), Vec<String>> = HashMap::new();
            for scan in r.iter().flat_map(|r| &r.scans) {
                for f in &scan.findings {
                    let by = m.entry((f.id.clone(), f.package.clone())).or_default();
                    if !by.contains(&scan.source) {
                        by.push(scan.source.clone());
                    }
                }
            }
            m
        })
    });
    let comparison = Memo::new(move |_| {
        reports.with(|r| {
            let r = r.as_ref()?;
            let (trivy, grype) = (r.scan("trivy")?, r.scan("grype")?);
            let keys = |s: &VulnerabilityReport| s.findings.iter().map(|f| (f.id.clone(), f.package.clone())).collect::<HashSet<_>>();
            let (t, g) = (keys(trivy), keys(grype));
            let both = t.intersection(&g).count();
            Some((both, t.len() - both, g.len() - both))
        })
    });
    let counts = Memo::new(move |_| findings.with(|f| SeverityCounts::of(f)));
    let fixable = Memo::new(move |_| findings.with(|f| f.iter().filter(|f| has_fix(f)).count()));
    let shown = Memo::new(move |_| {
        let q = query.get().to_lowercase();
        let sev = severities.get();
        let any = sev.iter().any(|s| *s);
        let fix = fix_only.get();
        findings.with(|list| {
            list.iter()
                .filter(|f| !any || sev[severity_rank(&f.severity) as usize])
                .filter(|f| !fix || has_fix(f))
                .filter(|f| q.is_empty() || f.id.to_lowercase().contains(&q) || f.package.to_lowercase().contains(&q) || f.title.to_lowercase().contains(&q))
                .cloned()
                .collect::<Vec<_>>()
        })
    });
    let has_scans = Memo::new(move |_| sources.with(|s| !s.is_empty()));

    let (id_empty, id_head) = (id.clone(), id.clone());
    view! {
        {move || {
            if !loaded.get() {
                return skeleton_rows(6).into_any();
            }
            if !has_scans.get() {
                return empty_with_actions(
                    "Not scanned yet",
                    "Trivy and Grype match the packages in this image against vulnerability databases. They use different sources, so running both finds the most.",
                    "shield",
                    view! {
                        {scan_button(store, id_empty.clone(), "trivy", "Scan with Trivy", true)}
                        {scan_button(store, id_empty.clone(), "grype", "Scan with Grype", false)}
                    },
                    scan_activity(store, id_empty.clone()),
                )
                .into_any();
            }
            ().into_any()
        }}
        <div class="vuln-view" style=move || if has_scans.get() { "" } else { "display:none" }>
            <div class="pane-head">
                {move || (sources.with(Vec::len) > 1).then(|| view! {
                    <div class="seg">
                        <button class=move || if source.with(|s| s == "combined") { "on" } else { "" } on:click=move |_| source.set("combined".into())>"Combined"</button>
                        {sources.get().into_iter().map(|(name, _, n)| {
                            let (key, on) = (name.clone(), name.clone());
                            view! {
                                <button class=move || if source.with(|s| *s == on) { "on" } else { "" } on:click=move |_| source.set(key.clone())>
                                    {scanners::title(&name)}<span class="count">{n}</span>
                                </button>
                            }
                        }).collect_view()}
                    </div>
                })}
                <span class="faint pane-when">{move || sources.get().into_iter().map(|(name, when, _)| format!("{} {}", scanners::title(&name), fmt::ago_unix(when.parse().unwrap_or_default()))).collect::<Vec<_>>().join(" · ")}</span>
                <span class="pane-actions">
                    {scan_button(store, id_head.clone(), "trivy", "Trivy", false)}
                    {scan_button(store, id_head.clone(), "grype", "Grype", false)}
                </span>
            </div>
            {scan_activity(store, id.clone())}
            <div class="sev-tiles">
                {(0..5u8).map(|rank| view! {
                    <button
                        class=move || {
                            let n = counts.get().as_array()[rank as usize];
                            let on = severities.get()[rank as usize];
                            format!("sev-tile {}{}{}", sev_class(rank), if on { " on" } else { "" }, if n == 0 { " zero" } else { "" })
                        }
                        title="Show only this severity (combine several)"
                        on:click=move |_| severities.update(|s| s[rank as usize] = !s[rank as usize])
                    >
                        <span class="sev-tile-n num">{move || counts.get().as_array()[rank as usize]}</span>
                        <span class="sev-tile-label">{SEVERITIES[rank as usize]}</span>
                    </button>
                }).collect_view()}
            </div>
            {move || comparison.get().map(|(both, trivy, grype)| {
                let text = if trivy == 0 && grype == 0 {
                    format!("Trivy and Grype report the same {}.", fmt::count(both as u64, "finding"))
                } else {
                    format!("Trivy and Grype agree on {both}; {trivy} only Trivy and {grype} only Grype report. Their databases differ, so Combined lists each advisory once, at the higher severity.")
                };
                view! {
                    <div class="fb-banner compare-note">
                        <Icon name="info" size=15/>
                        <span>{text}</span>
                    </div>
                }
            })}
            <div class="pane-filters">
                <div class="input-wrap">
                    <Icon name="search" size=15/>
                    <input class="input" placeholder="Search advisory, package or title…" prop:value=move || query.get() on:input=move |ev| query.set(event_target_value(&ev))/>
                </div>
                <button class=move || if fix_only.get() { "chip-toggle on" } else { "chip-toggle" } on:click=move |_| fix_only.update(|v| *v = !*v)>
                    <Icon name="check-circle" size=13/>{move || format!("Has a fix ({})", fixable.get())}
                </button>
                {move || (severities.get().iter().any(|s| *s) || fix_only.get() || !query.with(String::is_empty)).then(|| view! {
                    <button class="btn sm ghost" on:click=move |_| {
                        severities.set([false; 5]);
                        fix_only.set(false);
                        query.set(String::new());
                    }>"Clear filters"</button>
                })}
            </div>
            <div class="table-wrap vuln-table" node_ref=cols.wrap()>
                <table class=cols.table_class() style=cols.table_style()>
                    {cols.colgroup()}
                    <thead><tr>
                        <th>"Advisory"{cols.handle(0)}</th>
                        <th>"Severity"{cols.handle(1)}</th>
                        <th>"Package"{cols.handle(2)}</th>
                        <th>"Installed"{cols.handle(3)}</th>
                        <th>"Fixed in"</th>
                    </tr></thead>
                    <tbody>
                        {move || {
                            let by = reported_by.get();
                            let several = sources.with(Vec::len) > 1;
                            shown.with(|list| list.iter().take(FINDING_ROWS).map(|f| {
                                let scanners_of = if several { by.get(&(f.id.clone(), f.package.clone())).cloned().unwrap_or_default() } else { Vec::new() };
                                finding_row(store, f.clone(), scanners_of, open)
                            }).collect_view())
                        }}
                    </tbody>
                </table>
                {move || shown.with(Vec::is_empty).then(|| view! { <p class="muted table-note">{move || if findings.with(Vec::is_empty) { "No known vulnerabilities. Nice." } else { "No finding matches the filters." }}</p> })}
                {move || {
                    let n = shown.with(Vec::len);
                    (n > FINDING_ROWS).then(|| view! { <p class="muted table-note">{format!("Showing {FINDING_ROWS} of {n}. Filter or search to narrow the list.")}</p> })
                }}
            </div>
        </div>
    }
}

/// A finding, and its details under it once the row is clicked.
fn finding_row(store: Store, f: VulnerabilityFinding, by: Vec<String>, open: RwSignal<Option<String>>) -> impl IntoView {
    let rank = severity_rank(&f.severity);
    let key = format!("{}\u{1f}{}", f.id, f.package);
    let (toggle, is_open, is_open2) = (key.clone(), key.clone(), key);
    let fix = has_fix(&f);
    let title = if f.title.is_empty() { "No description".to_string() } else { f.title.clone() };
    let more = f.clone();
    view! {
        <tr
            class=format!("row clickable {}", sev_class(rank))
            class:open=move || open.with(|o| o.as_deref() == Some(is_open.as_str()))
            on:click=move |_| open.update(|o| *o = if o.as_deref() == Some(toggle.as_str()) { None } else { Some(toggle.clone()) })
        >
            <td>
                <div class="adv-cell">
                    <span class="mono">{f.id.clone()}</span>
                    <span class="faint adv-title" title=title.clone()>{title.clone()}</span>
                </div>
            </td>
            <td><span class=format!("sev-badge {}", sev_class(rank))>{severity_label(rank)}</span></td>
            <td class="mono ellipsis" title=f.package.clone()>{f.package.clone()}</td>
            <td class="mono ellipsis faint">{f.installed_version.clone()}</td>
            <td class="mono ellipsis">{if fix {
                view! { <span class="fix-version">{f.fixed_version.clone()}</span> }.into_any()
            } else {
                view! { <span class="faint">"no fix"</span> }.into_any()
            }}</td>
        </tr>
        {move || open.with(|o| o.as_deref() == Some(is_open2.as_str())).then(|| {
            let f = more.clone();
            let url = advisory_url(&f.id);
            let id_copy = f.id.clone();
            view! {
                <tr class=format!("detail-row {}", sev_class(rank))><td colspan="5">
                    <div class="vuln-detail">
                        <dl class="kv narrow">
                            <dt>"Summary"</dt><dd>{if f.title.is_empty() { "No description".to_string() } else { f.title.clone() }}</dd>
                            <dt>"Package"</dt><dd class="mono">{format!("{} {}", f.package, f.installed_version)}</dd>
                            <dt>"Fixed in"</dt><dd class="mono">{if fix { f.fixed_version.clone() } else { "No fixed version yet".to_string() }}</dd>
                            {(!by.is_empty()).then(|| view! { <dt>"Reported by"</dt><dd>{by.iter().map(|s| scanners::title(s)).collect::<Vec<_>>().join(" and ")}</dd> })}
                        </dl>
                        <div class="vuln-actions">
                            {url.map(|u| view! { <button class="btn sm" on:click=move |ev| { ev.stop_propagation(); open_external(store, u.clone()); }><Icon name="external" size=14/>"Open advisory"</button> })}
                            <button class="btn sm ghost" on:click=move |ev| { ev.stop_propagation(); api::copy_text(&id_copy); store.toast(ToastKind::Info, format!("{id_copy} copied")); }><Icon name="copy" size=14/>"Copy ID"</button>
                        </div>
                    </div>
                </td></tr>
            }
        })}
    }
}
