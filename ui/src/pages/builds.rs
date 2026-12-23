use crate::api;
use crate::components::*;
use crate::fmt;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;

fn command_block(store: Store, text: impl Into<String>) -> impl IntoView {
    let text: String = text.into();
    let shown = text.clone();
    view! {
        <div class="row-between pre" style="padding:8px 8px 8px 14px;align-items:center">
            <code style="white-space:pre-wrap;word-break:break-all">{shown}</code>
            <button class="btn ghost icon-only sm" title="Copy" on:click=move |_| { api::copy_text(&text); store.toast(ToastKind::Info, "Command copied"); }><Icon name="copy" size=14/></button>
        </div>
    }
}

fn builder_card(store: Store, b: BuilderInfo) -> AnyView {
    let status_class = |s: &str| if s == "running" { "dot ok" } else if s == "inactive" || s.is_empty() { "dot" } else { "dot warn" };
    // `buildx ls` lists every docker context; those without a driver belong to engines that are not running.
    let unreachable = b.driver.is_empty() && b.nodes.iter().all(|n| n.status.is_empty() || n.status == "error");
    if unreachable {
        let remove = format!("docker context rm {}", b.name);
        return view! {
            <div class="card" style="opacity:.8">
                <div class="card-head">
                    <div class="cell-main"><Icon name="plug" size=18/><h3>{b.name.clone()}</h3></div>
                    <span class="badge warn">"unreachable"</span>
                </div>
                <p class="muted" style="margin-bottom:10px">"This docker context points to an engine that is not running, for example a Docker Desktop installation that was removed."</p>
                {command_block(store, remove)}
            </div>
        }
        .into_any();
    }
    view! {
        <div class="card">
            <div class="card-head">
                <div class="cell-main"><Icon name="hammer" size=18/><h3>{b.name.clone()}</h3></div>
                <span style="display:inline-flex;gap:6px">
                    <span class="badge">{b.driver.clone()}</span>
                    {b.current.then(|| view! { <span class="badge accent">"current"</span> })}
                </span>
            </div>
            <div style="display:grid;gap:14px">
                {b.nodes.iter().map(|n| view! {
                    <div style="display:grid;gap:8px">
                        <div class="row-between">
                            <span class="cell-main"><span class=status_class(&n.status)></span><strong>{n.name.clone()}</strong><span class="faint">{if n.status.is_empty() { "unknown".to_string() } else { n.status.clone() }}</span></span>
                            <span class="faint mono" style="font-size:12px">{n.buildkit.clone()}</span>
                        </div>
                        <div style="display:flex;flex-wrap:wrap;gap:6px">
                            {if n.platforms.is_empty() { view! { <span class="faint">"Platforms are reported once the builder is running."</span> }.into_any() } else {
                                n.platforms.iter().map(|p| platform_chip(p)).collect_view().into_any()
                            }}
                        </div>
                    </div>
                }).collect_view()}
            </div>
        </div>
    }
    .into_any()
}

#[component]
pub fn Builds() -> impl IntoView {
    let store = expect_context::<Store>();
    // Preferred and minimum widths: description (also takes any spare room), type, size, last used, state.
    let cache_cols = ColumnSizes::new(&[(420.0, 200.0), (130.0, 90.0), (100.0, 80.0), (130.0, 100.0), (110.0, 90.0)]);

    let prune = move |all: bool| {
        let (title, text) = if all {
            ("Remove the entire build cache?", "All cached build layers are deleted. The next build starts from scratch.")
        } else {
            ("Remove unused build cache?", "Cache entries that no build currently references are deleted.")
        };
        store.confirm(title, text, "Prune cache", true, move || {
            store.run(async move {
                api::prune_build_cache(all).await.map(|r| format!("Build cache: removed {}, reclaimed {}", r.deleted, fmt::bytes_si(r.reclaimed as f64)))
            });
        });
    };

    let engine_line = move || {
        store.status.with(|s| match &s.info {
            Some(i) if s.connected => format!("Docker {} · image store: {}", i.server_version, if i.containerd_store { "containerd" } else { "classic" }),
            _ => "Waiting for the engine".to_string(),
        })
    };

    view! {
        <div class="page">
            {page_head(
                "Builds & cache",
                engine_line,
                view! {
                    <button class="btn" on:click=move |_| store.reload()><Icon name="refresh" size=16/>"Refresh"</button>
                    <button class="btn primary" on:click=move |_| store.build_dialog.set(Some(BuildSpec::default()))><Icon name="hammer" size=16/>"New build"</button>
                },
            )}

            {crate::pages::build_run::builds_section(store)}

            {move || match store.builders.get() {
                None => view! { <div class="card">{skeleton_rows(3)}</div> }.into_any(),
                Some(report) if !report.available => view! {
                    <div class="card" style="border-color:rgba(251,191,36,.35)">
                        <div class="cell-main"><Icon name="alert" size=20/><div><strong>"buildx is not available"</strong>
                            <div class="muted">{report.error.clone().unwrap_or_else(|| "The docker CLI with the buildx plugin was not found.".to_string())}</div></div></div>
                    </div>
                }.into_any(),
                Some(report) => {
                    let multiarch = report.builders.iter().any(|b| b.nodes.iter().any(|n| n.platforms.iter().any(|p| p.starts_with("linux/arm64"))));
                    view! {
                        <div class="section-title" style="margin-top:26px">{format!("Builders · {}", report.builders.len())}</div>
                        <div class="grid cols-2">{report.builders.into_iter().map(|b| builder_card(store, b)).collect_view()}</div>
                        {(!multiarch).then(|| view! {
                            <div class="card" style="margin-top:16px">
                                <div class="card-head"><div class="cell-main"><Icon name="info" size=18/><h3>"Build for other CPU architectures"</h3></div></div>
                                <p class="muted" style="margin-bottom:12px">"No builder reports linux/arm64 yet. Register the QEMU emulators once and create a dedicated builder to build multi-platform images like on Docker Desktop."</p>
                                <div style="display:grid;gap:8px">
                                    {command_block(store, "docker run --privileged --rm tonistiigi/binfmt --install all")}
                                    {command_block(store, "docker buildx create --name multiarch --driver docker-container --use")}
                                    {command_block(store, "docker buildx build --platform linux/amd64,linux/arm64 -t myimage .")}
                                </div>
                            </div>
                        })}
                    }.into_any()
                }
            }}

            <div class="section-title" style="margin-top:26px">"Build cache"</div>
            {move || match store.disk.get() {
                None => view! { <div class="card">{skeleton_rows(3)}</div> }.into_any(),
                Some(d) => {
                    let cache = d.build_cache.clone();
                    let entries = d.build_cache_entries.clone();
                    view! {
                        <div class="card" style="margin-bottom:16px">
                            <div class="row-between">
                                <div>
                                    <div class="kpi-value" style="margin:0">{fmt::bytes_si(cache.size as f64)}</div>
                                    <div class="kpi-sub">{format!("{} entries · {} reclaimable", cache.count, fmt::bytes_si(cache.reclaimable as f64))}</div>
                                </div>
                                <span style="display:inline-flex;gap:8px">
                                    <button class="btn" on:click=move |_| prune(false)><Icon name="trash" size=15/>"Prune unused"</button>
                                    <button class="btn danger" on:click=move |_| prune(true)><Icon name="trash" size=15/>"Prune all"</button>
                                </span>
                            </div>
                        </div>
                        <div class="table-wrap" node_ref=cache_cols.wrap()>
                            {if entries.is_empty() {
                                empty_state("hammer", "Build cache is empty", "Layers from docker build and buildx appear here.").into_any()
                            } else {
                                let mut entries = entries;
                                entries.sort_by(|a, b| b.size.cmp(&a.size));
                                view! {
                                    <table class=cache_cols.table_class() style=cache_cols.table_style()>
                                        {cache_cols.colgroup()}
                                        <thead><tr>
                                            <th>"Description"{cache_cols.handle(0)}</th>
                                            <th>"Type"{cache_cols.handle(1)}</th>
                                            <th>"Size"{cache_cols.handle(2)}</th>
                                            <th>"Last used"{cache_cols.handle(3)}</th>
                                            <th>"State"</th>
                                        </tr></thead>
                                        <tbody>
                                            {entries.into_iter().take(60).map(|e| view! {
                                                <tr class="row">
                                                    <td><span class="mono" style="font-size:12px" title=e.description.clone()>{if e.description.is_empty() { short_id(&e.id) } else { e.description.clone() }}</span></td>
                                                    <td class="muted">{e.kind.clone()}</td>
                                                    <td class="num">{fmt::bytes_si(e.size as f64)}</td>
                                                    <td class="muted">{e.last_used.as_deref().map(fmt::ago_iso).unwrap_or_else(|| "—".to_string())}</td>
                                                    <td>{if e.in_use { view! { <span class="badge ok">"in use"</span> }.into_any() } else if e.shared { view! { <span class="badge info">"shared"</span> }.into_any() } else { view! { <span class="faint">"idle"</span> }.into_any() }}</td>
                                                </tr>
                                            }).collect_view()}
                                        </tbody>
                                    </table>
                                }.into_any()
                            }}
                        </div>
                    }.into_any()
                }
            }}
        </div>
    }
}
