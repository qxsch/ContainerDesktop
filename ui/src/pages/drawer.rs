use crate::api;
use crate::charts::{self, Series};
use crate::components::*;
use crate::fmt;
use crate::pages::files::FileBrowser;
use crate::pages::logs::{LogSource, LogViewer};
use crate::pages::terminal::TerminalView;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;


#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Logs,
    Terminal,
    Files,
    Stats,
    Topology,
    Config,
}

#[component]
pub fn ContainerDrawer() -> impl IntoView {
    let store = expect_context::<Store>();
    move || store.drawer.get().map(|id| view! { <DrawerBody id=id/> })
}

#[component]
fn DrawerBody(id: String) -> impl IntoView {
    let store = expect_context::<Store>();
    let initial = match store.drawer_tab.get_untracked() {
        Some("terminal") => Tab::Terminal,
        Some("files") => Tab::Files,
        Some("logs") => Tab::Logs,
        _ => Tab::Overview,
    };
    store.drawer_tab.set(None);
    let tab = RwSignal::new(initial);
    let detail: RwSignal<Option<Result<ContainerDetail, String>>> = RwSignal::new(None);

    let summary = {
        let id = id.clone();
        Memo::new(move |_| store.containers.with(|c| c.iter().find(|c| c.id == id).cloned()))
    };

    {
        let id = id.clone();
        Effect::new(move |_| {
            store.refresh_tick.track();
            let id = id.clone();
            leptos::task::spawn_local(async move {
                let result = api::inspect_container(&id).await;
                if store.drawer.get_untracked().as_deref() == Some(id.as_str()) {
                    detail.set(Some(result));
                }
            });
        });
    }

    let close = move |_| store.drawer.set(None);
    let id_actions = id.clone();
    let actions = move || {
        let Some(c) = summary.get() else { return ().into_any() };
        if store.busy.with(|b| b.contains(&id_actions)) {
            return view! { <button class="btn sm spinning" disabled=true><Icon name="refresh" size=14/>"Working…"</button> }.into_any();
        }
        let id = id_actions.clone();
        let btn = move |icon: &'static str, label: &'static str, action: ContainerAction| {
            let id = id.clone();
            view! { <button class="btn sm" on:click=move |_| store.container_action(id.clone(), action)><Icon name=icon size=14/>{label}</button> }
        };
        let remove = {
            let id = id_actions.clone();
            let name = c.name.clone();
            view! {
                <button class="btn sm danger" on:click=move |_| {
                    let id = id.clone();
                    store.confirm(
                        format!("Delete {name}?"),
                        "The container and its writable layer are removed. Named volumes are kept.",
                        "Delete",
                        true,
                        move || store.container_action(id.clone(), ContainerAction::Remove),
                    );
                }><Icon name="trash" size=14/>"Delete"</button>
            }
        };
        match c.state.as_str() {
            "running" | "restarting" => view! { {btn("pause", "Pause", ContainerAction::Pause)} {btn("stop", "Stop", ContainerAction::Stop)} {btn("restart", "Restart", ContainerAction::Restart)} {remove} }.into_any(),
            "paused" => view! { {btn("play", "Resume", ContainerAction::Unpause)} {btn("stop", "Stop", ContainerAction::Stop)} {remove} }.into_any(),
            _ => view! { {btn("play", "Start", ContainerAction::Start)} {remove} }.into_any(),
        }
    };

    let tabs = [
        (Tab::Overview, "Overview"),
        (Tab::Logs, "Logs"),
        (Tab::Terminal, "Terminal"),
        (Tab::Files, "Files"),
        (Tab::Stats, "Stats"),
        (Tab::Topology, "Topology"),
        (Tab::Config, "Config"),
    ];
    let (id_overview, id_logs, id_stats, id_config, id_term, id_files, id_topology) = (id.clone(), id.clone(), id.clone(), id.clone(), id.clone(), id.clone(), id.clone());
    let running = Signal::derive(move || summary.get().map(|c| c.state == "running").unwrap_or(false));

    let dragging = RwSignal::new(false);

    view! {
        <div class="scrim" on:click=close></div>
        <aside class=move || if dragging.get() { "drawer dragging" } else { "drawer" } style=move || format!("width:min({}px,96vw)", store.drawer_width.get())>
            {drawer_resizer(store, dragging)}
            <div class="drawer-head">
                {move || summary.get().map(|c| view! { <span class=format!("dot {}", c.state)></span> })}
                <div class="titles">
                    <h2>{move || summary.get().map(|c| c.name).unwrap_or_else(|| "Container".to_string())}</h2>
                    <div class="sub">{move || summary.get().map(|c| format!("{} · {}", c.image, short_id(&c.id))).unwrap_or_default()}</div>
                </div>
                <span style="display:inline-flex;gap:6px;flex-wrap:wrap;justify-content:flex-end">{actions}</span>
                <button class="btn ghost icon-only" title="Close (Esc)" on:click=close><Icon name="x" size=18/></button>
            </div>
            <div class="tabs">
                {tabs.into_iter().map(|(t, label)| view! {
                    <button class=move || if tab.get() == t { "on" } else { "" } on:click=move |_| tab.set(t)>{label}</button>
                }).collect_view()}
            </div>
            <div class=move || match tab.get() {
                Tab::Logs | Tab::Terminal | Tab::Files => "drawer-body flush",
                Tab::Topology => "drawer-body topology-panel",
                _ => "drawer-body",
            }>
                {move || match tab.get() {
                    Tab::Overview => view! { <OverviewTab id=id_overview.clone() summary=summary detail=detail/> }.into_any(),
                    Tab::Logs => view! { <LogViewer source=LogSource::Container(id_logs.clone())/> }.into_any(),
                    Tab::Terminal => view! { <TerminalView id=id_term.clone() running=running/> }.into_any(),
                    Tab::Files => view! { <FileBrowser base=FsTarget::Container { id: id_files.clone() }/> }.into_any(),
                    Tab::Stats => view! { <StatsTab id=id_stats.clone()/> }.into_any(),
                    Tab::Topology => view! { <TopologyTab id=id_topology.clone() summary=summary/> }.into_any(),
                    Tab::Config => view! { <ConfigTab id=id_config.clone() detail=detail/> }.into_any(),
                }}
            </div>
        </aside>
    }
}

/// The handle on the left edge of a drawer. The container and image drawers share one width.
pub fn drawer_resizer(store: Store, dragging: RwSignal<bool>) -> impl IntoView {
    let on_down = move |ev: web_sys::PointerEvent| {
        use wasm_bindgen::JsCast;
        if let Some(el) = ev.target().and_then(|t| t.dyn_into::<web_sys::Element>().ok()) {
            let _ = el.set_pointer_capture(ev.pointer_id());
        }
        dragging.set(true);
        ev.prevent_default();
    };
    let on_move = move |ev: web_sys::PointerEvent| {
        if !dragging.get_untracked() {
            return;
        }
        let viewport = web_sys::window().and_then(|w| w.inner_width().ok()).and_then(|v| v.as_f64()).unwrap_or(1200.0);
        let width = (viewport - ev.client_x() as f64).clamp(MIN_DRAWER_WIDTH, viewport * 0.96);
        store.drawer_width.set(width.round());
    };
    let on_up = move |_: web_sys::PointerEvent| {
        if dragging.get_untracked() {
            dragging.set(false);
            save_pref("cd.drawer_w", &store.drawer_width.get_untracked().to_string());
        }
    };
    view! {
        <div
            class="drawer-resize"
            title="Drag to resize · double-click to reset"
            on:pointerdown=on_down
            on:pointermove=on_move
            on:pointerup=on_up
            on:pointercancel=on_up
            on:dblclick=move |_| {
                store.drawer_width.set(DEFAULT_DRAWER_WIDTH);
                save_pref("cd.drawer_w", &DEFAULT_DRAWER_WIDTH.to_string());
            }
        ></div>
    }
}

pub(crate) fn mini_stat(label: &'static str, value: impl Fn() -> String + Send + Sync + 'static, sub: impl Fn() -> String + Send + Sync + 'static) -> impl IntoView {
    view! {
        <div class="card" style="padding:12px 14px">
            <div class="faint" style="font-size:11.5px;font-weight:600">{label}</div>
            <div class="num" style="font-family:var(--font-display);font-size:19px;font-weight:650;margin-top:2px">{value}</div>
            <div class="faint num" style="font-size:11.5px">{sub}</div>
        </div>
    }
}

fn detail_state(detail: RwSignal<Option<Result<ContainerDetail, String>>>) -> impl IntoView {
    move || match detail.get() {
        None => skeleton_rows(6).into_any(),
        Some(Err(e)) => empty_state("alert", "Container not available", e).into_any(),
        Some(Ok(_)) => ().into_any(),
    }
}

#[component]
fn OverviewTab(id: String, summary: Memo<Option<ContainerSummary>>, detail: RwSignal<Option<Result<ContainerDetail, String>>>) -> impl IntoView {
    let store = expect_context::<Store>();
    let stat = {
        let id = id.clone();
        move || store.stats.with(|m| m.get(&id).cloned())
    };
    let (s1, s2, s3, s4) = (stat.clone(), stat.clone(), stat.clone(), stat);
    let (s1b, s2b, s3b, s4b) = (s1.clone(), s2.clone(), s3.clone(), s4.clone());

    view! {
        <div style="display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px">
            {mini_stat("CPU", move || s1().map(|s| fmt::percent(s.cpu_percent)).unwrap_or_else(|| "—".into()), move || s1b().map(|s| format!("{} PIDs", s.pids)).unwrap_or_default())}
            {mini_stat("Memory", move || s2().map(|s| fmt::bytes_iec(s.mem_usage as f64)).unwrap_or_else(|| "—".into()), move || s2b().map(|s| if s.mem_limit > 0 { format!("of {}", fmt::bytes_iec(s.mem_limit as f64)) } else { String::new() }).unwrap_or_default())}
            {mini_stat("Network", move || s3().map(|s| fmt::rate(s.net_rx_bps + s.net_tx_bps)).unwrap_or_else(|| "—".into()), move || s3b().map(|s| format!("↓ {} ↑ {}", fmt::rate(s.net_rx_bps), fmt::rate(s.net_tx_bps))).unwrap_or_default())}
            {mini_stat("Disk I/O", move || s4().map(|s| fmt::rate(s.blk_read_bps + s.blk_write_bps)).unwrap_or_else(|| "—".into()), move || s4b().map(|s| format!("R {} · W {}", fmt::bytes_si(s.blk_read_bps), fmt::bytes_si(s.blk_write_bps))).unwrap_or_default())}
        </div>

        {detail_state(detail)}
        {move || detail.get().and_then(|r| r.ok()).map(|d| {
            let ports = d.ports.clone();
            let id_copy = d.id.clone();
            view! {
                <div class="section-title">"Details"</div>
                <dl class="kv">
                    <dt>"Status"</dt><dd>{summary.get().map(|c| c.status).unwrap_or_else(|| d.state.clone())}</dd>
                    <dt>"ID"</dt><dd class="mono" style="font-size:12px">{short_id(&d.id)}" "<button class="chip link" on:click=move |_| { api::copy_text(&id_copy); store.toast(ToastKind::Info, "Container ID copied"); }>"copy full id"</button></dd>
                    <dt>"Image"</dt><dd>{d.image.clone()}</dd>
                    <dt>"Command"</dt><dd class="mono" style="font-size:12px">{if d.entrypoint.is_empty() { d.command.clone() } else { format!("{} {}", d.entrypoint, d.command) }}</dd>
                    <dt>"Working dir"</dt><dd class="mono" style="font-size:12px">{if d.working_dir.is_empty() { "/".to_string() } else { d.working_dir.clone() }}</dd>
                    <dt>"User"</dt><dd>{if d.user.is_empty() { "root".to_string() } else { d.user.clone() }}</dd>
                    <dt>"Created"</dt><dd>{fmt::ago_iso(&d.created)}</dd>
                    <dt>"Started"</dt><dd>{fmt::ago_iso(&d.started_at)}</dd>
                    <dt>"Restart policy"</dt><dd>{format!("{} · restarted {}×", if d.restart_policy.is_empty() { "no" } else { &d.restart_policy }, d.restart_count)}</dd>
                    <dt>"Resources"</dt><dd>{format!("{} · {}", if d.memory_limit == 0 { "no memory limit".to_string() } else { format!("{} memory", fmt::bytes_iec(d.memory_limit as f64)) }, if d.nano_cpus == 0 { "no CPU limit".to_string() } else { format!("{:.2} CPUs", d.nano_cpus as f64 / 1e9) })}</dd>
                </dl>

                {(!ports.is_empty()).then(|| view! {
                    <div class="section-title">"Ports"</div>
                    {port_chips(&ports, 12)}
                })}

                <div class="section-title">"Networks"</div>
                {if d.networks.is_empty() { view! { <span class="faint">"Not attached to a network"</span> }.into_any() } else {
                    view! {
                        <div style="display:grid;gap:8px">
                            {d.networks.iter().map(|n| view! {
                                <div class="row-between card" style="padding:10px 14px">
                                    <span class="cell-main"><Icon name="network" size=16/><strong>{n.network.clone()}</strong></span>
                                    <span class="mono faint" style="font-size:12px">{format!("{} · gw {}", n.ip, n.gateway)}</span>
                                </div>
                            }).collect_view()}
                        </div>
                    }.into_any()
                }}

                <div class="section-title">"Mounts"</div>
                {if d.mounts.is_empty() { view! { <span class="faint">"No mounts"</span> }.into_any() } else {
                    view! {
                        <div style="display:grid;gap:8px">
                            {d.mounts.iter().map(|m| view! {
                                <div class="card" style="padding:10px 14px;display:grid;gap:4px">
                                    <span class="cell-main"><span class="badge">{m.kind.clone()}</span><span class="badge">{if m.read_write { "read-write" } else { "read-only" }}</span></span>
                                    <span class="mono" style="font-size:12px;word-break:break-all">{m.source.clone()}</span>
                                    <span class="mono faint" style="font-size:12px;word-break:break-all">"→ "{m.destination.clone()}</span>
                                </div>
                            }).collect_view()}
                        </div>
                    }.into_any()
                }}
            }
        })}
    }
}

#[component]
fn ConfigTab(id: String, detail: RwSignal<Option<Result<ContainerDetail, String>>>) -> impl IntoView {
    let _ = id;
    view! {
        {detail_state(detail)}
        {move || detail.get().and_then(|r| r.ok()).map(|d| view! {
            <div class="section-title">"Environment"</div>
            {if d.env.is_empty() { view! { <span class="faint">"No environment variables"</span> }.into_any() } else {
                view! { <div class="pre">{d.env.join("\n")}</div> }.into_any()
            }}
            <div class="section-title">"Labels"</div>
            {if d.labels.is_empty() { view! { <span class="faint">"No labels"</span> }.into_any() } else {
                view! {
                    <dl class="kv" style="grid-template-columns:fit-content(45%) 1fr;font-size:12px">
                        {d.labels.iter().map(|(k, v)| view! { <dt class="mono">{k.clone()}</dt><dd class="mono">{v.clone()}</dd> }).collect_view()}
                    </dl>
                }.into_any()
            }}
        })}
    }
}

/// The container, or its whole compose project, with the ports they publish and the networks they are on.
#[component]
fn TopologyTab(id: String, summary: Memo<Option<ContainerSummary>>) -> impl IntoView {
    let store = expect_context::<Store>();
    let topology = crate::graph::load_network_topology(store);
    let project = Memo::new(move |_| summary.with(|c| c.as_ref().and_then(|c| c.compose_project.clone())));
    let group = {
        let id = id.clone();
        Memo::new(move |_| match project.get() {
            Some(p) => store.containers.with(|cs| cs.iter().filter(|c| c.compose_project.as_deref() == Some(p.as_str())).map(|c| c.id.clone()).collect::<Vec<_>>()),
            None => vec![id.clone()],
        })
    };
    let focus = format!("container:{id}");
    let graph = Memo::new(move |_| topology.with(|t| t.as_ref().map(|r| r.as_ref().map(|g| crate::graph::containers_view(g, &group.get())).map_err(Clone::clone))));
    view! {
        <p class="muted topology-scope">{move || match project.get() {
            Some(p) => {
                let n = group.with(Vec::len);
                format!("The {p} compose project ({n} container{}), the ports it publishes and the networks it uses.", if n == 1 { "" } else { "s" })
            }
            None => "This container, the ports it publishes and the networks it is on.".to_string(),
        }}</p>
        <crate::graph::TopologyView graph=graph focus=focus empty_title="Not on a network" empty_text="Only running containers are attached to networks. Start it to see its connections."/>
    }
}

fn series_of(store: Store, id: &str, f: impl Fn(&Point) -> f64) -> Vec<f64> {
    store.history.with(|h| h.per.get(id).map(|q| q.iter().map(&f).collect()).unwrap_or_default())
}

fn mini_chart(title: &'static str, current: String, series: Vec<(String, Vec<f64>)>, floor: f64, axis: fn(f64) -> String) -> impl IntoView {
    let peak = series.iter().flat_map(|s| s.1.iter().cloned()).fold(0.0, f64::max);
    let ymax = charts::nice_max(peak.max(floor));
    let svg = charts::lines(&series.iter().map(|(c, v)| Series { color: c.clone(), values: v.clone() }).collect::<Vec<_>>(), ymax, HISTORY_LEN);
    view! {
        <div class="card">
            <div class="card-head"><h3>{title}</h3><span class="num" style="font-weight:600">{current}</span></div>
            <div class="chart sm">
                <div inner_html=svg></div>
                <span class="ylabel" style="top:0%">{axis(ymax)}</span>
                <span class="ylabel" style="top:50%">{axis(ymax / 2.0)}</span>
                <span class="ylabel" style="top:100%">"0"</span>
            </div>
            <div style="height:6px"></div>
        </div>
    }
}

#[component]
fn StatsTab(id: String) -> impl IntoView {
    let store = expect_context::<Store>();
    let ncpu = move || store.status.with(|s| s.info.as_ref().map(|i| i.ncpu).unwrap_or(1)).max(1) as f64;
    view! {
        {move || {
            let cpu = series_of(store, &id, |p| p.cpu);
            let mem = series_of(store, &id, |p| p.mem);
            let rx = series_of(store, &id, |p| p.rx);
            let tx = series_of(store, &id, |p| p.tx);
            let rd = series_of(store, &id, |p| p.rd);
            let wr = series_of(store, &id, |p| p.wr);
            if cpu.len() < 2 {
                return empty_state("activity", "No live metrics", "Metrics appear once the container is running.").into_any();
            }
            let last = |v: &Vec<f64>| v.last().copied().unwrap_or(0.0);
            let cpu_now = last(&cpu);
            view! {
                <div style="display:grid;gap:14px;margin-bottom:34px">
                    {mini_chart("CPU", format!("{} of one core · {} of host", fmt::percent(cpu_now), fmt::percent(cpu_now / ncpu())), vec![(charts::color(0).to_string(), cpu.clone())], 20.0, |v| format!("{}%", v.round()))}
                    {mini_chart("Memory", fmt::bytes_iec(last(&mem)), vec![(charts::color(1).to_string(), mem.clone())], 64.0 * 1_048_576.0, |v| fmt::bytes_iec(v).replace(".00", ""))}
                    {mini_chart("Network", format!("↓ {} · ↑ {}", fmt::rate(last(&rx)), fmt::rate(last(&tx))), vec![(charts::color(0).to_string(), rx.clone()), (charts::color(2).to_string(), tx.clone())], 4_000.0, |v| fmt::rate(v).replace(".00", ""))}
                    {mini_chart("Disk I/O", format!("R {} · W {}", fmt::rate(last(&rd)), fmt::rate(last(&wr))), vec![(charts::color(3).to_string(), rd.clone()), (charts::color(4).to_string(), wr.clone())], 4_000.0, |v| fmt::rate(v).replace(".00", ""))}
                </div>
            }.into_any()
        }}
    }
}
