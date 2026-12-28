use crate::charts::{self, Series};
use crate::components::*;
use crate::fmt;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Metric {
    Cpu,
    Memory,
    Network,
    DiskIo,
}

impl Metric {
    fn label(self) -> &'static str {
        match self {
            Metric::Cpu => "CPU",
            Metric::Memory => "Memory",
            Metric::Network => "Network",
            Metric::DiskIo => "Disk I/O",
        }
    }
    fn value(self, p: &Point, ncpu: f64) -> f64 {
        match self {
            Metric::Cpu => p.cpu / ncpu,
            Metric::Memory => p.mem,
            Metric::Network => p.rx + p.tx,
            Metric::DiskIo => p.rd + p.wr,
        }
    }
    fn format(self, v: f64) -> String {
        match self {
            Metric::Cpu => fmt::percent(v),
            Metric::Memory => fmt::bytes_iec(v),
            Metric::Network | Metric::DiskIo => fmt::rate(v),
        }
    }
    fn axis(self, v: f64) -> String {
        match self {
            Metric::Cpu => format!("{}%", trim(v)),
            _ => self.format(v).replace(".00", "").replace(".0 ", " "),
        }
    }
    fn floor(self) -> f64 {
        match self {
            Metric::Cpu => 4.0,
            Metric::Memory => 128.0 * 1_048_576.0,
            Metric::Network | Metric::DiskIo => 8_000.0,
        }
    }
    /// The top of the y axis. CPU is a share of the whole machine, so it never needs more than 100%.
    fn top(self, peak: f64) -> f64 {
        let top = charts::nice_max(peak.max(self.floor()));
        if self == Metric::Cpu { top.min(100.0) } else { top }
    }
}

/// A container's CPU as a share of the whole machine, and how many cores that is. The engine
/// counts 100% per core, so 16 busy cores arrive as 1600%.
fn machine_share(cpu_percent: f64, ncpu: f64) -> (f64, String) {
    (cpu_percent / ncpu.max(1.0), format!("{:.2} cores", cpu_percent / 100.0))
}

fn trim(v: f64) -> String {
    if (v - v.round()).abs() < 0.05 {
        format!("{:.0}", v)
    } else {
        format!("{:.1}", v)
    }
}

struct ChartData {
    svg: String,
    labels: Vec<(f64, String)>,
    legend: Vec<(String, String, String)>,
}

fn build_chart(store: Store, metric: Metric) -> ChartData {
    let ncpu = store.status.with(|s| s.info.as_ref().map(|i| i.ncpu).unwrap_or(1)).max(1) as f64;
    let mut items: Vec<(String, Vec<f64>)> = store.history.with(|h| {
        store.containers.with(|containers| {
            h.per
                .iter()
                .map(|(id, q)| {
                    let name = containers.iter().find(|c| &c.id == id).map(container_label).unwrap_or_else(|| short_id(id));
                    (name, q.iter().map(|p| metric.value(p, ncpu)).collect())
                })
                .collect()
        })
    });
    let mean = |v: &Vec<f64>| v.iter().sum::<f64>() / v.len().max(1) as f64;
    items.sort_by(|a, b| mean(&b.1).partial_cmp(&mean(&a.1)).unwrap_or(std::cmp::Ordering::Equal));

    let mut series: Vec<Series> = Vec::new();
    let mut legend: Vec<(String, String, String)> = Vec::new();
    let keep = items.len().min(6);
    for (i, (name, values)) in items.iter().take(keep).enumerate() {
        let color = charts::color(i).to_string();
        legend.push((color.clone(), name.clone(), metric.format(values.last().copied().unwrap_or(0.0))));
        series.push(Series { color, values: values.clone() });
    }
    if items.len() > keep {
        let n = items[keep..].iter().map(|i| i.1.len()).max().unwrap_or(0);
        let mut other = vec![0.0; n];
        for (_, v) in &items[keep..] {
            let offset = n - v.len();
            for (i, x) in v.iter().enumerate() {
                other[offset + i] += x;
            }
        }
        legend.push((charts::OTHER.to_string(), format!("{} others", items.len() - keep), metric.format(other.last().copied().unwrap_or(0.0))));
        series.push(Series { color: charts::OTHER.to_string(), values: other });
    }

    let n = series.iter().map(|s| s.values.len()).max().unwrap_or(0);
    let mut sums = vec![0.0f64; n];
    for s in &series {
        let offset = n - s.values.len();
        for (i, v) in s.values.iter().enumerate() {
            sums[offset + i] += v;
        }
    }
    let peak = sums.iter().cloned().fold(0.0, f64::max);
    let ymax = metric.top(peak);
    let labels = (0..=4).map(|i| (i as f64 * 25.0, metric.axis(ymax * (1.0 - i as f64 / 4.0)))).collect();
    ChartData { svg: charts::stacked_area(&series, ymax, HISTORY_LEN), labels, legend }
}

fn spark(store: Store, metric: Metric) -> String {
    let ncpu = store.status.with(|s| s.info.as_ref().map(|i| i.ncpu).unwrap_or(1)).max(1) as f64;
    let values: Vec<f64> = store.history.with(|h| h.totals.iter().map(|p| metric.value(p, ncpu)).collect());
    let peak = values.iter().cloned().fold(0.0, f64::max);
    charts::sparkline(&values, Some(metric.top(peak)), HISTORY_LEN)
}

fn split_unit(s: &str) -> (String, String) {
    match s.split_once(' ') {
        Some((a, b)) => (a.to_string(), b.to_string()),
        None => (s.to_string(), String::new()),
    }
}

#[component]
pub fn Overview() -> impl IntoView {
    let store = expect_context::<Store>();
    let metric = RwSignal::new(Metric::Cpu);

    let ncpu = move || store.status.with(|s| s.info.as_ref().map(|i| i.ncpu).unwrap_or(1)).max(1) as f64;
    let mem_total = move || store.status.with(|s| s.info.as_ref().map(|i| i.mem_total).unwrap_or(0)) as f64;
    let last = move || store.history.with(|h| h.totals.back().copied().unwrap_or_default());

    let running = Signal::derive(move || store.running_count().to_string());
    let total_unit = Signal::derive(move || format!("/ {}", store.containers.with(|c| c.len())));
    let running_sub = Signal::derive(move || {
        store.containers.with(|c| {
            let paused = c.iter().filter(|c| c.state == "paused").count();
            let stopped = c.iter().filter(|c| c.state == "exited" || c.state == "created").count();
            format!("{paused} paused · {stopped} stopped")
        })
    });

    let cpu_value = Signal::derive(move || {
        let v = last().cpu / ncpu();
        if v >= 10.0 { format!("{v:.1}") } else { format!("{v:.2}") }
    });
    let cpu_sub = Signal::derive(move || format!("{:.2} of {} cores in use", last().cpu / 100.0, ncpu() as u32));
    let mem_value = Signal::derive(move || split_unit(&fmt::bytes_iec(last().mem)).0);
    let mem_unit = Signal::derive(move || split_unit(&fmt::bytes_iec(last().mem)).1);
    let mem_sub = Signal::derive(move || {
        let total = mem_total();
        let pct = if total > 0.0 { last().mem / total * 100.0 } else { 0.0 };
        format!("{} of {} engine memory", fmt::percent(pct), fmt::bytes_iec(total))
    });
    let net_value = Signal::derive(move || split_unit(&fmt::rate(last().rx + last().tx)).0);
    let net_unit = Signal::derive(move || split_unit(&fmt::rate(last().rx + last().tx)).1);
    let net_sub = Signal::derive(move || format!("↓ {} · ↑ {}", fmt::rate(last().rx), fmt::rate(last().tx)));

    let chart = move || build_chart(store, metric.get());

    let top = move || {
        let mut rows: Vec<(ContainerSummary, ContainerStats)> = store.containers.with(|cs| {
            store.stats.with(|m| cs.iter().filter_map(|c| m.get(&c.id).map(|s| (c.clone(), s.clone()))).collect())
        });
        rows.sort_by(|a, b| b.1.cpu_percent.partial_cmp(&a.1.cpu_percent).unwrap_or(std::cmp::Ordering::Equal));
        rows.truncate(6);
        rows
    };

    view! {
        <div class="page">
            {page_head(
                "Overview",
                move || store.status.with(|s| match &s.info {
                    Some(i) if s.connected => format!("{} · Docker {} · {} CPUs · {}", product(i), i.server_version, i.ncpu, fmt::bytes_iec(i.mem_total as f64)),
                    _ => "Waiting for a container engine".to_string(),
                }),
                view! {
                    <button class="btn" on:click=move |_| store.reload()><Icon name="refresh" size=16/>"Refresh"</button>
                },
            )}

            <div class="grid cols-4">
                <Kpi icon="box" label="Containers" value=running unit=total_unit sub=running_sub spark=Signal::derive(|| String::new())/>
                <Kpi icon="cpu" label="CPU" value=cpu_value unit="%" sub=cpu_sub spark=Signal::derive(move || spark(store, Metric::Cpu))/>
                <Kpi icon="memory" label="Memory" value=mem_value unit=mem_unit sub=mem_sub spark=Signal::derive(move || spark(store, Metric::Memory))/>
                <Kpi icon="activity" label="Network" value=net_value unit=net_unit sub=net_sub spark=Signal::derive(move || spark(store, Metric::Network))/>
            </div>

            <div class="grid main-side" style="margin-top:16px">
                <div class="card">
                    <div class="card-head">
                        <h3>"Resource usage"</h3>
                        <div class="seg">
                            {[Metric::Cpu, Metric::Memory, Metric::Network, Metric::DiskIo].into_iter().map(|m| view! {
                                <button class=move || if metric.get() == m { "on" } else { "" } on:click=move |_| metric.set(m)>{m.label()}</button>
                            }).collect_view()}
                        </div>
                    </div>
                    <div class="chart">
                        <div inner_html=move || chart().svg></div>
                        {move || chart().labels.into_iter().map(|(top, text)| view! { <span class="ylabel" style=format!("top:{top}%")>{text}</span> }).collect_view()}
                        <div class="xlabels"><span>"2 min ago"</span><span>"1 min ago"</span><span>"now"</span></div>
                        {move || (store.history.with(|h| h.totals.len()) < 2).then(|| view! { <div class="chart-empty">"Collecting samples…"</div> })}
                    </div>
                    <div class="legend">
                        {move || chart().legend.into_iter().map(|(color, name, value)| view! {
                            <span class="legend-item"><span class="sw" style=format!("background:{color}")></span><span class="nm">{name}</span><b>{value}</b></span>
                        }).collect_view()}
                    </div>
                </div>

                <div class="card">
                    <div class="card-head"><h3>"Top consumers"</h3><span class="hint">"by CPU"</span></div>
                    {move || {
                        let rows = top();
                        if rows.is_empty() {
                            empty_state("box", "Nothing running", "Start a container and live metrics appear here.").into_any()
                        } else {
                            view! {
                                <div class="top-list">
                                    {rows.into_iter().map(|(c, s)| {
                                        let id = c.id.clone();
                                        let (cpu_share, cores) = machine_share(s.cpu_percent, ncpu());
                                        let mem_pct = if s.mem_limit > 0 { s.mem_usage as f64 / s.mem_limit as f64 * 100.0 } else { 0.0 };
                                        view! {
                                            <button class="top-row" on:click=move |_| store.drawer.set(Some(id.clone()))>
                                                <span class="cell-main">
                                                    <span class="dot running"></span>
                                                    <span class="names"><strong>{container_label(&c)}</strong><span>{c.compose_project.clone().unwrap_or_else(|| c.image.clone())}</span></span>
                                                </span>
                                                <span class="top-usage">
                                                    {meter_neutral(cpu_share, fmt::percent(cpu_share))}
                                                    <span class="faint num">{format!("{cores} · {} · {}", fmt::bytes_iec(s.mem_usage as f64), fmt::percent(mem_pct))}</span>
                                                </span>
                                            </button>
                                        }
                                    }).collect_view()}
                                </div>
                            }.into_any()
                        }
                    }}
                </div>
            </div>

            <crate::pages::gpu::GpuOverviewCard/>

            <div class="grid cols-2" style="margin-top:16px">
                <StorageCard/>
                <ActivityCard/>
            </div>
        </div>
    }
}

#[component]
fn StorageCard() -> impl IntoView {
    let store = expect_context::<Store>();
    view! {
        <div class="card">
            <div class="card-head"><h3>"Storage"</h3><span class="hint">"engine disk usage"</span></div>
            {move || match store.disk.get() {
                None => skeleton_rows(3).into_any(),
                Some(d) => {
                    let parts = [
                        ("Images", d.images.size, d.images.reclaimable, d.images.count, charts::color(0)),
                        ("Containers", d.containers.size, d.containers.reclaimable, d.containers.count, charts::color(1)),
                        ("Volumes", d.volumes.size, d.volumes.reclaimable, d.volumes.count, charts::color(2)),
                        ("Build cache", d.build_cache.size, d.build_cache.reclaimable, d.build_cache.count, charts::color(3)),
                    ];
                    let total: u64 = parts.iter().map(|p| p.1).sum();
                    let reclaimable: u64 = parts.iter().map(|p| p.2).sum();
                    view! {
                        <div class="row-between" style="margin-bottom:14px">
                            <div><div class="kpi-value" style="margin:0">{split_unit(&fmt::bytes_si(total as f64)).0}<small>{split_unit(&fmt::bytes_si(total as f64)).1}</small></div><div class="kpi-sub">"used by the engine"</div></div>
                            <span class="badge accent">{format!("{} reclaimable", fmt::bytes_si(reclaimable as f64))}</span>
                        </div>
                        <div class="segbar">
                            {parts.iter().map(|p| view! { <i style=format!("width:{:.2}%;background:{}", if total == 0 { 0.0 } else { p.1 as f64 / total as f64 * 100.0 }, p.4)></i> }).collect_view()}
                        </div>
                        <div class="legend" style="margin-top:16px;display:grid;grid-template-columns:1fr 1fr;gap:10px 18px">
                            {parts.iter().map(|p| view! {
                                <span class="legend-item"><span class="sw" style=format!("background:{}", p.4)></span><span class="nm">{format!("{} ({})", p.0, p.3)}</span><b>{fmt::bytes_si(p.1 as f64)}</b></span>
                            }).collect_view()}
                        </div>
                    }.into_any()
                }
            }}
        </div>
    }
}

#[component]
fn ActivityCard() -> impl IntoView {
    let store = expect_context::<Store>();
    view! {
        <div class="card">
            <div class="card-head"><h3>"Activity"</h3><span class="hint">"live engine events"</span></div>
            {move || {
                let events = store.events.get();
                if events.is_empty() {
                    empty_state("activity", "Quiet for now", "Container, image, volume and network events show up here as they happen.").into_any()
                } else {
                    view! {
                        <div class="feed">
                            {events.into_iter().map(|e| {
                                let icon = match e.kind.as_str() { "container" => "box", "image" => "layers", "volume" => "database", _ => "network" };
                                let tone = match e.action.as_str() { "die" | "kill" | "oom" | "destroy" | "delete" | "remove" | "stop" => "bad", "start" | "create" | "pull" | "unpause" => "ok", _ => "" };
                                let action = e.action.replace('_', " ");
                                let detail = if e.detail.is_empty() { String::new() } else { format!(" · {}", e.detail) };
                                let full = format!("{action} {}{detail}", e.name);
                                view! {
                                    <div class="feed-item">
                                        <span class=format!("feed-icon {tone}")><Icon name=icon size=15/></span>
                                        <span class="feed-text" title=full><b>{action}</b>" "{e.name.clone()}<span class="faint">{detail}</span></span>
                                        <span class="faint num">{fmt::ago_unix(e.ts)}</span>
                                    </div>
                                }
                            }).collect_view()}
                        </div>
                    }.into_any()
                }
            }}
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::{machine_share, Metric};

    #[test]
    fn top_consumers_show_the_share_of_the_machine() {
        let (share, cores) = machine_share(1535.0, 16.0);
        assert_eq!((share, cores.as_str()), (95.9375, "15.35 cores"));
        let (share, cores) = machine_share(391.07, 16.0);
        assert!((share - 24.441875).abs() < 1e-9);
        assert_eq!(cores, "3.91 cores");
    }

    #[test]
    fn the_cpu_axis_ends_at_the_whole_machine() {
        assert_eq!(Metric::Cpu.top(95.9), 100.0);
        assert_eq!(Metric::Cpu.top(24.4), 50.0);
        assert_eq!(Metric::Network.top(95_900.0), 200_000.0);
    }
}
