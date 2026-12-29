//! GPU views: the card on the Overview, the charts in a container's Stats tab and the picker of the New container dialog.
//!
//! Two scopes are kept apart. The Overview shows the hardware: the whole GPU, whoever uses it. A container's Stats show
//! a GPU only when that GPU was given to this container alone, and call the numbers a device total; a GPU shared by
//! several containers, or chosen by the engine, gets an explanation instead of numbers.

use crate::charts::{self, Series};
use crate::components::*;
use crate::fmt;
use crate::gpu::{self, use_gpu, Gpu, GpuHistory};
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;

fn axis_percent(v: f64) -> String {
    format!("{}%", v.round())
}

fn axis_bytes(v: f64) -> String {
    fmt::bytes_iec(v).replace(".00", "")
}

fn chart_block(title: &'static str, current: String, values: Vec<f64>, ymax: f64, color: &'static str, axis: fn(f64) -> String) -> impl IntoView {
    let svg = charts::lines(&[Series { color: color.to_string(), values }], ymax, crate::store::HISTORY_LEN);
    view! {
        <div class="gpu-chart">
            <div class="gpu-chart-head"><span>{title}</span><span class="num">{current}</span></div>
            <div class="chart sm">
                <div inner_html=svg></div>
                <span class="ylabel" style="top:0%">{axis(ymax)}</span>
                <span class="ylabel" style="top:50%">{axis(ymax / 2.0)}</span>
                <span class="ylabel" style="top:100%">"0"</span>
            </div>
            <div class="gpu-xlabels"><span>{format!("{} min ago", crate::store::HISTORY_LEN * gpu::SAMPLE_SECS / 60)}</span><span>"now"</span></div>
        </div>
    }
}

/// Utilization and memory of one GPU.
fn device_charts(history: &GpuHistory, sample: &GpuSample) -> impl IntoView {
    let util = if history.has_util(sample.index) {
        chart_block("Utilization", gpu::util_text(sample), history.util(sample.index), 100.0, charts::color(0), axis_percent).into_any()
    } else {
        view! { <div class="gpu-chart"><div class="gpu-chart-head"><span>"Utilization"</span><span class="faint">"not reported by this driver"</span></div></div> }.into_any()
    };
    let memory = chart_block(
        "Memory",
        format!("{} · {}", gpu::mem_text(sample), fmt::percent(sample.mem_percent())),
        history.mem(sample.index),
        (sample.mem_total as f64).max(1.0),
        charts::color(1),
        axis_bytes,
    );
    view! { <div class="gpu-charts">{util}{memory}</div> }
}

fn check_state(state: GpuCheckState) -> (&'static str, &'static str) {
    match state {
        GpuCheckState::Pass => ("ok", "Pass"),
        GpuCheckState::Warn => ("warn", "Check"),
        GpuCheckState::Fail => ("bad", "Fail"),
        GpuCheckState::Info => ("info", "Note"),
    }
}

/// The compatibility checklist of an engine, with what to do about each failure.
#[component]
pub fn GpuChecks(report: GpuReport) -> impl IntoView {
    view! {
        <ul class="gpu-checks">
            {report.checks.into_iter().map(|c| {
                let (class, label) = check_state(c.state);
                view! {
                    <li>
                        <span class=format!("badge {class}")>{label}</span>
                        <div>
                            <strong>{c.title}</strong>
                            <span class="muted">{c.detail}</span>
                            {(!c.fix.is_empty()).then(|| view! { <span class="gpu-fix">{c.fix.clone()}</span> })}
                        </div>
                    </li>
                }
            }).collect_view()}
        </ul>
    }
}

fn sync_with_engine(store: Store) {
    Effect::new(move |_| {
        store.status.with(|s| gpu::sync_engine(s.connected, &s.endpoint));
    });
}

// ----- overview -----

/// The GPUs of the engine as hardware. Shows nothing until the engine has answered, and a quiet line when it has no GPU.
#[component]
pub fn GpuOverviewCard() -> impl IntoView {
    let store = expect_context::<Store>();
    let gpu = use_gpu();
    sync_with_engine(store);
    gpu::watch_while(move || gpu.measurable() && !store.stats_paused.get_untracked());
    move || match gpu.report.get() {
        Some(Ok(report)) if report.measurable() => view! { <GpuLive report=report/> }.into_any(),
        // A Mac's own engines run in a VM without an NVIDIA GPU, so there is nothing to look for; a remote engine may have one.
        Some(Ok(report)) if report.status == GpuStatus::NotDetected && crate::platform::is_mac() && store.status.with(|s| s.endpoint.starts_with("unix://")) => ().into_any(),
        Some(Ok(report)) => view! { <GpuUnavailable report=report/> }.into_any(),
        Some(Err(message)) => view! { <div class="gpu-note warn">{message}</div> }.into_any(),
        None => ().into_any(),
    }
}

#[component]
fn GpuLive(report: GpuReport) -> impl IntoView {
    let gpu = use_gpu();
    let (wsl, host) = (report.wsl, report.host);
    let hint = if report.driver_version.is_empty() { "the whole GPU".to_string() } else { format!("driver {} · the whole GPU", report.driver_version) };
    view! {
        <div class="card gpu-card" style="margin-top:16px">
            <div class="card-head"><h3>{if host { "Mac GPU" } else { "GPU" }}</h3><span class="hint">{hint}</span></div>
            {move || gpu.snapshot.with(|s| s.as_ref().filter(|s| !s.error.is_empty()).map(|s| view! { <div class="gpu-note warn">{s.error.clone()}</div> }))}
            {report.devices.into_iter().map(|device| view! { <GpuDeviceRow gpu=gpu device=device host=host/> }).collect_view()}
            <p class="gpu-note">{gpu::hardware_note(wsl, host)}</p>
        </div>
    }
}

#[component]
fn GpuDeviceRow(gpu: Gpu, device: GpuDevice, host: bool) -> impl IntoView {
    let index = device.index;
    let users = move || {
        gpu.snapshot.with(|s| match s {
            Some(s) => {
                let users = cd_models::users(index, &s.devices, &s.assignments);
                if users.is_empty() {
                    view! { <span class="faint">"No running container was given this GPU"</span> }.into_any()
                } else {
                    view! {
                        <span class="faint">"Given to"</span>
                        {users.into_iter().take(4).map(|(name, sure)| view! {
                            <span class="badge" title=if sure { "" } else { "Asked for some of the GPUs; the engine chooses which, so it may be this one." }>{if sure { name } else { format!("{name} ?") }}</span>
                        }).collect_view()}
                    }.into_any()
                }
            }
            None => ().into_any(),
        })
    };
    let body = move || {
        let sample = gpu.snapshot.with(|s| s.as_ref().and_then(|s| s.devices.iter().find(|d| d.index == index).cloned()));
        match sample {
            Some(sample) => gpu.history.with(|h| device_charts(h, &sample).into_any()),
            None => view! { <div class="gpu-collecting">"Collecting samples…"</div> }.into_any(),
        }
    };
    let extras = move || gpu.snapshot.with(|s| s.as_ref().and_then(|s| s.devices.iter().find(|d| d.index == index).map(gpu::extras_text)).unwrap_or_default());
    view! {
        <div class="gpu-device">
            <div class="gpu-device-head">
                <strong>{device.name.clone()}</strong>
                <span class="faint">{format!("GPU {} · {}", device.index, fmt::bytes_iec(device.memory_total as f64))}</span>
                <span class="faint num">{extras}</span>
                {(!host).then(|| view! { <span class="gpu-users">{users}</span> })}
            </div>
            {body}
        </div>
    }
}

#[component]
fn GpuUnavailable(report: GpuReport) -> impl IntoView {
    let gpu = use_gpu();
    let bad = !matches!(report.status, GpuStatus::NotDetected);
    view! {
        <div class="card gpu-card slim" style="margin-top:16px">
            <div class="gpu-slim">
                <Icon name="cpu" size=18/>
                <div class="gpu-slim-text">
                    <strong>"GPU"</strong>
                    <span class=if bad { "gpu-bad" } else { "muted" }>{report.summary.clone()}</span>
                </div>
                <button class="btn sm" disabled=move || gpu.checking.get() on:click=move |_| gpu::check(true)>
                    <Icon name="refresh" size=14/>{move || if gpu.checking.get() { "Checking…" } else { "Check for a GPU" }}
                </button>
            </div>
            <details class="gpu-details">
                <summary>"What was checked"</summary>
                <GpuChecks report=report/>
            </details>
        </div>
    }
}

// ----- container stats -----

/// The GPU of one container in its Stats tab: charts when the GPU is the container's alone, otherwise why there are none.
#[component]
pub fn GpuStatsSection(id: String) -> impl IntoView {
    let store = expect_context::<Store>();
    let gpu = use_gpu();
    sync_with_engine(store);
    let request: RwSignal<Option<GpuRequest>> = RwSignal::new(None);
    {
        let id = id.clone();
        Effect::new(move |_| {
            store.refresh_tick.track();
            let id = id.clone();
            leptos::task::spawn_local(async move {
                if let Ok(found) = gpu::container_gpu(&id).await {
                    request.try_set(Some(found));
                }
            });
        });
    }
    gpu::watch_while(move || request.with(|r| r.as_ref().is_some_and(GpuRequest::is_requested)) && gpu.ready().is_some() && !store.stats_paused.get_untracked());

    let running = {
        let id = id.clone();
        move || store.containers.with(|c| c.iter().find(|c| c.id == id).is_some_and(|c| c.state == "running"))
    };
    move || {
        let wanted = request.get().filter(GpuRequest::is_requested)?;
        let note = |text: String| view! { <div class="card"><div class="card-head"><h3>"GPU"</h3><span class="badge">{wanted.describe()}</span></div><p class="gpu-note">{text}</p></div> };
        let Some(report) = gpu.report.get() else {
            return Some(note("Asking the engine about its GPUs…".to_string()).into_any());
        };
        let report = match report {
            Ok(report) if report.ready() => report,
            Ok(report) => {
                return Some(
                    view! {
                        <div class="card">
                            <div class="card-head"><h3>"GPU"</h3><span class="badge">{wanted.describe()}</span></div>
                            <p class="gpu-note">{format!("GPU numbers need a working GPU in the engine. {}", report.summary)}</p>
                            <div class="gpu-actions">
                                <button class="btn sm" disabled=move || gpu.checking.get() on:click=move |_| gpu::check(true)><Icon name="refresh" size=14/>"Check for a GPU"</button>
                            </div>
                        </div>
                    }
                    .into_any(),
                )
            }
            Err(e) => return Some(note(format!("The engine could not be asked about GPUs: {e}")).into_any()),
        };
        if !running() {
            return Some(note("GPU numbers appear while the container runs.".to_string()).into_any());
        }
        let Some(snapshot) = gpu.snapshot.get() else {
            return Some(note("Collecting GPU samples…".to_string()).into_any());
        };
        if !snapshot.error.is_empty() {
            return Some(note(snapshot.error.clone()).into_any());
        }
        Some(match attribution(&id, &snapshot.devices, &snapshot.assignments) {
            GpuAttribution::NoGpu => note("Waiting for the next GPU sample…".to_string()).into_any(),
            GpuAttribution::Unknown { count } => note(gpu::unknown_text(count, snapshot.devices.len())).into_any(),
            GpuAttribution::Devices(scopes) => scopes
                .into_iter()
                .filter_map(|scope| snapshot.devices.iter().find(|d| d.index == scope.index).cloned().map(|sample| (scope, sample)))
                .map(|(scope, sample)| {
                    let text = gpu::scope_text(&scope, report.wsl);
                    let title = format!("GPU {} · {}", sample.index, sample.name);
                    if scope.scope == GpuScope::Exclusive {
                        let charts = gpu.history.with(|h| device_charts(h, &sample));
                        view! {
                            <div class="card">
                                <div class="card-head"><h3>{title}</h3><span class="hint num">{gpu::extras_text(&sample)}</span><span class="badge info" title="The numbers describe the whole GPU, not this container alone.">"device total"</span></div>
                                {charts}
                                <p class="gpu-note">{text}</p>
                            </div>
                        }
                        .into_any()
                    } else {
                        view! {
                            <div class="card">
                                <div class="card-head"><h3>{title}</h3><span class="badge warn">"shared"</span></div>
                                <p class="gpu-note">{text}</p>
                            </div>
                        }
                        .into_any()
                    }
                })
                .collect_view()
                .into_any(),
        })
    }
}

// ----- create dialog -----

const MODES: [(&str, &str); 4] = [("none", "No GPU"), ("all", "All GPUs"), ("devices", "Choose"), ("count", "Number")];

fn mode_of(selection: &GpuSelection) -> &'static str {
    match selection {
        GpuSelection::None => "none",
        GpuSelection::All => "all",
        GpuSelection::Devices(_) => "devices",
        GpuSelection::Count(_) => "count",
    }
}

fn picked(ids: &[String], device: &GpuDevice) -> bool {
    ids.iter().any(|id| *id == device.index.to_string() || id.eq_ignore_ascii_case(&device.uuid))
}

/// Gives a new container GPUs. `disabled` locks the choice, for a container whose devices cannot change.
#[component]
pub fn GpuPicker(value: RwSignal<GpuRequest>, #[prop(optional, into)] disabled: Signal<bool>) -> impl IntoView {
    let store = expect_context::<Store>();
    let gpu = use_gpu();
    sync_with_engine(store);

    let mode = move || value.with(|v| mode_of(&v.selection));
    let choose = move |selection: GpuSelection| {
        let path = gpu.ready().map(|r| r.path).unwrap_or_default();
        value.update(|v| {
            if selection == GpuSelection::None || path == GpuPath::Cdi {
                v.capabilities.clear();
            }
            v.selection = selection;
            v.path = if v.is_requested() { path } else { GpuPath::default() };
        });
    };
    let toggle_device = move |device: GpuDevice, on: bool| {
        let mut ids = value.with_untracked(|v| match &v.selection {
            GpuSelection::Devices(ids) => ids.clone(),
            _ => Vec::new(),
        });
        ids.retain(|id| !picked(std::slice::from_ref(id), &device));
        if on {
            ids.push(device.index.to_string());
        }
        choose(GpuSelection::Devices(ids));
    };
    let toggle_capability = move |name: &'static str, on: bool| {
        value.update(|v| {
            v.capabilities.retain(|c| c != name);
            if on {
                v.capabilities.push(name.to_string());
            }
        })
    };

    let badge = move || match gpu.report.get() {
        None => view! { <span class="badge info">"Checking…"</span> }.into_any(),
        Some(Ok(r)) if r.ready() => view! { <span class="badge ok">{format!("{} available", fmt::count(r.devices.len() as u64, "GPU"))}</span> }.into_any(),
        Some(Ok(r)) if r.status == GpuStatus::NotDetected => view! { <span class="badge">"None detected"</span> }.into_any(),
        Some(Ok(_)) => view! { <span class="badge warn">"Not available"</span> }.into_any(),
        Some(Err(_)) => view! { <span class="badge bad">"Not checked"</span> }.into_any(),
    };
    let devices = move || {
        if mode() != "devices" {
            return None;
        }
        let report = gpu.ready()?;
        let ids = value.with(|v| match &v.selection {
            GpuSelection::Devices(ids) => ids.clone(),
            _ => Vec::new(),
        });
        Some(view! {
            <div class="gpu-pick">
                {report.devices.into_iter().map(|d| {
                    let on = picked(&ids, &d);
                    let label = format!("GPU {} · {} · {}", d.index, d.name, fmt::bytes_iec(d.memory_total as f64));
                    view! {
                        <label class="check" class:disabled=move || disabled.get()>
                            <input type="checkbox" prop:checked=on disabled=move || disabled.get() on:change=move |ev| toggle_device(d.clone(), event_target_checked(&ev))/>
                            <span>{label}</span>
                        </label>
                    }
                }).collect_view()}
            </div>
        })
    };
    let count = move || {
        if mode() != "count" {
            return None;
        }
        let n = value.with(|v| match v.selection {
            GpuSelection::Count(n) => n,
            _ => 1,
        });
        let max = gpu.ready().map(|r| r.devices.len()).unwrap_or(1).max(1);
        let hint = if value.with(|v| v.path == GpuPath::Cdi) { "starting at GPU 0" } else { "the engine picks which" };
        Some(view! {
            <div class="gpu-count">
                <input class="input mono" type="number" min="1" max=max.to_string() prop:value=n.to_string() disabled=move || disabled.get()
                    on:input=move |ev| choose(GpuSelection::Count(event_target_value(&ev).trim().parse().unwrap_or(0)))/>
                <span class="faint">{format!("of {max} · {hint}")}</span>
            </div>
        })
    };
    let capabilities = move || {
        if mode() == "none" || value.with(|v| v.path == GpuPath::Cdi) {
            return None;
        }
        Some(view! {
            <div class="gpu-caps">
                <span class="faint">"Also give the container the driver's"</span>
                {GPU_CAPABILITIES.into_iter().map(|name| {
                    view! {
                        <label class="check" class:disabled=move || disabled.get()>
                            <input type="checkbox" prop:checked=move || value.with(|v| v.capabilities.iter().any(|c| c == name)) disabled=move || disabled.get() on:change=move |ev| toggle_capability(name, event_target_checked(&ev))/>
                            <span>{name}</span>
                        </label>
                    }
                }).collect_view()}
            </div>
        })
    };
    let status = move || match gpu.report.get() {
        None => view! { <p class="gpu-note">"Asking the engine about its GPUs…"</p> }.into_any(),
        Some(Err(e)) => view! { <p class="gpu-note warn">{format!("The engine could not be asked about GPUs: {e}")}</p> }.into_any(),
        Some(Ok(report)) if report.ready() => {
            let path = if report.path == GpuPath::Cdi { "CDI" } else { "the NVIDIA container toolkit" };
            let driver = if report.driver_version.is_empty() { String::new() } else { format!(" · driver {}", report.driver_version) };
            view! { <p class="gpu-note">{format!("Through {path}{driver}. The container sees the whole GPU it is given; its utilization and memory are the GPU's, not the container's.")}</p> }.into_any()
        }
        Some(Ok(report)) => view! {
            <div class="gpu-note warn">
                <p>{report.summary.clone()}</p>
                <div class="gpu-actions">
                    <button class="btn sm" disabled=move || gpu.checking.get() on:click=move |_| gpu::check(true)><Icon name="refresh" size=14/>{move || if gpu.checking.get() { "Checking…" } else { "Check for a GPU" }}</button>
                    <span class="faint">"Starts a short test container that only runs nvidia-smi."</span>
                </div>
                <details class="gpu-details"><summary>"What was checked"</summary><GpuChecks report=report/></details>
            </div>
        }
        .into_any(),
    };

    view! {
        <div class="field span-2 gpu-picker">
            <label class="field-label field-label-row"><span>"GPU"</span>{badge}</label>
            <div class="seg">
                {MODES.into_iter().map(|(key, label)| view! {
                    <button type="button" class=move || if mode() == key { "on" } else { "" } disabled=move || disabled.get() || (key != "none" && gpu.ready().is_none())
                        on:click=move |_| choose(match key {
                            "all" => GpuSelection::All,
                            "devices" => GpuSelection::Devices(gpu.ready().and_then(|r| r.devices.first().map(|d| vec![d.index.to_string()])).unwrap_or_default()),
                            "count" => GpuSelection::Count(1),
                            _ => GpuSelection::None,
                        })>{label}</button>
                }).collect_view()}
            </div>
            {devices}
            {count}
            {capabilities}
            {status}
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(index: u32, uuid: &str) -> GpuDevice {
        GpuDevice { index, uuid: uuid.into(), name: "RTX".into(), memory_total: 1 }
    }

    #[test]
    fn a_picked_gpu_is_found_by_index_or_uuid() {
        let a = device(0, "GPU-aaaa");
        assert!(picked(&["0".into()], &a));
        assert!(picked(&["gpu-AAAA".into()], &a));
        assert!(!picked(&["1".into(), "GPU-bbbb".into()], &a));
    }

    #[test]
    fn modes_follow_the_selection() {
        assert_eq!(mode_of(&GpuSelection::None), "none");
        assert_eq!(mode_of(&GpuSelection::Count(2)), "count");
        assert_eq!(mode_of(&GpuSelection::Devices(vec![])), "devices");
        assert!(MODES.iter().all(|(key, _)| mode_of(&match *key {
            "all" => GpuSelection::All,
            "devices" => GpuSelection::Devices(vec![]),
            "count" => GpuSelection::Count(1),
            _ => GpuSelection::None,
        }) == *key));
    }
}
