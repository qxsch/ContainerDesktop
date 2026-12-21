//! Resources page: engine control (Rancher Desktop, or the full edition's own backend), VM size and its memory and CPU
//! limits: the `.wslconfig` limits on Windows; on macOS the limits of the full edition's Lima VM or of Rancher Desktop.

use crate::api;
use crate::components::*;
use crate::fmt;
use crate::platform;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;

const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

fn rd_badge(phase: RdPhase) -> impl IntoView {
    match phase {
        RdPhase::Running => view! { <span class="badge ok">"Running"</span> }.into_any(),
        RdPhase::Starting => view! { <span class="badge info">"Starting…"</span> }.into_any(),
        RdPhase::Stopping => view! { <span class="badge warn">"Stopping…"</span> }.into_any(),
        RdPhase::Stopped => view! { <span class="badge">"Stopped"</span> }.into_any(),
        RdPhase::NotInstalled => view! { <span class="badge bad">"Not installed"</span> }.into_any(),
        RdPhase::Unknown => view! { <span class="badge">"Unknown"</span> }.into_any(),
    }
}

/// The engine host as it starts a sentence.
fn engine_host(store: Store) -> &'static str {
    if store.rd.with_untracked(|r| r.kind == BackendKind::Bundled) {
        "The built-in backend"
    } else {
        "Rancher Desktop"
    }
}

#[component]
pub fn Resources() -> impl IntoView {
    let store = expect_context::<Store>();
    let kind = Memo::new(move |_| store.rd.with(|r| r.kind));
    // The engine's controls sit on top; the full edition's data disk sits with the virtual disks.
    view! {
        <div class="page">
            {page_head("Resources", "Engine control, memory and CPU limits, disks", ())}
            <div class="stack">
                {move || match kind.get() {
                    BackendKind::Bundled => view! { <BundledCard/> }.into_any(),
                    _ => view! { <RancherCard/> }.into_any(),
                }}
                <UsageCard/>
                <WslCard/>
                {move || (kind.get() == BackendKind::Bundled).then(|| view! { <DataDiskCard/> })}
                <DisksCard/>
            </div>
        </div>
    }
}

/// The full edition's own engine: a WSL 2 distribution on Windows, a Lima VM on macOS, which the app sets up, starts
/// and stops.
#[component]
fn BundledCard() -> impl IntoView {
    let store = expect_context::<Store>();
    let busy = move || store.rd.with(|r| r.busy.is_some() || matches!(r.phase, RdPhase::Starting | RdPhase::Stopping));

    let install_wsl = move |_| {
        store.confirm(
            "Install WSL?",
            "The built-in backend runs in WSL 2. Windows asks for permission, then installs the Windows Subsystem for Linux, which can take a few minutes. Windows may ask you to restart afterwards.",
            "Install WSL",
            false,
            move || {
                store.toast(ToastKind::Info, "Installing WSL…");
                leptos::task::spawn_local(async move {
                    match api::wsl_install().await {
                        Ok(()) => store.toast(ToastKind::Ok, "WSL is installed."),
                        Err(e) => store.toast(ToastKind::Bad, e),
                    }
                    if let Ok(rd) = api::rd_status().await {
                        store.rd.set(rd);
                    }
                });
            },
        );
    };
    let stop = move |_| {
        store.confirm(
            "Stop the backend?",
            "The container engine shuts down and every running container stops. Containers with a restart policy come back when you start it again. Images, containers and volumes are kept.",
            "Stop",
            true,
            move || {
                store.toast(ToastKind::Info, "Stopping the backend…");
                leptos::task::spawn_local(async move {
                    if let Err(e) = api::rd_stop().await {
                        store.toast(ToastKind::Bad, e);
                    }
                });
            },
        );
    };
    let reset = move |_| {
        let run = move |everything: bool| {
            store.toast(ToastKind::Info, if everything { "Resetting the backend…" } else { "Resetting the backend's system…" });
            leptos::task::spawn_local(async move {
                match api::backend_reset(everything).await {
                    Ok(()) if everything => store.toast(ToastKind::Ok, "The backend was reset."),
                    Ok(()) => store.toast(ToastKind::Ok, "The backend's system is being replaced; it starts again with your data."),
                    Err(e) => store.toast(ToastKind::Bad, e),
                }
                if let Ok(rd) = api::rd_status().await {
                    store.rd.set(rd);
                }
                store.reload();
            });
        };
        store.choose(
            "Reset the backend?",
            format!("Both stop the engine first. Your {} files are not touched.", if platform::is_mac() { "Mac's" } else { "Windows" }),
            vec![
                Choice::new(
                    "System only reset",
                    "Replaces the backend's Linux system with a fresh copy from this installation, then starts it again. Images, containers, volumes, the build cache and your engine settings stay on the data disk. Use this when the engine misbehaves.",
                    "Reset system",
                    false,
                    move || run(false),
                ),
                Choice::new(
                    "Full reset",
                    "Deletes the system and the data disk: every image, container, volume and build cache, and your engine settings. The next start sets up an empty backend.",
                    "Reset everything",
                    true,
                    move || run(true),
                ),
            ],
        );
    };

    view! {
        <div class="card rd-card">
            <div class="row-between">
                <div class="cell-main">
                    <span class="rd-logo"><Icon name="power" size=22/></span>
                    <span class="names">
                        <strong>"Container Desktop backend"</strong>
                        <span class="faint">{move || store.rd.with(|r| {
                            if r.needs_wsl { return "WSL 2 is not installed on this PC".to_string(); }
                            let kind = if platform::is_mac() { "built-in Linux VM" } else { "built-in WSL 2 distribution" };
                            if r.version.is_empty() { format!("{}{}", kind[..1].to_uppercase(), &kind[1..]) } else { format!("{} · {kind}", r.version) }
                        })}</span>
                    </span>
                </div>
                <div class="rd-actions">
                    {move || if store.rd.with(|r| r.needs_wsl) {
                        view! { <span class="badge bad">"WSL missing"</span> }.into_any()
                    } else {
                        rd_badge(store.rd.with(|r| r.phase)).into_any()
                    }}
                    {move || {
                        let rd = store.rd.get();
                        if rd.needs_wsl {
                            return view! {
                                <button class="btn primary" disabled=busy on:click=install_wsl><Icon name="download" size=15/>"Install WSL"</button>
                            }.into_any();
                        }
                        let reset_button = (rd.distro_present && rd.phase != RdPhase::Starting).then(|| view! {
                            <button class="btn danger" disabled=busy on:click=reset><Icon name="trash" size=15/>"Reset"</button>
                        });
                        match rd.phase {
                            RdPhase::Stopped | RdPhase::Unknown => view! {
                                {reset_button}
                                <button class="btn primary" disabled=busy on:click=move |_| start_engine(store)><Icon name="play" size=15/>"Start"</button>
                            }.into_any(),
                            RdPhase::Running | RdPhase::Starting => view! {
                                {reset_button}
                                <button class="btn" disabled=busy on:click=stop><Icon name="stop" size=15/>"Stop"</button>
                            }.into_any(),
                            _ => ().into_any(),
                        }
                    }}
                </div>
            </div>
            {move || store.rd.with(|r| r.busy.clone()).map(|text| view! { <div class="rd-note"><span class="spinning"><Icon name="refresh" size=14/></span>{text}</div> })}
            {move || store.rd.with(|r| r.last_error.clone()).map(|e| view! { <div class="form-error" style="margin-top:12px">{e}</div> })}
            {move || store.rd.with(|r| !r.needs_wsl && r.busy.is_none() && !r.distro_present).then(|| view! {
                <div class="rd-note"><Icon name="info" size=14/>{if platform::is_mac() {
                    "The first start sets the backend up: it downloads its Linux system once (a few hundred MB, checked against its published checksum unless this installation carries it), creates the VM and its data disk, and then starts Docker."
                } else {
                    "The first start sets the backend up: it imports its Linux distribution and creates its data disk, which takes a minute or so, and then starts Docker."
                }}</div>
            })}
        </div>
    }
}

/// The full edition's data disk, once the backend has one.
#[component]
fn DataDiskCard() -> impl IntoView {
    let store = expect_context::<Store>();
    let path = Memo::new(move |_| store.rd.with(|r| r.data_disk.as_ref().filter(|_| !r.needs_wsl).map(|d| d.path.clone())));
    move || {
        path.get().map(|path| view! {
            <div class="card rd-card">
                <DataDiskRow/>
                <div class="rd-note"><Icon name="info" size=14/>{format!("Images, containers, volumes and engine settings live on the data disk {path}. Updates and a system only reset keep them; a full reset removes them.")}</div>
            </div>
        })
    }
}

/// The limits the dialog offers: the next few steps above the current one.
fn limit_presets(limit: u64) -> Vec<u64> {
    [64u64, 128, 256, 512, 1024, 2048, 4096].into_iter().filter(|g| g << 30 > limit).take(3).collect()
}

/// The full edition's data disk: how full it is, its limit and the drive it lives on.
#[component]
fn DataDiskRow() -> impl IntoView {
    let store = expect_context::<Store>();
    move || {
        let rd = store.rd.get();
        let disk = rd.data_disk.clone()?;
        let busy = rd.busy.is_some() || matches!(rd.phase, RdPhase::Starting | RdPhase::Stopping);
        let fill = match (disk.used, disk.available) {
            (Some(used), Some(available)) if used + available > 0 => Some((used, available, used as f64 / (used + available) as f64 * 100.0)),
            _ => None,
        };
        let bar = match disk.level {
            DiskLevel::Warn => "bar bad",
            DiskLevel::Notice => "bar warn",
            DiskLevel::Ok => "bar",
        };
        let limit = if disk.limit > 0 { format!("limit {}", gib(disk.limit)) } else { "limit unknown".to_string() };
        let mut facts = vec![format!("The file takes {} on the {}", gib(disk.file_size), platform::drive())];
        if let Some(free) = disk.host_free {
            facts.push(format!("{} free there", gib(free)));
        }
        let can_grow = disk.limit > 0 && !limit_presets(disk.limit).is_empty();
        Some(view! {
            <div class="datadisk">
                <div class="row-between">
                    <span class="names">
                        <strong class="cell-main"><Icon name="disk" size=16/>"Data disk"</strong>
                        <span class="faint">{match fill {
                            Some((used, available, _)) => format!("{} used, {} free · {limit}", gib(used), gib(available)),
                            None => format!("Start the engine to see how full it is · {limit}"),
                        }}</span>
                    </span>
                    {can_grow.then(|| view! {
                        <button class="btn sm" disabled=busy on:click=move |_| store.disk_grow.set(true)><Icon name="plus" size=14/>"Increase limit…"</button>
                    })}
                </div>
                {fill.map(|(_, _, pct)| view! {
                    <div class="meter">
                        <div class=bar><i style=format!("width:{:.1}%", pct.clamp(0.0, 100.0))></i></div>
                        <span class="val">{format!("{pct:.0}%")}</span>
                    </div>
                })}
                <span class="faint datadisk-facts">{facts.join(" · ")}</span>
                {disk.reason.clone().filter(|_| disk.level != DiskLevel::Ok).map(|reason| view! {
                    <div class=if disk.level == DiskLevel::Warn { "rd-note warn" } else { "rd-note" }><Icon name="alert" size=14/>{reason}</div>
                })}
            </div>
        })
    }
}

/// Warns on every page when the full edition's data disk, or the drive under it, is nearly full.
#[component]
pub fn DataDiskBanner() -> impl IntoView {
    let store = expect_context::<Store>();
    let warning = Memo::new(move |_| {
        store.rd.with(|r| {
            r.data_disk.as_ref().filter(|d| r.kind == BackendKind::Bundled && d.level == DiskLevel::Warn).map(|d| (d.cause, d.reason.clone().unwrap_or_default()))
        })
    });
    // A closed warning stays closed while its cause lasts, and comes back once it went away and returns.
    Effect::new(move |_| {
        if warning.get().is_none() {
            store.disk_warning_hidden.set(None);
        }
    });
    move || {
        let (cause, reason) = warning.get()?;
        let key = format!("{cause:?}");
        if store.disk_warning_hidden.get().as_deref() == Some(key.as_str()) {
            return None;
        }
        let drive = cause == Some(DiskCause::WindowsDrive);
        let (title, hint) = if drive {
            (format!("The {} is almost full", platform::drive()), " Free up space on it, or remove images and build cache you no longer need.")
        } else {
            ("The data disk is almost full".to_string(), " Raise its limit, or remove images, containers and build cache you no longer need.")
        };
        Some(view! {
            <div class="banner">
                <Icon name="alert" size=22/>
                <div class="banner-body">
                    <strong>{title}</strong>
                    <span>{reason}{hint}</span>
                </div>
                {(!drive).then(|| view! {
                    <button class="btn primary" on:click=move |_| store.disk_grow.set(true)><Icon name="plus" size=15/>"Increase limit…"</button>
                })}
                <button class="btn" on:click=move |_| store.go(Page::Resources)>"Engine & resources"</button>
                <button class="btn ghost icon-only" title="Hide this warning" on:click=move |_| store.disk_warning_hidden.set(Some(key.clone()))><Icon name="x" size=16/></button>
            </div>
        })
    }
}

/// Raises the full edition's data disk limit. It is never lowered: ext4 could shrink, but only offline and slowly.
#[component]
pub fn GrowDiskDialog() -> impl IntoView {
    let store = expect_context::<Store>();
    let size = RwSignal::new(String::new());
    let close = move || store.disk_grow.set(false);

    move || {
        if !store.disk_grow.get() {
            return None;
        }
        let (disk, running) = store.rd.with_untracked(|r| (r.data_disk.clone(), r.phase == RdPhase::Running));
        let disk = disk?;
        let presets = limit_presets(disk.limit);
        size.set(presets.first().map(|g| g.to_string()).unwrap_or_default());
        let current = disk.limit;
        let (host_free, file_size) = (disk.host_free, disk.file_size);
        let parsed = move || size.get().trim().parse::<u64>().ok().filter(|g| *g > 0 && *g < 1 << 20);
        let problem = move || match parsed() {
            None => Some("Enter the new limit in GiB.".to_string()),
            Some(g) if g << 30 <= current => Some(format!("The new limit has to be above {}.", gib(current))),
            Some(_) => None,
        };
        let short = move || {
            let g = parsed()?;
            let free = host_free?;
            let growth = (g << 30).saturating_sub(file_size);
            (growth > free).then(|| format!("The {} has only {} free, so the disk cannot fill this limit until you free up space there.", platform::drive(), gib(free)))
        };
        let submit = move || {
            let Some(g) = parsed().filter(|_| problem().is_none()) else { return };
            store.disk_grow.set(false);
            store.toast(ToastKind::Info, format!("Raising the data disk's limit to {g} GiB…"));
            leptos::task::spawn_local(async move {
                if let Err(e) = api::backend_grow_data_disk(g).await {
                    store.toast(ToastKind::Bad, e);
                }
                if let Ok(rd) = api::rd_status().await {
                    store.rd.set(rd);
                }
            });
        };
        let used = match (disk.used, disk.available) {
            (Some(used), Some(available)) => format!("{} used, {} free", gib(used), gib(available)),
            _ => format!("the file takes {}", gib(disk.file_size)),
        };
        Some(view! {
            <div class="modal-wrap" on:click=move |_| close()>
                <div class="modal mid narrow" on:click=|ev| ev.stop_propagation()>
                    <div class="modal-head">
                        <h3>"Increase the data disk's limit"</h3>
                        <button class="btn ghost icon-only" title="Close (Esc)" on:click=move |_| close()><Icon name="x" size=18/></button>
                    </div>
                    <div class="modal-body pad">
                        <p class="muted">{format!("The limit is {} now ({used}).", gib(current))}</p>
                        <div class="field">
                            <label class="field-label">"New limit"</label>
                            <div class="grow-sizes">
                                <div class="seg">
                                    {presets.into_iter().map(|g| view! {
                                        <button class=move || if parsed() == Some(g) { "on" } else { "" } on:click=move |_| size.set(g.to_string())>{format!("{g} GiB")}</button>
                                    }).collect_view()}
                                </div>
                                <span class="grow-custom">
                                    <input class="input" type="number" min="1" step="1" prop:value=move || size.get() on:input=move |ev| size.set(event_target_value(&ev))
                                        on:keydown=move |ev| if ev.key() == "Enter" { submit() }/>
                                    <span class="faint">"GiB"</span>
                                </span>
                            </div>
                            <p class="field-hint">"The disk is dynamic: a higher limit takes no space by itself, its file only grows as images, containers and volumes need it. The limit cannot be lowered again."</p>
                        </div>
                        {move || short().map(|text| view! { <div class="rd-note warn"><Icon name="alert" size=14/>{text}</div> })}
                        <div class="rd-note"><Icon name="info" size=14/>{if running {
                            "The engine restarts for this: running containers stop, and those with a restart policy start again."
                        } else {
                            "The disk takes the new limit when the engine starts next."
                        }}</div>
                        {move || problem().filter(|_| !size.get().trim().is_empty()).map(|e| view! { <div class="form-error">{e}</div> })}
                    </div>
                    <div class="modal-actions pad">
                        <button class="btn" on:click=move |_| close()>"Cancel"</button>
                        <button class="btn primary" disabled=move || problem().is_some() on:click=move |_| submit()>"Increase limit"</button>
                    </div>
                </div>
            </div>
        })
    }
}

#[component]
fn RancherCard() -> impl IntoView {
    let store = expect_context::<Store>();
    let busy = move || store.rd.with(|r| r.busy.is_some() || matches!(r.phase, RdPhase::Starting | RdPhase::Stopping));

    view! {
        <div class="card rd-card">
            <div class="row-between">
                <div class="cell-main">
                    <span class="rd-logo"><Icon name="power" size=22/></span>
                    <span class="names">
                        <strong>"Rancher Desktop"</strong>
                        <span class="faint">{move || store.rd.with(|r| {
                            if !r.installed { return "Not found on this PC".to_string(); }
                            let engine = r.container_engine.clone().filter(|e| !e.is_empty()).map(|e| format!(" · engine {e}")).unwrap_or_default();
                            let version = if r.version.is_empty() { String::new() } else { format!("v{}", r.version.trim_start_matches('v')) };
                            format!("{version}{engine}")
                        })}</span>
                    </span>
                </div>
                <div class="rd-actions">
                    {move || rd_badge(store.rd.with(|r| r.phase))}
                    {move || {
                        let rd = store.rd.get();
                        match rd.phase {
                            RdPhase::Stopped | RdPhase::Unknown if rd.installed => view! {
                                <button class="btn primary" disabled=busy on:click=move |_| start_engine(store)><Icon name="play" size=15/>"Start"</button>
                            }.into_any(),
                            RdPhase::Running | RdPhase::Starting => view! {
                                <button class="btn" disabled=busy on:click=move |_| {
                                    store.confirm(
                                        "Stop Rancher Desktop?",
                                        "The container engine shuts down and every running container stops. Containers with a restart policy come back when you start it again.",
                                        "Stop",
                                        true,
                                        move || {
                                            store.toast(ToastKind::Info, "Stopping Rancher Desktop…");
                                            leptos::task::spawn_local(async move {
                                                if let Err(e) = api::rd_stop().await {
                                                    store.toast(ToastKind::Bad, e);
                                                }
                                            });
                                        },
                                    );
                                }><Icon name="stop" size=15/>"Stop"</button>
                            }.into_any(),
                            RdPhase::NotInstalled => view! {
                                <button class="btn" on:click=move |_| { leptos::task::spawn_local(async move { let _ = api::open_url("https://rancherdesktop.io").await; }); }><Icon name="external" size=15/>"Get Rancher Desktop"</button>
                            }.into_any(),
                            _ => ().into_any(),
                        }
                    }}
                </div>
            </div>
            {move || store.rd.with(|r| r.busy.clone()).map(|text| view! { <div class="rd-note"><span class="spinning"><Icon name="refresh" size=14/></span>{text}</div> })}
            {move || store.rd.with(|r| r.last_error.clone()).map(|e| view! { <div class="form-error" style="margin-top:12px">{e}</div> })}
            {move || {
                let rd = store.rd.get();
                match rd.container_engine.as_deref() {
                    Some(engine) if !engine.is_empty() && engine != "moby" => Some(view! {
                        <div class="rd-note warn"><Icon name="alert" size=15/>"Rancher Desktop is using the containerd engine. Container Desktop needs the Docker-compatible one: open Rancher Desktop, go to Preferences, Container Engine, and choose dockerd (moby)."</div>
                    }),
                    _ => None,
                }
            }}
        </div>
    }
}

#[component]
fn UsageCard() -> impl IntoView {
    let store = expect_context::<Store>();
    view! {
        <div class="card">
            <div class="card-head"><h3>"Engine VM"</h3><span class="hint">"what the Linux VM offers to containers"</span></div>
            {move || {
                let Some(info) = store.status.with(|s| s.info.clone()).filter(|_| store.connected()) else {
                    return view! { <p class="muted">"Connect to an engine to see live numbers."</p> }.into_any();
                };
                let wsl = store.wsl.get();
                let (host_cpus, host_mem) = wsl.as_ref().map(|w| (w.host_cpus, w.host_memory)).unwrap_or((0, 0));
                let (cpu_used, mem_used) = store.stats.with(|s| (s.values().map(|c| c.cpu_percent).sum::<f64>(), s.values().map(|c| c.mem_usage).sum::<u64>()));
                let cpu_pct = if info.ncpu > 0 { cpu_used / (info.ncpu as f64 * 100.0) * 100.0 } else { 0.0 };
                let mem_pct = if info.mem_total > 0 { mem_used as f64 / info.mem_total as f64 * 100.0 } else { 0.0 };
                view! {
                    <div class="usage-grid">
                        <div>
                            <div class="row-between"><span class="cell-main"><Icon name="cpu" size=16/>"CPU"</span><span class="muted">{format!("{} of {} host CPUs", info.ncpu, if host_cpus > 0 { host_cpus.to_string() } else { "?".to_string() })}</span></div>
                            {meter_neutral(cpu_pct, format!("{:.0}%", cpu_pct.min(100.0)))}
                            <span class="faint" style="font-size:12px">{format!("Containers use {:.1} of {} cores", cpu_used / 100.0, info.ncpu)}</span>
                        </div>
                        <div>
                            <div class="row-between"><span class="cell-main"><Icon name="memory" size=16/>"Memory"</span><span class="muted">{format!("{} of {} host memory", fmt::bytes_iec(info.mem_total as f64), if host_mem > 0 { fmt::bytes_iec(host_mem as f64) } else { "?".to_string() })}</span></div>
                            {meter_neutral(mem_pct, format!("{:.0}%", mem_pct.min(100.0)))}
                            <span class="faint" style="font-size:12px">{format!("Containers use {} of {}", fmt::bytes_iec(mem_used as f64), fmt::bytes_iec(info.mem_total as f64))}</span>
                        </div>
                    </div>
                }.into_any()
            }}
        </div>
    }
}

/// Slider with an "automatic" switch; `auto` means the key is left out of `.wslconfig` (on macOS: the app picks).
#[allow(clippy::too_many_arguments)]
fn limit_row(
    icon: &'static str,
    title: &'static str,
    hint: &'static str,
    auto: RwSignal<bool>,
    value: RwSignal<f64>,
    (min, max, step): (f64, f64, f64),
    unit: &'static str,
    auto_label: String,
) -> impl IntoView {
    view! {
        <div class="limit-row">
            <div class="limit-head">
                <span class="names"><strong class="cell-main"><Icon name=icon size=16/>{title}</strong><span class="faint">{hint}</span></span>
                <label class="auto-toggle">
                    <span class="faint">{format!("Automatic ({auto_label})")}</span>
                    <button class=move || if auto.get() { "switch on" } else { "switch" } on:click=move |_| auto.update(|a| *a = !*a)></button>
                </label>
            </div>
            <div class="limit-slider">
                <input type="range" min=min.to_string() max=max.to_string() step=step.to_string()
                    prop:value=move || value.get().to_string()
                    disabled=move || auto.get()
                    on:input=move |ev| { if let Ok(v) = event_target_value(&ev).parse::<f64>() { value.set(v); } }/>
                <span class=move || if auto.get() { "limit-value off" } else { "limit-value" }>{move || if auto.get() { "auto".to_string() } else if step < 1.0 { format!("{:.1} {unit}", value.get()) } else { format!("{:.0} {unit}", value.get()) }}</span>
            </div>
        </div>
    }
}

#[component]
fn WslCard() -> impl IntoView {
    let store = expect_context::<Store>();

    let mem_auto = RwSignal::new(true);
    let mem = RwSignal::new(4.0);
    let cpu_auto = RwSignal::new(true);
    let cpu = RwSignal::new(2.0);
    let swap_auto = RwSignal::new(true);
    let swap = RwSignal::new(0.0);
    let reclaim = RwSignal::new(String::new());
    let sparse = RwSignal::new(String::new());
    let synced = RwSignal::new(false);
    let working = RwSignal::new(false);

    // Only changes when the host numbers do, so a periodic refresh never rebuilds the sliders mid-drag.
    let host = Memo::new(move |_| store.wsl.with(|w| w.as_ref().map(|r| (r.host_cpus, r.host_memory)).unwrap_or((0, 0))));
    let loaded = Memo::new(move |_| store.wsl.with(|w| w.is_some()));
    let editable = Memo::new(move |_| store.wsl.with(|w| w.as_ref().is_some_and(|r| r.editable)));
    // What "automatic" means, when the app rather than WSL picks it (macOS).
    let auto_picks = Memo::new(move |_| store.wsl.with(|w| w.as_ref().map(|r| (r.auto_processors, r.auto_memory_mb)).unwrap_or((None, None))));
    let mac = platform::is_mac();
    let bundled = move || store.rd.with(|r| r.kind == BackendKind::Bundled);

    Effect::new(move |_| {
        let Some(res) = store.wsl.get() else { return };
        if synced.get_untracked() {
            return;
        }
        let s = &res.settings;
        let host_gb = (res.host_memory as f64 / GIB).max(1.0);
        mem_auto.set(s.memory_mb.is_none());
        let auto_gb = res.auto_memory_mb.map(|m| m as f64 / 1024.0).unwrap_or((host_gb / 2.0).floor().max(2.0));
        mem.set(s.memory_mb.map(|m| m as f64 / 1024.0).unwrap_or(auto_gb));
        cpu_auto.set(s.processors.is_none());
        cpu.set(s.processors.map(|p| p as f64).unwrap_or(res.auto_processors.unwrap_or(res.host_cpus.max(1)) as f64));
        swap_auto.set(s.swap_mb.is_none());
        swap.set(s.swap_mb.map(|m| m as f64 / 1024.0).unwrap_or((host_gb / 4.0).floor()));
        reclaim.set(s.auto_memory_reclaim.clone().unwrap_or_default());
        sparse.set(match s.sparse_vhd {
            Some(true) => "on".to_string(),
            Some(false) => "off".to_string(),
            None => String::new(),
        });
        synced.set(true);
    });

    let current = move || WslSettings {
        memory_mb: (!mem_auto.get()).then(|| (mem.get() * 1024.0).round() as u64),
        processors: (!cpu_auto.get()).then(|| cpu.get().round() as u32),
        swap_mb: (!swap_auto.get()).then(|| (swap.get() * 1024.0).round() as u64),
        auto_memory_reclaim: Some(reclaim.get()).filter(|r| !r.is_empty()),
        sparse_vhd: match sparse.get().as_str() {
            "on" => Some(true),
            "off" => Some(false),
            _ => None,
        },
    };
    let changed = Memo::new(move |_| store.wsl.with(|w| w.as_ref().map(|r| r.settings != current()).unwrap_or(false)));

    let save = move |restart: bool| {
        let settings = current();
        working.set(true);
        leptos::task::spawn_local(async move {
            let result = if restart { api::wsl_apply(&settings).await } else { api::wsl_save(&settings).await };
            match result {
                Ok(()) if restart => store.toast(ToastKind::Info, "Saved. Restarting the engine to apply the limits…"),
                Ok(()) if mac && bundled() => store.toast(ToastKind::Ok, "Saved. The limits apply when the VM starts next."),
                Ok(()) if mac => store.toast(ToastKind::Info, "Saved. Rancher Desktop restarts its VM to apply the limits…"),
                Ok(()) => store.toast(ToastKind::Ok, "Saved to .wslconfig. The limits apply the next time WSL restarts."),
                Err(e) => store.toast(ToastKind::Bad, e),
            }
            synced.set(false);
            working.set(false);
            store.reload();
        });
    };

    view! {
        <div class="card">
            <div class="card-head">
                <h3>"Memory and CPU limits"</h3>
                <span class="hint">{move || store.wsl.with(|w| w.as_ref().map(|r| {
                    if mac { [r.wsl_version.as_str(), r.config_path.as_str()].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" · ") } else { format!("{} · WSL {}", r.config_path, r.wsl_version) }
                }).unwrap_or_default())}</span>
            </div>
            {move || {
                if !loaded.get() {
                    return skeleton_rows(4).into_any();
                }
                if !editable.get() {
                    let note = store.wsl.with(|w| w.as_ref().and_then(|r| r.note.clone())).unwrap_or_default();
                    return view! { <p class="muted">{note}</p> }.into_any();
                }
                view! {
                    <p class="muted" style="margin-bottom:6px">{move || if mac {
                        let note = store.wsl.with(|w| w.as_ref().and_then(|r| r.note.clone()));
                        if bundled() {
                            "The built-in backend runs in one Linux VM. These limits are kept by Container Desktop and apply when the VM starts.".to_string()
                        } else {
                            note.unwrap_or_default()
                        }
                    } else {
                        format!("{} runs in one WSL 2 VM. These limits are written to your .wslconfig and shared by every WSL distribution on this PC.", engine_host(store))
                    }}</p>
                    {move || {
                        let (host_cpus, host_mem) = host.get();
                        let host_gb = (host_mem as f64 / GIB).floor().max(2.0);
                        let (auto_cpus, auto_mb) = auto_picks.get();
                        let mem_label = auto_mb.map(|m| format!("{} GB", m / 1024)).unwrap_or_else(|| format!("{} GB", (host_gb / 2.0).floor()));
                        let cpu_label = auto_cpus.map(|n| n.to_string()).unwrap_or_else(|| format!("all {host_cpus}"));
                        view! {
                            {limit_row("memory", "Memory", "Upper bound for the whole VM", mem_auto, mem, (1.0, host_gb, if mac { 1.0 } else { 0.5 }), "GB", mem_label)}
                            {limit_row("cpu", "Processors", "Logical CPUs the VM can use", cpu_auto, cpu, (1.0, host_cpus.max(1) as f64, 1.0), "CPUs", cpu_label)}
                            {(!mac).then(|| limit_row("disk", "Swap", "Disk space used when memory runs out", swap_auto, swap, (0.0, (host_gb / 2.0).max(1.0), 0.5), "GB", format!("{} GB", (host_gb / 4.0).floor())))}
                        }
                    }}
                    {(!mac).then(|| view! {
                    <div class="limit-row">
                        <div class="limit-head">
                            <span class="names"><strong class="cell-main"><Icon name="gauge" size=16/>"Give memory back to Windows"</strong><span class="faint">"Lets WSL return unused memory instead of holding on to it"</span></span>
                            <select class="input" prop:value=move || reclaim.get() on:change=move |ev| reclaim.set(event_target_value(&ev))>
                                <option value="">"WSL default"</option>
                                <option value="gradual">"Gradual (recommended)"</option>
                                <option value="dropcache">"Drop cache"</option>
                                <option value="disabled">"Off"</option>
                            </select>
                        </div>
                    </div>
                    })}
                    // WSL makes only the disks it creates itself sparse; the full edition's disks are Container Desktop's
                    // own, so there the setting would change nothing of its engine. It is still kept in .wslconfig.
                    {move || (!mac && store.rd.with(|r| r.kind) != BackendKind::Bundled).then(|| view! {
                        <div class="limit-row">
                            <div class="limit-head">
                                <span class="names"><strong class="cell-main"><Icon name="disk" size=16/>"Sparse virtual disks"</strong><span class="faint">"New disks shrink automatically when files are deleted"</span></span>
                                <select class="input" prop:value=move || sparse.get() on:change=move |ev| sparse.set(event_target_value(&ev))>
                                    <option value="">"WSL default"</option>
                                    <option value="on">"On"</option>
                                    <option value="off">"Off"</option>
                                </select>
                            </div>
                        </div>
                    })}
                    <div class="limit-foot">
                        <span class="faint">{move || if changed.get() { "Unsaved changes" } else if mac { "Matches the saved limits" } else { "Matches your .wslconfig" }}</span>
                        <span style="display:inline-flex;gap:10px">
                            {move || (!mac || bundled()).then(|| view! {
                                <button class="btn" disabled=move || working.get() || !changed.get() on:click=move |_| save(false)><Icon name="save" size=15/>"Save"</button>
                            })}
                            <button class="btn primary" disabled=move || working.get() || !changed.get() on:click=move |_| {
                                store.confirm(
                                    "Apply and restart the engine?",
                                    if mac {
                                        format!("{} restarts its VM so the new limits take effect. Running containers stop and restart automatically only if they have a restart policy.", engine_host(store))
                                    } else {
                                        format!("{} and every WSL distribution shut down so the new limits take effect. Running containers stop and restart automatically only if they have a restart policy.", engine_host(store))
                                    },
                                    "Save and restart",
                                    true,
                                    move || save(true),
                                );
                            }><Icon name="restart" size=15/>"Save and restart engine"</button>
                        </span>
                    </div>
                }.into_any()
            }}
        </div>
    }
}

#[component]
fn DisksCard() -> impl IntoView {
    let store = expect_context::<Store>();
    view! {
        <div class="card">
            <div class="card-head"><h3>"Virtual disks"</h3><span class="hint">{if platform::is_mac() { "disk images of the engine's VM on this Mac" } else { "WSL disk images on this PC" }}</span></div>
            {move || match store.wsl.get() {
                None => skeleton_rows(2).into_any(),
                Some(w) if w.disks.is_empty() => view! { <p class="muted">{if platform::is_mac() { "No disk images of the container engine's VM were found." } else { "No WSL disk images of the container engine were found." }}</p> }.into_any(),
                Some(w) => view! {
                    <div style="display:grid;gap:8px">
                        {w.disks.into_iter().map(|d| {
                            let reveal = d.path.clone();
                            view! {
                                <div class="card row-between disk-row" style="padding:10px 14px">
                                    <span class="names"><strong>{d.name.clone()}</strong><span class="mono faint" style="font-size:12px">{d.path.clone()}</span></span>
                                    <span class="cell-main">
                                        <span class="chip tone-slate">{fmt::bytes_iec(d.size as f64)}</span>
                                        <button class="btn ghost icon-only sm" title=format!("Show in {}", platform::file_manager()) on:click=move |_| {
                                            let path = reveal.clone();
                                            leptos::task::spawn_local(async move { let _ = api::reveal_path(&path).await; });
                                        }><Icon name="folder" size=15/></button>
                                    </span>
                                </div>
                            }
                        }).collect_view()}
                    </div>
                }.into_any(),
            }}
        </div>
    }
}
