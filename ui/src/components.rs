//! Shared building blocks and the app shell (sidebar, status bar, toasts, modal, banner).

use crate::fmt;
use crate::icons;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;

#[component]
pub fn Icon(name: &'static str, #[prop(default = 18)] size: u32) -> impl IntoView {
    view! { <span class="icon" inner_html=icons::svg(name, size)></span> }
}

pub fn page_head(title: &'static str, subtitle: impl IntoView + 'static, actions: impl IntoView + 'static) -> impl IntoView {
    view! {
        <div class="page-head">
            <div class="page-title">
                <h1>{title}</h1>
                <p>{subtitle}</p>
            </div>
            <div class="page-actions">{actions}</div>
        </div>
    }
}

pub fn empty_state(icon: &'static str, title: &'static str, text: impl IntoView + 'static) -> impl IntoView {
    view! {
        <div class="empty">
            <span class="icon"><Icon name=icon size=26/></span>
            <h3>{title}</h3>
            <div>{text}</div>
        </div>
    }
}

pub fn skeleton_rows(n: usize) -> impl IntoView {
    view! {
        <div style="padding:18px;display:grid;gap:14px">
            {(0..n).map(|i| view! { <div class="skeleton" style=format!("width:{}%", 92 - (i * 13) % 40)></div> }).collect_view()}
        </div>
    }
}

/// A small percentage bar without threshold colours, for per-container values.
pub fn meter_neutral(pct: f64, label: String) -> impl IntoView {
    view! {
        <div class="meter">
            <div class="bar"><i style=format!("width:{:.1}%", pct.clamp(0.0, 100.0))></i></div>
            <span class="val">{label}</span>
        </div>
    }
}

#[component]
pub fn Kpi(
    icon: &'static str,
    label: &'static str,
    #[prop(into)] value: Signal<String>,
    #[prop(into)] unit: Signal<String>,
    #[prop(into)] sub: Signal<String>,
    #[prop(into)] spark: Signal<String>,
) -> impl IntoView {
    view! {
        <div class="card kpi has-spark">
            <div class="kpi-top"><Icon name=icon size=16/>{label}</div>
            <div class="kpi-value">{move || value.get()}<small>{move || unit.get()}</small></div>
            <div class="kpi-sub">{move || sub.get()}</div>
            <div class="kpi-spark" style="color:var(--accent)" inner_html=move || spark.get()></div>
        </div>
    }
}

// ---------------------------------------------------------------- shell

fn nav_item(store: Store, page: Page, icon: &'static str, label: &'static str, badge: Option<Signal<String>>) -> impl IntoView {
    view! {
        <button
            class=move || if store.page.get() == page { "nav-item active" } else { "nav-item" }
            title=label
            on:click=move |_| store.go(page)
        >
            <Icon name=icon size=19/>
            <span class="label">{label}</span>
            {badge.map(|b| view! { <span class="nav-badge">{move || b.get()}</span> })}
        </button>
    }
}

#[component]
pub fn Sidebar() -> impl IntoView {
    let store = expect_context::<Store>();
    let running = Signal::derive(move || {
        let total = store.containers.with(|c| c.len());
        format!("{}/{}", store.running_count(), total)
    });
    let images = Signal::derive(move || store.status.with(|s| s.info.as_ref().map(|i| i.images).unwrap_or(0)).to_string());

    let (engine_title, engine_sub) = (
        Signal::derive(move || {
            store.status.with(|s| match (&s.info, s.connected) {
                (Some(i), true) => product(i).to_string(),
                (_, true) => "Connecting…".to_string(),
                _ => "Engine offline".to_string(),
            })
        }),
        Signal::derive(move || {
            store.status.with(|s| match &s.info {
                Some(i) if s.connected => format!("Docker {} · {}", i.server_version, s.context),
                _ => "Not connected".to_string(),
            })
        }),
    );

    view! {
        <aside class="sidebar">
            <div class="brand">
                <span inner_html=icons::LOGO></span>
                <div class="brand-text"><strong>"Container Desktop"</strong><span>"Local container workspace"</span></div>
            </div>
            <nav class="nav">
                <div class="nav-label">"Workspace"</div>
                {nav_item(store, Page::Overview, "dashboard", "Overview", None)}
                {nav_item(store, Page::Containers, "box", "Containers", Some(running))}
                {nav_item(store, Page::Images, "layers", "Images", Some(images))}
                {nav_item(store, Page::Volumes, "database", "Volumes", None)}
                {nav_item(store, Page::Networks, "network", "Networks", None)}
                <div class="nav-label">"Build"</div>
                {nav_item(store, Page::Builds, "hammer", "Builds & cache", None)}
                <div class="nav-label">"System"</div>
                {nav_item(store, Page::Settings, "sliders", "Settings", None)}
            </nav>
            <div class="sidebar-foot">
                <button class="engine-pill" title="Engine settings" on:click=move |_| store.go(Page::Settings)>
                    <span class=move || if store.connected() { "dot ok" } else { "dot bad" }></span>
                    <span class="engine-text"><strong>{move || engine_title.get()}</strong><span>{move || engine_sub.get()}</span></span>
                </button>
                <div class="foot-actions">
                    <button class="btn ghost icon-only" title="Toggle theme" on:click=move |_| toggle_theme(store)>
                        {move || view! { <Icon name=if store.theme.get() == Theme::Light { "moon" } else { "sun" } size=18/> }}
                    </button>
                    <button class="btn ghost icon-only" title="Collapse sidebar" on:click=move |_| {
                        let next = !store.collapsed.get_untracked();
                        store.collapsed.set(next);
                        save_pref("cd.collapsed", if next { "1" } else { "0" });
                    }>
                        <Icon name="sidebar" size=18/>
                    </button>
                </div>
            </div>
        </aside>
    }
}

pub fn toggle_theme(store: Store) {
    let next = match store.theme.get_untracked() {
        Theme::Light => Theme::Dark,
        _ => Theme::Light,
    };
    set_theme(store, next);
}

pub fn set_theme(store: Store, theme: Theme) {
    store.theme.set(theme);
    save_pref("cd.theme", theme.key());
}

pub fn set_accent(store: Store, index: usize) {
    store.accent.set(index);
    save_pref("cd.accent", &index.to_string());
}

#[component]
pub fn StatusBar() -> impl IntoView {
    let store = expect_context::<Store>();
    let totals = Memo::new(move |_| {
        store.stats.with(|m| {
            m.values().fold((0.0, 0u64, 0.0, 0.0), |a, c| (a.0 + c.cpu_percent, a.1 + c.mem_usage, a.2 + c.net_rx_bps, a.3 + c.net_tx_bps))
        })
    });
    let ncpu = move || store.status.with(|s| s.info.as_ref().map(|i| i.ncpu).unwrap_or(1)).max(1) as f64;
    let demo = !crate::api::is_tauri();

    view! {
        <footer class="statusbar">
            <span class="stat">
                <span class=move || if store.connected() { "dot ok" } else { "dot bad" }></span>
                {move || if store.connected() { format!("Connected · {}", store.status.with(|s| s.context.clone())) } else { "Disconnected".to_string() }}
            </span>
            {demo.then(|| view! { <span class="badge warn">"Demo data"</span> })}
            <span class="grow"></span>
            <span class="stat"><Icon name="box" size=14/><b>{move || store.running_count()}</b>" running"</span>
            <span class="stat"><Icon name="cpu" size=14/><b>{move || fmt::percent(totals.get().0 / ncpu())}</b></span>
            <span class="stat"><Icon name="memory" size=14/><b>{move || fmt::bytes_iec(totals.get().1 as f64)}</b></span>
            <span class="stat"><Icon name="arrow-down" size=14/><b>{move || fmt::rate(totals.get().2)}</b></span>
            <span class="stat"><Icon name="arrow-up" size=14/><b>{move || fmt::rate(totals.get().3)}</b></span>
        </footer>
    }
}

#[component]
pub fn Toasts() -> impl IntoView {
    let store = expect_context::<Store>();
    view! {
        <div class="toasts">
            <For each=move || store.toasts.get() key=|t| t.id let:toast>
                <div class=match toast.kind { ToastKind::Ok => "toast ok", ToastKind::Bad => "toast bad", ToastKind::Info => "toast info" }>
                    <Icon name=match toast.kind { ToastKind::Ok => "check", ToastKind::Bad => "alert", ToastKind::Info => "info" } size=18/>
                    <span>{toast.text.clone()}</span>
                </div>
            </For>
        </div>
    }
}

#[component]
pub fn ConfirmModal() -> impl IntoView {
    let store = expect_context::<Store>();
    move || {
        store.confirm.get().map(|c| {
            let on_confirm = c.on_confirm;
            view! {
                <div class="modal-wrap" on:click=move |_| store.confirm.set(None)>
                    <div class="modal" on:click=|ev| ev.stop_propagation()>
                        <h3>{c.title.clone()}</h3>
                        <p>{c.message.clone()}</p>
                        <div class="modal-actions">
                            <button class="btn" on:click=move |_| store.confirm.set(None)>"Cancel"</button>
                            <button class=if c.danger { "btn danger" } else { "btn primary" } on:click=move |_| {
                                store.confirm.set(None);
                                on_confirm.run(());
                            }>{c.label.clone()}</button>
                        </div>
                    </div>
                </div>
            }
        })
    }
}

#[component]
pub fn EngineBanner() -> impl IntoView {
    let store = expect_context::<Store>();
    move || {
        let status = store.status.get();
        (!status.connected).then(|| {
            let detail = status.error.clone().unwrap_or_else(|| "Looking for a running container engine…".to_string());
            view! {
                <div class="banner">
                    <Icon name="alert" size=22/>
                    <div class="banner-body">
                        <strong>"No container engine is reachable"</strong>
                        <span>{detail}" Start Rancher Desktop (or another Docker-compatible engine) and this view connects automatically."</span>
                    </div>
                    <button class="btn" on:click=move |_| store.go(Page::Settings)>"Engine settings"</button>
                </div>
            }
        })
    }
}

// ---------------------------------------------------------------- helpers shared by pages

/// Container name → short label for legends and lists.
pub fn container_label(c: &ContainerSummary) -> String {
    match (&c.compose_project, &c.compose_service) {
        (Some(_), Some(service)) => service.clone(),
        _ => c.name.clone(),
    }
}

pub fn state_badge(state: &str, status: &str) -> impl IntoView {
    let class = match state {
        "running" => "badge ok",
        "paused" => "badge warn",
        "restarting" => "badge info",
        "dead" => "badge bad",
        _ => "badge",
    };
    let text = if state == "exited" {
        status
            .strip_prefix("Exited (")
            .and_then(|rest| rest.split(')').next())
            .filter(|code| *code != "0")
            .map(|code| format!("Exited ({code})"))
            .unwrap_or_else(|| "Exited".to_string())
    } else {
        let mut s = state.to_string();
        if let Some(first) = s.get_mut(0..1) {
            first.make_ascii_uppercase();
        }
        s
    };
    view! { <span class=class><span class=format!("dot {state}") style="width:7px;height:7px;animation:none"></span>{text}</span> }
}

pub fn port_chips(ports: &[PortMapping], max: usize) -> impl IntoView {
    let published: Vec<PortMapping> = {
        let mut seen = std::collections::HashSet::new();
        ports
            .iter()
            .filter(|p| p.public_port.is_some())
            .filter(|p| seen.insert((p.public_port, p.private_port, p.proto.clone())))
            .cloned()
            .collect()
    };
    let extra = published.len().saturating_sub(max);
    let chips = published
        .into_iter()
        .take(max)
        .map(|p| {
            let public = p.public_port.unwrap_or(0);
            let url = format!("http://localhost:{public}");
            let title = format!("Open {url}");
            view! {
                <button class="chip link" title=title on:click=move |ev| {
                    ev.stop_propagation();
                    let url = url.clone();
                    leptos::task::spawn_local(async move {
                        let _ = crate::api::open_url(&url).await;
                    });
                }>{format!("{public}→{}", p.private_port)}</button>
            }
        })
        .collect_view();
    view! {
        <span style="display:inline-flex;gap:6px;flex-wrap:wrap">
            {chips}
            {(extra > 0).then(|| view! { <span class="chip">{format!("+{extra}")}</span> })}
        </span>
    }
}
