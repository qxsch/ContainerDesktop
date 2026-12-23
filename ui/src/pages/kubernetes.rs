//! Kubernetes page: opt-in single-node k3s cluster that can be stopped or removed completely.

use crate::api;
use crate::components::*;
use crate::fmt;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;
use std::time::Duration;

const EXAMPLE_YAML: &str = "apiVersion: apps/v1
kind: Deployment
metadata:
  name: hello
spec:
  replicas: 2
  selector:
    matchLabels:
      app: hello
  template:
    metadata:
      labels:
        app: hello
    spec:
      containers:
        - name: web
          image: nginx:alpine
          ports:
            - containerPort: 80
---
apiVersion: v1
kind: Service
metadata:
  name: hello
spec:
  type: NodePort
  selector:
    app: hello
  ports:
    - port: 80
      nodePort: 30080
";

#[derive(Clone, Copy, PartialEq, Eq)]
enum KTab {
    Pods,
    Deployments,
    Services,
    Nodes,
    Graph,
    Helm,
}

/// Runs a cluster operation, toasts its outcome and refreshes.
fn op(store: Store, busy: RwSignal<bool>, done: &'static str, fut: impl std::future::Future<Output = Result<(), String>> + 'static) {
    busy.set(true);
    leptos::task::spawn_local(async move {
        match fut.await {
            Ok(()) if !done.is_empty() => store.toast(ToastKind::Ok, done),
            Ok(()) => {}
            Err(e) => store.toast(ToastKind::Bad, e),
        }
        busy.set(false);
        store.reload();
    });
}

fn phase_badge(phase: &str) -> impl IntoView {
    let class = match phase {
        "Running" | "Succeeded" => "badge ok",
        "Pending" | "ContainerCreating" => "badge warn",
        "Failed" | "Error" | "CrashLoopBackOff" => "badge bad",
        _ => "badge",
    };
    view! { <span class=class>{phase.to_string()}</span> }
}

/// The installable k3s versions, shared by the version picker and the upgrade card.
#[derive(Clone, Copy)]
struct Releases {
    list: RwSignal<Option<KubeReleases>>,
    checking: RwSignal<bool>,
}

impl Releases {
    fn load(self, store: Store, refresh: bool) {
        self.checking.set(true);
        leptos::task::spawn_local(async move {
            match api::kube_releases(refresh).await {
                Ok(list) => {
                    if refresh {
                        match &list.error {
                            Some(e) => store.toast(ToastKind::Bad, format!("Could not check for new versions: {e}")),
                            None => store.toast(ToastKind::Ok, "Checked the k3s release channel"),
                        }
                    }
                    self.list.set(Some(list));
                }
                Err(e) => store.toast(ToastKind::Bad, e),
            }
            self.checking.set(false);
        });
    }

    /// Versions the running cluster can move to directly.
    fn targets(self, store: Store) -> Vec<String> {
        let current = store.kube.with(|k| k.version.clone());
        self.list.with(|l| l.as_ref().map(|r| kube_upgrade_targets(&current, &r.latest_per_minor)).unwrap_or_default())
    }
}

/// Where the version list came from, e.g. "k3s release channel · checked 5m ago".
fn release_source(r: &KubeReleases) -> (String, bool) {
    let when = r.fetched_at.map(fmt::ago_unix).unwrap_or_default();
    match (r.source, r.error.is_some()) {
        (KubeReleaseSource::BuiltIn, true) => ("Offline · showing the versions this app shipped with".to_string(), true),
        (KubeReleaseSource::BuiltIn, false) => ("Built-in version list".to_string(), false),
        (_, true) => (format!("Offline · showing versions checked {when}"), true),
        (_, false) => (format!("From the k3s release channel · checked {when}"), false),
    }
}

#[component]
fn ReleaseSource() -> impl IntoView {
    let store = expect_context::<Store>();
    let rel = expect_context::<Releases>();
    view! {
        <div class="kube-release-source">
            {move || rel.list.with(|l| l.as_ref().map(|r| {
                let (text, offline) = release_source(r);
                view! {
                    <span class=if offline { "kube-source offline" } else { "kube-source" } title=r.error.clone().unwrap_or_default()>
                        <Icon name=if offline { "alert" } else { "globe" } size=13/>{text}
                    </span>
                }
            }))}
            <button class="btn ghost sm" disabled=move || rel.checking.get() title="Ask the k3s release channel for new versions" on:click=move |_| rel.load(store, true)>
                <span class=move || if rel.checking.get() { "spinning" } else { "" }><Icon name="refresh" size=13/></span>
                {move || if rel.checking.get() { "Checking…" } else { "Check now" }}
            </button>
        </div>
    }
}

#[component]
pub fn Kubernetes() -> impl IntoView {
    let store = expect_context::<Store>();
    let busy = RwSignal::new(false);
    let releases = Releases { list: RwSignal::new(None), checking: RwSignal::new(false) };
    provide_context(releases);
    releases.load(store, false);

    let poll = move || {
        if !store.stats_paused.get_untracked() {
            store.soft_reload();
        }
    };
    if let Ok(handle) = set_interval_with_handle(poll, Duration::from_secs(3)) {
        on_cleanup(move || handle.clear());
    }

    let state = Memo::new(move |_| store.kube.with(|k| k.state));
    let apply_open = RwSignal::new(false);

    let subtitle = move || match state.get() {
        KubeState::Absent => "Single-node k3s cluster, opt-in and fully removable".to_string(),
        KubeState::Starting => store.kube.with(|k| k.progress.clone()).unwrap_or_else(|| "Working…".to_string()),
        KubeState::Running => store.kube.with(|k| format!("k3s {} · {}", k.version, if k.node_ready { "node ready" } else { "node starting…" })),
        KubeState::Stopped => "Cluster stopped".to_string(),
        KubeState::Error => "Cluster needs attention".to_string(),
    };

    let actions = move || match state.get() {
        KubeState::Running => view! {
            <button class="btn" on:click=move |_| apply_open.set(true)><Icon name="upload" size=15/>"Apply YAML"</button>
            <button class="btn" disabled=move || busy.get() on:click=move |_| op(store, busy, "Cluster stopped", api::kube_stop())><Icon name="stop" size=15/>"Stop"</button>
        }
        .into_any(),
        KubeState::Stopped => view! {
            <button class="btn primary" disabled=move || busy.get() on:click=move |_| op(store, busy, "", api::kube_start())><Icon name="play" size=15/>"Start cluster"</button>
        }
        .into_any(),
        _ => ().into_any(),
    };

    view! {
        <div class="page">
            {page_head("Kubernetes", subtitle, actions)}
            <div class="stack">
            {move || match state.get() {
                KubeState::Absent => view! { <EnableCard busy=busy/> }.into_any(),
                KubeState::Starting => view! { <ProgressCard/> }.into_any(),
                KubeState::Error => view! { <ErrorCard busy=busy/> }.into_any(),
                KubeState::Stopped => view! { <StoppedView busy=busy/> }.into_any(),
                KubeState::Running => view! { <RunningView busy=busy apply_open=apply_open/> }.into_any(),
            }}
            </div>
        </div>
    }
}

#[component]
fn EnableCard(busy: RwSignal<bool>) -> impl IntoView {
    let store = expect_context::<Store>();
    let rel = expect_context::<Releases>();
    let version = RwSignal::new(String::new());
    Effect::new(move |_| {
        rel.list.with(|l| {
            if let Some(r) = l {
                if !r.offered.contains(&version.get_untracked()) {
                    version.set(r.recommended.clone());
                }
            }
        });
    });
    view! {
        <div class="card kube-hero">
            <div class="kube-hero-icon"><Icon name="kube" size=52/></div>
            <div class="kube-hero-body">
                <h2>"Run Kubernetes on your machine"</h2>
                <p class="muted">"Starts a single-node k3s cluster as one container in your engine. It stays out of the way until you switch it on, and one click removes every trace of it again."</p>
                <ul class="kube-points">
                    <li><Icon name="check" size=15/>{format!("Nothing is installed on {}: it is a single container plus one volume", crate::platform::os())}</li>
                    <li><Icon name="check" size=15/>"Your local images can be pushed to the cluster, no registry needed"</li>
                    <li><Icon name="check" size=15/>"Optional kubeconfig merge for kubectl, Lens and VS Code"</li>
                    <li><Icon name="check" size=15/>"Needs about 1 GB of memory and a one-time 200 MB image pull"</li>
                </ul>
                <div class="kube-enable-row">
                    <select class="input" disabled=move || rel.list.with(|l| l.is_none()) on:change=move |ev| version.set(event_target_value(&ev))>
                        {move || {
                            let selected = version.get();
                            match rel.list.get() {
                                None => view! { <option value="">"Checking for versions…"</option> }.into_any(),
                                Some(r) => r.offered.iter().map(|tag| {
                                    let label = if *tag == r.recommended {
                                        format!("Kubernetes {} (recommended)", k3s_display(tag))
                                    } else {
                                        format!("Kubernetes {}", k3s_display(tag))
                                    };
                                    view! { <option value=tag.clone() prop:selected=*tag == selected>{label}</option> }
                                }).collect_view().into_any(),
                            }
                        }}
                    </select>
                    <button class="btn primary" disabled=move || busy.get() || !store.connected() || version.with(|v| v.is_empty()) on:click=move |_| {
                        let v = version.get_untracked();
                        busy.set(true);
                        leptos::task::spawn_local(async move {
                            if let Err(e) = api::kube_enable(&v).await {
                                store.toast(ToastKind::Bad, e);
                            }
                            busy.set(false);
                            store.reload();
                        });
                    }><Icon name="power" size=15/>"Enable Kubernetes"</button>
                </div>
                <ReleaseSource/>
            </div>
        </div>
    }
}

#[component]
fn ProgressCard() -> impl IntoView {
    let store = expect_context::<Store>();
    let progress = move || store.kube.with(|k| k.progress.clone()).unwrap_or_else(|| "Working…".to_string());
    let hint = move || {
        if progress().starts_with("Upgrading") || progress().contains("restoring") {
            "Workloads, volumes and the kubeconfig are kept. If the new version does not come up, the previous one is restored."
        } else {
            "The first start downloads the k3s image. Later starts take a few seconds."
        }
    };
    view! {
        <div class="card kube-progress">
            <span class="spinning"><Icon name="refresh" size=26/></span>
            <div>
                <strong>{progress}</strong>
                <p class="muted">{hint}</p>
            </div>
        </div>
    }
}

/// Offers the versions the cluster can move to: the newest patch and the next minor version.
#[component]
fn UpgradeCard(busy: RwSignal<bool>) -> impl IntoView {
    let store = expect_context::<Store>();
    let rel = expect_context::<Releases>();
    let targets = Memo::new(move |_| rel.targets(store));
    move || {
        let targets = targets.get();
        if targets.is_empty() {
            return ().into_any();
        }
        let current = store.kube.with_untracked(|k| k.version.clone());
        let names: Vec<String> = targets.iter().map(|t| k3s_display(t)).collect();
        let current_minor = K3sVersion::parse(&current);
        view! {
            <div class="card kube-upgrade">
                <span class="kube-upgrade-icon"><Icon name="download" size=20/></span>
                <div class="names">
                    <strong>{format!("Kubernetes {} available", names.join(" and "))}</strong>
                    <span class="muted">{format!(
                        "Your cluster runs {}. Upgrading keeps workloads, volumes and the kubeconfig and restarts the cluster for about a minute.",
                        k3s_display(&current)
                    )}</span>
                </div>
                <div class="kube-upgrade-actions">
                    {targets.into_iter().enumerate().map(|(i, tag)| {
                        let name = k3s_display(&tag);
                        let patch = K3sVersion::parse(&tag).zip(current_minor).is_some_and(|(t, c)| t.same_minor(&c));
                        let label = if patch { format!("Update to {name}") } else { format!("Upgrade to {name}") };
                        view! {
                            <button class=if i == 0 { "btn primary" } else { "btn" } disabled=move || busy.get() on:click=move |_| {
                                let (tag, name) = (tag.clone(), name.clone());
                                store.confirm(
                                    format!("Upgrade the cluster to Kubernetes {name}?"),
                                    "The cluster restarts on the new version. Workloads, volumes and the kubeconfig are kept, but Kubernetes cannot be downgraded afterwards.",
                                    "Upgrade",
                                    false,
                                    move || {
                                        let tag = tag.clone();
                                        op(store, busy, "", async move { api::kube_upgrade(&tag).await });
                                    },
                                );
                            }><Icon name="arrow-up" size=15/>{label}</button>
                        }
                    }).collect_view()}
                </div>
            </div>
        }
        .into_any()
    }
}

/// Shows why the last cluster operation failed (for example a rolled-back upgrade) until dismissed.
#[component]
fn LastError() -> impl IntoView {
    let store = expect_context::<Store>();
    let dismissed: RwSignal<Option<String>> = RwSignal::new(None);
    move || {
        let error = store.kube.with(|k| k.error.clone())?;
        if dismissed.with(|d| d.as_deref() == Some(error.as_str())) {
            return None;
        }
        let key = error.clone();
        Some(view! {
            <div class="card kube-last-error">
                <Icon name="alert" size=18/>
                <div class="names"><strong>"The last operation failed"</strong><span>{error}</span></div>
                <button class="btn ghost icon-only sm" title="Dismiss" on:click=move |_| dismissed.set(Some(key.clone()))><Icon name="x" size=15/></button>
            </div>
        })
    }
}

#[component]
fn ErrorCard(busy: RwSignal<bool>) -> impl IntoView {
    let store = expect_context::<Store>();
    view! {
        <div class="card kube-error">
            <div class="cell-main"><Icon name="alert" size=22/><strong>"The cluster did not come up"</strong></div>
            <pre class="pre">{move || store.kube.with(|k| k.error.clone()).unwrap_or_else(|| "Unknown error".to_string())}</pre>
            <div class="kube-enable-row">
                <button class="btn primary" disabled=move || busy.get() on:click=move |_| op(store, busy, "", api::kube_start())><Icon name="play" size=15/>"Try again"</button>
                <button class="btn danger" disabled=move || busy.get() on:click=move |_| op(store, busy, "Kubernetes removed", api::kube_disable(false))><Icon name="trash" size=15/>"Remove completely"</button>
            </div>
        </div>
    }
}

#[component]
fn StoppedView(busy: RwSignal<bool>) -> impl IntoView {
    view! {
        <LastError/>
        <div class="card kube-progress">
            <Icon name="kube" size=26/>
            <div>
                <strong>"The cluster is stopped"</strong>
                <p class="muted">"Workloads, volumes and the node state are kept. Start it again to continue where you left off."</p>
            </div>
        </div>
        <UpgradeCard busy=busy/>
        <ClusterInfo busy=busy/>
        <DangerZone busy=busy/>
    }
}

#[component]
fn DangerZone(busy: RwSignal<bool>) -> impl IntoView {
    let store = expect_context::<Store>();
    let remove_images = RwSignal::new(false);
    view! {
        <div class="card kube-danger">
            <div class="row-between">
                <div class="names">
                    <strong>"Remove Kubernetes completely"</strong>
                    <span class="muted">"Deletes the cluster container, its data volume and the kubeconfig entries this app added. Other containers and images stay."</span>
                </div>
                <div class="kube-danger-actions">
                    <label class="check"><input type="checkbox" prop:checked=move || remove_images.get() on:change=move |ev| remove_images.set(event_target_checked(&ev))/><span>"Also remove the k3s image"</span></label>
                    <button class="btn danger" disabled=move || busy.get() on:click=move |_| {
                        let with_images = remove_images.get_untracked();
                        store.confirm(
                            "Remove Kubernetes completely?",
                            "Every workload in the cluster and its data is deleted. This cannot be undone.",
                            "Remove",
                            true,
                            move || op(store, busy, "Kubernetes removed", api::kube_disable(with_images)),
                        );
                    }><Icon name="trash" size=15/>"Remove"</button>
                </div>
            </div>
        </div>
    }
}

#[component]
fn ClusterInfo(busy: RwSignal<bool>) -> impl IntoView {
    let store = expect_context::<Store>();
    let rel = expect_context::<Releases>();
    let version_status = move || {
        let known = rel.list.with(|l| l.is_some());
        let newer = !rel.targets(store).is_empty();
        match (known, newer) {
            (false, _) => ().into_any(),
            (true, true) => view! { <span class="chip tone-amber">"update available"</span> }.into_any(),
            (true, false) => view! { <span class="chip tone-green">"up to date"</span> }.into_any(),
        }
    };
    view! {
        <div class="card">
            <div class="card-head"><h3>"Connection"</h3><span class="hint">"kubectl, Lens, VS Code"</span></div>
            {move || {
                let k = store.kube.get();
                let merged = k.kubeconfig_merged;
                view! {
                    <dl class="kv">
                        <dt>"Version"</dt><dd class="kube-version">{format!("Kubernetes {}", k3s_display(&k.version))}{version_status}</dd>
                        <dt>"API server"</dt><dd class="mono">{k.api_endpoint.clone()}</dd>
                        <dt>"Ingress"</dt><dd class="mono">{if k.ingress_http.is_empty() { "—".to_string() } else { k.ingress_http.clone() }}</dd>
                        <dt>"Context"</dt><dd class="mono">{k.context_name.clone()}</dd>
                        <dt>"Kubeconfig"</dt><dd class="mono" style="font-size:12px">{k.kubeconfig_path.clone()}</dd>
                    </dl>
                    <div class="kube-kubeconfig">
                        <div class="row-between">
                            <span class="names"><strong>"Add to your default kubeconfig"</strong><span class="faint">"Merges the cluster into ~/.kube/config. A one-time backup is kept next to it."</span></span>
                            <button class=if merged { "switch on" } else { "switch" } disabled=move || busy.get() title="Merge or remove the context" on:click=move |_| {
                                op(store, busy, if merged { "Removed from kubeconfig" } else { "Added to kubeconfig" }, api::kube_kubeconfig(!merged, false));
                            }></button>
                        </div>
                        <div class="kube-enable-row">
                            <button class="btn sm" disabled=move || busy.get() on:click=move |_| op(store, busy, "Context selected", api::kube_kubeconfig(true, true))>"Use as current context"</button>
                            <button class="btn sm" on:click=move |_| {
                                let cmd = format!("kubectl --kubeconfig \"{}\" get pods -A", store.kube.with_untracked(|k| k.kubeconfig_path.clone()));
                                api::copy_text(&cmd);
                                store.toast(ToastKind::Info, "kubectl command copied");
                            }><Icon name="copy" size=13/>"Copy kubectl command"</button>
                        </div>
                    </div>
                }
            }}
        </div>
    }
}

fn stat(icon: &'static str, label: &'static str, value: impl Fn() -> String + Send + Sync + 'static, sub: impl Fn() -> String + Send + Sync + 'static) -> impl IntoView {
    view! {
        <div class="card kube-stat">
            <div class="kpi-top"><Icon name=icon size=16/>{label}</div>
            <div class="kpi-value">{value}</div>
            <div class="kpi-sub">{sub}</div>
        </div>
    }
}

#[component]
fn RunningView(busy: RwSignal<bool>, apply_open: RwSignal<bool>) -> impl IntoView {
    let store = expect_context::<Store>();
    let tab = RwSignal::new(KTab::Pods);
    let namespace = RwSignal::new(String::new());
    let logs: RwSignal<Option<(String, Result<String, String>)>> = RwSignal::new(None);
    let helm_status: RwSignal<Option<HelmToolStatus>> = RwSignal::new(None);
    let helm_releases: RwSignal<Vec<HelmRelease>> = RwSignal::new(Vec::new());
    let helm_error = RwSignal::new(String::new());
    let helm_history: RwSignal<Option<(String, Vec<HelmReleaseRevision>)>> = RwSignal::new(None);

    let overview = move || store.kube_overview.get().unwrap_or_default();

    let pods_total = move || store.kube_overview.with(|o| o.as_ref().map(|o| o.pods.len()).unwrap_or(0));
    let pods_running = move || store.kube_overview.with(|o| o.as_ref().map(|o| o.pods.iter().filter(|p| p.phase == "Running").count()).unwrap_or(0));
    let matches_ns = move |ns: &str| namespace.with(|f| f.is_empty() || f == ns);
    Effect::new(move |_| {
        leptos::task::spawn_local(async move {
            if let Ok(status) = api::helm_tool_status().await {
                helm_status.set(Some(status.clone()));
                if status.installed {
                    match api::helm_list(None).await {
                        Ok(releases) => helm_releases.set(releases),
                        Err(message) => helm_error.set(message),
                    }
                }
            }
        });
    });

    view! {
        <LastError/>
        <UpgradeCard busy=busy/>
        <div class="grid cols-4 kube-stats">
            {stat("box", "Pods", move || pods_running().to_string(), move || format!("{} total", pods_total()))}
            {stat("layers", "Deployments", move || store.kube_overview.with(|o| o.as_ref().map(|o| o.deployments.len()).unwrap_or(0)).to_string(), move || "apps".to_string())}
            {stat("globe", "Services", move || store.kube_overview.with(|o| o.as_ref().map(|o| o.services.len()).unwrap_or(0)).to_string(), move || "exposed on 127.0.0.1".to_string())}
            {stat("cpu", "Node", move || store.kube_overview.with(|o| o.as_ref().and_then(|o| o.nodes.first().map(|n| if n.ready { "Ready".to_string() } else { "Not ready".to_string() }))).unwrap_or_else(|| "…".to_string()), move || store.kube_overview.with(|o| o.as_ref().and_then(|o| o.nodes.first().map(|n| format!("{} CPU · {}", n.cpu, n.memory)))).unwrap_or_default())}
        </div>

        <div class="card" style="padding:0">
            <div class="kube-toolbar">
                <div class="seg">
                    {[(KTab::Pods, "Pods", "box"), (KTab::Deployments, "Deployments", "layers"), (KTab::Services, "Services", "globe"), (KTab::Nodes, "Nodes", "cpu"), (KTab::Graph, "Graph", "network"), (KTab::Helm, "Helm", "layers")].into_iter().map(|(t, label, icon)| view! {
                        <button class=move || if tab.get() == t { "on" } else { "" } on:click=move |_| tab.set(t)><Icon name=icon size=14/>{label}</button>
                    }).collect_view()}
                </div>
                <select class="input" style="height:32px;max-width:220px" prop:value=move || namespace.get() on:change=move |ev| namespace.set(event_target_value(&ev))>
                    <option value="">"All namespaces"</option>
                    {move || overview().namespaces.into_iter().map(|n| view! { <option value=n.clone()>{n.clone()}</option> }).collect_view()}
                </select>
            </div>
            <div class="table-wrap" style="border:0;border-radius:0">
                {move || match tab.get() {
                    KTab::Pods => {
                        let pods: Vec<KubePod> = overview().pods.into_iter().filter(|p| matches_ns(&p.namespace)).collect();
                        if pods.is_empty() {
                            return empty_state("box", "No pods", "Apply some YAML or load an image to get started.").into_any();
                        }
                        view! {
                            <table class="table">
                                <thead><tr><th style="width:34%">"Pod"</th><th>"Status"</th><th>"Ready"</th><th>"Restarts"</th><th>"IP"</th><th>"Age"</th><th class="right">"Actions"</th></tr></thead>
                                <tbody>
                                    {pods.into_iter().map(|p| {
                                        let (ns, name) = (p.namespace.clone(), p.name.clone());
                                        let (ns_logs, name_logs) = (p.namespace.clone(), p.name.clone());
                                        let (ns_del, name_del) = (p.namespace.clone(), p.name.clone());
                                        view! {
                                            <tr class="row">
                                                <td><div class="cell-main"><Icon name="box" size=17/><span class="names"><strong>{name}</strong><span>{ns}</span></span></div></td>
                                                <td>{phase_badge(&p.phase)}</td>
                                                <td class="mono">{p.ready.clone()}</td>
                                                <td class="num">{p.restarts}</td>
                                                <td class="mono" style="font-size:12px">{if p.ip.is_empty() { "—".to_string() } else { p.ip.clone() }}</td>
                                                <td class="muted">{fmt::ago_iso(&p.created)}</td>
                                                <td class="right"><span class="row-actions">
                                                    <button class="btn ghost icon-only sm" title="Logs" on:click=move |_| {
                                                        let (ns, name) = (ns_logs.clone(), name_logs.clone());
                                                        logs.set(Some((format!("{ns}/{name}"), Ok("Loading…".to_string()))));
                                                        leptos::task::spawn_local(async move {
                                                            let text = api::kube_pod_logs(&ns, &name, 500).await;
                                                            logs.set(Some((format!("{ns}/{name}"), text)));
                                                        });
                                                    }><Icon name="file" size=15/></button>
                                                    <button class="btn ghost icon-only sm" title="Delete" on:click=move |_| {
                                                        let (ns, name) = (ns_del.clone(), name_del.clone());
                                                        store.confirm(format!("Delete pod {name}?"), "Controllers recreate it automatically; a bare pod is gone for good.", "Delete", true, move || {
                                                            let (ns, name) = (ns.clone(), name.clone());
                                                            op(store, busy, "Pod deleted", async move { api::kube_delete("pod", &ns, &name).await });
                                                        });
                                                    }><Icon name="trash" size=15/></button>
                                                </span></td>
                                            </tr>
                                        }
                                    }).collect_view()}
                                </tbody>
                            </table>
                        }.into_any()
                    }
                    KTab::Deployments => {
                        let items: Vec<KubeDeployment> = overview().deployments.into_iter().filter(|d| matches_ns(&d.namespace)).collect();
                        if items.is_empty() {
                            return empty_state("layers", "No deployments", "Apply some YAML to create one.").into_any();
                        }
                        view! {
                            <table class="table">
                                <thead><tr><th style="width:30%">"Deployment"</th><th>"Ready"</th><th>"Images"</th><th>"Age"</th><th class="right">"Actions"</th></tr></thead>
                                <tbody>
                                    {items.into_iter().map(|d| {
                                        let (ns_scale, name_scale, desired) = (d.namespace.clone(), d.name.clone(), d.desired);
                                        let (ns_restart, name_restart) = (d.namespace.clone(), d.name.clone());
                                        let (ns_del, name_del) = (d.namespace.clone(), d.name.clone());
                                        let healthy = d.ready == d.desired;
                                        view! {
                                            <tr class="row">
                                                <td><div class="cell-main"><Icon name="layers" size=17/><span class="names"><strong>{d.name.clone()}</strong><span>{d.namespace.clone()}</span></span></div></td>
                                                <td><span class=if healthy { "badge ok" } else { "badge warn" }>{format!("{}/{}", d.ready, d.desired)}</span></td>
                                                <td class="mono" style="font-size:12px">{d.images.join(", ")}</td>
                                                <td class="muted">{fmt::ago_iso(&d.created)}</td>
                                                <td class="right"><span class="row-actions">
                                                    <button class="btn ghost icon-only sm" title="Scale" on:click=move |_| {
                                                        let (ns, name) = (ns_scale.clone(), name_scale.clone());
                                                        store.prompt(format!("Scale {name}"), "Replicas", desired.to_string(), "Scale", move |value| {
                                                            match value.trim().parse::<u32>() {
                                                                Ok(n) => {
                                                                    let (ns, name) = (ns.clone(), name.clone());
                                                                    op(store, busy, "Scaled", async move { api::kube_scale(&ns, &name, n).await });
                                                                }
                                                                Err(_) => store.toast(ToastKind::Bad, "Enter a whole number"),
                                                            }
                                                        });
                                                    }><Icon name="sliders" size=15/></button>
                                                    <button class="btn ghost icon-only sm" title="Restart" on:click=move |_| {
                                                        let (ns, name) = (ns_restart.clone(), name_restart.clone());
                                                        op(store, busy, "Rolling restart started", async move { api::kube_restart(&ns, &name).await });
                                                    }><Icon name="restart" size=15/></button>
                                                    <button class="btn ghost icon-only sm" title="Delete" on:click=move |_| {
                                                        let (ns, name) = (ns_del.clone(), name_del.clone());
                                                        store.confirm(format!("Delete deployment {name}?"), "Its pods are removed as well.", "Delete", true, move || {
                                                            let (ns, name) = (ns.clone(), name.clone());
                                                            op(store, busy, "Deployment deleted", async move { api::kube_delete("deployment", &ns, &name).await });
                                                        });
                                                    }><Icon name="trash" size=15/></button>
                                                </span></td>
                                            </tr>
                                        }
                                    }).collect_view()}
                                </tbody>
                            </table>
                        }.into_any()
                    }
                    KTab::Services => {
                        let items: Vec<KubeService> = overview().services.into_iter().filter(|s| matches_ns(&s.namespace)).collect();
                        if items.is_empty() {
                            return empty_state("globe", "No services", "Services expose your workloads.").into_any();
                        }
                        view! {
                            <table class="table">
                                <thead><tr><th style="width:30%">"Service"</th><th>"Type"</th><th>"Cluster IP"</th><th>"Ports"</th><th>"Open"</th><th class="right">"Actions"</th></tr></thead>
                                <tbody>
                                    {items.into_iter().map(|s| {
                                        let (ns_del, name_del) = (s.namespace.clone(), s.name.clone());
                                        let protected = s.namespace == "default" && s.name == "kubernetes";
                                        view! {
                                            <tr class="row">
                                                <td><div class="cell-main"><Icon name="globe" size=17/><span class="names"><strong>{s.name.clone()}</strong><span>{s.namespace.clone()}</span></span></div></td>
                                                <td><span class="chip tone-blue">{s.kind.clone()}</span></td>
                                                <td class="mono" style="font-size:12px">{s.cluster_ip.clone()}</td>
                                                <td class="mono" style="font-size:12px">{s.ports.clone()}</td>
                                                <td>
                                                    <span style="display:inline-flex;gap:6px;flex-wrap:wrap">
                                                        {s.node_ports.iter().map(|port| {
                                                            let url = format!("http://localhost:{port}");
                                                            let label = format!("localhost:{port}");
                                                            view! {
                                                                <button class="chip link" title="Open in the browser" on:click=move |_| {
                                                                    let url = url.clone();
                                                                    leptos::task::spawn_local(async move { let _ = api::open_url(&url).await; });
                                                                }>{label}<Icon name="external" size=11/></button>
                                                            }
                                                        }).collect_view()}
                                                    </span>
                                                </td>
                                                <td class="right"><span class="row-actions">
                                                    {(!protected).then(|| view! {
                                                        <button class="btn ghost icon-only sm" title="Delete" on:click=move |_| {
                                                            let (ns, name) = (ns_del.clone(), name_del.clone());
                                                            store.confirm(format!("Delete service {name}?"), "Traffic to it stops immediately.", "Delete", true, move || {
                                                                let (ns, name) = (ns.clone(), name.clone());
                                                                op(store, busy, "Service deleted", async move { api::kube_delete("service", &ns, &name).await });
                                                            });
                                                        }><Icon name="trash" size=15/></button>
                                                    })}
                                                </span></td>
                                            </tr>
                                        }
                                    }).collect_view()}
                                </tbody>
                            </table>
                        }.into_any()
                    }
                    KTab::Nodes => {
                        let nodes = overview().nodes;
                        if nodes.is_empty() {
                            return empty_state("cpu", "No nodes yet", "The node registers a few seconds after start.").into_any();
                        }
                        view! {
                            <table class="table">
                                <thead><tr><th>"Node"</th><th>"Status"</th><th>"Roles"</th><th>"Version"</th><th>"CPU"</th><th>"Memory"</th><th>"IP"</th></tr></thead>
                                <tbody>
                                    {nodes.into_iter().map(|n| view! {
                                        <tr class="row">
                                            <td><div class="cell-main"><Icon name="cpu" size=17/><strong>{n.name.clone()}</strong></div></td>
                                            <td><span class=if n.ready { "badge ok" } else { "badge warn" }>{if n.ready { "Ready" } else { "Not ready" }}</span></td>
                                            <td class="muted">{n.roles.clone()}</td>
                                            <td class="mono" style="font-size:12px">{n.version.clone()}</td>
                                            <td class="num">{n.cpu.clone()}</td>
                                            <td class="num">{n.memory.clone()}</td>
                                            <td class="mono" style="font-size:12px">{n.internal_ip.clone()}</td>
                                        </tr>
                                    }).collect_view()}
                                </tbody>
                            </table>
                        }.into_any()
                    }
                    KTab::Graph => view! { <KubeGraph/> }.into_any(),
                    KTab::Helm => {
                        let releases = helm_releases.with(|items| items.iter().filter(|release| matches_ns(&release.namespace)).cloned().collect::<Vec<_>>());
                        let status = helm_status.get();
                        if status.as_ref().is_some_and(|tool| !tool.installed) {
                            let help = status.map(|tool| tool.error).unwrap_or_else(|| "Install Helm locally to browse releases.".into());
                            return view! {
                                <div class="diagnostic-empty">
                                    <p>{help}</p>
                                    <a class="btn sm" href="https://helm.sh/docs/intro/install/" target="_blank" rel="noreferrer">"Helm install guide"</a>
                                </div>
                            }.into_any();
                        }
                        if !helm_error.get().is_empty() {
                            return view! { <div class="diagnostic-error">{helm_error.get()}</div> }.into_any();
                        }
                        if releases.is_empty() {
                            return empty_state("layers", "No Helm releases", "No releases were found in the selected namespace.").into_any();
                        }
                        view! {
                            <div class="helm-view">
                                <table class="table">
                                    <thead><tr><th>"Release"</th><th>"Namespace"</th><th>"Revision"</th><th>"Status"</th><th>"Chart"</th><th>"App version"</th><th>"Updated"</th><th></th></tr></thead>
                                    <tbody>{releases.into_iter().map(|release| {
                                        let name = release.name.clone();
                                        let ns = release.namespace.clone();
                                        view! {
                                            <tr class="row">
                                                <td><strong>{release.name.clone()}</strong></td>
                                                <td>{release.namespace.clone()}</td>
                                                <td class="num">{release.revision}</td>
                                                <td><span class=if release.status == "deployed" { "badge ok" } else { "badge warn" }>{release.status.clone()}</span></td>
                                                <td class="mono">{release.chart.clone()}</td>
                                                <td class="mono">{release.app_version.clone()}</td>
                                                <td class="muted">{release.updated.clone()}</td>
                                                <td><button class="btn sm" on:click=move |_| {
                                                    let name = name.clone();
                                                    let ns = ns.clone();
                                                    leptos::task::spawn_local(async move {
                                                        match api::helm_history(&name, &ns).await {
                                                            Ok(history) => helm_history.set(Some((format!("{ns}/{name}"), history))),
                                                            Err(message) => helm_error.set(message),
                                                        }
                                                    });
                                                }>"History"</button></td>
                                            </tr>
                                        }
                                    }).collect_view()}</tbody>
                                </table>
                                {move || helm_history.get().map(|(release, history)| view! {
                                    <div class="helm-history">
                                        <div class="card-head"><h4>{format!("History · {release}")}</h4></div>
                                        <table class="table"><thead><tr><th>"Revision"</th><th>"Status"</th><th>"Chart"</th><th>"App version"</th><th>"Updated"</th><th>"Description"</th></tr></thead>
                                        <tbody>{history.into_iter().map(|item| view! {
                                            <tr class="row"><td class="num">{item.revision}</td><td>{item.status}</td><td>{item.chart}</td><td>{item.app_version}</td><td>{item.updated}</td><td>{item.description}</td></tr>
                                        }).collect_view()}</tbody></table>
                                    </div>
                                })}
                            </div>
                        }.into_any()
                    }
                }}
            </div>
        </div>

        <ClusterInfo busy=busy/>
        <DangerZone busy=busy/>

        {move || logs.get().map(|(title, text)| view! {
            <div class="modal-wrap" on:click=move |_| logs.set(None)>
                <div class="modal wide" on:click=|ev| ev.stop_propagation()>
                    <div class="modal-head"><h3>{format!("Logs · {title}")}</h3><button class="btn ghost icon-only" title="Close (Esc)" on:click=move |_| logs.set(None)><Icon name="x" size=18/></button></div>
                    <div class="modal-body pad">
                        {match text {
                            Ok(t) if t.trim().is_empty() => view! { <span class="faint">"The pod has not written any logs yet."</span> }.into_any(),
                            Ok(t) => view! { <pre class="pre kube-logs" inner_html=fmt::ansi_to_html(&t)></pre> }.into_any(),
                            Err(e) => view! { <div class="form-error">{e}</div> }.into_any(),
                        }}
                    </div>
                </div>
            </div>
        })}

        {move || apply_open.get().then(|| view! { <ApplyDialog open=apply_open/> })}
    }
}

/// The cluster's resources and how they relate. Stays mounted across refreshes so the user keeps their
/// zoom and the nodes they moved.
#[component]
fn KubeGraph() -> impl IntoView {
    let store = expect_context::<Store>();
    let graph = Memo::new(move |_| Some(store.topology.get().ok_or_else(|| "Start the Kubernetes cluster and refresh the page to inspect its resources.".to_string())));
    let warnings = Memo::new(move |_| store.topology.with(|t| t.as_ref().map(|g| g.warnings.clone()).unwrap_or_default()));
    view! {
        <div class="kube-graph-panel">
            {move || warnings.get().into_iter().map(|warning| view! { <div class="diagnostic-error">{warning}</div> }).collect_view()}
            <crate::graph::TopologyView graph=graph height=520 empty_title="No resources" empty_text="The cluster has no resources to relate yet."/>
        </div>
    }
}

#[component]
fn ApplyDialog(open: RwSignal<bool>) -> impl IntoView {
    let store = expect_context::<Store>();
    let yaml = RwSignal::new(String::new());
    let busy = RwSignal::new(false);
    let result: RwSignal<Option<Result<String, String>>> = RwSignal::new(None);

    view! {
        <div class="modal-wrap" on:click=move |_| open.set(false)>
            <div class="modal wide" on:click=|ev| ev.stop_propagation()>
                <div class="modal-head"><h3>"Apply YAML"</h3><button class="btn ghost icon-only" title="Close (Esc)" on:click=move |_| open.set(false)><Icon name="x" size=18/></button></div>
                <div class="modal-body pad">
                    <textarea class="input area yaml" rows="16" spellcheck="false" placeholder="Paste Kubernetes manifests here (kubectl apply -f -)"
                        prop:value=move || yaml.get() on:input=move |ev| yaml.set(event_target_value(&ev))></textarea>
                    {move || result.get().map(|r| match r {
                        Ok(text) => view! { <pre class="pre kube-result ok">{text}</pre> }.into_any(),
                        Err(e) => view! { <pre class="pre kube-result bad">{e}</pre> }.into_any(),
                    })}
                </div>
                <div class="modal-actions pad">
                    <button class="btn" on:click=move |_| yaml.set(EXAMPLE_YAML.to_string())>"Load example"</button>
                    <button class="btn primary" disabled=move || busy.get() || yaml.with(|y| y.trim().is_empty()) on:click=move |_| {
                        busy.set(true);
                        let text = yaml.get_untracked();
                        leptos::task::spawn_local(async move {
                            let outcome = api::kube_apply(&text).await;
                            if outcome.is_ok() {
                                store.reload();
                            }
                            result.set(Some(outcome));
                            busy.set(false);
                        });
                    }><Icon name="upload" size=15/>{move || if busy.get() { "Applying…" } else { "Apply" }}</button>
                </div>
            </div>
        </div>
    }
}
