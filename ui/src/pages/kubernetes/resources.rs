use super::*;
use crate::editor::{Schema, YamlEditor, KUBERNETES};
use crate::pages::terminal::{TerminalTarget, TerminalView};
use std::collections::{BTreeMap, HashMap};

/// A late response must not replace a newer namespace, type or object selection.
pub(super) fn query<T, F>(fetch: impl Fn() -> F + 'static) -> RwSignal<Option<Result<T, String>>>
where
    T: Send + Sync + 'static,
    F: std::future::Future<Output = Result<T, String>> + 'static,
{
    let result = RwSignal::new(None);
    let generation = StoredValue::new(0u64);
    Effect::new(move |_| {
        let request = fetch();
        result.set(None);
        generation.update_value(|g| *g += 1);
        let current = generation.get_value();
        leptos::task::spawn_local(async move {
            let response = request.await;
            if generation.try_get_value() == Some(current) {
                result.try_set(Some(response));
            }
        });
    });
    result
}

pub(super) fn loaded<T, V: IntoView>(data: Option<Result<T, String>>, show: impl FnOnce(T) -> V) -> AnyView {
    match data {
        Some(Ok(data)) => show(data).into_any(),
        Some(Err(message)) => view! { <div class="diagnostic-error">{message}</div> }.into_any(),
        None => view! { <div class="kube-toolbar muted">"Loading…"</div> }.into_any(),
    }
}

#[derive(Clone, Copy)]
pub(super) struct ClusterTools {
    pub selected: RwSignal<Option<KubeObject>>,
    pub shell: RwSignal<Option<KubePod>>,
    refresh: RwSignal<u32>,
    forwards: RwSignal<u32>,
}

impl ClusterTools {
    pub fn new() -> Self {
        Self { selected: RwSignal::new(None), shell: RwSignal::new(None), refresh: RwSignal::new(0), forwards: RwSignal::new(0) }
    }
}

fn ports(value: &str) -> Result<(u16, u16), String> {
    let parse = |s: &str| s.trim().parse::<u16>().ok().filter(|&p| p != 0);
    value
        .split_once(':')
        .and_then(|(a, b)| parse(a).zip(parse(b)))
        .ok_or_else(|| "Use local:remote with ports between 1 and 65535, e.g. 8080:80.".into())
}

#[component]
pub(super) fn ResourceActions(resource: &'static str, namespace: String, name: String) -> impl IntoView {
    let tools = expect_context::<ClusterTools>();
    let store = expect_context::<Store>();
    let target = KubeObject { resource: resource.into(), namespace, name };
    let inspect = target.clone();
    view! {
        <button class="btn ghost icon-only sm" title="Describe, events and YAML" on:click=move |_| tools.selected.set(Some(inspect.clone()))>
            <Icon name="eye" size=15/>
        </button>
        {matches!(resource, "pods" | "services").then(|| view! {
            <button class="btn ghost icon-only sm" title="Forward port to localhost" on:click=move |_| {
                let target = target.clone();
                store.prompt(format!("Forward to {}/{}", target.namespace, target.name), "127.0.0.1 only · local:remote TCP ports · requires kubectl on PATH", "8080:80", "Forward", move |input| {
                    let (local, remote) = match ports(&input) {
                        Ok(pair) => pair,
                        Err(e) => return store.toast(ToastKind::Bad, e),
                    };
                    let request = KubeForward { target: target.clone(), local, remote };
                    store.toast(ToastKind::Info, format!("Starting forward on 127.0.0.1:{local}…"));
                    leptos::task::spawn_local(async move {
                        match api::kube_forward_start(&request).await {
                            Ok(()) => store.toast(ToastKind::Ok, format!("Forwarding 127.0.0.1:{local}")),
                            Err(e) => store.toast(ToastKind::Bad, e),
                        }
                        tools.forwards.try_update(|r| *r += 1);
                    });
                });
            }><Icon name="network" size=15/></button>
        })}
    }
}

#[component]
pub(super) fn ForwardList() -> impl IntoView {
    let tools = expect_context::<ClusterTools>();
    let store = expect_context::<Store>();
    let rows = RwSignal::new(Vec::<ForwardStatus>::new());
    let load = move || {
        leptos::task::spawn_local(async move {
            match api::kube_forward_list().await {
                Ok(data) => {
                    rows.try_set(data);
                }
                Err(e) => store.toast(ToastKind::Bad, e),
            }
        });
    };
    Effect::new(move |_| {
        tools.forwards.track();
        load();
    });
    if let Ok(timer) = set_interval_with_handle(
        move || {
            if rows.with_untracked(|r| !r.is_empty()) {
                load();
            }
        },
        Duration::from_secs(5),
    ) {
        on_cleanup(move || timer.clear());
    }
    move || {
        rows.get()
            .into_iter()
            .map(|row| {
                let KubeForward { target, local, remote } = row.request;
                let ended = row.error.is_some();
                view! {
                    <div class="card kube-enable-row">
                        <Icon name="network" size=16/>
                        <strong class="mono">{format!("127.0.0.1:{local}")}</strong>
                        <span>{format!("→ {} · {}/{}:{remote}", target.resource, target.namespace, target.name)}</span>
                        {row.error.map(|error| view! { <span class="badge bad">{error}</span> })}
                        <button class="btn sm" on:click=move |_| {
                            leptos::task::spawn_local(async move {
                                if let Err(e) = api::kube_forward_stop(local).await { store.toast(ToastKind::Bad, e); }
                                tools.forwards.try_update(|r| *r += 1);
                            });
                        }>{if ended { "Dismiss" } else { "Stop forwarding" }}</button>
                    </div>
                }
            })
            .collect_view()
    }
}

#[component]
pub(super) fn ResourceBrowser(namespace: RwSignal<String>) -> impl IntoView {
    let tools = expect_context::<ClusterTools>();
    let resources = query(move || {
        tools.refresh.track();
        api::kube_discover()
    });
    let selected = RwSignal::new("configmaps".to_string());
    let filter = RwSignal::new(String::new());
    let rows = query(move || {
        let (resource, ns) = (selected.get(), namespace.get());
        tools.refresh.track();
        async move { api::kube_browse(&resource, &ns).await }
    });
    view! {
        <div class="kube-toolbar">
            {move || loaded(resources.get(), |kinds| view! {
                <select class="input" aria-label="Resource type" on:change=move |ev| selected.set(event_target_value(&ev))>
                    {kinds.into_iter().map(|k| {
                        let label = format!("{} · {}{}", k.resource, k.api_version, if k.namespaced { "" } else { " · cluster" });
                        view! { <option value=k.resource.clone() prop:selected=selected.get() == k.resource>{label}</option> }
                    }).collect_view()}
                </select>
            })}
            <input class="input" placeholder="Filter by name" on:input=move |ev| filter.set(event_target_value(&ev).to_lowercase())/>
            <button class="btn sm" on:click=move |_| tools.refresh.update(|r| *r += 1)><Icon name="refresh" size=14/>"Rediscover"</button>
        </div>
        {move || loaded(rows.get(), |items| {
            let needle = filter.get();
            let items = items.into_iter().filter(|r| r.target.name.to_lowercase().contains(&needle)).collect::<Vec<_>>();
            if items.is_empty() {
                return empty_state("file", "No matching resources", "Try a different namespace, type or name.").into_any();
            }
            view! {
                <table class="table">
                    <thead><tr><th>"Name"</th><th>"Namespace"</th><th>"Age"</th><th></th></tr></thead>
                    <tbody>{items.into_iter().map(|row| {
                        let target = row.target;
                        view! {
                            <tr class="row">
                                <td><strong>{target.name.clone()}</strong></td>
                                <td>{if target.namespace.is_empty() { "Cluster".into() } else { target.namespace.clone() }}</td>
                                <td>{fmt::ago_iso(&row.created)}</td>
                                <td class="right">
                                    {if target.resource == "secrets" {
                                        view! { <span class="muted">"Metadata only"</span> }.into_any()
                                    } else {
                                        view! { <button class="btn sm" on:click=move |_| tools.selected.set(Some(target.clone()))>"Inspect"</button> }.into_any()
                                    }}
                                </td>
                            </tr>
                        }
                    }).collect_view()}</tbody>
                </table>
            }.into_any()
        })}
    }
}

#[component]
pub(super) fn Inspector(target: KubeObject) -> impl IntoView {
    let tools = expect_context::<ClusterTools>();
    let tab = RwSignal::new(KubeView::Describe);
    let object = StoredValue::new(target.clone());
    let data = query(move || {
        let (target, view) = (object.get_value(), tab.get());
        async move { api::kube_inspect(&target, view).await.map(|s| (view, s)) }
    });
    let title = format!(
        "{}/{} · {}",
        target.resource,
        target.name,
        if target.namespace.is_empty() { "Cluster" } else { &target.namespace }
    );
    view! {
        <div class="modal-wrap">
            <div class="modal wide">
                <div class="modal-head"><h3>{title}</h3>
                    <button class="btn ghost icon-only" title="Close" on:click=move |_| tools.selected.set(None)><Icon name="x" size=18/></button>
                </div>
                <div class="kube-toolbar">
                    <div class="seg">
                        {[(KubeView::Describe, "Describe"), (KubeView::Events, "Events"), (KubeView::Yaml, "Edit YAML")].into_iter().map(|(k, label)| view! {
                            <button class:on=move || tab.get() == k on:click=move |_| if tab.get_untracked() != k { tab.set(k); }>{label}</button>
                        }).collect_view()}
                    </div>
                </div>
                {move || loaded(data.get(), |(view, text)| match view {
                    KubeView::Yaml => view! { <ManifestEditor initial=text target=object.get_value()/> }.into_any(),
                    _ => view! { <div class="modal-body pad"><pre class="pre kube-logs">{text}</pre></div> }.into_any(),
                })}
            </div>
        </div>
    }
}

#[component]
pub(super) fn ManifestEditor(initial: String, #[prop(optional)] target: Option<KubeObject>) -> impl IntoView {
    let store = expect_context::<Store>();
    let tools = expect_context::<ClusterTools>();
    let editing = target.is_some();
    let yaml = RwSignal::new(initial);
    let busy = RwSignal::new(false);
    let result = RwSignal::new(None::<Result<String, String>>);
    let reviewed = RwSignal::new(false);
    let change = move |text| {
        reviewed.set(false);
        result.set(None);
        yaml.set(text);
    };
    let submit = move |preview: bool| {
        if busy.get_untracked() || (!preview && !reviewed.get_untracked()) {
            return;
        }
        let (target, text) = (target.clone(), yaml.get_untracked());
        busy.set(true);
        reviewed.set(false);
        result.set(None);
        leptos::task::spawn_local(async move {
            let response = api::kube_apply(target.as_ref(), &text, preview).await;
            if response.is_ok() && !preview {
                store.reload();
                tools.refresh.try_update(|n| *n += 1);
                if editing {
                    store.toast(ToastKind::Ok, "Resource updated");
                    tools.selected.try_set(None);
                }
            }
            reviewed.try_set(preview && response.is_ok());
            result.try_set(Some(response));
            busy.try_set(false);
        });
    };
    let preview = submit.clone();
    view! {
        <div class="modal-body pad">
            <p class="muted">{if editing {
                "Preview runs a server dry run. Apply replaces only this revision. Leave identity, resourceVersion and status unchanged."
            } else {
                "Preview validates on the Container Desktop cluster without saving. Apply writes all documents; partial updates are possible."
            }}</p>
            <YamlEditor
                value=yaml
                on_change=move |text: String| change(text)
                schema={&KUBERNETES as &'static dyn Schema}
                label="Kubernetes manifest"
                placeholder="Paste Kubernetes manifests here (kubectl apply -f -)"
                disabled=busy
                rows=16/>
            {move || result.get().map(|r| match r {
                Ok(text) => view! { <pre class="pre kube-result ok">{text}</pre> }.into_any(),
                Err(e) => view! { <pre class="pre kube-result bad">{e}</pre> }.into_any(),
            })}
        </div>
        <div class="modal-actions pad">
            {(!editing).then(|| view! { <button class="btn" disabled=move || busy.get() on:click=move |_| change(EXAMPLE_YAML.into())>"Load example"</button> })}
            <button class="btn" disabled=move || busy.get() || yaml.with(|s| s.trim().is_empty()) on:click=move |_| preview(true)>"Preview"</button>
            <button class="btn primary" disabled=move || !reviewed.get() || busy.get() on:click=move |_| submit(false)>
                <Icon name="upload" size=15/>{move || if busy.get() { "Working…" } else { "Apply" }}
            </button>
        </div>
    }
}

#[component]
pub(super) fn PodTerminal(pod: KubePod) -> impl IntoView {
    let tools = expect_context::<ClusterTools>();
    let container = RwSignal::new(pod.containers[0].clone());
    let title = format!("Terminal · {}/{}", pod.namespace, pod.name);
    view! {
        <div class="modal-wrap">
            <div class="modal wide tall">
                <div class="modal-head">
                    <h3>{title}</h3>
                    <select class="input" aria-label="Pod container" on:change=move |ev| container.set(event_target_value(&ev))>
                        {pod.containers.into_iter().map(|c| view! { <option value=c>{c.clone()}</option> }).collect_view()}
                    </select>
                    <button class="btn ghost icon-only" title="Close terminal" on:click=move |_| tools.shell.set(None)><Icon name="x" size=18/></button>
                </div>
                {move || {
                    let target = PodShell { namespace: pod.namespace.clone(), pod: pod.name.clone(), container: container.get() };
                    view! { <TerminalView target=TerminalTarget::Pod(target) running=Signal::derive(|| true)/> }
                }}
            </div>
        </div>
    }
}

// Follow actual ownership rather than guessing from pod name suffixes. A pod may
// belong to an intermediate ReplicaSet or Job before its top-level controller.
fn workload_usage(items: &[KubeUsage], graph: &ResourceGraph) -> Vec<KubeUsage> {
    let parents = graph
        .edges
        .iter()
        .filter(|e| e.kind == "ownership")
        .map(|e| (e.target.as_str(), e.source.as_str()))
        .collect::<HashMap<_, _>>();
    let mut groups = BTreeMap::<_, Vec<&KubeUsage>>::new();
    for item in items {
        let id = format!("pod:{}/{}", item.namespace, item.pod);
        let mut owner = id.as_str();
        for _ in 0..parents.len() {
            let Some(parent) = parents.get(owner) else { break };
            owner = parent;
        }
        let label = owner.replace(&format!(":{}/", item.namespace), "/");
        groups.entry((item.namespace.clone(), label)).or_default().push(item);
    }
    groups
        .into_iter()
        .map(|((namespace, pod), rows)| {
            let sum = |unit: &str, field: fn(&KubeUsage) -> &str| {
                let total =
                    rows.iter().try_fold(0u64, |n, row| n.checked_add(field(row).strip_suffix(unit)?.parse::<u64>().ok()?));
                total.map(|n| format!("{n}{unit}")).unwrap_or_else(|| "Incomplete".into())
            };
            KubeUsage { namespace, pod, cpu: sum("m", |m| &m.cpu), memory: sum("Mi", |m| &m.memory) }
        })
        .collect()
}

#[component]
pub(super) fn Metrics(namespace: RwSignal<String>) -> impl IntoView {
    let store = expect_context::<Store>();
    let refresh = RwSignal::new(0u32);
    let grouped = RwSignal::new(false);
    let data = query(move || {
        refresh.track();
        api::kube_metrics()
    });
    if let Ok(timer) = set_interval_with_handle(
        move || {
            if !store.stats_paused.get_untracked() && data.with_untracked(Option::is_some) {
                refresh.update(|n| *n += 1);
            }
        },
        Duration::from_secs(15),
    ) {
        on_cleanup(move || timer.clear());
    }
    view! {
        <div class="kube-toolbar">
            <div class="seg">
                <button class:on=move || !grouped.get() on:click=move |_| grouped.set(false)>"By pod"</button>
                <button class:on=move || grouped.get() on:click=move |_| grouped.set(true)>"By workload"</button>
            </div>
            <span class="muted">"Metrics API · refreshes every 15 seconds"</span>
            <button class="btn sm" on:click=move |_| refresh.update(|n| *n += 1)><Icon name="refresh" size=14/>"Refresh"</button>
        </div>
        {move || loaded(data.get(), |items| {
            let ns = namespace.get();
            let items = items.into_iter().filter(|m| ns.is_empty() || m.namespace == ns).collect::<Vec<_>>();
            if items.is_empty() {
                return empty_state("cpu", "No pod samples", "New pods may not have reported usage yet.").into_any();
            }
            let items = if grouped.get() {
                let Some(rows) = store.topology.with(|g| g.as_ref().map(|g| workload_usage(&items, g))) else {
                    return empty_state("network", "Ownership data unavailable", "Refresh the resource graph or view usage by pod.").into_any();
                };
                rows
            } else { items };
            view! {
                <table class="table"><thead><tr><th>{if grouped.get() { "Workload" } else { "Pod" }}</th><th>"Namespace"</th><th>"CPU"</th><th>"Memory"</th></tr></thead>
                    <tbody>{items.into_iter().map(|m| view! {
                        <tr class="row"><td>{m.pod}</td><td>{m.namespace}</td><td class="num">{m.cpu}</td><td class="num">{m.memory}</td></tr>
                    }).collect_view()}</tbody>
                </table>
            }.into_any()
        })}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sums_only_owned_pods_and_does_not_turn_missing_samples_into_zero() {
        let sample =
            |pod: &str, cpu: &str| KubeUsage { namespace: "dev".into(), pod: pod.into(), cpu: cpu.into(), memory: "7Mi".into() };
        let owns = |from: &str, to: &str| GraphEdge {
            source: from.into(),
            target: to.into(),
            kind: "ownership".into(),
            ..Default::default()
        };
        let graph = ResourceGraph {
            edges: vec![
                owns("deployment:dev/api", "replicaset:dev/rs"),
                owns("replicaset:dev/rs", "pod:dev/a"),
                owns("replicaset:dev/rs", "pod:dev/b"),
            ],
            ..Default::default()
        };
        let rows = workload_usage(&[sample("a", "10m"), sample("b", "20m"), sample("api-test", "<unknown>")], &graph);
        assert_eq!(rows[0].pod, "deployment/api");
        assert_eq!(rows[0].cpu, "30m");
        assert_eq!(rows[0].memory, "14Mi");
        assert_eq!(rows[1].cpu, "Incomplete");
    }
    #[test]
    fn forward_ports_require_two_positive_tcp_ports() {
        assert_eq!(ports("8080:80"), Ok((8080, 80)));
        for invalid in ["0:80", "localhost:8080:80", "8080", "80:65536", "80:http"] {
            assert!(ports(invalid).is_err());
        }
    }
}
