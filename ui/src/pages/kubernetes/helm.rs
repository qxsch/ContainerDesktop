use super::*;
use crate::editor::YamlEditor;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Releases,
    Charts,
    Repositories,
}

#[derive(Clone, Copy)]
struct Helm {
    store: Store,
    tab: RwSignal<Tab>,
    busy: RwSignal<bool>,
    refresh: RwSignal<u32>,
    upgrade: RwSignal<Option<HelmRelease>>,
    chart: RwSignal<Option<HelmChart>>,
    history: RwSignal<Option<HelmRelease>>,
    error: RwSignal<String>,
}

impl Helm {
    fn change(self, name: String, ns: String, change: HelmChange) {
        let (action, text, danger) = match &change {
            HelmChange::Install { chart, version, .. } => {
                ("Install", format!("Install {chart} {version}. Create the namespace if missing."), false)
            }
            HelmChange::Upgrade { chart, version, .. } => {
                ("Upgrade", format!("Upgrade to {chart} {version}, reusing existing values and applying overrides."), false)
            }
            HelmChange::Rollback { revision } => {
                ("Roll back", format!("Restore revision {revision} as a new release revision."), true)
            }
            HelmChange::Uninstall => {
                ("Uninstall", "Delete this release, its managed resources and release history.".to_string(), true)
            }
        };
        self.store.confirm(
            format!("{action} {ns}/{name}?"),
            format!("Container Desktop k3s · {text}"),
            action,
            danger,
            move || {
                let (name, ns, change) = (name.clone(), ns.clone(), change.clone());
                self.busy.set(true);
                self.error.set(String::new());
                leptos::task::spawn_local(async move {
                    match api::helm_change(&name, &ns, &change).await {
                        Ok(()) => {
                            self.store.toast(ToastKind::Ok, format!("{action} complete · {ns}/{name}"));
                            self.history.try_set(None);
                            self.chart.try_set(None);
                            self.upgrade.try_set(None);
                            self.tab.try_set(Tab::Releases);
                        }
                        Err(e) => {
                            self.store.toast(ToastKind::Bad, e.clone());
                            self.error.try_set(e);
                        }
                    }
                    self.refresh.try_update(|r| *r += 1);
                    self.busy.try_set(false);
                    self.store.reload();
                });
            },
        );
    }

    fn repo(self, change: HelmRepoChange) {
        self.busy.set(true);
        self.error.set(String::new());
        leptos::task::spawn_local(async move {
            match api::helm_repo_change(&change).await {
                Ok(()) => {
                    self.store.toast(ToastKind::Ok, "Helm repositories updated");
                    self.refresh.try_update(|r| *r += 1);
                }
                Err(e) => {
                    self.error.try_set(e);
                }
            }
            self.busy.try_set(false);
        });
    }
}

#[component]
pub(super) fn HelmView(namespace: RwSignal<String>) -> impl IntoView {
    let helm = Helm {
        store: expect_context::<Store>(),
        tab: RwSignal::new(Tab::Releases),
        busy: RwSignal::new(false),
        refresh: RwSignal::new(0),
        upgrade: RwSignal::new(None),
        chart: RwSignal::new(None),
        history: RwSignal::new(None),
        error: RwSignal::new(String::new()),
    };
    provide_context(helm);
    let retry = RwSignal::new(0u32);
    let status = query(move || {
        retry.track();
        api::helm_tool_status()
    });
    move || {
        loaded(status.get(), |tool| {
            if !tool.installed || !tool.error.is_empty() {
                return view! {
                <div class="diagnostic-empty">
                    <p>{tool.error}</p>
                    <a class="btn sm" href="https://helm.sh/docs/intro/install/" target="_blank" rel="noreferrer">"Helm install guide"</a>
                    <button class="btn sm" on:click=move |_| retry.update(|r| *r += 1)>"Retry"</button>
                </div>
            }.into_any();
            }
            view! {
            <div class="helm-view">
                <div class="kube-toolbar">
                    <div class="seg">
                        {[(Tab::Releases, "Releases"), (Tab::Charts, "Charts"), (Tab::Repositories, "Repositories")].into_iter().map(|(tab, label)| view! {
                            <button class:on=move || helm.tab.get() == tab disabled=move || helm.busy.get() on:click=move |_| {
                                helm.error.set(String::new());
                                if tab == Tab::Releases { helm.upgrade.set(None); }
                                helm.tab.set(tab);
                            }>{label}</button>
                        }).collect_view()}
                    </div>
                    <span class="muted">{format!("Helm {} · container-desktop", tool.version)}</span>
                    <button class="btn sm" disabled=move || helm.busy.get() on:click=move |_| {
                        helm.error.set(String::new());
                        helm.refresh.update(|r| *r += 1);
                    }><Icon name="refresh" size=14/>"Refresh"</button>
                </div>
                {move || (!helm.error.get().is_empty()).then(|| view! { <div class="diagnostic-error">{helm.error.get()}</div> })}
                {move || helm.busy.get().then(|| view! { <div class="kube-toolbar muted">"Waiting for Helm…"</div> })}
                {move || match helm.tab.get() {
                    Tab::Releases => view! { <ReleasesTable namespace=namespace/> }.into_any(),
                    Tab::Charts => view! { <Charts/> }.into_any(),
                    Tab::Repositories => view! { <Repositories/> }.into_any(),
                }}
                {move || helm.chart.get().map(|chart| view! { <ChartDialog chart=chart namespace=namespace.get_untracked()/> })}
            </div>
        }.into_any()
        })
    }
}

#[component]
fn ReleasesTable(namespace: RwSignal<String>) -> impl IntoView {
    let helm = expect_context::<Helm>();
    let releases = query(move || {
        helm.refresh.track();
        let ns = namespace.get();
        async move { api::helm_list((!ns.is_empty()).then_some(ns.as_str())).await }
    });
    view! {
        {move || loaded(releases.get(), |items| {
            if items.is_empty() {
                return empty_state("layers", "No Helm releases", "Browse Charts to install a release in this namespace.").into_any();
            }
            view! {
                <table class="table">
                    <thead><tr><th>"Release"</th><th>"Revision"</th><th>"Status"</th><th>"Chart"</th><th>"App version"</th><th>"Updated"</th><th></th></tr></thead>
                    <tbody>{items.into_iter().map(|release| {
                        let history = release.clone();
                        let upgrade = release.clone();
                        let status_class = if release.status == "deployed" { "badge ok" } else { "badge warn" };
                        view! {
                            <tr class="row">
                                <td><div class="cell-main"><span class="names"><strong>{release.name.clone()}</strong><span>{release.namespace.clone()}</span></span></div></td>
                                <td class="num">{release.revision}</td>
                                <td><span class=status_class>{release.status}</span></td>
                                <td class="mono">{release.chart}</td><td class="mono">{release.app_version}</td><td class="muted">{release.updated}</td>
                                <td class="right">
                                    <button class="btn sm" on:click=move |_| helm.history.set(Some(history.clone()))>"History"</button>
                                    <button class="btn sm" disabled=move || helm.busy.get() on:click=move |_| {
                                        helm.upgrade.set(Some(upgrade.clone()));
                                        helm.tab.set(Tab::Charts);
                                    }>"Upgrade"</button>
                                    <button class="btn ghost sm" disabled=move || helm.busy.get() on:click=move |_| {
                                        helm.change(release.name.clone(), release.namespace.clone(), HelmChange::Uninstall);
                                    }>"Uninstall"</button>
                                </td>
                            </tr>
                        }
                    }).collect_view()}</tbody>
                </table>
            }.into_any()
        })}
        {move || helm.history.get().filter(|r| namespace.with(|ns| ns.is_empty() || *ns == r.namespace))
            .map(|release| view! { <History release=release/> })}
    }
}

#[component]
fn History(release: HelmRelease) -> impl IntoView {
    let helm = expect_context::<Helm>();
    let current = release.revision;
    let title = format!("History · {}/{}", release.namespace, release.name);
    let history = query(move || {
        helm.refresh.track();
        let r = release.clone();
        async move { api::helm_history(&r.name, &r.namespace).await.map(|rows| (r, rows)) }
    });
    view! {
        <div class="helm-history">
            <div class="card-head"><h4>{title}</h4><button class="btn sm" on:click=move |_| helm.history.set(None)>"Close"</button></div>
            {move || loaded(history.get(), |(release, rows)| view! {
                <table class="table"><thead><tr><th>"Revision"</th><th>"Status"</th><th>"Chart"</th><th>"App version"</th><th>"Updated"</th><th>"Description"</th><th></th></tr></thead>
                    <tbody>{rows.into_iter().rev().map(|row| {
                        let (name, ns) = (release.name.clone(), release.namespace.clone());
                        view! {
                            <tr class="row">
                                <td class="num">{row.revision}</td><td>{row.status}</td><td>{row.chart}</td><td>{row.app_version}</td><td>{row.updated}</td><td>{row.description}</td>
                                <td>{(row.revision != current).then(|| view! {
                                    <button class="btn sm" disabled=move || helm.busy.get() on:click=move |_| {
                                        helm.change(name.clone(), ns.clone(), HelmChange::Rollback { revision: row.revision });
                                    }>"Roll back"</button>
                                })}</td>
                            </tr>
                        }
                    }).collect_view()}</tbody>
                </table>
            })}
        </div>
    }
}

#[component]
fn Charts() -> impl IntoView {
    let helm = expect_context::<Helm>();
    let text = RwSignal::new(String::new());
    let term = RwSignal::new(String::new());
    let results = query(move || {
        helm.refresh.track();
        let query = term.get();
        async move { api::helm_search(&query).await }
    });
    view! {
        {move || helm.upgrade.get().map(|r| view! {
            <div class="kube-toolbar">
                <strong>{format!("Choose a chart to upgrade {}/{} · currently {}", r.namespace, r.name, r.chart)}</strong>
                <button class="btn sm" on:click=move |_| helm.upgrade.set(None)>"Cancel upgrade"</button>
            </div>
        })}
        <form class="kube-toolbar" on:submit=move |ev| { ev.prevent_default(); term.set(text.get_untracked()); }>
            <input class="input" placeholder="Search repository charts" on:input=move |ev| text.set(event_target_value(&ev))/>
            <button class="btn sm" type="submit">"Search"</button>
        </form>
        {move || loaded(results.get(), |items| {
            if items.is_empty() {
                return empty_state("layers", "No matching charts", "Add or update a repository under Repositories, or try another search.").into_any();
            }
            view! {
                <table class="table"><thead><tr><th>"Chart"</th><th>"Version"</th><th>"App version"</th><th>"Description"</th><th></th></tr></thead>
                    <tbody>{items.into_iter().map(|chart| view! {
                        <tr class="row">
                            <td><strong>{chart.name.clone()}</strong></td><td>{chart.version.clone()}</td><td>{chart.app_version.clone()}</td>
                            <td class="kube-description">{chart.description.clone()}</td>
                            <td class="right"><button class="btn sm" on:click=move |_| { helm.error.set(String::new()); helm.chart.set(Some(chart.clone())); }>
                                {move || if helm.upgrade.with(Option::is_some) { "Upgrade" } else { "Install" }}
                            </button></td>
                        </tr>
                    }).collect_view()}</tbody>
                </table>
            }.into_any()
        })}
    }
}

#[component]
fn ChartDialog(chart: HelmChart, namespace: String) -> impl IntoView {
    let helm = expect_context::<Helm>();
    let upgrade = helm.upgrade.get_untracked();
    let locked = upgrade.is_some();
    let name = RwSignal::new(upgrade.as_ref().map(|r| r.name.clone()).unwrap_or_default());
    let ns = RwSignal::new(upgrade.map(|r| r.namespace).unwrap_or_else(|| {
        if namespace.is_empty() {
            "default".into()
        } else {
            namespace
        }
    }));
    let version = RwSignal::new(chart.version);
    let values = RwSignal::new(String::new());
    let action = if locked { "Upgrade" } else { "Install" };
    view! {
        <div class="modal-wrap">
            <div class="modal mid">
                <div class="modal-head"><h3>{format!("{action} · {}", chart.name)}</h3></div>
                <div class="modal-body pad">
                    <div class="form-grid">
                        <label class="field"><span class="field-label">"Release name"</span>
                            <input class="input" disabled=locked prop:value=move || name.get() on:input=move |ev| name.set(event_target_value(&ev))/>
                        </label>
                        <label class="field"><span class="field-label">"Namespace"</span>
                            <input class="input" disabled=locked prop:value=move || ns.get() on:input=move |ev| ns.set(event_target_value(&ev))/>
                        </label>
                        <label class="field"><span class="field-label">"Chart version"</span>
                            <input class="input" prop:value=move || version.get() on:input=move |ev| version.set(event_target_value(&ev))/>
                        </label>
                    </div>
                    <div class="field">
                        <span class="field-label" id="helm-values-label">"Values (optional YAML overrides)"</span>
                        <YamlEditor
                            value=values
                            on_change=move |text: String| values.set(text)
                            labelled_by="helm-values-label"
                            placeholder="replicaCount: 2"
                            rows=8/>
                    </div>
                    <span class="muted">"Only install trusted charts. Helm stores values in the cluster; avoid entering credentials."</span>
                    {move || (!helm.error.get().is_empty()).then(|| view! { <div class="form-error">{helm.error.get()}</div> })}
                </div>
                <div class="modal-actions pad">
                    <button class="btn" disabled=move || helm.busy.get() on:click=move |_| helm.chart.set(None)>"Cancel"</button>
                    <button class="btn primary" disabled=move || helm.busy.get() || [name, ns, version].iter().any(|s| s.with(|t| t.trim().is_empty())) on:click=move |_| {
                        let (chart, version, values) = (chart.name.clone(), version.get_untracked(), values.get_untracked());
                        let change = if locked { HelmChange::Upgrade { chart, version, values } } else { HelmChange::Install { chart, version, values } };
                        helm.change(name.get_untracked(), ns.get_untracked(), change);
                    }>{move || if helm.busy.get() { "Waiting for Helm…" } else { action }}</button>
                </div>
            </div>
        </div>
    }
}

#[component]
fn Repositories() -> impl IntoView {
    let helm = expect_context::<Helm>();
    let name = RwSignal::new(String::new());
    let url = RwSignal::new(String::new());
    let repos = query(move || {
        helm.refresh.track();
        api::helm_repos()
    });
    view! {
        <div class="kube-toolbar">
            <span class="muted">"Container Desktop repositories only · public HTTPS indexes"</span>
            <button class="btn sm" disabled=move || helm.busy.get() on:click=move |_| helm.repo(HelmRepoChange::Update)>"Update indexes"</button>
        </div>
        <form class="kube-toolbar" on:submit=move |ev| {
            ev.prevent_default();
            helm.repo(HelmRepoChange::Add { name: name.get_untracked().trim().into(), url: url.get_untracked().trim().into() });
        }>
            <input required class="input" placeholder="Repository name" on:input=move |ev| name.set(event_target_value(&ev))/>
            <input required class="input" type="url" placeholder="https://example.org/charts" on:input=move |ev| url.set(event_target_value(&ev))/>
            <button type="submit" class="btn primary sm" disabled=move || helm.busy.get()>"Add repository"</button>
        </form>
        {move || loaded(repos.get(), |repos| {
            if repos.is_empty() {
                return empty_state("layers", "No repositories", "Add a repository to discover and install charts.").into_any();
            }
            view! {
                <table class="table"><thead><tr><th>"Name"</th><th>"URL"</th><th></th></tr></thead>
                    <tbody>{repos.into_iter().map(|repo| view! {
                        <tr class="row"><td>{repo.name.clone()}</td><td class="mono">{repo.url}</td><td class="right">
                            <button class="btn sm" disabled=move || helm.busy.get() on:click=move |_| {
                                let name = repo.name.clone();
                                helm.store.confirm(format!("Remove repository {name}?"), "Installed releases are not removed.", "Remove", true,
                                    move || helm.repo(HelmRepoChange::Remove { name: name.clone() }));
                            }>"Remove"</button>
                        </td></tr>
                    }).collect_view()}</tbody>
                </table>
            }.into_any()
        })}
    }
}
