//! Managed identities: service principals and the containers that get their tokens.

use crate::api;
use crate::components::*;
use crate::fmt;
use crate::pages::azure::problem_view;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;
use leptos::task::spawn_local;

fn date(unix: i64) -> String {
    let d = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(unix as f64 * 1000.0));
    format!("{:04}-{:02}-{:02}", d.get_full_year(), d.get_month() + 1, d.get_date())
}

fn days_until(unix: i64) -> i64 {
    ((unix as f64 - fmt::now_ms() / 1000.0) / 86400.0).ceil() as i64
}

fn resource_label(resource: &str) -> String {
    resource.trim_start_matches("https://").trim_end_matches('/').to_string()
}

fn endpoint_card(endpoint: &EndpointState) -> impl IntoView {
    let (badge, label, text) = match endpoint {
        EndpointState::Off => ("badge", "Off", "Assign an identity to a running container to start the endpoint.".to_string()),
        EndpointState::Starting => ("badge", "Starting", "Building and starting the endpoint on the engine…".to_string()),
        EndpointState::Listening => ("badge ok", "Listening", format!("Containers get tokens from http://{IMDS_HOST}/metadata/identity/oauth2/token. The client secret never enters them.")),
        EndpointState::Failed { message } => ("badge warn", "Failed", message.clone()),
    };
    view! {
        <section class="card ident-endpoint">
            <span class="az-hub-icon"><Icon name="key" size=18/></span>
            <div class="names"><strong>"Managed identity endpoint"</strong><span>{text}</span></div>
            <span class=badge>{label}</span>
        </section>
    }
}

/// The filters of a table.
#[derive(Clone, Copy)]
struct Filter {
    name: RwSignal<String>,
    /// An application (client) ID; empty shows every container.
    app: RwSignal<String>,
    table: NodeRef<leptos::html::Section>,
}

impl Filter {
    fn matches(&self, container: &str, identities: &[Identity], uses: impl Fn(&Identity) -> bool) -> bool {
        let name = self.name.with(|n| n.trim().to_lowercase());
        let app = self.app.get();
        container.to_lowercase().contains(&name) && (app.is_empty() || identities.iter().any(|i| i.client_id == app && uses(i)))
    }

    fn clear(&self) {
        self.name.set(String::new());
        self.app.set(String::new());
    }
}

fn identity_row(store: Store, identity: Identity, assigned: usize, filter: Filter) -> impl IntoView {
    let days = days_until(identity.expires);
    let renew_in = days_until(identity.renews_at());
    let renewal = if renew_in <= 0 { "renewal due".to_string() } else { format!("renews in {}", fmt::count(renew_in as u64, "day")) };
    let id = identity.id.clone();
    let renew_id = identity.id.clone();
    let name = identity.name.clone();
    let client_id = identity.client_id.clone();
    let app_created = identity.app_created;
    let filter_id = identity.client_id.clone();
    let filtered = Memo::new(move |_| filter.app.get() == filter_id);
    let filter_id = identity.client_id.clone();
    let show_assigned = move |_| {
        if filtered.get_untracked() {
            filter.app.set(String::new());
        } else {
            filter.name.set(String::new());
            filter.app.set(filter_id.clone());
            if let Some(table) = filter.table.get_untracked() {
                table.scroll_into_view_with_bool(false);
            }
        }
    };
    let delete = move |_| {
        let remove = |delete_app: bool| {
            let id = id.clone();
            move || {
                let id = id.clone();
                store.run(async move { api::identity_delete(&id, delete_app).await.map(|_| "Identity removed".to_string()) });
            }
        };
        let title = format!("Remove identity {name}?");
        if app_created {
            store.choose(
                title,
                "Containers using it stop getting tokens.",
                vec![
                    Choice::new("Keep the application", "Only the client secret Container Desktop created is removed from Entra ID.", "Remove", true, remove(false)),
                    Choice::new("Delete the application too", "The app registration and its service principal are deleted from Entra ID.", "Remove and delete", true, remove(true)),
                ],
            );
        } else {
            store.confirm(title, "Containers using it stop getting tokens. The application stays; only the client secret Container Desktop added is removed.", "Remove", true, remove(false));
        }
    };
    view! {
        <tr class="row">
            <td>
                <div class="cell-main">
                    <Icon name="key" size=18/>
                    <span class="names">
                        <strong>{identity.name.clone()}</strong>
                        <span>{if identity.app_created { "created here" } else { "existing application" }}</span>
                    </span>
                </div>
            </td>
            <td class="ident-client">
                <span class="names">
                    <span class="mono ident-id">{identity.client_id.clone()}</span>
                    <span class="faint ident-sub" title=identity.context.clone()>{identity.context.clone()}</span>
                </span>
            </td>
            <td class="ident-secret">
                <span class="names">
                    <span>{format!("expires {}", date(identity.expires))}</span>
                    <span class=if days <= 5 { "badge warn" } else { "faint ident-sub" }>{renewal}</span>
                </span>
                {identity.problem.clone().map(|p| view! { <span class="badge warn ident-problem" title=p.clone()><Icon name="alert" size=12/>"Problem"</span> })}
            </td>
            <td class="right"><span class="row-actions">
                <button class="btn icon-only sm" class:ghost=move || !filtered.get() class:primary=move || filtered.get()
                    title=format!("Filter containers by this identity ({assigned} assigned)") aria-pressed=move || filtered.get().to_string()
                    on:click=show_assigned><Icon name="filter" size=15/></button>
                <button class="btn ghost icon-only sm" title="Copy client ID" on:click=move |_| {
                    api::copy_text(&client_id);
                    store.toast(ToastKind::Info, "Client ID copied");
                }><Icon name="copy" size=15/></button>
                <button class="btn ghost icon-only sm" title="Renew the secret now" on:click=move |_| {
                    let id = renew_id.clone();
                    store.toast(ToastKind::Info, "Renewing the secret…");
                    store.run(async move { api::identity_renew(&id).await.map(|_| "Secret renewed".to_string()) });
                }><Icon name="refresh" size=15/></button>
                <button class="btn ghost icon-only sm" title="Remove" on:click=delete><Icon name="trash" size=15/></button>
            </span></td>
        </tr>
    }
}

fn container_row(store: Store, container: IdentityContainer, identities: &[Identity]) -> impl IntoView {
    let name = container.name.clone();
    let current = container.identity.clone().unwrap_or_default();
    let options = identities
        .iter()
        .map(|i| view! { <option value=i.id.clone() selected=i.id == current>{i.name.clone()}</option> })
        .collect_view();
    let assign = move |ev| {
        let value = event_target_value(&ev);
        let container = name.clone();
        let identity = (!value.is_empty()).then_some(value);
        store.run(async move {
            let done = if identity.is_some() { "Identity assigned" } else { "Identity removed" };
            api::identity_assign(&container, identity.as_deref()).await.map(|_| done.to_string())
        });
    };
    view! {
        <tr class="row">
            <td>
                <div class="cell-main">
                    <Icon name="box" size=18/>
                    <span class="names">
                        <strong>{container.name.clone()}</strong>
                        <span class="ident-sub">{container.image.clone()}</span>
                    </span>
                    {(!container.running).then(|| view! { <span class="badge">"not running"</span> })}
                </div>
            </td>
            <td class="mono ident-id">{if container.ips.is_empty() { "—".to_string() } else { container.ips.join(", ") }}</td>
            <td>
                {if container.assignable {
                    view! {
                        <select class="input ident-select" aria-label="System-assigned identity" disabled=identities.is_empty() && current.is_empty() on:change=assign>
                            <option value="" selected=current.is_empty()>"None"</option>
                            {options}
                        </select>
                    }.into_any()
                } else {
                    view! { <span class="faint">"Host and none networking have no container address"</span> }.into_any()
                }}
            </td>
        </tr>
    }
}

fn identities_card(store: Store, identities: Vec<Identity>, containers: &[IdentityContainer], filter: Filter) -> impl IntoView {
    let table = if identities.is_empty() {
        view! {
            <div class="card-body">
                {empty_state("key", "No identities yet", "Add a service principal, then assign it to a running container as its system-assigned managed identity.")}
            </div>
        }
        .into_any()
    } else {
        let rows = identities
            .into_iter()
            .map(|i| {
                let assigned = containers.iter().filter(|c| c.identity.as_ref() == Some(&i.id)).count();
                identity_row(store, i, assigned, filter)
            })
            .collect_view();
        view! {
            <table class="table">
                <thead><tr><th>"Identity"</th><th>"Application (client) ID"</th><th>"Client secret"</th><th class="right">"Actions"</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
        }
        .into_any()
    };
    view! {
        <section class="card flush ident-card">
            <div class="card-head"><h3>"Service principals"</h3></div>
            {table}
        </section>
    }
}

/// The name and application ID filters in a card head; `what` names the filtered rows.
fn filter_controls(identities: Memo<Vec<Identity>>, filter: Filter, what: &'static str) -> impl IntoView {
    let options = move || {
        let mut seen = std::collections::BTreeMap::new();
        identities.with(|l| l.iter().for_each(|i| seen.entry(i.client_id.clone()).or_insert_with(Vec::new).push(i.name.clone())));
        seen.into_iter()
            .map(|(client_id, names)| {
                let label = format!("{client_id} ({})", names.join(", "));
                let value = client_id.clone();
                view! { <option value=value selected=move || filter.app.get() == client_id>{label}</option> }
            })
            .collect_view()
    };
    // A removed identity must not keep filtering by an application that is no longer listed.
    Effect::new(move |_| {
        let app = filter.app.get();
        if !app.is_empty() && !identities.with(|l| l.iter().any(|i| i.client_id == app)) {
            filter.app.set(String::new());
        }
    });
    view! {
        <div class="ident-filters">
            <div class="input-wrap">
                <Icon name="search" size=16/>
                <input class="input" placeholder="Filter by name…" aria-label=format!("Filter {what} by container name")
                    prop:value=move || filter.name.get() on:input=move |ev| filter.name.set(event_target_value(&ev))/>
            </div>
            <select class="input ident-app" aria-label=format!("Filter {what} by application ID") on:change=move |ev| filter.app.set(event_target_value(&ev))>
                <option value="" selected=move || filter.app.with(String::is_empty)>"All application IDs"</option>
                {options}
            </select>
        </div>
    }
}

fn no_match(filter: Filter, title: &'static str, text: &'static str) -> impl IntoView {
    view! {
        <div class="card-body">
            {empty_state("search", title, text)}
            <div class="ident-clear"><button class="btn" on:click=move |_| filter.clear()>"Clear filter"</button></div>
        </div>
    }
}

/// The head stays in place while the rows change, so typing a filter keeps the focus.
fn containers_card(store: Store, identities: Memo<Vec<Identity>>, containers: Memo<Vec<IdentityContainer>>, filter: Filter) -> impl IntoView {
    let table = move || {
        let identities = identities.get();
        let all = containers.get();
        if all.is_empty() {
            return view! { <div class="card-body">{empty_state("box", "No running containers", "Start a container to give it an identity.")}</div> }.into_any();
        }
        let shown: Vec<_> = all.into_iter().filter(|c| filter.matches(&c.name, &identities, |i| c.identity.as_ref() == Some(&i.id))).collect();
        if shown.is_empty() {
            return no_match(filter, "No containers match", "No running container matches the filter.").into_any();
        }
        let rows = shown.into_iter().map(|c| container_row(store, c, &identities)).collect_view();
        view! {
            <table class="table">
                <thead><tr><th>"Container"</th><th>"Private IP"</th><th>"System-assigned identity"</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
        }
        .into_any()
    };
    view! {
        <section class="card flush ident-card" node_ref=filter.table>
            <div class="card-head">
                <h3>"Containers"</h3>
                {filter_controls(identities, filter, "containers")}
            </div>
            {table}
        </section>
    }
}

fn requests_card(identities: Memo<Vec<Identity>>, requests: Memo<Vec<TokenRequestEntry>>, filter: Filter) -> impl IntoView {
    let table = move || {
        let identities = identities.get();
        let shown: Vec<_> = requests.get().into_iter().filter(|r| filter.matches(&r.container, &identities, |i| i.name == r.identity)).take(20).collect();
        if shown.is_empty() {
            return no_match(filter, "No requests match", "No recent token request matches the filter.").into_any();
        }
        view! {
            <table class="table compact">
                <thead><tr><th>"When"</th><th>"Container"</th><th>"Identity"</th><th>"Resource"</th><th>"Result"</th></tr></thead>
                <tbody>
                    {shown.into_iter().map(|r| view! {
                        <tr class="row">
                            <td class="muted">{fmt::ago_unix(r.time)}</td>
                            <td>{r.container.clone()}</td>
                            <td class="muted">{if r.identity.is_empty() { "—".to_string() } else { r.identity.clone() }}</td>
                            <td class="mono ident-id" title=r.resource.clone()>{resource_label(&r.resource)}</td>
                            <td title=r.detail.clone()>
                                <span class=if r.status == 200 { "badge ok" } else { "badge warn" }>{r.status}</span>
                                <span class="muted ident-detail">{r.detail.clone()}</span>
                            </td>
                        </tr>
                    }).collect_view()}
                </tbody>
            </table>
        }
        .into_any()
    };
    view! {
        <section class="card flush ident-card">
            <div class="card-head">
                <h3>"Recent token requests"</h3>
                {filter_controls(identities, filter, "token requests")}
            </div>
            {table}
        </section>
    }
}

#[component]
pub fn Identities() -> impl IntoView {
    let store = expect_context::<Store>();
    let filter = Filter { name: RwSignal::new(String::new()), app: RwSignal::new(String::new()), table: NodeRef::new() };
    let loaded = Memo::new(move |_| store.identities.with(Option::is_some));
    let identities = Memo::new(move |_| store.identities.with(|s| s.as_ref().map(|s| s.identities.clone()).unwrap_or_default()));
    let containers = Memo::new(move |_| store.identities.with(|s| s.as_ref().map(|s| s.containers.clone()).unwrap_or_default()));
    let endpoint = Memo::new(move |_| store.identities.with(|s| s.as_ref().map(|s| s.endpoint.clone()).unwrap_or_default()));
    let requests = Memo::new(move |_| store.identities.with(|s| s.as_ref().map(|s| s.requests.clone()).unwrap_or_default()));
    let has_requests = Memo::new(move |_| requests.with(|r| !r.is_empty()));
    let request_filter = Filter { name: RwSignal::new(String::new()), app: RwSignal::new(String::new()), table: NodeRef::new() };
    view! {
        <div class="page">
            {page_head(
                "Identities",
                move || store.identities.with(|s| s.as_ref().map(|s| match s.identities.len() {
                    1 => "1 identity".to_string(),
                    n => format!("{n} identities"),
                }).unwrap_or_default()),
                view! {
                    <button class="btn primary" on:click=move |_| store.identity_add.set(true)><Icon name="plus" size=15/>"Add identity"</button>
                },
            )}
            {move || if loaded.get() {
                view! {
                    {move || endpoint_card(&endpoint.get())}
                    {move || containers.with(|c| identities_card(store, identities.get(), c, filter))}
                    {containers_card(store, identities, containers, filter)}
                    {move || has_requests.get().then(|| requests_card(identities, requests, request_filter))}
                }.into_any()
            } else {
                skeleton_rows(4).into_any()
            }}
        </div>
    }
}

#[component]
pub fn IdentityDialogs() -> impl IntoView {
    let store = expect_context::<Store>();
    view! { {move || store.identity_add.get().then(|| view! { <AddIdentityDialog/> })} }
}

/// Stands where the list of applications will be while Azure PowerShell answers, which takes a minute or more. The
/// seconds that have passed show that it is still working.
fn lookup_panel(text: &'static str) -> impl IntoView {
    let started = fmt::now_ms();
    let waited = RwSignal::new(0u64);
    if let Ok(handle) = set_interval_with_handle(
        move || {
            let _ = waited.try_set(((fmt::now_ms() - started) / 1000.0) as u64);
        },
        std::time::Duration::from_secs(1),
    ) {
        on_cleanup(move || handle.clear());
    }
    view! {
        <div class="ident-apps ident-loading" role="status" aria-live="polite" aria-busy="true">
            <div class="ident-loading-head">
                <span class="spin-dot"></span>
                <strong>{text}</strong>
                // Not read out: it would be announced every second.
                <span class="faint" aria-hidden="true">{move || format!("{} s", waited.get())}</span>
            </div>
            <div class="ident-loading-rows" aria-hidden="true">
                {[70, 58, 64].into_iter().map(|w| view! {
                    <div class="ident-loading-row"><div class="skeleton" style=format!("width:{w}%")></div><div class="skeleton"></div></div>
                }).collect_view()}
            </div>
            <p class="field-hint">"Azure PowerShell starts for every lookup, so this can take a minute or more."</p>
        </div>
    }
}

/// The applications that were found, one of them to choose.
fn applications_table(list: Vec<AzApplication>, app: RwSignal<String>) -> impl IntoView {
    view! {
        <div class="ident-apps">
            <table class="table compact" role="radiogroup" aria-label="Application">
                <thead><tr><th></th><th>"Name"</th><th>"Client ID"</th></tr></thead>
                <tbody>
                    {list.into_iter().map(|a| {
                        let id = StoredValue::new(a.client_id.clone());
                        let picked = move || app.with(|p| id.with_value(|id| p == id));
                        view! {
                            <tr class="row clickable" tabindex="0" class:selected=picked on:click=move |_| app.set(id.get_value())>
                                <td><input type="radio" name="ident-app" aria-label=a.display_name.clone() prop:checked=picked on:change=move |_| app.set(id.get_value())/></td>
                                <td>{a.display_name}</td>
                                <td class="mono">{a.client_id}</td>
                            </tr>
                        }
                    }).collect_view()}
                </tbody>
            </table>
        </div>
    }
}

#[component]
fn AddIdentityDialog() -> impl IntoView {
    let store = expect_context::<Store>();
    let name = RwSignal::new(String::new());
    let existing = RwSignal::new(false);
    let display_name = RwSignal::new(String::new());
    let context = RwSignal::new(String::new());
    let contexts: RwSignal<Option<AzContexts>> = RwSignal::new(None);
    let search = RwSignal::new(String::new());
    let apps: RwSignal<Option<Vec<AzApplication>>> = RwSignal::new(None);
    let app = RwSignal::new(String::new());
    let searching = RwSignal::new(false);
    let busy = RwSignal::new(false);
    let error: RwSignal<Option<String>> = RwSignal::new(None);
    let close = move || store.identity_add.set(false);

    let load_contexts = move || {
        contexts.set(None);
        spawn_local(async move {
            let found = api::az_contexts().await.unwrap_or_else(|e| AzContexts { contexts: Vec::new(), problem: Some(AzProblem::Failed(e)) });
            let first = found.contexts.iter().find(|c| c.default).or_else(|| found.contexts.first()).map(|c| c.name.clone());
            let _ = context.try_set(first.unwrap_or_default());
            let _ = contexts.try_set(Some(found));
        });
    };
    load_contexts();

    // A lookup starts Azure PowerShell and takes a while, and lookups do not finish in the order they began: only the
    // latest one may answer, or a late answer would replace the list, or end the loading, of a newer lookup.
    let lookups = RwSignal::new(0u32);
    let find = move || {
        let ctx = context.get_untracked();
        if ctx.is_empty() {
            return;
        }
        let text = search.get_untracked();
        lookups.update(|n| *n += 1);
        let mine = lookups.get_untracked();
        searching.set(true);
        error.set(None);
        spawn_local(async move {
            let reply = api::identity_applications(&ctx, &text).await;
            if lookups.try_get_untracked() != Some(mine) {
                return;
            }
            match reply {
                Ok(list) => {
                    let _ = app.try_set(list.first().map(|a| a.client_id.clone()).unwrap_or_default());
                    let _ = apps.try_set(Some(list));
                }
                Err(e) => {
                    let _ = error.try_set(Some(e));
                }
            }
            let _ = searching.try_set(false);
        });
    };
    Effect::new(move |_| {
        context.track();
        apps.set(None);
        app.set(String::new());
        if existing.get() {
            find();
        }
    });

    let submit = move |_| {
        let name = name.get_untracked().trim().to_string();
        let context = context.get_untracked();
        let request = if existing.get_untracked() {
            NewIdentity::ExistingServicePrincipal { name: name.clone(), client_id: app.get_untracked(), context }
        } else {
            let display = display_name.get_untracked().trim().to_string();
            let display_name = if display.is_empty() { format!("container-desktop-{name}") } else { display };
            NewIdentity::NewServicePrincipal { name: name.clone(), display_name, context }
        };
        if name.is_empty() {
            error.set(Some("Give the identity a name.".into()));
            return;
        }
        if matches!(&request, NewIdentity::ExistingServicePrincipal { client_id, .. } if client_id.is_empty()) {
            error.set(Some("Choose an application.".into()));
            return;
        }
        busy.set(true);
        error.set(None);
        spawn_local(async move {
            match api::identity_create(&request).await {
                Ok(identity) => {
                    store.toast(ToastKind::Ok, format!("Identity {} added", identity.name));
                    store.identity_add.set(false);
                    store.reload();
                }
                Err(e) => {
                    let _ = error.try_set(Some(e));
                    let _ = busy.try_set(false);
                }
            }
        });
    };

    view! {
        <div class="modal-wrap" on:click=move |_| close()>
            <div class="modal mid" on:click=|ev| ev.stop_propagation()>
                <div class="modal-head">
                    <h3>"Add identity"</h3>
                    <button class="btn ghost icon-only" title="Close (Esc)" on:click=move |_| close()><Icon name="x" size=18/></button>
                </div>
                <div class="modal-body pad">
                    <div class="field">
                        <label class="field-label">"Name"</label>
                        <input class="input" placeholder="storage-reader" prop:value=move || name.get() on:input=move |ev| name.set(event_target_value(&ev))/>
                    </div>
                    <div class="field">
                        <label class="field-label">"Az PowerShell context"</label>
                        {move || match contexts.get() {
                            None => view! { <span class="faint">"Reading your Azure sign-ins…"</span> }.into_any(),
                            Some(AzContexts { problem: Some(problem), .. }) => problem_view(store, problem, load_contexts).into_any(),
                            Some(found) => view! {
                                <select class="input" aria-label="Az PowerShell context" on:change=move |ev| context.set(event_target_value(&ev))>
                                    {found.contexts.into_iter().map(|c| {
                                        let selected = c.name == context.get_untracked();
                                        view! { <option value=c.name.clone() selected=selected>{format!("{} · {}", c.account, c.subscription_name)}</option> }
                                    }).collect_view()}
                                </select>
                                <p class="field-hint">"Creates and removes the application's secrets. Tokens themselves are requested with the secret."</p>
                            }.into_any(),
                        }}
                    </div>
                    <div class="field">
                        <label class="field-label">"Service principal"</label>
                        <div class="seg">
                            <button class:on=move || !existing.get() on:click=move |_| existing.set(false)>"Create new"</button>
                            <button class:on=move || existing.get() on:click=move |_| existing.set(true)>"Use existing"</button>
                        </div>
                    </div>
                    {move || if existing.get() {
                        view! {
                            <div class="field">
                                <label class="field-label">"Application"</label>
                                <form class="ident-search" on:submit=move |ev| { ev.prevent_default(); find(); }>
                                    <input class="input" placeholder="Name prefix or client ID; empty lists the ones you own" prop:value=move || search.get() on:input=move |ev| search.set(event_target_value(&ev))/>
                                    <button class="btn" type="submit" disabled=move || searching.get()><Icon name="search" size=14/>{move || if searching.get() { "Searching…" } else { "Search" }}</button>
                                </form>
                                {move || if contexts.with(Option::is_none) {
                                    Some(lookup_panel("Waiting for your Azure sign-ins…").into_any())
                                } else if searching.get() {
                                    Some(lookup_panel("Looking up applications in Azure…").into_any())
                                } else {
                                    apps.get().map(|list| if list.is_empty() {
                                        view! { <p class="field-hint">"No application found."</p> }.into_any()
                                    } else {
                                        applications_table(list, app).into_any()
                                    })
                                }}
                            </div>
                        }.into_any()
                    } else {
                        view! {
                            <div class="field">
                                <label class="field-label">"Application display name"</label>
                                <input class="input" placeholder=move || format!("container-desktop-{}", name.get()) prop:value=move || display_name.get() on:input=move |ev| display_name.set(event_target_value(&ev))/>
                            </div>
                        }.into_any()
                    }}
                    <div class="az-hint">
                        <Icon name="info" size=18/>
                        <div class="names">
                            <span>"A client secret valid for 30 days is created, kept in your operating system's credential store and renewed 5 days before it expires. Grant the service principal the Azure roles your containers need; Container Desktop does not assign any."</span>
                        </div>
                    </div>
                    {move || error.get().map(|e| view! { <div class="diagnostic-error">{e}</div> })}
                </div>
                <div class="modal-actions pad">
                    <button class="btn" on:click=move |_| close()>"Cancel"</button>
                    <button class="btn primary" disabled=move || busy.get() || context.get().is_empty() on:click=submit>
                        {move || if busy.get() { "Working in Azure…" } else if existing.get() { "Add secret" } else { "Create" }}
                    </button>
                </div>
            </div>
        </div>
    }
}
