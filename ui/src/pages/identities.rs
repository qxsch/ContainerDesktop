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

fn endpoint_card(status: &IdentitiesStatus) -> impl IntoView {
    let (badge, label, text) = match &status.endpoint {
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

fn identity_row(store: Store, identity: Identity, used_by: Vec<String>) -> impl IntoView {
    let days = days_until(identity.expires);
    let renew_in = days_until(identity.renews_at());
    let renewal = if renew_in <= 0 { "renewal due".to_string() } else { format!("renews in {}", fmt::count(renew_in as u64, "day")) };
    let id = identity.id.clone();
    let renew_id = identity.id.clone();
    let name = identity.name.clone();
    let client_id = identity.client_id.clone();
    let app_created = identity.app_created;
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
            <td>
                <span class="names">
                    <span class="mono ident-id">{identity.client_id.clone()}</span>
                    <span class="faint ident-sub" title=identity.context.clone()>{identity.context.clone()}</span>
                </span>
            </td>
            <td>
                <span class="names">
                    <span>{format!("expires {}", date(identity.expires))}</span>
                    <span class=if days <= 5 { "badge warn" } else { "faint ident-sub" }>{renewal}</span>
                </span>
                {identity.problem.clone().map(|p| view! { <span class="badge warn ident-problem" title=p.clone()><Icon name="alert" size=12/>"Problem"</span> })}
            </td>
            <td>
                {if used_by.is_empty() {
                    view! { <span class="faint">"—"</span> }.into_any()
                } else {
                    used_by.into_iter().map(|c| view! { <span class="chip tone-violet"><Icon name="box" size=12/><span>{c}</span></span> }).collect_view().into_any()
                }}
            </td>
            <td class="right"><span class="row-actions">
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

fn body(store: Store, status: IdentitiesStatus) -> impl IntoView {
    let identities = if status.identities.is_empty() {
        view! {
            <div class="card-body">
                {empty_state("key", "No identities yet", "Add a service principal, then assign it to a running container as its system-assigned managed identity.")}
            </div>
        }
        .into_any()
    } else {
        let rows = status
            .identities
            .iter()
            .map(|i| {
                let used_by = status.containers.iter().filter(|c| c.identity.as_deref() == Some(i.id.as_str())).map(|c| c.name.clone()).collect();
                identity_row(store, i.clone(), used_by)
            })
            .collect_view();
        view! {
            <table class="table">
                <thead><tr><th>"Identity"</th><th>"Application (client) ID"</th><th>"Client secret"</th><th>"Assigned to"</th><th class="right">"Actions"</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
        }
        .into_any()
    };
    let containers = if status.containers.is_empty() {
        view! { <div class="card-body">{empty_state("box", "No running containers", "Start a container to give it an identity.")}</div> }.into_any()
    } else {
        let rows = status.containers.iter().map(|c| container_row(store, c.clone(), &status.identities)).collect_view();
        view! {
            <table class="table">
                <thead><tr><th>"Container"</th><th>"Private IP"</th><th>"System-assigned identity"</th></tr></thead>
                <tbody>{rows}</tbody>
            </table>
        }
        .into_any()
    };
    let requests = (!status.requests.is_empty()).then(|| {
        view! {
            <section class="card flush ident-card">
                <div class="card-head"><h3>"Recent token requests"</h3></div>
                <table class="table compact">
                    <thead><tr><th>"When"</th><th>"Container"</th><th>"Identity"</th><th>"Resource"</th><th>"Result"</th></tr></thead>
                    <tbody>
                        {status.requests.iter().take(20).map(|r| view! {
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
            </section>
        }
    });
    view! {
        {endpoint_card(&status)}
        <section class="card flush ident-card">
            <div class="card-head"><h3>"Service principals"</h3><span class="hint">"Secrets are valid for 30 days and renewed 5 days before they expire."</span></div>
            {identities}
        </section>
        <section class="card flush ident-card">
            <div class="card-head"><h3>"Containers"</h3><span class="hint">"The endpoint recognizes a container by its private IP address."</span></div>
            {containers}
        </section>
        {requests}
    }
}

#[component]
pub fn Identities() -> impl IntoView {
    let store = expect_context::<Store>();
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
            {move || match store.identities.get() {
                Some(status) => body(store, status).into_any(),
                None => skeleton_rows(4).into_any(),
            }}
        </div>
    }
}

#[component]
pub fn IdentityDialogs() -> impl IntoView {
    let store = expect_context::<Store>();
    view! { {move || store.identity_add.get().then(|| view! { <AddIdentityDialog/> })} }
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

    let find = move || {
        let ctx = context.get_untracked();
        if ctx.is_empty() {
            return;
        }
        let text = search.get_untracked();
        searching.set(true);
        error.set(None);
        spawn_local(async move {
            match api::identity_applications(&ctx, &text).await {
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
                                {move || apps.get().map(|list| if list.is_empty() {
                                    view! { <p class="field-hint">"No application found."</p> }.into_any()
                                } else {
                                    view! {
                                        <select class="input ident-apps" aria-label="Application" size="6" on:change=move |ev| app.set(event_target_value(&ev))>
                                            {list.into_iter().map(|a| {
                                                let selected = a.client_id == app.get_untracked();
                                                view! { <option value=a.client_id.clone() selected=selected>{format!("{} · {}", a.display_name, a.client_id)}</option> }
                                            }).collect_view()}
                                        </select>
                                    }.into_any()
                                })}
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
