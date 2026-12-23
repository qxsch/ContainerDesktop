//! Network dialogs: create a network, inspect one, connect and disconnect containers.

use crate::api;
use crate::components::*;
use crate::fmt;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;

pub(crate) fn parse_labels(text: &str) -> std::collections::BTreeMap<String, String> {
    text.lines()
        .filter_map(|line| {
            let (k, v) = line.trim().split_once('=')?;
            let k = k.trim();
            (!k.is_empty()).then(|| (k.to_string(), v.trim().to_string()))
        })
        .collect()
}

#[component]
pub fn NetworkDialogs() -> impl IntoView {
    let store = expect_context::<Store>();
    view! {
        {move || store.network_detail.get().map(|id| view! { <NetworkDetailDialog id=id/> })}
        {move || store.network_topology.get().map(|id| view! { <NetworkTopologyDialog id=id/> })}
        {move || store.network_create.get().then(|| view! { <CreateNetworkDialog/> })}
        {move || store.azure_network.get().map(|network| view! { <crate::pages::azure::AzureDialog network=network/> })}
    }
}

#[component]
fn CreateNetworkDialog() -> impl IntoView {
    let store = expect_context::<Store>();
    let name = RwSignal::new(String::new());
    let driver = RwSignal::new("bridge".to_string());
    let subnet = RwSignal::new(String::new());
    let gateway = RwSignal::new(String::new());
    let ip_range = RwSignal::new(String::new());
    let internal = RwSignal::new(false);
    let attachable = RwSignal::new(false);
    let ipv6 = RwSignal::new(false);
    let labels = RwSignal::new(String::new());
    let azure = RwSignal::new(false);
    let busy = RwSignal::new(false);
    let error: RwSignal<Option<String>> = RwSignal::new(None);

    let close = move || store.network_create.set(false);
    let submit = move |_| {
        if name.with_untracked(|n| n.trim().is_empty()) {
            error.set(Some("Give the network a name.".to_string()));
            return;
        }
        let request = NetworkCreate {
            name: name.get_untracked().trim().to_string(),
            driver: driver.get_untracked(),
            subnet: subnet.get_untracked().trim().to_string(),
            gateway: gateway.get_untracked().trim().to_string(),
            ip_range: ip_range.get_untracked().trim().to_string(),
            internal: internal.get_untracked(),
            attachable: attachable.get_untracked(),
            ipv6: ipv6.get_untracked(),
            labels: parse_labels(&labels.get_untracked()),
            options: Default::default(),
        };
        busy.set(true);
        error.set(None);
        let then_azure = azure.get_untracked() && request.driver == "bridge" && !request.internal;
        leptos::task::spawn_local(async move {
            match api::create_network(&request).await {
                Ok(_) => {
                    store.toast(ToastKind::Ok, format!("Network {} created", request.name));
                    store.network_create.set(false);
                    if then_azure {
                        // The Azure dialog reads the subnet from the network list, so load it first.
                        if let Ok(list) = api::list_networks().await {
                            store.networks.set(list);
                        }
                        store.azure_network.set(Some(request.name.clone()));
                    }
                    store.reload();
                }
                Err(e) => {
                    error.set(Some(e));
                    busy.set(false);
                }
            }
        });
    };

    view! {
        <div class="modal-wrap" on:click=move |_| close()>
            <div class="modal mid" on:click=|ev| ev.stop_propagation()>
                <div class="modal-head">
                    <h3>"Create network"</h3>
                    <button class="btn ghost icon-only" title="Close (Esc)" on:click=move |_| close()><Icon name="x" size=18/></button>
                </div>
                <div class="modal-body pad">
                    <div class="form-grid">
                        <div class="field">
                            <label class="field-label">"Name"</label>
                            <input class="input" placeholder="my-network" prop:value=move || name.get() on:input=move |ev| name.set(event_target_value(&ev))/>
                        </div>
                        <div class="field">
                            <label class="field-label">"Driver"</label>
                            <select class="input" prop:value=move || driver.get() on:change=move |ev| driver.set(event_target_value(&ev))>
                                <option value="bridge">"bridge — containers on this machine"</option>
                                <option value="macvlan">"macvlan — containers get their own MAC"</option>
                                <option value="ipvlan">"ipvlan — containers share the host MAC"</option>
                            </select>
                        </div>
                        <div class="field">
                            <label class="field-label">"Subnet (optional)"</label>
                            <input class="input mono" placeholder="172.30.0.0/24" prop:value=move || subnet.get() on:input=move |ev| subnet.set(event_target_value(&ev))/>
                        </div>
                        <div class="field">
                            <label class="field-label">"Gateway (optional)"</label>
                            <input class="input mono" placeholder="172.30.0.1" prop:value=move || gateway.get() on:input=move |ev| gateway.set(event_target_value(&ev))/>
                        </div>
                        <div class="field span-2">
                            <label class="field-label">"IP range for containers (optional)"</label>
                            <input class="input mono" placeholder="172.30.0.128/25" prop:value=move || ip_range.get() on:input=move |ev| ip_range.set(event_target_value(&ev))/>
                        </div>
                    </div>
                    <div class="check-row">
                        <label class="check"><input type="checkbox" prop:checked=move || internal.get() on:change=move |ev| internal.set(event_target_checked(&ev))/><span><strong>"Internal"</strong>" — no access to the outside world"</span></label>
                        <label class="check"><input type="checkbox" prop:checked=move || attachable.get() on:change=move |ev| attachable.set(event_target_checked(&ev))/><span><strong>"Attachable"</strong>" — standalone containers may join"</span></label>
                        <label class="check"><input type="checkbox" prop:checked=move || ipv6.get() on:change=move |ev| ipv6.set(event_target_checked(&ev))/><span><strong>"IPv6"</strong>" — enable IPv6 addressing"</span></label>
                        <label class="check" class:disabled=move || driver.get() != "bridge" || internal.get()><input type="checkbox" disabled=move || driver.get() != "bridge" || internal.get() prop:checked=move || azure.get() on:change=move |ev| azure.set(event_target_checked(&ev))/><span><strong>"Azure"</strong>" — connect it to an Azure virtual network next (site-to-site VPN)"</span></label>
                    </div>
                    <div class="field">
                        <label class="field-label">"Labels (optional, one key=value per line)"</label>
                        <textarea class="input area" rows="3" prop:value=move || labels.get() on:input=move |ev| labels.set(event_target_value(&ev))></textarea>
                    </div>
                    {move || error.get().map(|e| view! { <div class="form-error">{e}</div> })}
                </div>
                <div class="modal-actions pad">
                    <button class="btn" on:click=move |_| close()>"Cancel"</button>
                    <button class="btn primary" disabled=move || busy.get() on:click=submit>{move || if busy.get() { "Creating…" } else { "Create network" }}</button>
                </div>
            </div>
        </div>
    }
}

/// Everything on one network: the containers attached to it, their addresses and the ports they publish.
#[component]
fn NetworkTopologyDialog(id: String) -> impl IntoView {
    let store = expect_context::<Store>();
    let topology = crate::graph::load_network_topology(store);
    let summary = {
        let id = id.clone();
        Memo::new(move |_| store.networks.with(|l| l.iter().find(|n| n.id == id).cloned()))
    };
    let close = move || store.network_topology.set(None);
    let graph = Memo::new(move |_| topology.with(|t| t.as_ref().map(|r| r.as_ref().map(|g| crate::graph::network_view(g, &id)).map_err(Clone::clone))));
    let body = view! { <crate::graph::TopologyView graph=graph empty_title="Nothing attached" empty_text="No running container is connected to this network."/> };

    view! {
        <div class="modal-wrap" on:click=move |_| close()>
            <div class="modal wide tall" on:click=|ev| ev.stop_propagation()>
                <div class="modal-head">
                    <div>
                        <h3>{move || summary.get().map(|n| format!("{} topology", n.name)).unwrap_or_else(|| "Network topology".to_string())}</h3>
                        <div class="cell-main" style="margin-top:6px;gap:6px;flex-wrap:wrap">
                            {move || summary.get().map(|n| view! {
                                <span class="chip tone-blue">{n.driver.clone()}</span>
                                {(!n.subnet.is_empty()).then(|| view! { <span class="chip tone-slate mono">{n.subnet.clone()}</span> })}
                                <span class="faint">{format!("{} container{}", n.containers, if n.containers == 1 { "" } else { "s" })}</span>
                            })}
                        </div>
                    </div>
                    <button class="btn ghost icon-only" title="Close (Esc)" on:click=move |_| close()><Icon name="x" size=18/></button>
                </div>
                <div class="modal-body topology-panel">{body}</div>
            </div>
        </div>
    }
}

fn kv_list(map: &std::collections::BTreeMap<String, String>) -> impl IntoView {
    view! {
        <dl class="kv narrow">
            {map.iter().map(|(k, v)| view! { <dt class="mono">{k.clone()}</dt><dd class="mono">{v.clone()}</dd> }).collect_view()}
        </dl>
    }
}

#[component]
fn NetworkDetailDialog(id: String) -> impl IntoView {
    let store = expect_context::<Store>();
    let detail: RwSignal<Option<Result<NetworkDetail, String>>> = RwSignal::new(None);
    let tick = RwSignal::new(0u32);
    let pick = RwSignal::new(String::new());
    let alias = RwSignal::new(String::new());
    let address = RwSignal::new(String::new());

    {
        let id = id.clone();
        Effect::new(move |_| {
            tick.track();
            store.refresh_tick.track();
            let id = id.clone();
            leptos::task::spawn_local(async move {
                let result = api::inspect_network(&id).await;
                // Only replace on change so periodic refreshes do not steal focus from the form.
                if detail.with_untracked(|current| current.as_ref() != Some(&result)) {
                    detail.set(Some(result));
                }
            });
        });
    }

    let close = move || store.network_detail.set(None);

    view! {
        <div class="modal-wrap" on:click=move |_| close()>
            <div class="modal mid" on:click=|ev| ev.stop_propagation()>
                {move || match detail.get() {
                    None => view! {
                        <div class="modal-head"><h3>"Network"</h3><button class="btn ghost icon-only" on:click=move |_| close()><Icon name="x" size=18/></button></div>
                        <div class="modal-body pad">{skeleton_rows(5)}</div>
                    }.into_any(),
                    Some(Err(e)) => view! {
                        <div class="modal-head"><h3>"Network"</h3><button class="btn ghost icon-only" on:click=move |_| close()><Icon name="x" size=18/></button></div>
                        <div class="modal-body pad">{empty_state("alert", "Network not available", e)}</div>
                    }.into_any(),
                    Some(Ok(d)) => {
                        let builtin = d.summary.builtin;
                        let net_name = d.summary.name.clone();
                        let net_id = d.summary.id.clone();
                        let connected: Vec<String> = d.endpoints.iter().map(|e| e.container_id.clone()).collect();
                        let candidates: Vec<ContainerSummary> = store.containers.with(|c| c.iter().filter(|c| !connected.contains(&c.id)).cloned().collect());
                        let can_connect = !matches!(net_name.as_str(), "host" | "none");
                        let delete_label = net_name.clone();
                        let delete_id = net_id.clone();
                        let copy_id = net_id.clone();
                        let connect_name = net_name.clone();
                        view! {
                            <div class="modal-head">
                                <div>
                                    <h3>{net_name.clone()}</h3>
                                    <div class="cell-main" style="margin-top:6px;gap:6px;flex-wrap:wrap">
                                        <span class="chip tone-blue">{d.summary.driver.clone()}</span>
                                        <span class="chip tone-slate">{d.summary.scope.clone()}</span>
                                        {builtin.then(|| view! { <span class="badge">"built-in"</span> })}
                                        {d.summary.internal.then(|| view! { <span class="badge warn">"internal"</span> })}
                                        {d.attachable.then(|| view! { <span class="badge info">"attachable"</span> })}
                                        {d.ipv6.then(|| view! { <span class="badge info">"IPv6"</span> })}
                                        {d.summary.compose_project.clone().map(|p| view! { <span class="badge accent">{format!("compose · {p}")}</span> })}
                                        {store.s2s.with_untracked(|s| s.hub_of(&net_name).map(|h| h.hub_name.clone())).map(|hub| {
                                            let name = net_name.clone();
                                            view! { <button class="chip tone-violet link" title="Azure connection" on:click=move |_| store.azure_network.set(Some(name.clone()))><Icon name="cloud" size=12/>{format!("Azure · {hub}")}</button> }
                                        })}
                                    </div>
                                </div>
                                <button class="btn ghost icon-only" title="Close (Esc)" on:click=move |_| close()><Icon name="x" size=18/></button>
                            </div>
                            <div class="modal-body pad">
                                <dl class="kv">
                                    <dt>"ID"</dt>
                                    <dd class="mono" style="font-size:12px">{short_id(&net_id)}" "<button class="chip link" on:click=move |_| { api::copy_text(&copy_id); store.toast(ToastKind::Info, "Network ID copied"); }>"copy full id"</button></dd>
                                    <dt>"Created"</dt><dd>{fmt::ago_iso(&d.summary.created)}</dd>
                                    <dt>"IPAM"</dt><dd>{if d.ipam_driver.is_empty() { "default".to_string() } else { d.ipam_driver.clone() }}</dd>
                                </dl>

                                <div class="section-title">"Address pools"</div>
                                {if d.pools.is_empty() {
                                    view! { <span class="faint">"No subnet configured (the engine assigns addresses)."</span> }.into_any()
                                } else {
                                    view! {
                                        <div style="display:grid;gap:8px">
                                            {d.pools.iter().map(|p| {
                                                let gateway = if p.gateway.is_empty() { "—".to_string() } else { p.gateway.clone() };
                                                let range = if p.ip_range.is_empty() { String::new() } else { format!(" · range {}", p.ip_range) };
                                                view! {
                                                    <div class="card row-between" style="padding:10px 14px">
                                                        <span class="mono">{p.subnet.clone()}</span>
                                                        <span class="mono faint" style="font-size:12px">{format!("gateway {gateway}{range}")}</span>
                                                    </div>
                                                }
                                            }).collect_view()}
                                        </div>
                                    }.into_any()
                                }}

                                <div class="section-title">{format!("Connected containers ({})", d.endpoints.len())}</div>
                                {if d.endpoints.is_empty() {
                                    view! { <span class="faint">"No container is attached."</span> }.into_any()
                                } else {
                                    view! {
                                        <table class="table">
                                            <thead><tr><th>"Container"</th><th>"IPv4"</th><th>"MAC"</th><th class="right"></th></tr></thead>
                                            <tbody>
                                                {d.endpoints.iter().map(|e| {
                                                    let container = e.container_id.clone();
                                                    let network = net_name.clone();
                                                    view! {
                                                        <tr class="row">
                                                            <td><div class="cell-main"><Icon name="box" size=16/><strong>{e.container_name.clone()}</strong></div></td>
                                                            <td class="mono" style="font-size:12px">{if e.ipv4.is_empty() { "—".to_string() } else { e.ipv4.clone() }}</td>
                                                            <td class="mono faint" style="font-size:12px">{if e.mac.is_empty() { "—".to_string() } else { e.mac.clone() }}</td>
                                                            <td class="right"><button class="btn sm" on:click=move |_| {
                                                                let (network, container) = (network.clone(), container.clone());
                                                                leptos::task::spawn_local(async move {
                                                                    match api::disconnect_network(&network, &container, false).await {
                                                                        Ok(()) => store.toast(ToastKind::Ok, "Container disconnected"),
                                                                        Err(e) => store.toast(ToastKind::Bad, e),
                                                                    }
                                                                    tick.update(|t| *t += 1);
                                                                    store.reload();
                                                                });
                                                            }>"Disconnect"</button></td>
                                                        </tr>
                                                    }
                                                }).collect_view()}
                                            </tbody>
                                        </table>
                                    }.into_any()
                                }}

                                {can_connect.then(|| view! {
                                    <div class="section-title">"Connect a container"</div>
                                    <div class="connect-row">
                                        <select class="input" prop:value=move || pick.get() on:change=move |ev| pick.set(event_target_value(&ev))>
                                            <option value="">"Choose a container…"</option>
                                            {candidates.iter().map(|c| view! { <option value=c.id.clone()>{format!("{} ({})", c.name, c.state)}</option> }).collect_view()}
                                        </select>
                                        <input class="input" placeholder="alias (optional)" prop:value=move || alias.get() on:input=move |ev| alias.set(event_target_value(&ev))/>
                                        <input class="input mono" placeholder="IPv4 (optional)" prop:value=move || address.get() on:input=move |ev| address.set(event_target_value(&ev))/>
                                        <button class="btn primary" disabled=move || pick.get().is_empty() on:click=move |_| {
                                            let container = pick.get_untracked();
                                            let aliases: Vec<String> = alias.get_untracked().split(',').map(|a| a.trim().to_string()).filter(|a| !a.is_empty()).collect();
                                            let ip = address.get_untracked();
                                            let network = connect_name.clone();
                                            leptos::task::spawn_local(async move {
                                                match api::connect_network(&network, &container, &aliases, ip.trim()).await {
                                                    Ok(()) => {
                                                        store.toast(ToastKind::Ok, "Container connected");
                                                        pick.set(String::new());
                                                        alias.set(String::new());
                                                        address.set(String::new());
                                                    }
                                                    Err(e) => store.toast(ToastKind::Bad, e),
                                                }
                                                tick.update(|t| *t += 1);
                                                store.reload();
                                            });
                                        }>"Connect"</button>
                                    </div>
                                })}

                                {(!d.options.is_empty()).then(|| view! {
                                    <div class="section-title">"Driver options"</div>
                                    {kv_list(&d.options)}
                                })}
                                {(!d.labels.is_empty()).then(|| view! {
                                    <div class="section-title">"Labels"</div>
                                    {kv_list(&d.labels)}
                                })}
                            </div>
                            <div class="modal-actions pad">
                                {(!builtin).then(|| view! {
                                    <button class="btn danger" on:click=move |_| {
                                        let id = delete_id.clone();
                                        store.confirm(
                                            format!("Delete network {delete_label}?"),
                                            "Containers attached to it lose connectivity on this network.",
                                            "Delete",
                                            true,
                                            move || {
                                                let id = id.clone();
                                                store.network_detail.set(None);
                                                store.run(async move { api::remove_network(&id).await.map(|_| "Network deleted".to_string()) });
                                            },
                                        );
                                    }><Icon name="trash" size=15/>"Delete network"</button>
                                })}
                                <button class="btn" on:click=move |_| close()>"Close"</button>
                            </div>
                        }.into_any()
                    }
                }}
            </div>
        </div>
    }
}
