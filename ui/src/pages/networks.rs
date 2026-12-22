use crate::api;
use crate::components::*;
use crate::fmt;
use crate::pages::azure::{tunnel_look, tunnel_state};
use crate::store::*;
use cd_models::{s2s_applicable, S2sHub};
use leptos::prelude::*;

/// One card per Azure connection: its state, its networks and the traffic.
fn hub_card(store: Store, hub: S2sHub) -> impl IntoView {
    let ranges = hub.remote_prefixes.join(", ");
    view! {
        <div class="az-strip-card">
            <div class="az-strip-row">
                <div class="az-strip-identity">
                    <span class="az-hub-icon"><Icon name="cloud" size=18/></span>
                    <div class="names">
                        <strong>{hub.hub_name.clone()}" · "{hub.transport()}</strong>
                        <span class="mono" title="Azure address ranges">{ranges}</span>
                    </div>
                </div>
                <div class="az-strip-status">
                    {tunnel_state(&hub)}
                    {hub.dns_ready.then(|| view! { <span class="badge ok" title="Gateway DNS listener is running">"DNS"</span> })}
                </div>
            </div>
            <div class="az-strip-row">
                <div class="az-strip-nets">
                    {hub.networks.iter().map(|n| {
                        let name = n.name.clone();
                        let class = if n.missing { "chip tone-amber link" } else { "chip tone-violet link" };
                        let title = if n.missing { format!("{} · the Docker network is gone", n.subnet) } else { n.subnet.clone() };
                        view! { <button class=class title=title on:click=move |_| store.azure_network.set(Some(name.clone()))><Icon name="network" size=12/><span>{n.name.clone()}</span></button> }
                    }).collect_view()}
                </div>
                <div class="az-strip-traffic mono">
                    <span>{format!("↓ {}", fmt::bytes_iec(hub.bytes_in as f64))}</span>
                    <span>{format!("↑ {}", fmt::bytes_iec(hub.bytes_out as f64))}</span>
                </div>
            </div>
        </div>
    }
}

#[component]
pub fn Networks() -> impl IntoView {
    let store = expect_context::<Store>();
    let query = RwSignal::new(String::new());

    let rows = Memo::new(move |_| {
        let q = query.get().to_lowercase();
        let mut list = store
            .networks
            .with(|l| l.iter().filter(|n| q.is_empty() || n.name.to_lowercase().contains(&q) || n.subnet.contains(&q)).cloned().collect::<Vec<_>>());
        list.sort_by(|a, b| a.builtin.cmp(&b.builtin).then(a.name.cmp(&b.name)));
        list
    });
    // Memos, so the table (and a column drag) is only rebuilt when it switches between loading, empty and filled.
    let loading = Memo::new(move |_| !store.networks_loaded.get() && store.connected());
    let no_rows = Memo::new(move |_| rows.with(|r| r.is_empty()));
    // Preferred and minimum widths: name (also takes any spare room), driver, subnet, gateway, containers, Azure, actions.
    let cols = ColumnSizes::new(&[(280.0, 160.0), (130.0, 106.0), (150.0, 120.0), (130.0, 100.0), (120.0, 112.0), (150.0, 110.0), (128.0, 128.0)]);
    let strip = move || {
        let (hubs, progress, error) = store.s2s.with(|s| (s.hubs.clone(), s.progress.clone(), s.error.clone()));
        (!hubs.is_empty() || progress.is_some() || error.is_some()).then(|| view! {
            <div class="az-strip">
                {hubs.into_iter().map(|h| hub_card(store, h)).collect_view()}
                {progress.clone().map(|p| view! {
                    <div class="az-strip-card busy"><span class="az-spin"><Icon name="refresh" size=16/></span><span>{p}</span></div>
                })}
                {error.filter(|_| progress.is_none()).map(|e| view! {
                    <div class="az-strip-card bad"><Icon name="alert" size=16/><span>{format!("Azure: {e}")}</span></div>
                })}
            </div>
        })
    };

    let prune = move |_| {
        store.confirm(
            "Remove unused networks?",
            "Every custom network that no container is attached to is deleted. The built-in networks are never touched.",
            "Remove unused",
            true,
            move || {
                store.run(async move { api::prune_networks().await.map(|r| format!("Networks removed: {}", r.deleted)) });
            },
        );
    };

    view! {
        <div class="page fill">
            {page_head(
                "Networks",
                move || format!("{} networks", store.networks.with(|l| l.len())),
                view! {
                    <div class="input-wrap">
                        <Icon name="search" size=16/>
                        <input class="input" placeholder="Search networks…" prop:value=move || query.get() on:input=move |ev| query.set(event_target_value(&ev))/>
                    </div>
                    <button class="btn" on:click=prune><Icon name="trash" size=15/>"Prune unused"</button>
                    <button class="btn primary" on:click=move |_| store.network_create.set(true)><Icon name="plus" size=15/>"Create network"</button>
                },
            )}
            {strip}
            <div class="table-wrap" node_ref=cols.wrap()>
                {move || {
                    if loading.get() {
                        return skeleton_rows(4).into_any();
                    }
                    if no_rows.get() {
                        return empty_state("network", "No networks", "Nothing matches.").into_any();
                    }
                    view! {
                        <table class=cols.table_class() style=cols.table_style()>
                            {cols.colgroup()}
                            <thead><tr>
                                <th>"Name"{cols.handle(0)}</th>
                                <th>"Driver"{cols.handle(1)}</th>
                                <th>"Subnet"{cols.handle(2)}</th>
                                <th>"Gateway"{cols.handle(3)}</th>
                                <th>"Containers"{cols.handle(4)}</th>
                                <th>"Azure"{cols.handle(5)}</th>
                                <th class="right">"Actions"</th>
                            </tr></thead>
                            <tbody>
                                <For each=move || rows.get() key=|n| format!("{}|{}", n.id, n.containers) let:network>
                                    {
                                        let id = network.id.clone();
                                        let open_id = network.id.clone();
                                        let inspect_id = network.id.clone();
                                        let name = network.name.clone();
                                        let full_name = network.name.clone();
                                        let label = network.name.clone();
                                        let builtin = network.builtin;
                                        let azure_name = network.name.clone();
                                        let cell_name = network.name.clone();
                                        let action_name = network.name.clone();
                                        let applicable = s2s_applicable(&network).is_ok();
                                        let connected = Memo::new(move |_| store.s2s.with(|s| s.hub_of(&azure_name).is_some()));
                                        let azure_cell = move || {
                                            let name = cell_name.clone();
                                            store.s2s.with(|s| s.hub_of(&name).map(|h| (tunnel_look(h), h.hub_name.clone()))).map(|((dot, state), hub)| view! {
                                                <button class="az-cell" title=format!("{state} · {hub}") on:click=move |ev| {
                                                    ev.stop_propagation();
                                                    store.azure_network.set(Some(name.clone()));
                                                }><span class=dot></span><span class="az-cell-name">{hub.clone()}</span></button>
                                            }.into_any()).unwrap_or_else(|| view! { <span class="faint">"—"</span> }.into_any())
                                        };
                                        view! {
                                            <tr class="row clickable" on:click=move |_| store.network_detail.set(Some(open_id.clone()))>
                                                <td>
                                                    <div class="cell-main">
                                                        <Icon name="network" size=18/>
                                                        <span class="names" title=full_name><strong>{name}</strong>{network.compose_project.clone().map(|p| view! { <span>{format!("compose · {p}")}</span> })}</span>
                                                        {builtin.then(|| view! { <span class="badge">"built-in"</span> })}
                                                        {network.internal.then(|| view! { <span class="badge warn">"internal"</span> })}
                                                    </div>
                                                </td>
                                                <td class="muted">{format!("{} · {}", network.driver, network.scope)}</td>
                                                <td class="mono" style="font-size:12px">{if network.subnet.is_empty() { "—".to_string() } else { network.subnet.clone() }}</td>
                                                <td class="mono" style="font-size:12px">{if network.gateway.is_empty() { "—".to_string() } else { network.gateway.clone() }}</td>
                                                <td class="num">{network.containers}</td>
                                                <td>{azure_cell}</td>
                                                <td class="right"><span class="row-actions">
                                                    {move || (applicable || connected.get()).then(|| {
                                                        let name = action_name.clone();
                                                        view! {
                                                            <button class="btn ghost icon-only sm" class:az-on=move || connected.get() title=move || if connected.get() { "Azure connection" } else { "Connect to Azure…" } on:click=move |ev| {
                                                                ev.stop_propagation();
                                                                store.azure_network.set(Some(name.clone()));
                                                            }><Icon name="cloud" size=15/></button>
                                                        }
                                                    })}
                                                    <button class="btn ghost icon-only sm" title="Inspect and connect containers" on:click=move |ev| {
                                                        ev.stop_propagation();
                                                        store.network_detail.set(Some(inspect_id.clone()));
                                                    }><Icon name="eye" size=15/></button>
                                                    {(!builtin).then(|| view! {
                                                        <button class="btn ghost icon-only sm" title="Delete" on:click=move |ev| {
                                                            ev.stop_propagation();
                                                            let id = id.clone();
                                                            store.confirm(
                                                                format!("Delete network {label}?"),
                                                                "Containers attached to it lose connectivity on this network.",
                                                                "Delete",
                                                                true,
                                                                move || {
                                                                    let id = id.clone();
                                                                    store.run(async move { api::remove_network(&id).await.map(|_| "Network deleted".to_string()) });
                                                                },
                                                            );
                                                        }><Icon name="trash" size=15/></button>
                                                    })}
                                                </span></td>
                                            </tr>
                                        }
                                    }
                                </For>
                            </tbody>
                        </table>
                    }.into_any()
                }}
            </div>
        </div>
    }
}
