use crate::api;
use crate::components::*;
use crate::store::*;
use leptos::prelude::*;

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
        <div class="page">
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
            <div class="table-wrap">
                {move || {
                    if !store.networks_loaded.get() && store.connected() {
                        return skeleton_rows(4).into_any();
                    }
                    if rows.with(|r| r.is_empty()) {
                        return empty_state("network", "No networks", "Nothing matches.").into_any();
                    }
                    view! {
                        <table class="table">
                            <thead><tr><th style="width:30%">"Name"</th><th>"Driver"</th><th>"Subnet"</th><th>"Gateway"</th><th>"Containers"</th><th class="right">"Actions"</th></tr></thead>
                            <tbody>
                                <For each=move || rows.get() key=|n| format!("{}|{}", n.id, n.containers) let:network>
                                    {
                                        let id = network.id.clone();
                                        let open_id = network.id.clone();
                                        let inspect_id = network.id.clone();
                                        let name = network.name.clone();
                                        let label = network.name.clone();
                                        let builtin = network.builtin;
                                        view! {
                                            <tr class="row clickable" on:click=move |_| store.network_detail.set(Some(open_id.clone()))>
                                                <td>
                                                    <div class="cell-main">
                                                        <Icon name="network" size=18/>
                                                        <span class="names"><strong>{name}</strong>{network.compose_project.clone().map(|p| view! { <span>{format!("compose · {p}")}</span> })}</span>
                                                        {builtin.then(|| view! { <span class="badge">"built-in"</span> })}
                                                        {network.internal.then(|| view! { <span class="badge warn">"internal"</span> })}
                                                    </div>
                                                </td>
                                                <td class="muted">{format!("{} · {}", network.driver, network.scope)}</td>
                                                <td class="mono" style="font-size:12px">{if network.subnet.is_empty() { "—".to_string() } else { network.subnet.clone() }}</td>
                                                <td class="mono" style="font-size:12px">{if network.gateway.is_empty() { "—".to_string() } else { network.gateway.clone() }}</td>
                                                <td class="num">{network.containers}</td>
                                                <td class="right"><span class="row-actions">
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
