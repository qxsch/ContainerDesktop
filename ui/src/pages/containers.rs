use crate::api;
use crate::components::*;
use crate::fmt;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;
use std::collections::{BTreeMap, HashSet};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Filter {
    All,
    Running,
    Stopped,
}

#[derive(Clone, PartialEq)]
enum Row {
    Group { project: String, networking: bool, total: usize, running: usize, collapsed: bool, ids: Vec<String> },
    Item { c: ContainerSummary, grouped: bool },
}

fn row_key(row: &Row) -> String {
    match row {
        Row::Group { project, total, running, collapsed, .. } => format!("g|{project}|{total}|{running}|{collapsed}"),
        Row::Item { c, grouped } => format!("c|{}|{}|{}|{grouped}", c.id, c.state, c.status),
    }
}

fn matches(c: &ContainerSummary, q: &str) -> bool {
    if q.is_empty() {
        return true;
    }
    let q = q.to_lowercase();
    [Some(&c.name), Some(&c.image), c.compose_project.as_ref(), c.compose_service.as_ref(), Some(&c.id)]
        .into_iter()
        .flatten()
        .any(|s| s.to_lowercase().contains(&q))
}

fn build_rows(containers: &[ContainerSummary], filter: Filter, query: &str, collapsed: &HashSet<String>) -> Vec<Row> {
    let visible: Vec<&ContainerSummary> = containers
        .iter()
        .filter(|c| match filter {
            Filter::All => true,
            Filter::Running => c.state == "running" || c.state == "paused" || c.state == "restarting",
            Filter::Stopped => !(c.state == "running" || c.state == "paused" || c.state == "restarting"),
        })
        .filter(|c| matches(c, query))
        .collect();

    let mut groups: BTreeMap<String, Vec<&ContainerSummary>> = BTreeMap::new();
    let mut singles: Vec<&ContainerSummary> = Vec::new();
    for c in visible {
        if c.is_s2s {
            groups.entry(String::new()).or_default().push(c);
            continue;
        }
        match &c.compose_project {
            Some(p) => groups.entry(p.clone()).or_default().push(c),
            None => singles.push(c),
        }
    }

    let mut rows = Vec::new();
    for (project, mut members) in groups {
        let networking = project.is_empty();
        members.sort_by(|a, b| a.compose_service.cmp(&b.compose_service).then(a.name.cmp(&b.name)));
        let is_collapsed = collapsed.contains(&project);
        rows.push(Row::Group {
            networking,
            project: project.clone(),
            total: members.len(),
            running: members.iter().filter(|c| c.is_running()).count(),
            collapsed: is_collapsed,
            ids: members.iter().map(|c| c.id.clone()).collect(),
        });
        if !is_collapsed {
            rows.extend(members.into_iter().map(|c| Row::Item { c: c.clone(), grouped: true }));
        }
    }
    singles.sort_by(|a, b| b.is_running().cmp(&a.is_running()).then(a.name.cmp(&b.name)));
    rows.extend(singles.into_iter().map(|c| Row::Item { c: c.clone(), grouped: false }));
    rows
}

/// Every container the table lists, top to bottom, also those in collapsed groups.
fn listed_ids(containers: &[ContainerSummary], filter: Filter, query: &str) -> Vec<String> {
    build_rows(containers, filter, query, &HashSet::new())
        .into_iter()
        .filter_map(|row| match row {
            Row::Item { c, .. } => Some(c.id),
            Row::Group { .. } => None,
        })
        .collect()
}

/// What the confirmation says about running containers among those to delete.
fn running_note(n: usize, running: usize) -> String {
    match (n, running) {
        (_, 0) => String::new(),
        (1, _) => " It is running and is stopped first.".to_string(),
        (n, r) if n == r => " They are running and are stopped first.".to_string(),
        (_, 1) => " One of them is running and is stopped first.".to_string(),
        (_, r) => format!(" {r} of them are running and are stopped first."),
    }
}

/// Asks once, then deletes the containers one after another and reports once.
fn delete_containers(store: Store, picked: Vec<ContainerSummary>, title: String, message: &str) {
    if picked.is_empty() {
        return;
    }
    let n = picked.len();
    let message = format!("{message}{}", running_note(n, picked.iter().filter(|c| c.is_running()).count()));
    let names = picked.iter().map(|c| c.name.clone()).collect();
    store.confirm_list(title, message, names, if n == 1 { "Delete".to_string() } else { format!("Delete {n}") }, true, move || {
        let jobs = picked
            .iter()
            .map(|c| {
                let id = c.id.clone();
                (c.id.clone(), c.name.clone(), job(async move { api::container_action(&id, ContainerAction::Remove).await }))
            })
            .collect();
        store.delete_many("container", jobs);
    });
}

fn act_btn(store: Store, id: String, icon: &'static str, title: &'static str, action: ContainerAction) -> impl IntoView {
    view! {
        <button class="btn ghost icon-only sm" title=title on:click=move |ev| {
            ev.stop_propagation();
            store.container_action(id.clone(), action);
        }><Icon name=icon size=15/></button>
    }
}

fn tab_btn(store: Store, id: String, icon: &'static str, title: &'static str, tab: &'static str) -> impl IntoView {
    view! {
        <button class="btn ghost icon-only sm" title=title on:click=move |ev| {
            ev.stop_propagation();
            store.open_container(id.clone(), Some(tab));
        }><Icon name=icon size=15/></button>
    }
}

fn delete_btn(store: Store, id: String, name: String) -> impl IntoView {
    view! {
        <button class="btn ghost icon-only sm" title="Delete" on:click=move |ev| {
            ev.stop_propagation();
            let id = id.clone();
            store.confirm(
                format!("Delete {name}?"),
                "The container and its writable layer are removed. Named volumes are kept.",
                "Delete",
                true,
                move || store.container_action(id.clone(), ContainerAction::Remove),
            );
        }><Icon name="trash" size=15/></button>
    }
}

fn render_row(store: Store, row: Row, collapsed: RwSignal<HashSet<String>>, selection: Selection) -> AnyView {
    match row {
        Row::Group { project, networking, total, running, collapsed: is_collapsed, ids } => {
            let toggle_project = project.clone();
            let project = if networking { "Networking".to_string() } else { project };
            let bulk = move |action: ContainerAction, ids: Vec<String>| {
                move |ev: leptos::ev::MouseEvent| {
                    ev.stop_propagation();
                    let ids = if networking {
                        store.containers.with_untracked(|cs| cs.iter().filter(|c| c.is_s2s && match action {
                            ContainerAction::Start => !c.is_running(),
                            ContainerAction::Stop => c.is_running(),
                            _ => true,
                        }).map(|c| c.id.clone()).collect())
                    } else { ids.clone() };
                    for id in &ids {
                        store.container_action(id.clone(), action);
                    }
                }
            };
            let remove_ids = ids.clone();
            let remove_name = project.clone();
            let mcp_project = project.clone();
            let compose_project = project.clone();
            let (tick_ids, toggle_ids) = (ids.clone(), ids.clone());
            view! {
                <tr class="group row clickable" on:click=move |_| collapsed.update(|s| {
                    if !s.remove(&toggle_project) {
                        s.insert(toggle_project.clone());
                    }
                })>
                    <td colspan="7">
                        <div class="row-between">
                            <span class="cell-main">
                                {tick_box(move || selection.tick_of(&tick_ids), format!("Select every container of {project}"), move |_| selection.toggle(&toggle_ids))}
                                <Icon name=if is_collapsed { "chevron-right" } else { "chevron-down" } size=16/>
                                <Icon name=if networking { "network" } else { "layers" } size=16/>
                                <strong>{project.clone()}</strong>
                                <span class="badge accent">{if networking { "S2S" } else { "compose" }}</span>
                                <span class="faint">{format!("{running} of {total} running")}</span>
                            </span>
                            <span class="row-actions pinned">
                                <button class="btn ghost sm" style:display=if networking { "none" } else { "" } title="Share with MCP, run isolated verification or review activity" on:click=move |ev| {
                                    ev.stop_propagation();
                                    store.mcp_project.set(mcp_project.clone());
                                    store.go(Page::Mcp);
                                }><Icon name="plug" size=14/>"MCP"</button>
                                <button class="btn ghost sm" style:display=if networking { "none" } else { "" } title="Services, merged logs, compose file and updates" on:click=move |ev| {
                                    ev.stop_propagation();
                                    crate::pages::compose::open_project(store, &compose_project);
                                }><Icon name="stack" size=14/>"Compose"</button>
                                <button class="btn ghost icon-only sm" title="Start all" on:click=bulk(ContainerAction::Start, ids.clone())><Icon name="play" size=15/></button>
                                <button class="btn ghost icon-only sm" title="Stop all" on:click=bulk(ContainerAction::Stop, ids.clone())><Icon name="stop" size=15/></button>
                                <button class="btn ghost icon-only sm" title="Restart all" on:click=bulk(ContainerAction::Restart, ids.clone())><Icon name="restart" size=15/></button>
                                <button class="btn ghost icon-only sm" style:display=if networking { "none" } else { "" } title="Delete all" on:click=move |ev| {
                                    ev.stop_propagation();
                                    let picked = store.containers.with_untracked(|cs| cs.iter().filter(|c| remove_ids.contains(&c.id)).cloned().collect());
                                    delete_containers(
                                        store,
                                        picked,
                                        format!("Delete {total} containers of {remove_name}?"),
                                        "Every container of this Compose project is removed. Named volumes are kept.",
                                    );
                                }><Icon name="trash" size=15/></button>
                            </span>
                        </div>
                    </td>
                </tr>
            }
            .into_any()
        }
        Row::Item { c, grouped } => {
            let id = c.id.clone();
            let title = if grouped { container_label(&c) } else { c.name.clone() };
            let sub = if grouped { c.image.clone() } else { c.compose_project.clone().map(|p| format!("{p} · {}", c.image)).unwrap_or_else(|| c.image.clone()) };

            let id_cpu = id.clone();
            let cpu = move || {
                store.stats.with(|m| match m.get(&id_cpu) {
                    Some(s) => meter_neutral(s.cpu_percent.min(100.0), fmt::percent(s.cpu_percent)).into_any(),
                    None => view! { <span class="faint">"—"</span> }.into_any(),
                })
            };
            let id_mem = id.clone();
            let mem = move || {
                store.stats.with(|m| match m.get(&id_mem) {
                    Some(s) => {
                        let peak = m.values().map(|x| x.mem_usage).max().unwrap_or(1).max(1) as f64;
                        meter_neutral(s.mem_usage as f64 / peak * 100.0, fmt::bytes_iec(s.mem_usage as f64)).into_any()
                    }
                    None => view! { <span class="faint">"—"</span> }.into_any(),
                })
            };

            let id_busy = id.clone();
            let id_conn = id.clone();
            let conns = move || {
                store.connections.with(|m| match m.get(&id_conn) {
                    Some(n) => {
                        let open = id_conn.clone();
                        let title = format!(
                            "{} incoming and {} outgoing connections open now\n{} incoming and {} outgoing peer and protocol pairs seen in the last {CONNECTION_RETENTION_HOURS} h\nClick for details",
                            n.incoming_open, n.outgoing_open, n.incoming, n.outgoing
                        );
                        let class = if n.incoming_open + n.outgoing_open == 0 { "conn-cell idle" } else { "conn-cell" };
                        view! {
                            <button class=class title=title on:click=move |ev| {
                                ev.stop_propagation();
                                store.open_container(open.clone(), Some("connections"));
                            }>
                                <span class="conn-in"><Icon name="arrow-down" size=12/>{n.incoming_open}</span>
                                <span class="conn-out"><Icon name="arrow-up" size=12/>{n.outgoing_open}</span>
                            </button>
                        }
                        .into_any()
                    }
                    None => view! { <span class="faint">"—"</span> }.into_any(),
                })
            };
            let busy = move || store.busy.with(|b| b.contains(&id_busy));
            let state = c.state.clone();
            let actions = {
                let id = id.clone();
                let name = c.name.clone();
                move || {
                    if busy() {
                        return view! { <button class="btn ghost icon-only sm spinning" disabled=true><Icon name="refresh" size=15/></button> }.into_any();
                    }
                    match state.as_str() {
                        "running" | "restarting" => view! {
                            {tab_btn(store, id.clone(), "terminal", "Open a terminal", "terminal")}
                            {tab_btn(store, id.clone(), "folder", "Browse files", "files")}
                            {act_btn(store, id.clone(), "pause", "Pause", ContainerAction::Pause)}
                            {act_btn(store, id.clone(), "stop", "Stop", ContainerAction::Stop)}
                            {act_btn(store, id.clone(), "restart", "Restart", ContainerAction::Restart)}
                            {delete_btn(store, id.clone(), name.clone())}
                        }
                        .into_any(),
                        "paused" => view! {
                            {tab_btn(store, id.clone(), "folder", "Browse files", "files")}
                            {act_btn(store, id.clone(), "play", "Resume", ContainerAction::Unpause)}
                            {act_btn(store, id.clone(), "stop", "Stop", ContainerAction::Stop)}
                            {delete_btn(store, id.clone(), name.clone())}
                        }
                        .into_any(),
                        _ => view! {
                            {tab_btn(store, id.clone(), "folder", "Browse files", "files")}
                            {act_btn(store, id.clone(), "play", "Start", ContainerAction::Start)}
                            {delete_btn(store, id.clone(), name.clone())}
                        }
                        .into_any(),
                    }
                }
            };

            let open_id = id.clone();
            let full_name = format!("{title}\n{sub}");
            let (row_id, tick_id, click_id) = (id.clone(), id.clone(), id.clone());
            let row_class = move || if selection.has(&row_id) { "row clickable selected" } else { "row clickable" };
            view! {
                <tr class=row_class on:click=move |_| store.drawer.set(Some(open_id.clone()))>
                    <td>
                        <div class="cell-main">
                            {tick_box(
                                move || if selection.has(&tick_id) { Tick::All } else { Tick::None },
                                format!("Select {}", c.name),
                                move |shift| selection.click(&click_id, shift),
                            )}
                            {grouped.then(|| view! { <span class="tree-indent"></span> })}
                            <span class=format!("dot {}", c.state)></span>
                            <span class="names" title=full_name>
                                <strong style:white-space=if c.is_s2s { "normal" } else { "" } style:overflow-wrap=if c.is_s2s { "anywhere" } else { "" }>{title}</strong>
                                <span>{sub}</span>
                            </span>
                            {c.is_devcontainer.then(|| view! { <span class="badge accent" title="VS Code dev container"><Icon name="code" size=12/>"dev container"</span> })}
                            {c.is_s2s.then(|| view! { <span class="badge accent" title="Site-to-site gateway and DNS forwarding"><Icon name="network" size=12/>"S2S"</span> })}
                        </div>
                    </td>
                    <td>
                        <div style="display:grid;gap:3px;justify-items:start">
                            {state_badge(&c.state, &c.status)}
                            <span class="faint ellipsis" style="font-size:11.5px" title=c.status.clone()>{c.status.clone()}</span>
                        </div>
                    </td>
                    <td>{cpu}</td>
                    <td>{mem}</td>
                    <td>{conns}</td>
                    <td>{port_chips(&c.ports, 2)}</td>
                    <td class="right"><span class="row-actions">{actions}</span></td>
                </tr>
            }
            .into_any()
        }
    }
}

#[component]
pub fn Containers() -> impl IntoView {
    let store = expect_context::<Store>();
    let filter = RwSignal::new(Filter::All);
    let query = RwSignal::new(String::new());
    let collapsed = RwSignal::new(HashSet::<String>::new());

    let rows = Memo::new(move |_| {
        store.containers.with(|cs| collapsed.with(|col| build_rows(cs, filter.get(), &query.get(), col)))
    });
    let counts = move || {
        store.containers.with(|cs| {
            let running = cs.iter().filter(|c| c.state == "running" || c.state == "paused" || c.state == "restarting").count();
            (cs.len(), running)
        })
    };
    // Memos, so the table (and a column drag in progress) is only rebuilt when it changes between
    // loading, empty and filled, not on every refresh of the container list.
    let loading = Memo::new(move |_| !store.containers_loaded.get() && store.connected());
    let no_containers = Memo::new(move |_| store.containers.with(|c| c.is_empty()));
    let no_rows = Memo::new(move |_| rows.with(|r| r.is_empty()));
    // Preferred and minimum widths: name (also takes any spare room), status, CPU, memory, connections, ports,
    // and the actions (six buttons for a running container).
    let cols = ColumnSizes::new(&[(300.0, 160.0), (160.0, 118.0), (150.0, 120.0), (150.0, 120.0), (118.0, 96.0), (140.0, 112.0), (216.0, 216.0)]);
    let selection = Selection::new(move || store.containers.with(|cs| listed_ids(cs, filter.get(), &query.get())));
    let delete_selected = move || {
        let ids = selection.keys();
        let picked: Vec<ContainerSummary> = store.containers.with_untracked(|cs| ids.iter().filter_map(|id| cs.iter().find(|c| &c.id == id).cloned()).collect());
        let n = picked.len();
        let (title, message) = if n == 1 {
            (format!("Delete {}?", picked[0].name), "The container and its writable layer are removed. Named volumes are kept.")
        } else {
            (format!("Delete {n} containers?"), "The containers and their writable layers are removed. Named volumes are kept.")
        };
        delete_containers(store, picked, title, message);
    };

    view! {
        <div class="page fill">
            {page_head(
                "Containers",
                move || { let (total, running) = counts(); format!("{running} running · {total} total") },
                view! {
                    <div class="input-wrap">
                        <Icon name="search" size=16/>
                        <input class="input" placeholder="Search name, image, project…" prop:value=move || query.get() on:input=move |ev| query.set(event_target_value(&ev))/>
                    </div>
                    <div class="seg">
                        <button class=move || if filter.get() == Filter::All { "on" } else { "" } on:click=move |_| filter.set(Filter::All)>"All"<span class="count">{move || counts().0}</span></button>
                        <button class=move || if filter.get() == Filter::Running { "on" } else { "" } on:click=move |_| filter.set(Filter::Running)>"Running"<span class="count">{move || counts().1}</span></button>
                        <button class=move || if filter.get() == Filter::Stopped { "on" } else { "" } on:click=move |_| filter.set(Filter::Stopped)>"Stopped"<span class="count">{move || { let (t, r) = counts(); t - r }}</span></button>
                    </div>
                    <button class="btn primary" on:click=move |_| store.container_create.set(Some(String::new()))><Icon name="plus" size=15/>"New container"</button>
                },
            )}

            <div class="table-wrap" node_ref=cols.wrap()>
                {move || {
                    if loading.get() {
                        return skeleton_rows(5).into_any();
                    }
                    if no_containers.get() {
                        return empty_state("box", "No containers yet", view! {
                            "Start one from an image, or try " <span class="chip">"docker run -d -p 8080:80 nginx"</span> " in a terminal. It shows up here instantly."
                            <div class="empty-action"><button class="btn primary" on:click=move |_| store.container_create.set(Some(String::new()))><Icon name="plus" size=15/>"New container"</button></div>
                        }).into_any();
                    }
                    if no_rows.get() {
                        return empty_state("search", "No matches", "Nothing fits the current search or filter.").into_any();
                    }
                    view! {
                        <table class=cols.table_class() style=cols.table_style()>
                            {cols.colgroup()}
                            <thead>
                                <tr>
                                    <th>{tick_box(move || selection.tick_all(), "Select all listed containers".to_string(), move |_| selection.toggle_all())}"Name"{cols.handle(0)}</th>
                                    <th>"Status"{cols.handle(1)}</th>
                                    <th>"CPU"{cols.handle(2)}</th>
                                    <th>"Memory"{cols.handle(3)}</th>
                                    <th title="TCP connections open now: incoming ↓ and outgoing ↑">"Connections"{cols.handle(4)}</th>
                                    <th>"Ports"{cols.handle(5)}</th>
                                    <th class="right">"Actions"</th>
                                </tr>
                            </thead>
                            <tbody>
                                <For each=move || rows.get() key=row_key let:row>
                                    {render_row(store, row, collapsed, selection)}
                                </For>
                            </tbody>
                        </table>
                    }
                    .into_any()
                }}
            </div>
            {bulk_bar(selection, "container", delete_selected)}
        </div>
    }
}
