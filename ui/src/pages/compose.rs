//! Compose applications: every project on the engine with its services, merged logs, compose file and the operations run
//! on it, and the dialog that deploys a compose file.

use crate::api;
use crate::components::*;
use crate::data;
use crate::editor::{Schema, YamlEditor, COMPOSE};
use crate::fmt;
use crate::pages::logs::{LogSource, LogViewer};
use crate::pages::ops::{op_strip, OperationPanel};
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;
use std::collections::BTreeMap;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Services,
    Logs,
    File,
    Activity,
}

pub fn select(store: Store, name: &str) {
    store.compose_selected.set(Some(name.to_string()));
    save_pref("cd.compose", name);
}

/// Opens a project on the Compose page.
pub fn open_project(store: Store, name: &str) {
    select(store, name);
    store.go(Page::Compose);
}

fn members_of(store: Store, project: &str) -> Vec<ContainerSummary> {
    let mut list: Vec<ContainerSummary> = store.containers.with(|cs| cs.iter().filter(|c| c.compose_project.as_deref() == Some(project)).cloned().collect());
    list.sort_by(|a, b| a.compose_service.cmp(&b.compose_service).then(a.name.cmp(&b.name)));
    list
}

/// The badge class and words for how much of an application runs.
fn project_state(down: bool, members: &[ContainerSummary]) -> (&'static str, &'static str) {
    let running = members.iter().filter(|c| c.is_running()).count();
    if down && members.is_empty() {
        ("", "Down")
    } else if members.iter().any(|c| c.state == "paused") {
        ("warn", "Paused")
    } else if running == 0 {
        ("", "Stopped")
    } else if running == members.len() {
        ("ok", "Running")
    } else {
        ("warn", "Partly running")
    }
}

pub(crate) fn action_title(action: &str, services: &[String]) -> String {
    let verb = match action {
        "up" => "Up",
        "start" => "Start",
        "stop" => "Stop",
        "restart" => "Restart",
        "pause" => "Pause",
        "unpause" => "Resume",
        "down" => "Down",
        "down_volumes" => "Down and delete volumes",
        "recreate" => "Recreate",
        "pull" => "Pull",
        "build" => "Build",
        "scale" => "Scale",
        other => other,
    };
    if services.is_empty() { verb.to_string() } else { format!("{verb} {}", services.join(", ")) }
}

/// Stops listing an application that is down; its compose file stays where it is.
pub(crate) fn forget(store: Store, project: ComposeProject) {
    let file = project.config_files.first().cloned().unwrap_or_default();
    store.confirm(
        &format!("Remove {} from the list?", project.name),
        &format!("The application is down, so nothing runs or is deleted. Its compose file stays at {file}; deploy it again to bring it back."),
        "Remove from list",
        false,
        move || {
            let name = project.name.clone();
            store.run(async move { api::compose_forget(&name).await.map(|_| format!("{name} removed from the list")) });
        },
    );
}

pub fn run_action(store: Store, project: String, action: &'static str, services: Vec<String>, replicas: Option<u32>) {
    leptos::task::spawn_local(async move {
        match api::compose_action(&project, action, &services, replicas).await {
            Ok(id) => {
                let title = match (action, replicas, services.first()) {
                    ("scale", Some(n), Some(s)) => format!("Scale {s} to {n}"),
                    _ => action_title(action, &services),
                };
                data::track(store, id, OpKind::Compose, &project, title);
            }
            Err(e) => store.toast(ToastKind::Bad, e),
        }
    });
}

/// Compose names a project after the folder of its file: lowercase letters, digits, dashes and underscores.
pub fn default_project_name(path: &str) -> String {
    let dir = path.trim_end_matches(['\\', '/']).rsplit_once(['\\', '/']).map(|(d, _)| d).unwrap_or_default();
    let folder = dir.rsplit(['\\', '/']).next().unwrap_or_default();
    let name: String = folder.to_lowercase().chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect();
    name.trim_start_matches(['-', '_']).to_string()
}

// ---------- YAML ----------

fn esc(s: &str) -> String {
    fmt::html_escape(s)
}

/// Splits off a `# comment` that is not inside quotes.
fn split_comment(line: &str) -> (&str, &str) {
    let mut quote: Option<char> = None;
    let mut prev = ' ';
    for (i, c) in line.char_indices() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == '#' && prev.is_whitespace() => return (&line[..i], &line[i..]),
            None => {}
        }
        prev = c;
    }
    (line, "")
}

fn value_html(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return esc(value);
    }
    let lead = &value[..value.len() - value.trim_start().len()];
    let class = if trimmed.starts_with('"') || trimmed.starts_with('\'') {
        "y-str"
    } else if trimmed.parse::<f64>().is_ok() || matches!(trimmed, "true" | "false" | "null" | "~" | "yes" | "no") || trimmed.starts_with(['&', '*', '|', '>']) {
        "y-lit"
    } else {
        "y-val"
    };
    format!("{}<span class=\"{class}\">{}</span>{}", esc(lead), esc(trimmed), esc(&value[lead.len() + trimmed.len()..]))
}

/// YAML as HTML lines with keys, strings, literals and comments marked for colour.
pub fn yaml_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len() * 2);
    for line in text.lines() {
        out.push_str("<div class=\"yl\">");
        let (code, comment) = split_comment(line);
        let body = code.trim_start();
        out.push_str(&esc(&code[..code.len() - body.len()]));
        let mut rest = body;
        while let Some(r) = rest.strip_prefix("- ").or_else(|| (rest == "-").then_some("")) {
            out.push_str("<span class=\"y-dash\">- </span>");
            rest = r;
        }
        let key_end = rest.find(':').filter(|&i| {
            !rest.starts_with(['"', '\'', '{', '[']) && rest[i + 1..].chars().next().is_none_or(char::is_whitespace) && !rest[..i].contains(' ')
        });
        if let Some(i) = key_end {
            out.push_str(&format!("<span class=\"y-key\">{}</span>:", esc(&rest[..i])));
            rest = &rest[i + 1..];
        }
        out.push_str(&value_html(rest));
        if !comment.is_empty() {
            out.push_str(&format!("<span class=\"y-com\">{}</span>", esc(comment)));
        }
        out.push_str("</div>");
    }
    out
}

// ---------- Page ----------

#[component]
pub fn Compose() -> impl IntoView {
    let store = expect_context::<Store>();
    let chosen = Memo::new(move |_| {
        store.compose.with(|list| {
            let list = list.as_ref()?;
            let want = store.compose_selected.get();
            list.iter().find(|p| Some(&p.name) == want.as_ref()).or(list.first()).map(|p| p.name.clone())
        })
    });
    let subtitle = move || match store.compose.with(|c| c.as_ref().map(|l| l.len())) {
        None => "Looking for applications…".to_string(),
        Some(0) => "Multi-container applications defined by compose files".to_string(),
        Some(n) => {
            let (services, down) = store.compose.with(|c| c.as_ref().map(|l| (l.iter().filter(|p| !p.down).map(|p| p.services.len()).sum::<usize>(), l.iter().filter(|p| p.down).count())).unwrap_or_default());
            let mut text = format!("{} · {}", fmt::count(n as u64, "application"), fmt::count(services as u64, "service"));
            if down > 0 {
                text.push_str(&format!(" · {down} down"));
            }
            text
        }
    };
    view! {
        <div class="page">
            {page_head(
                "Compose",
                subtitle,
                view! {
                    <button class="btn" on:click=move |_| store.reload()><Icon name="refresh" size=16/>"Refresh"</button>
                    <button class="btn primary" on:click=move |_| store.compose_deploy.set(true)><Icon name="rocket" size=16/>"Deploy compose file"</button>
                },
            )}
            {move || match store.compose.with(|c| c.as_ref().map(|l| l.is_empty())) {
                None => view! { <div class="card">{skeleton_rows(4)}</div> }.into_any(),
                Some(true) => view! {
                    <div class="card">
                        {empty_state("stack", "No Compose applications yet", view! {
                            <p>"Deploy a compose file to run a multi-container application, then manage its services, logs and updates here."</p>
                            <button class="btn primary" style="margin-top:14px" on:click=move |_| store.compose_deploy.set(true)><Icon name="rocket" size=16/>"Deploy compose file"</button>
                        })}
                    </div>
                }.into_any(),
                Some(false) => view! {
                    <div class="compose-layout">
                        <div class="compose-list">
                            {move || store.compose.get().unwrap_or_default().into_iter().map(|p| project_item(store, p, chosen)).collect_view()}
                        </div>
                        {move || chosen.get().map(|name| view! { <ProjectDetail name=name/> })}
                    </div>
                }.into_any(),
            }}
        </div>
    }
}

pub(crate) fn running_op(store: Store, project: &str) -> Option<Operation> {
    store.ops.with(|ops| ops.iter().find(|o| o.subject == project && o.kind != OpKind::Build && o.running()).cloned())
}

fn project_item(store: Store, p: ComposeProject, chosen: Memo<Option<String>>) -> impl IntoView {
    let name = p.name.clone();
    let down = p.down;
    let services = p.services.len();
    let (is_on, click, state_name, busy_name) = (name.clone(), name.clone(), name.clone(), name.clone());
    let state = move || {
        let members = members_of(store, &state_name);
        let running = members.iter().filter(|c| c.is_running()).count();
        (project_state(down, &members), running, members.len())
    };
    let state_dot = state.clone();
    view! {
        <button class="compose-item" class:on=move || chosen.get().as_deref() == Some(is_on.as_str()) on:click=move |_| select(store, &click)>
            <span class="compose-icon"><Icon name="stack" size=17/></span>
            <span class="compose-item-text">
                <strong>{name.clone()}</strong>
                <span class="faint">{move || {
                    let (_, running, total) = state();
                    if down && total == 0 { format!("Down · {}", fmt::count(services as u64, "service")) } else { format!("{running} of {total} running") }
                }}</span>
            </span>
            {move || if running_op(store, &busy_name).is_some() {
                view! { <span class="op-state working" title="An operation is running"></span> }.into_any()
            } else {
                let ((class, label), _, _) = state_dot();
                view! { <span class=format!("dot {}", if class == "ok" { "running" } else if class == "warn" { "paused" } else { "exited" }) title=label></span> }.into_any()
            }}
        </button>
    }
}

pub(crate) fn take_down(store: Store, name: String) {
    let other = name.clone();
    store.choose(
        format!("Take {name} down?"),
        "Its containers and networks are removed. The images stay.",
        vec![
            Choice::new("Keep the volumes", "Data in named volumes stays for the next start.", "Down", true, move || run_action(store, name.clone(), "down", Vec::new(), None)),
            Choice::new("Delete the volumes too", "Named volumes of the application are deleted with their data.", "Down and delete volumes", true, move || {
                run_action(store, other.clone(), "down_volumes", Vec::new(), None)
            }),
        ],
    );
}

#[component]
fn ProjectDetail(name: String) -> impl IntoView {
    let store = expect_context::<Store>();
    let tab = RwSignal::new(Tab::Services);
    let n = StoredValue::new(name.clone());
    let project = Memo::new(move |_| store.compose.with(|c| c.as_ref().and_then(|l| l.iter().find(|p| p.name == n.get_value()).cloned())));
    let members = Memo::new(move |_| members_of(store, &n.get_value()));
    let files = Signal::derive(move || project.with(|p| p.as_ref().is_some_and(|p| p.files_available)));
    let busy = Signal::derive(move || running_op(store, &n.get_value()).is_some());
    let is_down = Signal::derive(move || project.with(|p| p.as_ref().is_some_and(|p| p.down)) && members.with(|m| m.is_empty()));
    let live = move || busy.get() || is_down.get();
    let latest = Signal::derive(move || store.ops.with(|ops| ops.iter().find(|o| o.subject == n.get_value() && o.kind != OpKind::Build).cloned()));
    let activity = Signal::derive(move || store.ops.with(|ops| ops.iter().filter(|o| o.subject == n.get_value() && o.kind != OpKind::Build).count()));

    let act = move |action: &'static str| move |_| run_action(store, n.get_value(), action, Vec::new(), None);
    let needs_files = "Needs the project's compose file on this machine";
    let down = move |_| take_down(store, n.get_value());

    let targets = Memo::new(move |_| {
        members.with(|list| {
            let single: BTreeMap<String, usize> = list.iter().fold(BTreeMap::new(), |mut m, c| {
                *m.entry(c.compose_service.clone().unwrap_or_default()).or_default() += 1;
                m
            });
            list.iter()
                .map(|c| {
                    let service = c.compose_service.clone().unwrap_or_default();
                    let label = if single.get(&service) == Some(&1) && !service.is_empty() {
                        service
                    } else {
                        c.name.strip_prefix(&format!("{}-", n.get_value())).unwrap_or(&c.name).to_string()
                    };
                    LogTarget { id: c.id.clone(), label }
                })
                .collect::<Vec<_>>()
        })
    });

    view! {
        <div class="compose-detail">
            <div class="card compose-head">
                <div class="compose-head-row">
                    <span class="compose-avatar" class:muted=move || is_down.get()><Icon name="stack" size=22/></span>
                    <div class="compose-title">
                        <div class="cell-main">
                            <h2>{name.clone()}</h2>
                            {move || { let (class, label) = members.with(|m| project_state(is_down.get(), m)); view! { <span class=format!("badge {class}")>{label}</span> } }}
                        </div>
                        <div class="faint compose-path">
                            {move || project.get().map(|p| {
                                let dir = p.working_dir.clone();
                                let reveal = dir.clone();
                                view! {
                                    <span class="mono" title=dir.clone()>{if dir.is_empty() { "Unknown folder".to_string() } else { dir.clone() }}</span>
                                    {(!dir.is_empty() && p.files_available).then(|| view! {
                                        <button class="btn ghost icon-only sm" title=format!("Show in {}", crate::platform::file_manager()) on:click=move |_| {
                                            let path = reveal.clone();
                                            leptos::task::spawn_local(async move { if let Err(e) = api::reveal_path(&path).await { store.toast(ToastKind::Bad, e) } });
                                        }><Icon name="folder" size=14/></button>
                                    })}
                                }
                            })}
                        </div>
                    </div>
                </div>
                <div class="compose-actions">
                    <button class="btn primary" disabled=move || busy.get() || !files.get() title=move || if files.get() { "docker compose up --detach --remove-orphans" } else { needs_files } on:click=act("up")><Icon name="rocket" size=15/>"Up"</button>
                    {move || if members.with(|m| m.iter().any(|c| c.is_running())) {
                        view! { <button class="btn" disabled=move || busy.get() on:click=act("stop")><Icon name="stop" size=15/>"Stop"</button> }.into_any()
                    } else {
                        view! { <button class="btn" disabled=live on:click=act("start")><Icon name="play" size=15/>"Start"</button> }.into_any()
                    }}
                    <button class="btn" disabled=live on:click=act("restart")><Icon name="restart" size=15/>"Restart"</button>
                    {move || if members.with(|m| m.iter().any(|c| c.state == "paused")) {
                        view! { <button class="btn" disabled=move || busy.get() on:click=act("unpause")><Icon name="play" size=15/>"Resume"</button> }.into_any()
                    } else {
                        view! { <button class="btn" disabled=live title="Freeze every process of the application" on:click=act("pause")><Icon name="pause" size=15/>"Pause"</button> }.into_any()
                    }}
                    <span class="sep"></span>
                    <button class="btn" disabled=move || busy.get() || !files.get() title=move || if files.get() { "Pull the newest images of every service" } else { needs_files } on:click=act("pull")><Icon name="download" size=15/>"Pull"</button>
                    <button class="btn" disabled=move || busy.get() || !files.get() title=move || if files.get() { "Build the services that have a build section" } else { needs_files } on:click=act("build")><Icon name="hammer" size=15/>"Build"</button>
                    <button class="btn" disabled=move || live() || !files.get() title=move || if files.get() { "Recreate every container, even unchanged ones" } else { needs_files } on:click=act("recreate")><Icon name="refresh" size=15/>"Recreate"</button>
                    <span class="sep"></span>
                    {move || if is_down.get() {
                        view! {
                            <button class="btn" disabled=move || busy.get() title="Stop listing this application; its compose file stays" on:click=move |_| { if let Some(p) = project.get_untracked() { forget(store, p) } }>
                                <Icon name="x" size=15/>"Remove from list"
                            </button>
                        }.into_any()
                    } else {
                        view! { <button class="btn danger" disabled=move || busy.get() on:click=down><Icon name="trash" size=15/>"Down"</button> }.into_any()
                    }}
                </div>
                {move || (!files.get() && project.with(|p| p.is_some())).then(|| view! {
                    <div class="compose-note"><Icon name="info" size=15/>
                        <span>{format!(
                            "The compose file is not on this machine ({}). Start, stop, restart and down work by project name; updating, pulling, building and scaling need the file.",
                            project.with(|p| p.as_ref().and_then(|p| p.config_files.first().cloned()).unwrap_or_else(|| "unknown".into()))
                        )}</span>
                    </div>
                })}
            </div>

            {move || latest.get().filter(|o| !o.dismissed.get()).map(|op| op_strip(store, op, move || tab.set(Tab::Activity)))}

            <div class="tabs compose-tabs">
                <button class=move || if tab.get() == Tab::Services { "on" } else { "" } on:click=move |_| tab.set(Tab::Services)>"Services"<span class="count">{move || members.with(|m| m.len())}</span></button>
                <button class=move || if tab.get() == Tab::Logs { "on" } else { "" } on:click=move |_| tab.set(Tab::Logs)>"Logs"</button>
                <button class=move || if tab.get() == Tab::File { "on" } else { "" } on:click=move |_| tab.set(Tab::File)>"Compose file"</button>
                <button class=move || if tab.get() == Tab::Activity { "on" } else { "" } on:click=move |_| tab.set(Tab::Activity)>"Activity"{move || match activity.get() { 0 => None, c => Some(view! { <span class="count">{c}</span> }) }}</button>
            </div>
            {move || match tab.get() {
                Tab::Services if is_down.get() => down_state(store, project.get().unwrap_or_default(), busy).into_any(),
                Tab::Services => services_tab(store, n.get_value(), members, files, busy).into_any(),
                Tab::Logs if is_down.get() => view! { <div class="card">{empty_state("list", "No logs while the application is down", "Bring it up to see the merged logs of its services here.")}</div> }.into_any(),
                Tab::Logs => view! { <div class="card flush compose-logs"><LogViewer source=Signal::derive(move || LogSource::Merged(targets.get()))/></div> }.into_any(),
                Tab::File => view! { <FileTab name=n.get_value() files=files/> }.into_any(),
                Tab::Activity => activity_tab(store, n.get_value()).into_any(),
            }}
        </div>
    }
}

/// What an application that is down still has: its services in the compose file, and the way back up.
fn down_state(store: Store, p: ComposeProject, busy: Signal<bool>) -> impl IntoView {
    let name = p.name.clone();
    let file = p.config_files.first().cloned().unwrap_or_default();
    view! {
        <div class="card compose-down">
            <span class="compose-avatar muted"><Icon name="stack" size=22/></span>
            <div>
                <strong>{format!("{} is down", p.name)}</strong>
                <p class="muted">{format!("Its containers and networks were removed. Up creates them again from {file}.")}</p>
                <div class="chips">{p.services.iter().map(|s| view! { <span class="chip mono">{s.clone()}</span> }).collect_view()}</div>
            </div>
            <button class="btn primary" disabled=move || busy.get() on:click=move |_| run_action(store, name.clone(), "up", Vec::new(), None)><Icon name="rocket" size=15/>"Up"</button>
        </div>
    }
}

fn services_tab(store: Store, project: String, members: Memo<Vec<ContainerSummary>>, files: Signal<bool>, busy: Signal<bool>) -> impl IntoView {
    let project = StoredValue::new(project);
    // Preferred and minimum widths: service (also takes any spare room), containers, image, ports, usage, actions.
    let cols = ColumnSizes::new(&[(200.0, 120.0), (220.0, 120.0), (240.0, 120.0), (160.0, 90.0), (150.0, 110.0), (250.0, 250.0)]);
    let table_class = move || format!("{} compose-services", (cols.table_class())());
    view! {
        <div class="table-wrap" node_ref=cols.wrap()>
            {move || {
                let mut groups: BTreeMap<String, Vec<ContainerSummary>> = BTreeMap::new();
                for c in members.get() {
                    groups.entry(c.compose_service.clone().unwrap_or_else(|| c.name.clone())).or_default().push(c);
                }
                if groups.is_empty() {
                    return empty_state("box", "No containers", "This application has no containers right now.").into_any();
                }
                view! {
                    <table class=table_class style=cols.table_style()>
                        {cols.colgroup()}
                        <thead><tr>
                            <th>"Service"{cols.handle(0)}</th>
                            <th>"Containers"{cols.handle(1)}</th>
                            <th>"Image"{cols.handle(2)}</th>
                            <th>"Ports"{cols.handle(3)}</th>
                            <th>"CPU · memory"{cols.handle(4)}</th>
                            <th class="right">"Actions"</th>
                        </tr></thead>
                        <tbody>
                            {groups.into_iter().map(|(service, list)| service_row(store, project.get_value(), service, list, files, busy)).collect_view()}
                        </tbody>
                    </table>
                }
                .into_any()
            }}
        </div>
    }
}

fn service_row(store: Store, project: String, service: String, list: Vec<ContainerSummary>, files: Signal<bool>, busy: Signal<bool>) -> impl IntoView {
    let running = list.iter().filter(|c| c.is_running()).count();
    let count = list.len() as u32;
    let want = RwSignal::new(count);
    let at_max = move || want.get() >= 20;
    let ids: Vec<String> = list.iter().map(|c| c.id.clone()).collect();
    let usage = move || {
        store.stats.with(|s| {
            let (cpu, mem) = ids.iter().filter_map(|id| s.get(id)).fold((0.0, 0u64), |(c, m), st| (c + st.cpu_percent, m + st.mem_usage));
            if running == 0 { "—".to_string() } else { format!("{} · {}", fmt::percent(cpu), fmt::bytes_iec(mem as f64)) }
        })
    };
    let ports: Vec<PortMapping> = list.iter().flat_map(|c| c.ports.clone()).collect();
    let image = list.first().map(|c| c.image.clone()).unwrap_or_default();
    let (p1, p2, p3, s1, s2, s3) = (project.clone(), project.clone(), project.clone(), service.clone(), service.clone(), service.clone());
    let state = if running == list.len() { "running" } else if running == 0 { "exited" } else { "paused" };
    let first = list.first().map(|c| c.id.clone()).unwrap_or_default();
    view! {
        <tr class="row">
            <td><span class="cell-main"><span class=format!("dot {state}")></span><strong>{service.clone()}</strong></span></td>
            <td>
                <span class="ctr-chips">
                    {list.into_iter().map(|c| {
                        let id = c.id.clone();
                        let short = c.name.strip_prefix(&format!("{project}-")).unwrap_or(&c.name).to_string();
                        view! {
                            <button class=format!("ctr-chip {}", c.state) title=format!("{} · {}", c.name, c.status) on:click=move |_| store.open_container(id.clone(), None)>
                                <span class=format!("dot {}", c.state)></span>{short}
                            </button>
                        }
                    }).collect_view()}
                </span>
            </td>
            <td><span class="mono faint ellipsis" title=image.clone()>{image.clone()}</span></td>
            <td>{port_chips(&ports, 3)}</td>
            <td class="num faint">{usage}</td>
            <td>
                <span class="row-actions pinned">
                    <span class="scale" title=move || if files.get() { "Number of containers for this service" } else { "Scaling needs the project's compose file on this machine" }>
                        <button class="btn ghost icon-only sm" disabled=move || !files.get() || want.get() == 0 on:click=move |_| want.update(|w| *w = w.saturating_sub(1))><Icon name="minus" size=13/></button>
                        <span class="num">{move || want.get()}</span>
                        <button class="btn ghost icon-only sm" disabled=move || !files.get() || at_max() on:click=move |_| want.update(|w| *w += 1)><Icon name="plus" size=13/></button>
                        {move || (want.get() != count).then(|| {
                            let (p, s) = (p3.clone(), s3.clone());
                            view! { <button class="btn primary sm" disabled=move || busy.get() on:click=move |_| run_action(store, p.clone(), "scale", vec![s.clone()], Some(want.get_untracked()))>"Apply"</button> }
                        })}
                    </span>
                    {if running > 0 {
                        view! { <button class="btn ghost icon-only sm" title="Stop" disabled=move || busy.get() on:click=move |_| run_action(store, p1.clone(), "stop", vec![s1.clone()], None)><Icon name="stop" size=15/></button> }.into_any()
                    } else {
                        view! { <button class="btn ghost icon-only sm" title="Start" disabled=move || busy.get() on:click=move |_| run_action(store, p1.clone(), "start", vec![s1.clone()], None)><Icon name="play" size=15/></button> }.into_any()
                    }}
                    <button class="btn ghost icon-only sm" title="Restart" disabled=move || busy.get() on:click=move |_| run_action(store, p2.clone(), "restart", vec![s2.clone()], None)><Icon name="restart" size=15/></button>
                    <button class="btn ghost icon-only sm" title="Logs" on:click=move |_| store.open_container(first.clone(), Some("logs"))><Icon name="list" size=15/></button>
                </span>
            </td>
        </tr>
    }
}

#[component]
fn FileTab(name: String, files: Signal<bool>) -> impl IntoView {
    let store = expect_context::<Store>();
    let loaded: RwSignal<Option<Result<Vec<ComposeFile>, String>>> = RwSignal::new(None);
    let project = name.clone();
    leptos::task::spawn_local(async move {
        let result = api::compose_files(&project).await;
        loaded.set(Some(result));
    });
    let env_files = Signal::derive(move || store.compose.with(|c| c.as_ref().and_then(|l| l.iter().find(|p| p.name == name).map(|p| p.env_files.clone())).unwrap_or_default()));
    move || {
        if !files.get() {
            return view! { <div class="card">{empty_state("file", "The compose file is not on this machine", "It was deployed from another machine or its folder was moved.")}</div> }.into_any();
        }
        match loaded.get() {
            None => view! { <div class="card">{skeleton_rows(6)}</div> }.into_any(),
            Some(Err(e)) => view! { <div class="card">{empty_state("alert", "Could not read the compose file", e)}</div> }.into_any(),
            Some(Ok(list)) => view! {
                <div class="compose-files">
                    {list.into_iter().map(|f| {
                        let (copy, reveal) = (f.content.clone(), f.path.clone());
                        let lines = f.content.lines().count();
                        view! {
                            <div class="card flush">
                                <div class="file-head">
                                    <Icon name="file" size=15/>
                                    <span class="mono" title=f.path.clone()>{f.path.clone()}</span>
                                    <span class="faint">{fmt::count(lines as u64, "line")}</span>
                                    <span class="spacer"></span>
                                    <button class="btn ghost icon-only sm" title="Copy" on:click=move |_| { api::copy_text(&copy); store.toast(ToastKind::Info, "Compose file copied"); }><Icon name="copy" size=14/></button>
                                    <button class="btn ghost icon-only sm" title=format!("Show in {}", crate::platform::file_manager()) on:click=move |_| {
                                        let path = reveal.clone();
                                        leptos::task::spawn_local(async move { if let Err(e) = api::reveal_path(&path).await { store.toast(ToastKind::Bad, e) } });
                                    }><Icon name="folder" size=14/></button>
                                </div>
                                {if f.content.is_empty() {
                                    view! { <div class="op-empty">"The file is empty or too large to show."</div> }.into_any()
                                } else {
                                    view! { <div class="yaml" inner_html=yaml_html(&f.content)></div> }.into_any()
                                }}
                            </div>
                        }
                    }).collect_view()}
                    {move || {
                        let env = env_files.get();
                        (!env.is_empty()).then(|| view! {
                            <div class="compose-note"><Icon name="shield" size=15/>
                                <span>"Variables come from "{env.iter().map(|e| view! { <code>{e.clone()}</code> }).collect_view()}". Their values are not shown here."</span>
                            </div>
                        })
                    }}
                </div>
            }.into_any(),
        }
    }
}

fn activity_tab(store: Store, project: String) -> impl IntoView {
    move || {
        let ops: Vec<Operation> = store.ops.with(|ops| ops.iter().filter(|o| o.subject == project && o.kind != OpKind::Build).cloned().collect());
        if ops.is_empty() {
            return view! { <div class="card">{empty_state("history", "No activity yet", "Actions you run on this application show their progress here, resource by resource.")}</div> }.into_any();
        }
        view! { <div class="op-stack">{ops.into_iter().map(|op| view! { <OperationPanel op=op/> }).collect_view()}</div> }.into_any()
    }
}

// ---------- Deploy ----------

const SAMPLE: &str = "services:\n  web:\n    image: nginx:1.27\n    ports:\n      - \"8080:80\"\n";

#[component]
pub fn DeployDialog() -> impl IntoView {
    let store = expect_context::<Store>();
    move || store.compose_deploy.get().then(|| view! { <DeployForm/> })
}

#[component]
fn DeployForm() -> impl IntoView {
    let store = expect_context::<Store>();
    let written = RwSignal::new(false);
    let file = RwSignal::new(String::new());
    let yaml = RwSignal::new(String::new());
    let project = RwSignal::new(String::new());
    let env_file = RwSignal::new(String::new());
    let pull = RwSignal::new("missing".to_string());
    let build = RwSignal::new(false);
    let remove_orphans = RwSignal::new(true);
    let wait = RwSignal::new(false);
    let preview: RwSignal<Option<ComposePreview>> = RwSignal::new(None);
    let error: RwSignal<Option<String>> = RwSignal::new(None);
    let checking = RwSignal::new(false);
    let op: RwSignal<Option<Operation>> = RwSignal::new(None);
    let close = move || store.compose_deploy.set(false);
    let changed = move || {
        preview.set(None);
        error.set(None);
    };
    let fallback = move || if written.get() { String::new() } else { default_project_name(&file.get()) };
    let spec = move || ComposeDeploy {
        project: { let p = project.get_untracked().trim().to_string(); if p.is_empty() { fallback() } else { p } },
        file: if written.get_untracked() { String::new() } else { file.get_untracked().trim().trim_matches('"').to_string() },
        yaml: if written.get_untracked() { yaml.get_untracked() } else { String::new() },
        env_file: env_file.get_untracked().trim().trim_matches('"').to_string(),
        pull: pull.get_untracked(),
        build: build.get_untracked(),
        remove_orphans: remove_orphans.get_untracked(),
        wait: wait.get_untracked(),
    };
    let browse = move |env: bool| {
        leptos::task::spawn_local(async move {
            let (title, filters): (&str, &[(&str, &str)]) = if env {
                ("Choose an environment file", &[("Environment files (*.env)", "*.env;.env*"), ("All files", "*.*")])
            } else {
                ("Choose a compose file", &[("Compose files (*.yaml, *.yml)", "*.yaml;*.yml"), ("All files", "*.*")])
            };
            match api::pick_path(false, title, None, filters).await {
                Ok(Some(path)) => {
                    if env { env_file.set(path) } else { file.set(path) }
                    changed();
                }
                Ok(None) => {}
                Err(e) => error.set(Some(e)),
            }
        });
    };
    let validate = move || {
        checking.set(true);
        error.set(None);
        let spec = spec();
        leptos::task::spawn_local(async move {
            match api::compose_preview(&spec).await {
                Ok(p) => {
                    if project.get_untracked().trim().is_empty() && !p.project.is_empty() {
                        project.set(p.project.clone());
                    }
                    preview.set(Some(p));
                }
                Err(e) => error.set(Some(e)),
            }
            checking.set(false);
        });
    };
    let deploy = move || {
        let spec = spec();
        error.set(None);
        checking.set(true);
        leptos::task::spawn_local(async move {
            match api::compose_deploy(&spec).await {
                Ok(id) => op.set(Some(data::track(store, id, OpKind::Deploy, &spec.project, "Deploy"))),
                Err(e) => error.set(Some(e)),
            }
            checking.set(false);
        });
    };
    let ready = move || !checking.get() && if written.get() { !yaml.with(|y| y.trim().is_empty()) && !project.with(|p| p.trim().is_empty()) } else { !file.with(|f| f.trim().is_empty()) };

    view! {
        <div class="modal-wrap" on:click=move |_| close()>
            <div class="modal wide deploy-dialog" on:click=|ev| ev.stop_propagation()>
                <div class="modal-head">
                    <h3>{move || match op.get() {
                        None => "Deploy compose file",
                        Some(op) => match op.done.get() {
                            None => "Deploying",
                            Some(r) if r.success => "Deployed",
                            Some(r) if r.cancelled => "Deployment cancelled",
                            Some(_) => "Deployment failed",
                        },
                    }}</h3>
                    <button class="btn ghost icon-only" title="Close (Esc)" on:click=move |_| close()><Icon name="x" size=18/></button>
                </div>
                {move || match op.get() {
                    Some(op) => view! { <div class="modal-body pad"><OperationPanel op=op/></div> }.into_any(),
                    None => view! {
                        <div class="modal-body pad">
                            <div class="seg deploy-source">
                                <button class:on=move || !written.get() on:click=move |_| { written.set(false); changed(); }><Icon name="file" size=14/>"Compose file"</button>
                                <button class:on=move || written.get() on:click=move |_| { written.set(true); changed(); }><Icon name="edit" size=14/>"Write YAML"</button>
                            </div>
                            {move || if written.get() {
                                view! {
                                    <div class="field">
                                        <label class="field-label" id="deploy-yaml-label">"compose.yaml"</label>
                                        <YamlEditor
                                            value=yaml
                                            on_change=move |text: String| { yaml.set(text); changed(); }
                                            schema={&COMPOSE as &'static dyn Schema}
                                            labelled_by="deploy-yaml-label"
                                            placeholder=SAMPLE
                                            rows=12/>
                                        <div class="field-hint">"Saved in the app's data folder; relative paths in it start from there."</div>
                                    </div>
                                }.into_any()
                            } else {
                                view! {
                                    <div class="field">
                                        <label class="field-label">"Compose file"</label>
                                        <div class="path-pick">
                                            <input class="input mono" placeholder=if crate::platform::is_mac() { "/Users/you/project/compose.yaml" } else { "C:\\src\\app\\compose.yaml" } prop:value=move || file.get() on:input=move |ev| { file.set(event_target_value(&ev)); changed(); }/>
                                            <button class="btn" on:click=move |_| browse(false)><Icon name="folder" size=15/>"Browse"</button>
                                        </div>
                                    </div>
                                }.into_any()
                            }}
                            <div class="form-grid">
                                <div class="field">
                                    <label class="field-label">{move || if written.get() { "Project name" } else { "Project name (optional)" }}</label>
                                    <input class="input mono" placeholder=move || { let f = fallback(); if f.is_empty() { "my-app".to_string() } else { f } } prop:value=move || project.get() on:input=move |ev| { project.set(event_target_value(&ev)); changed(); }/>
                                </div>
                                <div class="field">
                                    <label class="field-label">"Environment file (optional)"</label>
                                    <div class="path-pick">
                                        <input class="input mono" placeholder=".env next to the compose file" prop:value=move || env_file.get() on:input=move |ev| { env_file.set(event_target_value(&ev)); changed(); }/>
                                        <button class="btn icon-only" title="Browse" on:click=move |_| browse(true)><Icon name="folder" size=15/></button>
                                    </div>
                                </div>
                                <div class="field">
                                    <label class="field-label">"Pull images"</label>
                                    <select class="input" prop:value=move || pull.get() on:change=move |ev| pull.set(event_target_value(&ev))>
                                        <option value="missing">"When missing"</option>
                                        <option value="always">"Always, to get the newest"</option>
                                        <option value="never">"Never, use local images"</option>
                                    </select>
                                </div>
                            </div>
                            <div class="check-row">
                                <label class="check"><input type="checkbox" prop:checked=move || build.get() on:change=move |ev| build.set(event_target_checked(&ev))/><span><strong>"Build images first"</strong>" · for services with a build section"</span></label>
                                <label class="check"><input type="checkbox" prop:checked=move || remove_orphans.get() on:change=move |ev| remove_orphans.set(event_target_checked(&ev))/><span><strong>"Remove orphans"</strong>" · containers of services no longer in the file"</span></label>
                                <label class="check"><input type="checkbox" prop:checked=move || wait.get() on:change=move |ev| wait.set(event_target_checked(&ev))/><span><strong>"Wait until healthy"</strong>" · finish only when services are running or healthy"</span></label>
                            </div>
                            {move || preview.get().map(preview_view)}
                        </div>
                    }.into_any(),
                }}
                <div class="modal-status">{move || error.get().map(|e| view! { <div class="form-error">{e}</div> })}</div>
                <div class="modal-actions pad">
                    {move || match op.get() {
                        Some(op) => {
                            let (done, done2) = (op.done.clone(), op.done.clone());
                            let name = op.subject.clone();
                            view! {
                                <button class="btn" on:click=move |_| close()>{move || if done.with(|d| d.is_none()) { "Run in background" } else { "Close" }}</button>
                                {move || done2.with(|d| d.as_ref().is_some_and(|r| r.success)).then(|| {
                                    let name = name.clone();
                                    view! { <button class="btn primary" on:click=move |_| { open_project(store, &name); close(); }><Icon name="stack" size=15/>"Open application"</button> }
                                })}
                            }.into_any()
                        }
                        None => view! {
                            <button class="btn" on:click=move |_| close()>"Cancel"</button>
                            <button class="btn" disabled=move || !ready() on:click=move |_| validate()>
                                {move || if checking.get() && preview.with(|p| p.is_none()) { "Checking…" } else { "Validate" }}
                            </button>
                            <button class="btn primary" disabled=move || !ready() on:click=move |_| deploy()><Icon name="rocket" size=15/>"Deploy"</button>
                        }.into_any(),
                    }}
                </div>
            </div>
        </div>
    }
}

fn preview_view(p: ComposePreview) -> impl IntoView {
    let raw = RwSignal::new(false);
    let normalized = p.normalized.clone();
    view! {
        <div class="deploy-preview">
            <div class="row-between">
                <span class="cell-main"><span class="op-state done"><Icon name="check" size=11/></span><strong>{format!("{} is valid", if p.project.is_empty() { "The file".to_string() } else { p.project.clone() })}</strong></span>
                <span class="faint">{format!("{} · {} · {}", fmt::count(p.services.len() as u64, "service"), fmt::count(p.networks.len() as u64, "network"), fmt::count(p.volumes.len() as u64, "volume"))}</span>
            </div>
            <table class="table compact">
                <thead><tr><th>"Service"</th><th>"Image"</th><th>"Ports"</th><th>"Starts after"</th><th class="right">"Replicas"</th></tr></thead>
                <tbody>
                    {p.services.into_iter().map(|s| view! {
                        <tr>
                            <td><strong>{s.name.clone()}</strong></td>
                            <td>{if s.build {
                                view! { <span class="badge info"><Icon name="hammer" size=11/>" built here"</span>{(!s.image.is_empty()).then(|| view! { <span class="mono faint">{format!(" {}", s.image)}</span> })} }.into_any()
                            } else {
                                view! { <span class="mono">{s.image.clone()}</span> }.into_any()
                            }}</td>
                            <td class="mono faint">{if s.ports.is_empty() { "—".to_string() } else { s.ports.join(", ") }}</td>
                            <td class="faint">{if s.depends_on.is_empty() { "—".to_string() } else { s.depends_on.join(", ") }}</td>
                            <td class="num right">{s.replicas}</td>
                        </tr>
                    }).collect_view()}
                </tbody>
            </table>
            {(!normalized.is_empty()).then(|| view! {
                <button class="more-toggle" class:open=move || raw.get() on:click=move |_| raw.update(|r| *r = !*r)>
                    {move || view! { <Icon name=if raw.get() { "chevron-down" } else { "chevron-right" } size=15/> }}
                    "Resolved configuration"<span class="faint">"as Compose will run it, with variables filled in"</span>
                </button>
                {move || raw.get().then(|| view! { <div class="yaml" inner_html=yaml_html(&normalized)></div> })}
            })}
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projects_are_named_after_the_folder_like_compose_does() {
        assert_eq!(default_project_name(r"C:\src\My Shop\compose.yaml"), "myshop");
        assert_eq!(default_project_name("/home/me/_todo-app/docker-compose.yml"), "todo-app");
        assert_eq!(default_project_name("compose.yaml"), "");
    }

    #[test]
    fn yaml_marks_keys_values_and_comments() {
        let html = yaml_html("services:\n  web:  # front end\n    image: \"nginx:1.27\"\n    ports:\n      - 8080:80\n    replicas: 2");
        assert!(html.contains("<span class=\"y-key\">services</span>:"));
        assert!(html.contains("<span class=\"y-com\"># front end</span>"));
        assert!(html.contains("<span class=\"y-str\">&quot;nginx:1.27&quot;</span>"));
        assert!(html.contains("<span class=\"y-dash\">- </span><span class=\"y-val\">8080:80</span>"));
        assert!(html.contains("<span class=\"y-lit\">2</span>"));
        assert_eq!(split_comment("url: \"http://x#y\" # note"), ("url: \"http://x#y\" ", "# note"));
    }
}
