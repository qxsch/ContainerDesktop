use crate::{
    api,
    components::*,
    fmt,
    store::{Store, ToastKind},
};
use cd_models::mcp::*;
use leptos::prelude::*;
use serde_json::{json, Value};
use std::time::Duration;

#[derive(Clone, Copy)]
struct Panel {
    store: Store,
    data: RwSignal<Dashboard>,
    error: RwSignal<String>,
    config: RwSignal<Option<Value>>,
    tab: RwSignal<&'static str>,
    project: RwSignal<String>,
    busy: RwSignal<bool>,
}

impl Panel {
    fn refresh(self) {
        leptos::task::spawn_local(async move {
            let result = api::call::<_, Dashboard>("mcp_dashboard", &api::NoArgs {}).await;
            if self.data.is_disposed() {
                return;
            }
            match result {
                Ok(d) => {
                    self.error.set(d.error.clone().unwrap_or_default());
                    self.store.mcp_pending.set(d.jobs.iter().filter(|j| j.status == "pending").count());
                    if self.data.with_untracked(|old| old != &d) {
                        self.data.set(d);
                    }
                }
                Err(e) => self.error.set(e),
            }
        });
    }
    fn send(self, command: Admin) {
        if self.busy.get_untracked() {
            return;
        }
        self.busy.set(true);
        leptos::task::spawn_local(async move {
            let result = api::call::<_, Option<String>>("mcp_admin", &json!({"command":command})).await;
            if self.data.is_disposed() {
                return;
            }
            self.busy.set(false);
            match result {
                Ok(Some(config)) => match serde_json::from_str(&config) {
                    Ok(config) => self.config.set(Some(config)),
                    Err(e) => self.store.toast(ToastKind::Bad, e.to_string()),
                },
                Ok(None) => {
                    if matches!(command, Admin::Forget { .. } | Admin::Enable { enabled: false }) {
                        self.config.set(None);
                    }
                }
                Err(e) => self.store.toast(ToastKind::Bad, e),
            }
            self.refresh();
        });
    }
    fn action(self, title: &'static str, cmd: Admin, destructive: bool) -> impl IntoView {
        view! {
            <button class=if destructive {"btn sm danger"} else {"btn sm"} disabled=move || self.busy.get()
                on:click=move |_| {
                    if destructive {
                        let cmd = cmd.clone();
                        self.store.confirm(title, "This revokes access and stops the affected jobs. Private VM changes will be discarded.", "Continue", true, move || self.send(cmd.clone()));
                    } else { self.send(cmd.clone()); }
                }>{title}</button>
        }
    }
}

fn client_name(d: &Dashboard, id: &str) -> String {
    if id == LOCAL {
        return "Desktop".into();
    }
    d.clients
        .iter()
        .find(|c| c.id == id)
        .map(|c| c.name.clone())
        .unwrap_or_else(|| "Removed client".into())
}

const CLIENTS: [(&str, &str, &str); 3] = [
    (
        "GitHub Copilot",
        "GitHub Copilot CLI",
        r"Merge into %USERPROFILE%\.copilot\mcp-config.json. Restart Copilot CLI and check /mcp.",
    ),
    (
        "Claude Code",
        "Claude Code",
        r"Merge into the top-level mcpServers in %USERPROFILE%\.claude.json. Restart Claude Code and check /mcp.",
    ),
    (
        "Copilot in VS Code",
        "VS Code",
        "Run MCP: Open User Configuration in VS Code. Merge the servers entry, start it and enable the tools in Copilot Chat.",
    ),
];

fn config_text(index: usize, config: Option<Value>, adapter: &str, mask: bool) -> String {
    let mut server = config.unwrap_or_else(|| json!({"command":adapter,"args":[]}));
    if mask && server.get("env").is_some() {
        server["env"]["CD_MCP_TOKEN"] = json!("••••••••");
    }
    server["type"] = json!(if index == 0 { "local" } else { "stdio" });
    if index == 0 {
        server["tools"] = json!(["*"]);
    }
    let key = if index == 2 { "servers" } else { "mcpServers" };
    serde_json::to_string_pretty(&json!({(key):{"container-desktop":server}})).unwrap()
}

fn connections(p: Panel) -> impl IntoView {
    let selected = RwSignal::new(0usize);
    let name = RwSignal::new(CLIENTS[0].0.to_string());
    let paired = move || p.config.with(Option::is_some);
    view! {
        <div class="mcp-columns">
            <section class="card">
                <div class="card-head"><h3>"Connect a client"</h3><span class="badge">"stdio"</span></div>
                <div class="seg">
                    {CLIENTS.into_iter().enumerate().map(|(i,(label,short,_))| view! {
                        <button class:on=move || selected.get()==i disabled=paired
                            on:click=move |_| {selected.set(i);name.set(label.into());}>{short}</button>
                    }).collect_view()}
                </div>
                <p class="muted">{move || {
                    let text = CLIENTS[selected.get()].2;
                    if crate::platform::is_mac() { text.replace(r"%USERPROFILE%\", "~/").replace('\\', "/") } else { text.to_string() }
                }}</p>
                <div class="mcp-line" style:display=move || if paired() {"none"} else {""}>
                    <input class="input plain" aria-label="Client name" prop:value=move || name.get()
                        on:input=move |ev| name.set(event_target_value(&ev))/>
                    <button class="btn primary" disabled=move || !p.data.with(|d| d.enabled) || name.get().trim().is_empty() || p.busy.get()
                        on:click=move |_| p.send(Admin::Pair {name:name.get_untracked().trim().into()})>
                        <Icon name="plus" size=15/>"Pair client"
                    </button>
                </div>
                <div class="mcp-code">
                    <div class="row-between">
                        <span class="muted">{move || if paired() {"Private configuration"} else {"Documentation only"}}</span>
                        <button class="btn sm ghost" on:click=move |_| {
                            api::copy_text(&config_text(selected.get_untracked(), p.config.get_untracked(), &p.data.with_untracked(|d|d.adapter.clone()), false));
                            p.store.toast(ToastKind::Info,"Configuration copied");
                        }><Icon name="copy" size=14/>{move || if paired() {"Copy with key"} else {"Copy JSON"}}</button>
                    </div>
                    <pre class="selectable">{move || p.data.with(|d| config_text(selected.get(), p.config.get(), &d.adapter, true))}</pre>
                </div>
                {move || if paired() { view! {
                    <p class="mcp-warn">"Copy now. The key is shown only in the clipboard copy. Use a private user configuration, never a repository."</p>
                    <button class="btn sm" on:click=move |_| p.config.set(None)>"Done"</button>
                }.into_any() } else {view! {
                    <p class="muted">"Pair here for full MCP access with project permissions and execution approvals. Without a key, only offline guides are available."</p>
                    {move ||p.data.with(|d|d.full).then(||view!{
                        <p class="muted"><strong>"Only one sandbox? "</strong>"Open Sandboxes → Instances → Hand over to agent for a key limited to start, stop and exec."</p>
                    })}
                }.into_any() }}
            </section>
            <div class="mcp-stack">
                <section class="card">
                    <div class="card-head"><h3>"Paired clients"</h3><span class="badge accent">{move || p.data.with(|d| d.clients.len())}</span></div>
                    {move || p.data.with(|d| {
                        if d.clients.is_empty() { return view! { <p class="muted">"No clients paired. Each client gets a separate key and project permissions."</p> }.into_any(); }
                        d.clients.iter().map(|c| {
                            let count = d.projects.iter().filter(|s| s.client == c.id).count();
                            view! {
                                <div class="mcp-row">
                                    <div class="row-between">
                                        <strong>{c.name.clone()}</strong>
                                        <span class=if c.connections!=0 {"badge ok"} else {"badge"}>{if c.connections>0 {"Connected"} else {"Offline"}}</span>
                                    </div>
                                    <div class="mcp-line">
                                        <span class="muted">{fmt::count(count as u64,"project")}</span>
                                        {d.full.then(|| p.action("Clear grants",Admin::ClearApprovals {client:c.id.clone()},true))}
                                        {p.action("Unpair",Admin::Forget {client:c.id.clone()},true)}
                                    </div>
                                </div>
                            }
                        }).collect_view().into_any()
                    })}
                </section>
                <section class="card">
                    <div class="card-head"><h3>"Try a prompt"</h3><Icon name="code" size=17/></div>
                    <p class="muted">"Ask your client to use get_documentation for one of these guides."</p>
                    {[
                        ("How do I set up an Azure VPN gateway?", "vpn-gateway"),
                        ("Set up a WireGuard gateway on Azure", "wireguard-gateway"),
                        ("Connect a WireGuard spoke VNet", "wireguard-spoke"),
                        ("Show me a cdsbx.yaml example", "cdsbx-yaml"),
                    ].into_iter().map(|(prompt,topic)| view! {
                        <button class="mcp-prompt" title="Copy prompt" on:click=move |_| {
                            api::copy_text(&format!("Use Container Desktop get_documentation with topic {topic}: {prompt}"));
                            p.store.toast(ToastKind::Info,"Prompt copied");
                        }><span>{prompt}</span><Icon name="copy" size=14/></button>
                    }).collect_view()}
                </section>
            </div>
        </div>
    }
}

fn permissions(p: Panel) -> impl IntoView {
    let client = RwSignal::new(String::new());
    let root = RwSignal::new(String::new());
    let logs = RwSignal::new(false);
    let full = move || p.data.with(|d| d.full);
    view! {
        <section class="card">
            <div class="card-head"><h3>"Project access"</h3><span class="badge info">"Read-only engine"</span></div>
            <p class="muted">"Grant access to one Compose project on the connected engine. A Git root also lets this client request isolated runs. No host commands, environment values or live mounts."</p>
            <div class="mcp-form">
                <label>"Client"
                    <select class="input plain" on:change=move |ev| client.set(event_target_value(&ev))>
                        <option value="">"Choose client"</option>
                        {move || full().then(|| view! { <option value=LOCAL>"Desktop only (manual runs)"</option> })}
                        {move || p.data.with(|d| d.clients.iter().map(|c| view! {
                            <option value=c.id.clone() selected=client.get_untracked()==c.id>{c.name.clone()}</option>
                        }).collect_view())}
                    </select>
                </label>
                <label>"Compose project"
                    <input class="input plain" placeholder="shop" list="mcp-projects" prop:value=move || p.project.get() on:input=move |ev| p.project.set(event_target_value(&ev))/>
                    <datalist id="mcp-projects">{move || p.store.containers.with(|cs| cs.iter().filter_map(|c| c.compose_project.clone())
                        .collect::<std::collections::BTreeSet<_>>().into_iter().map(|name| view! { <option value=name/> }).collect_view())}</datalist>
                </label>
                {move || full().then(|| view! {
                    <label>"Git root (optional)"<input class="input plain" placeholder=crate::platform::example_folder() prop:value=move || root.get() on:input=move |ev| root.set(event_target_value(&ev))/></label>
                })}
            </div>
            <div class="mcp-line">
                <label><input type="checkbox" disabled=move || client.get()==LOCAL prop:checked=move || logs.get()
                    on:change=move |ev| logs.set(event_target_checked(&ev))/>" Share filtered logs (may contain sensitive data)"</label>
                <button class="btn primary" disabled=move || client.get().is_empty() || p.project.get().trim().is_empty() || p.busy.get()
                    on:click=move |_| {
                        let id=client.get_untracked();
                        p.send(Admin::Share {logs:id!=LOCAL && logs.get_untracked(),client:id,project:p.project.get_untracked().trim().into(),root:root.get_untracked()});
                    }>"Grant access"</button>
            </div>
        </section>
        <section class="card">
            <h3>"Permissions"</h3>
            {move || p.data.with(|d| d.projects.is_empty().then(|| view! {<p class="muted">"No projects shared."</p>}))}
            {move || p.data.with(|d| d.projects.iter().map(|s| view! {
                <div class="mcp-row">
                    <div class="row-between">
                        <div class="cell-main"><Icon name="layers" size=17/><strong>{s.project.clone()}</strong>
                            <span class="badge">{client_name(d,&s.client)}</span>
                            {s.logs.then(|| view! {<span class="badge warn">"Logs"</span>})}
                        </div>
                        {p.action("Revoke",Admin::Unshare {client:s.client.clone(),project:s.project.clone()},true)}
                    </div>
                    <div class="muted selectable">{format!("{}  {}",s.endpoint,s.root)}</div>
                </div>
            }).collect_view())}
            {move || full().then(|| p.action("Clear desktop execution grants", Admin::ClearApprovals{client:LOCAL.into()}, true))}
        </section>
    }
}

fn run_recipe(p: Panel) -> impl IntoView {
    let project = RwSignal::new(String::new());
    let recipes = RwSignal::new(Vec::<String>::new());
    let selected = RwSignal::new(String::new());
    let head = RwSignal::new(false);
    let load = move || {
        let name = project.get_untracked();
        selected.set(String::new());
        recipes.set(Vec::new());
        if name.is_empty() {
            return;
        }
        leptos::task::spawn_local(async move {
            let result = api::call::<_, Vec<String>>("mcp_recipes", &json!({"project":name})).await;
            if project.try_get_untracked() != Some(name) {
                return;
            }
            match result {
                Ok(list) => recipes.set(list),
                Err(e) => p.store.toast(ToastKind::Bad, e),
            }
        });
    };
    view! {
        <section class="card">
            <div class="card-head"><h3>"Run isolated verification"</h3><span class="badge accent">"Private VM"</span></div>
            <p class="muted">"Choose Desktop only under Permissions and add a Git root. The current containerdesktop.yaml defines the steps for both sources. Working tree includes tracked files only."</p>
            <div class="mcp-line">
                <select aria-label="Desktop project" class="input plain" on:change=move |ev| {project.set(event_target_value(&ev));load();}>
                    <option value="">"Select project"</option>
                    {move || p.data.with(|d| d.projects.iter().filter(|s| s.client==LOCAL).map(|s| view! {
                        <option selected=project.get_untracked()==s.project value=s.project.clone()>{s.project.clone()}</option>
                    }).collect_view())}
                </select>
                <select class="input plain" aria-label="Verification recipe" on:change=move |ev| selected.set(event_target_value(&ev))>
                    <option value="">"Select recipe"</option>
                    {move || recipes.get().into_iter().map(|name| view! { <option>{name}</option> }).collect_view()}
                </select>
                <button title="Reload recipes" class="btn icon-only" on:click=move |_| load()><Icon name="refresh" size=14/></button>
                <div class="seg"><button class:on=move || !head.get() on:click=move |_| head.set(false)>"Working tree"</button><button class:on=move || head.get() on:click=move |_| head.set(true)>"HEAD"</button></div>
                <button class="btn primary" disabled=move || selected.get().is_empty() || p.busy.get() on:click=move |_| {
                    p.send(Admin::Run {project:project.get_untracked(),recipe:selected.get_untracked(),source:if head.get_untracked() {Source::Head} else {Source::WorkingTree}});
                }><Icon name="play" size=14/>"Run"</button>
            </div>
        </section>
    }
}

fn jobs(p: Panel) -> impl IntoView {
    view! {
        {move || p.data.with(|d| {
            if !d.full {return empty_state("box", "Full edition required", "Isolated jobs require the cdsbx runtime.").into_any();}
            if d.jobs.is_empty() {return empty_state("box","No jobs yet","Requests, permissions and evidence will appear here.").into_any();}
            d.jobs.iter().map(|j| {
                let pending = j.status=="pending";
                let badge = match j.status.as_str() {
                    "passed" | "ready" => "badge ok", "failed" | "error" => "badge bad",
                    "pending" => "badge warn", "running" => "badge accent", _ => "badge",
                };
                let label = j.report["recipe"].as_str().filter(|s| !s.is_empty()).unwrap_or(&j.kind);
                let id = j.id.clone();
                let current = j.report["currentStep"].as_str().unwrap_or_default();
                view! {
                    <section class="card mcp-job" class:pending=pending>
                        <div class="row-between">
                            <div class="cell-main"><Icon name="box" size=17/><strong>{format!("{} / {}",j.project,label)}</strong><span class=badge>{j.status.clone()}</span></div>
                            <span class="muted">{format!("{} · {}",client_name(d,&j.client),fmt::ago_unix(j.started as i64))}</span>
                        </div>
                        <p class="muted selectable">{format!("{}  {current}",j.id)}</p>
                        {if pending {view! {
                            <pre class="pre selectable">{j.plan.clone()}</pre>
                            <p class="muted">"Approval covers this plan, not the contents of tracked files. Review commands and destinations before allowing access."</p>
                            <div class="mcp-line">
                                {[(Decision::Once,"Allow once"),(Decision::Session,"This session"),(Decision::Always,"Always for this plan"),(Decision::Deny,"Deny")].into_iter()
                                    .map(|(decision,name)| p.action(name,Admin::Decide {job:id.clone(),decision},false)).collect_view()}
                            </div>
                        }.into_any()} else {view! {
                            <details><summary>"Plan and evidence"</summary><pre class="pre selectable">{j.plan.clone()}</pre>
                                <pre class="pre selectable">{serde_json::to_string_pretty(&j.report).unwrap()}</pre>
                            </details>
                            {j.active().then(|| p.action("Stop",Admin::Cancel {job:id},true))}
                        }.into_any()}}
                    </section>
                }
            }).collect_view().into_any()
        })}
    }
}

fn activity(p: Panel) -> impl IntoView {
    view! {
        <section class="card"><div class="card-head"><h3>"Recent activity"</h3><span class="muted">"This desktop session"</span></div>
            {move || p.data.with(|d| d.activity.is_empty().then(|| view! {<p class="muted">"No activity yet."</p>}))}
            {move || p.data.with(|d| d.activity.iter().map(|a| view! {
                <div class="mcp-event">
                    <span class="muted">{fmt::ago_unix(a.time as i64)}</span><strong>{a.client.clone()}</strong><code>{a.action.clone()}</code>
                    <span class="badge">{a.outcome.clone()}</span>
                </div>
            }).collect_view())}
        </section>
    }
}

#[component]
pub fn Mcp() -> impl IntoView {
    let store = expect_context::<Store>();
    let project = store.mcp_project.get_untracked();
    store.mcp_project.set(String::new());
    let p = Panel {
        store,
        data: RwSignal::new(Dashboard::default()),
        error: RwSignal::new(String::new()),
        config: RwSignal::new(None),
        busy: RwSignal::new(false),
        tab: RwSignal::new(if project.is_empty() { "Connections" } else { "Permissions" }),
        project: RwSignal::new(project),
    };
    p.refresh();
    if let Ok(handle) = set_interval_with_handle(move || p.refresh(), Duration::from_secs(2)) {
        on_cleanup(move || handle.clear());
    }
    let enabled = move || p.data.with(|d| d.enabled);
    let full = Memo::new(move |_| p.data.with(|d| d.full));
    let pending = move || p.data.with(|d| d.jobs.iter().filter(|j| j.status == "pending").count());
    view! {
        <div class="page mcp">
            {page_head("MCP integration",
                "Connect coding agents to Container Desktop over local stdio.",
                view! {<div class="cell-main">
                        <strong>{move || if enabled() {"Enabled"} else {"Disabled"}}</strong>
                        <button class="switch" role="switch" aria-label="Enable MCP" aria-checked=move || enabled().to_string()
                            class:on=enabled disabled=move || p.busy.get() on:click=move |_| {
                                if p.data.with_untracked(|d| d.enabled) {
                                    store.confirm("Disable MCP?", "Disconnect all clients and stop active jobs, discarding their private VM changes.", "Disable", true, move || p.send(Admin::Enable {enabled:false}));
                                } else {p.send(Admin::Enable {enabled:true});}
                            }/>
                </div>})}
            {move || (!p.error.get().is_empty()).then(|| view! {<div class="card mcp-warn">{p.error.get()}</div>})}
                <div class="mcp-summary">
                    <button on:click=move |_| p.tab.set("Connections")><Icon name="plug" size=19/><strong>{move || p.data.with(|d| d.clients.iter().filter(|c| c.connections>0).count())}</strong>"Connected"</button>
                    <button on:click=move |_| p.tab.set("Permissions")><Icon name="layers" size=19/><strong>{move || p.data.with(|d| d.projects.len())}</strong>"Project grants"</button>
                    <button on:click=move |_| p.tab.set("Verification") class:attention=move || pending()!=0><Icon name="clock" size=19/><strong>{pending}</strong>"Pending review"</button>
                </div>
                <nav class="tabs">
                    {["Connections","Permissions","Verification","Activity"].into_iter().map(|name| view! {
                        <button class:on=move || p.tab.get()==name on:click=move |_| p.tab.set(name)>{name}</button>
                    }).collect_view()}
                </nav>
            <div class="mcp-stack">
                {move || match p.tab.get() {
                    "Connections" => connections(p).into_any(),
                    "Permissions" => permissions(p).into_any(),
                    "Verification" => view! {
                        {move || full.get().then(|| run_recipe(p))}
                        {jobs(p)}
                    }.into_any(),
                    _ => activity(p).into_any(),
                }}
            </div>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn client_configs_are_scoped_and_mask_pairing_keys() {
        let entry = json!({"command":r"C:\Program Files\Container Desktop\cd-mcp.exe","args":[],"env":{"CD_MCP_TOKEN":"sample-key"}});
        for i in 0..3 {
            let text = config_text(i, Some(entry.clone()), "test.exe", false);
            let config: Value = serde_json::from_str(&text).unwrap();
            let server = &config[if i == 2 { "servers" } else { "mcpServers" }]["container-desktop"];
            assert_eq!(server["env"], entry["env"]);
            assert_eq!(server["command"], entry["command"]);
            assert_eq!(server["type"], if i == 0 { "local" } else { "stdio" });
            assert!(!config_text(i, Some(entry.clone()), "test.exe", true).contains("sample-key"));
            assert!(!config_text(i, None, "test.exe", false).contains("CD_MCP_TOKEN"));
        }
    }
}
