use crate::{
    api,
    components::*,
    fmt,
    store::{Store, ToastKind},
};
use cd_models::mcp::*;
use cd_models::sandbox::{Inventory, Item};
use leptos::prelude::*;
use serde_json::{json, Value};
use std::time::Duration;
use std::collections::BTreeMap;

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
                    if matches!(command, Admin::Share { .. }) {
                        self.store.toast(ToastKind::Info, "Access granted");
                    }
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
                        let warning = match &cmd {
                            Admin::Cancel { .. } => "Stop this job and discard its private VM changes. The client's permissions will not change.",
                            _ => "This revokes access and stops the affected jobs. Private VM changes will be discarded.",
                        };
                        self.store.confirm(title, warning, "Continue", true, move || self.send(cmd.clone()));
                    } else { self.send(cmd.clone()); }
                }>{title}</button>
        }
    }
}

fn client_name(d: &Dashboard, id: &str) -> String {
    if id == LOCAL {
        return "Desktop".into();
    }
    if id == "Sandbox agent" {
        return id.into();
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
    let mut server = config.unwrap_or_else(|| json!({"command":adapter,"args":[],"env":{"CD_MCP_TOKEN":"<pair this client first>"}}));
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
                        <span class="muted">{move || if paired() {"Private configuration"} else {"Preview · token required"}}</span>
                        <button class="btn sm ghost" disabled=move ||!paired() on:click=move |_| {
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
                    <p class="muted">"All MCP tools, resources and guides require a token. Pair a client, copy its private configuration, then grant project access under Permissions."</p>
                    {move ||p.data.with(|d|d.full).then(||view!{
                        <p class="muted"><strong>"Using sandboxes? "</strong>"Open Sandboxes → Agents to grant disposable jobs or share tools for a single sandbox."</p>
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
                                        {p.action("Clear grants",Admin::ClearApprovals {client:c.id.clone()},true)}
                                        {p.action("Unpair",Admin::Forget {client:c.id.clone()},true)}
                                    </div>
                                </div>
                            }
                        }).collect_view().into_any()
                    })}
                </section>
                <section class="card">
                    <div class="card-head"><h3>"Project prompts"</h3><Icon name="activity" size=17/></div>
                    <p class="muted">"Use a paired client with a shared project. Reports require separate permission."</p>
                    {[
                        ("Diagnose project health and events", "diagnose_project"),
                        ("Explain a failed build", "explain_build_failure"),
                        ("Find image size improvements", "optimize_image"),
                        ("Review storage without deleting data", "review_storage"),
                    ].into_iter().map(|(prompt,name)|view!{
                        <button class="mcp-prompt" title=name on:click=move |_|{
                            api::copy_text(name);
                            p.store.toast(ToastKind::Info,"MCP prompt name copied");
                        }><span>{prompt}</span><Icon name="copy" size=14/></button>
                    }).collect_view()}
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

/// Profiles for ② with the reason a profile cannot run disposable jobs; usable ones first.
fn job_profiles(profiles: &[Item]) -> Vec<(&Item, Option<String>)> {
    let mut rows: Vec<_> = profiles.iter().map(|row| {
        let fit = &row.workflows.disposable_jobs;
        let blocked = if !fit.supported && !fit.reason.is_empty() {
            Some(fit.reason.clone())
        } else if row.job_profile_id.is_none() {
            Some("Unavailable: check the runtime, mounts and published ports".to_owned())
        } else {
            None
        };
        (row, blocked)
    }).collect();
    rows.sort_by_key(|(_, blocked)| blocked.is_some());
    rows
}

fn permissions(p: Panel, inventory: RwSignal<Option<Inventory>>, jobs_only: bool) -> impl IntoView {
    let client = RwSignal::new(String::new());
    let root = RwSignal::new(String::new());
    let logs = RwSignal::new(false);
    let reports = RwSignal::new(false);
    let operations = RwSignal::new(false);
    let registry = RwSignal::new(false);
    let recipes = RwSignal::new(false);
    let sandboxes = RwSignal::new(jobs_only);
    let selected = RwSignal::new(BTreeMap::<String,String>::new());
    let idle = RwSignal::new(15u32);
    let full = move || p.data.with(|d| d.full);
    let job_access = move || full() && client.get()!=LOCAL;
    let access=move || if client.get()==LOCAL {ProjectAccess::default()} else {ProjectAccess{
        reports:reports.get(), operations:operations.get(), registry:registry.get(),
        jobs_only, run_recipes:job_access() && recipes.get(),
        job_profiles:if job_access() && sandboxes.get(){selected.get()}else{Default::default()},
        idle_minutes:if sandboxes.get(){idle.get()}else{15},
    }};
    let validation=move ||{
        if job_access() && sandboxes.get() && selected.with(BTreeMap::is_empty) {
            return Some("Choose at least one allowed profile");
        }
        root.with(|r|access().validate(r).err())
    };
    view! {
        <section class="card">
            <div class="card-head"><h3>{if jobs_only {"Grant disposable jobs"} else {"Project access"}}</h3>
                <span class="badge info">{if jobs_only {"Jobs only"}else{"Read-only by default"}}</span></div>
            <p class="muted">{if jobs_only {"Let a paired agent start, use and dispose of private VMs. This grant does not share engine data or existing sandboxes."} else {"Share diagnostics, statistics, events, topology and storage for one Compose project. Choose additional permissions below."}}</p>
            <Show when=move ||jobs_only && p.data.with(|d|!d.enabled || d.clients.is_empty())>
                <button class="btn" on:click=move |_|p.store.go(crate::store::Page::Mcp)>"Enable MCP and pair a client"<Icon name="chevron-right" size=15/></button>
            </Show>
            <div class="mcp-form">
                <label>"Client"
                    <select class="input plain" on:change=move |ev| {
                        client.set(event_target_value(&ev));
                        for permission in [logs,reports,operations,registry,recipes] { permission.set(false); }
                        sandboxes.set(jobs_only);
                        selected.update(|profiles|profiles.clear());
                        root.set(String::new());
                        idle.set(15);
                    }>
                        <option value="">"Choose client"</option>
                        {move || (!jobs_only && full()).then(|| view! { <option value=LOCAL>"Desktop only (manual runs)"</option> })}
                        {move || p.data.with(|d| d.clients.iter().map(|c| view! {
                            <option value=c.id.clone() selected=client.get_untracked()==c.id>{c.name.clone()}</option>
                        }).collect_view())}
                    </select>
                </label>
                <label>{if jobs_only {"Grant name (project)"} else {"Compose project"}}
                    <input class="input plain" placeholder="shop" list="mcp-projects" prop:value=move || p.project.get() on:input=move |ev| p.project.set(event_target_value(&ev))/>
                    <datalist id="mcp-projects">{move || p.store.containers.with(|cs| cs.iter().filter_map(|c| c.compose_project.clone())
                        .collect::<std::collections::BTreeSet<_>>().into_iter().map(|name| view! { <option value=name/> }).collect_view())}</datalist>
                </label>
                {move || full().then(|| view! {
                    <label>"Git root (optional)"<div class="grant-folder">
                        <input class="input plain" placeholder=if jobs_only {"Empty workspace"}else{crate::platform::example_folder()} prop:value=move || root.get() on:input=move |ev| root.set(event_target_value(&ev))/>
                        <button class="btn icon-only" title="Select Git root" on:click=move |_|leptos::task::spawn_local(async move {
                            match api::pick_path(true,"Select Git root",None,&[]).await {
                                Ok(Some(path))=>{root.try_set(path);}
                                Ok(None)=>{}
                                Err(e)=>p.store.toast(ToastKind::Bad,e),
                            }
                        })><Icon name="folder" size=16/></button>
                    </div></label>
                })}
            </div>
            <Show when=move ||!jobs_only && client.get()!=LOCAL>
                <div class="grant-heading"><strong>"Additional permissions"</strong></div>
                <div class="grant-grid">
                    {[
                        (logs,"file","Filtered logs","May include sensitive application output."),
                        (reports,"shield","Build and image reports","Build history, packages, SBOM and saved scan results."),
                        (operations,"play","Request changes","Ask to start, stop or restart. Compose and builds also need a Git root."),
                        (registry,"network","Request registry access","Ask before external requests. Also needed for pulls and builds."),
                    ].into_iter().map(|(signal,icon,title,help)|view!{
                        <label class:allowed=move ||signal.get()>
                            <Icon name=icon size=17/><span><strong>{title}</strong><small>{help}</small></span>
                            <input aria-label=title type="checkbox" prop:checked=move ||signal.get()
                                on:change=move |ev|signal.set(event_target_checked(&ev))/>
                        </label>
                    }).collect_view()}
                </div>
            </Show>
            <Show when=job_access>
              <Show when=move ||!jobs_only>
                <div class="grant-heading"><strong>"Isolated jobs"</strong></div>
                <div class="grant-grid">
                    {[
                        (recipes,"play","Run verification recipes","Trigger named checks in containerdesktop.yaml. The VM is removed when finished."),
                        (sandboxes,"box","Create temporary sandboxes","Preapprove disposable jobs using selected profiles."),
                    ].into_iter().map(|(signal,icon,title,help)|view!{
                        <label class:allowed=move ||signal.get()>
                            <Icon name=icon size=17/><span><strong>{title}</strong><small>{help}</small></span>
                            <input aria-label=title type="checkbox" prop:checked=move ||signal.get()
                                on:change=move |ev|signal.set(event_target_checked(&ev))/>
                        </label>
                    }).collect_view()}
                </div>
              </Show>
                <Show when=move ||sandboxes.get()>
                    <div class="grant-heading row-between"><strong>"Allowed profiles"</strong><span class="muted">{move ||selected.with(|s|format!("{} selected",s.len()))}</span></div>
                    <div class="grant-grid job-profiles">
                        {move ||inventory.with(|inv|inv.as_ref().map(|inv|job_profiles(&inv.profiles).into_iter().map(|(row,blocked)|{
                            let name=row.name.clone();
                            let read_name=name.clone();
                            let id=row.job_profile_id.clone().filter(|_|blocked.is_none());
                            let checked=Signal::derive(move ||selected.with(|m|m.contains_key(&read_name)));
                            let network=if row.network=="Offline" {"No network adapter".to_owned()} else {format!("{} · Network adapter",row.network)};
                            let image=if row.image.is_empty(){&row.profile}else{&row.image};
                            let is_blocked=blocked.is_some();
                            view!{
                                <label class:allowed=move ||checked.get() class:blocked=is_blocked>
                                    <Icon name="layers" size=17/>
                                    <span><strong>{name.clone()}</strong>
                                        <small>{format!("Image: {image} · {} · {}",fmt::count(row.cpus as u64,"CPU"),fmt::bytes_iec(row.memory_mib as f64 * 1048576.))}</small>
                                        <small>{network}</small>
                                        {if let Some(reason)=blocked {Some(view!{<small>{reason}</small>}.into_any())}
                                            else if row.network!="Offline" {Some(view!{<small>{row.details.clone()}</small>}.into_any())}else{None}}
                                    </span>
                                    <input aria-label=name.clone() type="checkbox" disabled=id.is_none() prop:checked=move ||checked.get() on:change=move |ev|{
                                        if let Some(id)=&id {
                                            selected.update(|m|{if event_target_checked(&ev){m.insert(name.clone(),id.clone());}else{m.remove(&name);}});
                                        }
                                    }/>
                                </label>
                            }
                        }).collect_view()))}
                    </div>
                    <div class="mcp-line">
                        <label>"Dispose after inactivity (minutes) "
                            <input type="number" min="1" max="120" class="input plain" style="width:90px"
                                prop:value=move ||idle.get().to_string()
                                on:input=move |ev|idle.set(event_target_value(&ev).parse().unwrap_or(0))/>
                        </label>
                        <span class="muted">"Running commands keep the VM active. Two-hour maximum lifetime."</span>
                    </div>
                    <p class="muted">"These jobs start without a prompt. Changes to the image, network rules or runtime require review. An optional workspace copies tracked files, including tracked secrets."</p>
                </Show>
            </Show>
            {move ||(!client.get().is_empty()).then(validation).flatten().map(|msg|view!{<p class="form-error">{msg}</p>})}
            <div class="mcp-line">
                <span class="muted">{if jobs_only {"Use sandbox_destroy to discard a job early."}else{"Review requests under Verification. Registry, build and Compose changes require approval each time."}}</span>
                <button class="btn primary" disabled=move || client.get().is_empty() || p.project.get().trim().is_empty() || validation().is_some() || p.busy.get() || (jobs_only && !p.data.with(|d|d.enabled))
                    on:click=move |_| {
                        let id=client.get_untracked();
                        let access=untrack(access);
                        p.send(Admin::Share {logs:id!=LOCAL && logs.get_untracked(),access,client:id,project:p.project.get_untracked().trim().into(),root:root.get_untracked()});
                    }>{if jobs_only {"Grant job access"} else {"Grant access"}}</button>
            </div>
        </section>
        <section class="card">
            <h3>{if jobs_only {"Active job grants"}else{"Permissions"}}</h3>
            {move || p.data.with(|d| (!d.projects.iter().any(|s|!jobs_only || s.access.jobs_only)).then(|| view! {<p class="muted">"No matching grants."</p>}))}
            {move || p.data.with(|d| d.projects.iter().filter(|s|!jobs_only || s.access.jobs_only).map(|s| view! {
                <div class="mcp-row">
                    <div class="row-between">
                        <div class="cell-main" style="flex-wrap:wrap"><Icon name="layers" size=17/><strong>{s.project.clone()}</strong>
                            <span class="badge">{client_name(d,&s.client)}</span>
                            {s.logs.then(|| view! {<span class="badge warn">"Logs"</span>})}
                            {s.access.reports.then(||view!{<span class="badge info">"Reports"</span>})}
                            {s.access.operations.then(||view!{<span class="badge warn">"Request changes"</span>})}
                            {s.access.registry.then(||view!{<span class="badge warn">"Registry"</span>})}
                            {s.access.run_recipes.then(||view!{<span class="badge info">"Recipes"</span>})}
                            {s.access.jobs_only.then(||view!{<span class="badge">"Jobs only"</span>})}
                            {(!s.access.job_profiles.is_empty()).then(||view!{<span class="badge info">{format!("{} · {} min idle",s.access.job_profiles.keys().cloned().collect::<Vec<_>>().join(", "),s.access.idle_minutes)}</span>})}
                        </div>
                        {p.action("Revoke",Admin::Unshare {client:s.client.clone(),project:s.project.clone()},true)}
                    </div>
                    <div class="muted selectable">{format!("{}  {}",s.endpoint,s.root)}</div>
                </div>
            }).collect_view())}
            {jobs_only.then(||view!{<p class="muted">"Manage job permissions that are part of a project grant under MCP → Permissions."</p>})}
            {move || (!jobs_only && full()).then(|| p.action("Clear desktop execution grants", Admin::ClearApprovals{client:LOCAL.into()}, true))}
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

fn jobs(p: Panel, disposable: bool) -> impl IntoView {
    view! {
        {move || p.data.with(|d| {
            let mut visible=d.jobs.iter().filter(|j| !disposable || matches!(j.kind.as_str(),"sandbox"|"exec")).peekable();
            if visible.peek().is_none() {return empty_state("box","No requests yet","Approval requests and job evidence will appear here.").into_any();}
            visible.map(|j| {
                let pending = j.status=="pending";
                let review = j.report["review"]==true;
                let rememberable = !review || j.report["rememberable"]==true;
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
                            <p class="muted">{if review {"Review the target and side effects. This request expires after two minutes."} else {"Approval covers this plan, not the contents of tracked files. Review commands and destinations before allowing access."}}</p>
                            <div class="mcp-line">
                                {[(Decision::Once,"Allow once"),(Decision::Session,"This session"),(Decision::Always,"Always for this plan"),(Decision::Deny,"Deny")].into_iter()
                                    .filter(|(decision,_)|rememberable || matches!(decision,Decision::Once|Decision::Deny))
                                    .map(|(decision,name)| p.action(name,Admin::Decide {job:id.clone(),decision},false)).collect_view()}
                            </div>
                        }.into_any()} else {view! {
                            <details><summary>"Plan and evidence"</summary><pre class="pre selectable">{j.plan.clone()}</pre>
                                <pre class="pre selectable">{serde_json::to_string_pretty(&j.report).unwrap()}</pre>
                            </details>
                            {j.active().then(|| p.action(if j.kind=="sandbox" {"Dispose sandbox"} else {"Stop"},Admin::Cancel {job:id},true))}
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

fn panel(store: Store, project: String) -> Panel {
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
    p
}

pub(super) fn disposable_jobs(inventory: RwSignal<Option<Inventory>>) -> impl IntoView {
    let p=panel(expect_context(),"jobs".into());
    view!{<div class="mcp mcp-stack">
        {move ||(!p.error.get().is_empty()).then(||view!{<div class="form-error">{p.error.get()}</div>})}
        {permissions(p,inventory,true)}
        <h3>"Job activity & approvals"</h3>
        {jobs(p,true)}
    </div>}
}

fn project_permissions(p: Panel) -> impl IntoView {
    let inventory=RwSignal::new(None);
    if p.store.sandbox_supported.get_untracked() {
        leptos::task::spawn_local(async move {
            match api::call::<_, Inventory>("sandbox_inventory", &api::NoArgs {}).await {
                Ok(inv)=>{inventory.try_set(Some(inv));}
                Err(e)=>p.store.toast(ToastKind::Bad,e),
            }
        });
    }
    permissions(p,inventory,false)
}

#[component]
pub fn Mcp() -> impl IntoView {
    let store = expect_context::<Store>();
    let project = store.mcp_project.get_untracked();
    store.mcp_project.set(String::new());
    let p=panel(store,project);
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
                                    store.confirm("Disable MCP?", "Disconnect all clients, revoke single-sandbox keys and stop active jobs, discarding their private VM changes.", "Disable", true, move || p.send(Admin::Enable {enabled:false}));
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
                    "Permissions" => project_permissions(p).into_any(),
                    "Verification" => view! {
                        {move || full.get().then(|| run_recipe(p))}
                        {jobs(p,false)}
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
            assert!(config_text(i, None, "test.exe", true).contains("CD_MCP_TOKEN"));
        }
    }

    #[test]
    fn job_profiles_list_usable_profiles_first_with_reasons() {
        let profile = |name: &str, id: Option<&str>, reason: &str| {
            let mut item = Item { name: name.into(), job_profile_id: id.map(Into::into), ..Item::default() };
            item.workflows.disposable_jobs.supported = reason.is_empty() && id.is_some();
            item.workflows.disposable_jobs.reason = reason.into();
            item
        };
        let profiles = [
            profile("agent-dev", None, "Profiles with a workspace are not allowed"),
            profile("broken", None, ""),
            profile("ubuntu", Some("p1"), ""),
        ];
        let rows = job_profiles(&profiles);
        let names: Vec<_> = rows.iter().map(|(row, blocked)| (row.name.as_str(), blocked.as_deref())).collect();
        assert_eq!(names, [
            ("ubuntu", None),
            ("agent-dev", Some("Profiles with a workspace are not allowed")),
            ("broken", Some("Unavailable: check the runtime, mounts and published ports")),
        ]);
    }
}
