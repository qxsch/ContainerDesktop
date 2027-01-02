use crate::{
    api,
    components::*,
    fmt,
    store::{Store, ToastKind},
};
use cd_models::{mcp::Admin, sandbox::*};
use leptos::prelude::*;
use std::time::Duration;
use crate::editor::{Schema, YamlEditor};
use crate::recipe::{options::PROFILE_OPTIONS, Recipe};
mod agents;
mod guest_mcp;
mod visual;
pub use agents::Agents;
use agents::guest_command;

const PROFILE_TEMPLATE: &str = "runtime:
  command: [/bin/sh, -i]
  # Name the agent that command launches to use the profile for workflow ①:
  # agent: GitHub Copilot CLI
  # Allow live host folders at creation and for agents (deny, read-only or read-write):
  # liveMounts: read-only
# MCP servers inside the VM, offered to outside agents in workflow ③:
# mcpServers:
#   repo:
#     description: Repository search
#     command: /usr/local/bin/repo-mcp
#     args: [--stdio]
#     env: {LOG_LEVEL: warn}
# requiredHttps: [packages.example.org]";

const WORKFLOWS: [&str; 3] = ["Agent inside", "Disposable jobs", "Tools inside"];

fn fits(w: &Workflows) -> [&Fit; 3] {
    [&w.agent_inside, &w.disposable_jobs, &w.tools_inside]
}

fn fit_text(fit: &Fit) -> &str {
    if fit.supported {
        "Supported"
    } else if fit.reason.is_empty() {
        "Not supported"
    } else {
        &fit.reason
    }
}

fn fit_label(n: usize, fit: &Fit) -> String {
    format!("{} {}: {}", ["①", "②", "③"][n], WORKFLOWS[n], fit_text(fit))
}

fn fit_chip(n: usize, fit: &Fit, detail: Option<String>) -> impl IntoView {
    let label = match detail.filter(|_| fit.supported) {
        Some(detail) => format!("{} {}: {detail}", ["①", "②", "③"][n], WORKFLOWS[n]),
        None => fit_label(n, fit),
    };
    view! {
        <span class=if fit.supported {"chip tone-green"} else {"chip tone-slate off"} role="img" title=label.clone() aria-label=label>{n + 1}</span>
    }
}

/// What a workflow offers: the agent's name for ①, a running job for ②, the declared MCP servers for ③.
fn fit_detail(n: usize, r: &Item) -> Option<String> {
    match n {
        0 => r.agent.clone(),
        1 if r.managed => Some("Temporary job VM".into()),
        2 if !r.mcp_servers.is_empty() => Some(fmt::count(r.mcp_servers.len() as u64, "MCP server")),
        _ => None,
    }
}

/// Icon, tone and tooltip for `runtime.liveMounts`: whether agents may use sandboxes with live host mounts.
pub(crate) fn access_mode(level: LiveMounts) -> (&'static str, &'static str, &'static str) {
    match level {
        LiveMounts::Deny => ("eye-off", "tone-slate", "Live host mounts: None. Agents cannot use sandboxes with live host mounts"),
        LiveMounts::ReadOnly => ("eye", "tone-blue", "Live host mounts: Read-only. Agents can use sandboxes whose live host mounts are all read-only"),
        LiveMounts::ReadWrite => ("edit", "tone-amber", if crate::platform::is_mac() {
            "Live host mounts: Read-write. Agents can change mounted Mac folders"
        } else {
            "Live host mounts: Read-write. Agents can change mounted Windows folders"
        }),
    }
}

fn access_chip(r: &Item, all: bool) -> Option<impl IntoView> {
    let usable = fits(&r.workflows).into_iter().any(|fit| fit.supported);
    if r.live_mounts == LiveMounts::Deny || !(all || usable) {
        return None;
    }
    let (icon, tone, label) = access_mode(r.live_mounts);
    Some(view! {<span class=format!("chip access {tone}") role="img" title=label aria-label=label><Icon name=icon size=13/></span>})
}

/// Profiles list every workflow, supported or not; instances only list what they support right now.
fn workflow_chips(r: &Item, all: bool) -> impl IntoView {
    let shown: Vec<_> = fits(&r.workflows).into_iter().enumerate().filter(|(_, fit)| all || fit.supported).collect();
    if shown.is_empty() {
        let why = fits(&r.workflows).into_iter().enumerate().map(|(n, fit)| fit_label(n, fit)).collect::<Vec<_>>().join("\n");
        return view! {<span class="workflow-chips none" title=why.clone() aria-label=why>"None"</span>}.into_any();
    }
    view! {<span class="workflow-chips">{shown.into_iter().map(|(n, fit)| fit_chip(n, fit, fit_detail(n, r))).collect_view()}</span>}.into_any()
}

fn live_level(level: LiveMounts) -> Option<&'static str> {
    match level {
        LiveMounts::Deny => None,
        LiveMounts::ReadOnly => Some("read-only"),
        LiveMounts::ReadWrite => Some("read-write"),
    }
}

#[derive(Clone, Copy)]
struct Page {
    store: Store,
    inventory: RwSignal<Option<Inventory>>,
    busy: RwSignal<bool>,
    error: RwSignal<String>,
    editor: RwSignal<Option<Draft>>,
    detail: RwSignal<Option<Item>>,
    created: RwSignal<Option<Draft>>,
}

async fn manage(command: Manage) -> Result<Review, String> {
    api::call("sandbox_manage", &serde_json::json!({"command":command})).await
}

impl Page {
    fn refresh(self) {
        leptos::task::spawn_local(async move {
            let inventory = api::call::<_, Inventory>("sandbox_inventory", &api::NoArgs {}).await;
            if self.inventory.is_disposed() {
                return;
            }
            match inventory {
                Ok(inv) => {
                    self.error.set(String::new());
                    if self.inventory.with_untracked(|old| old.as_ref() != Some(&inv)) {
                        self.inventory.set(Some(inv));
                    }
                }
                Err(e) => self.error.set(e),
            }
        });
    }

    fn action(self, command: Manage) {
        if self.busy.get_untracked() {
            return;
        }
        self.busy.set(true);
        leptos::task::spawn_local(async move {
            let result = manage(command).await;
            if self.busy.is_disposed() {
                return;
            }
            self.busy.set(false);
            if let Err(e) = result {
                self.store.toast(ToastKind::Bad, e);
            }
            self.refresh();
        });
    }

    fn edit(self, profile: bool, row: Item, editing: bool) {
        let draft = Draft {
            name: if editing { row.name.clone() } else { String::new() },
            profile: if editing { row.profile } else { row.name },
            cpus: row.cpus,
            memory_mib: row.memory_mib,
            disk_mib: row.disk_mib,
            workspace: row.workspace,
            mounts: row.mounts,
            idle_pause: Some(row.idle_pause),
            idle_stop: row.idle_stop,
            editing,
            options: profile.then(|| PROFILE_TEMPLATE.into()),
        };
        if !profile || !editing {
            self.editor.set(Some(draft));
            return;
        }
        self.busy.set(true);
        leptos::task::spawn_local(async move {
            let options = manage(Manage::ProfileOptions { name: draft.name.clone() }).await;
            if self.busy.is_disposed() {
                return;
            }
            self.busy.set(false);
            match options {
                Ok(r) => self.editor.set(Some(Draft {
                    options: Some(r.text),
                    ..draft
                })),
                Err(e) => self.store.toast(ToastKind::Bad, e),
            }
        });
    }

    fn new_item(self, profile: bool) {
        let base = self
            .inventory
            .with_untracked(|inv| inv.as_ref()?.profiles.iter().find(|p| p.name == "dev").cloned());
        if let Some(row) = base {
            self.edit(profile, row, false);
        }
    }

    fn button(self, icon: &'static str, label: &'static str, act: impl Fn() + 'static) -> impl IntoView {
        view! {
            <button class="btn ghost icon-only sm" title=label aria-label=label disabled=move || self.busy.get()
                on:click=move |ev| {ev.stop_propagation();act();}><Icon name=icon size=15/></button>
        }
    }
}

fn mib(n: u64) -> String {
    fmt::bytes_iec(n as f64 * 1048576.0)
}

fn row(p: Page, r: Item, profiles: bool) -> impl IntoView {
    let name = r.name.clone();
    let state = r.state.as_str();
    let builtin = state == "built-in";
    let stopped = state == "stopped";
    let edit = (!r.managed && !builtin && (profiles || stopped)).then(|| {
        let item = r.clone();
        p.button("edit", "Edit", move || p.edit(profiles, item.clone(), true))
    });
    let remove = (!r.managed && !builtin && (profiles || stopped)).then(|| {
        let name = name.clone();
        p.button("trash", "Delete", move || {
            let cmd = Manage::Remove {
                name: name.clone(),
                profile: profiles,
            };
            p.store.confirm(
                format!("Delete {name}?"),
                if profiles {
                    "The profile registration is removed. Existing sandboxes retain their configuration."
                } else {
                    "The private disk, workspace and any unexported changes are permanently deleted."
                },
                "Delete",
                true,
                move || p.action(cmd.clone()),
            );
        })
    });
    let actions = if profiles {
        let instance = r.clone();
        let parent = r.clone();
        view! {
            {p.button("plus","Create sandbox from this profile",move ||p.edit(false,instance.clone(),false))}
            {p.button("layers","Extend profile",move ||p.edit(true,parent.clone(),false))}
        }
        .into_any()
    } else if r.managed {
        let id = name.clone();
        p.button("stop", "Cancel job and discard VM", move || {
            let job = id.clone();
            p.store.confirm(
                "Stop managed sandbox?",
                "Cancel the owning job and discard this private workspace.",
                "Stop",
                true,
                move || {
                    let command = Admin::Cancel { job: job.clone() };
                    leptos::task::spawn_local(async move {
                        if let Err(e) = api::call::<_, Option<String>>("mcp_admin", &serde_json::json!({"command":command})).await {
                            p.store.toast(ToastKind::Bad, e);
                        }
                        p.refresh();
                    });
                },
            );
        })
        .into_any()
    } else if stopped {
        let cmd = Manage::Start { name: name.clone() };
        let details = r.details.clone();
        let title = format!("Start {name}?");
        p.button("play", "Start", move || {
            let command = cmd.clone();
            p.store
                .confirm(title.clone(), details.clone(), "Start", false, move || p.action(command.clone()));
        })
        .into_any()
    } else {
        let id = name.clone();
        let stop = Manage::Stop { name: name.clone() };
        let paused = state == "paused";
        view! {
            {p.button(if paused {"play"} else {"pause"},if paused {"Resume"} else {"Pause"},move || {
                p.action(if paused {Manage::Resume{name:id.clone()}} else {Manage::Pause{name:id.clone()}});
            })}
            {p.button("stop","Stop",move ||p.action(stop.clone()))}
        }
        .into_any()
    };
    let sub = if profiles {
        if builtin {
            "Bundled profile".into()
        } else {
            format!("Extends {}", r.profile)
        }
    } else if r.workspace.is_empty() {
        "Private disk".into()
    } else {
        r.workspace.clone()
    };
    let detail = r.clone();
    let inspect = r.clone();
    view! {
        <tr class="row clickable" tabindex="0" on:click=move |_|p.detail.set(Some(detail.clone()))>
            <td><div class="cell-main">
                {if profiles {view! {<Icon name="layers" size=17/>}.into_any()} else {view! {<span class=format!("dot {}",r.state)></span>}.into_any()}}
                <span class="names" title=sub.clone()><strong>{name}</strong><span>{sub.clone()}</span></span>
                {r.managed.then(||view! {<span class="badge accent">"Job"</span>})}
                {r.handed_over.then(||view! {<span class="badge info">"Agent"</span>})}
            </div></td>
            <td>{if profiles {
                view! {<span class=if builtin {"badge"} else {"badge accent"}>{if builtin {"Built-in"} else {"Custom"}}</span>}.into_any()
            } else {state_badge(&r.state,&r.state).into_any()}}</td>
            <td><div class="workflow-cell">{workflow_chips(&r, profiles)}{access_chip(&r, profiles)}</div></td>
            <td class="ellipsis" title=r.profile.clone()>{r.profile.clone()}</td>
            <td>{r.cpus}</td><td>{mib(r.memory_mib)}</td><td>{mib(r.disk_mib)}</td>
            <td><span class=if r.network=="Offline" {"badge"} else {"badge info"}>{r.network.clone()}</span></td>
            <td class="right"><span class="row-actions pinned">
                {p.button("eye","Inspect",move ||p.detail.set(Some(inspect.clone())))}
                {actions}{edit}{remove}
            </span></td>
        </tr>
    }
}

use Capability::*;

const PRESETS: &[(&str, &[Capability])] = &[
    ("Exec only", &[SandboxExec]),
    ("Exec + status", &[SandboxExec, SandboxStatus]),
    ("Exec + upload", &[SandboxExec, SandboxUpload]),
    ("Exec + download", &[SandboxExec, SandboxDownload]),
    ("File exchange", &[SandboxExec, SandboxUpload, SandboxDownload]),
    ("Operator", &[SandboxExec, SandboxStatus, SandboxStart, SandboxStop]),
    ("Developer", &[SandboxStatus, SandboxStart, SandboxStop, SandboxExec, SandboxUpload, SandboxDownload]),
    ("Classic", &[SandboxStart, SandboxStop, SandboxExec]),
];

const PERMISSIONS: &[(Capability, &str, &str)] = &[
    (SandboxUpload, "upload", "Upload files"),
    (SandboxDownload, "download", "Download files"),
    (SandboxStatus, "activity", "Inspect status"),
    (SandboxExec, "terminal", "Execute commands"),
    (SandboxStart, "play", "Start sandbox"),
    (SandboxStop, "stop", "Stop sandbox"),
    (SandboxNetworkStatus, "network", "Network policy"),
    (SandboxNetworkEvents, "eye", "Network events"),
    (SandboxSnapshotCreate, "save", "Create snapshot"),
    (SandboxSnapshotRestore, "refresh", "Restore snapshot"),
];

fn transfer_folder(grant: RwSignal<AgentGrant>, upload: bool) -> impl IntoView {
    let store = expect_context::<Store>();
    let label = if upload { "Upload base directory" } else { "Download base directory" };
    let value = move || grant.with(|g| if upload {g.upload_base_dir.clone()} else {g.download_base_dir.clone()});
    let set = move |path: String| grant.update(|g| if upload {g.upload_base_dir=path} else {g.download_base_dir=path});
    let browse=move |_| {
        let start=value();
        leptos::task::spawn_local(async move {
            match api::pick_path(true, label, (!start.is_empty()).then_some(start.as_str()), &[]).await {
                Ok(Some(path)) if !grant.is_disposed() => set(path),
                Ok(_) => {}
                Err(e) => store.toast(ToastKind::Bad,e),
            }
        });
    };
    view!{
        <div class="grant-folder">
            <label>{label}
                <input class="input plain" spellcheck="false" placeholder=if upload {"Read from host folder"} else {"Write to host folder"}
                    prop:value=value on:input=move |ev|set(event_target_value(&ev))/>
            </label>
            <button class="btn icon-only" title=format!("Browse {label}") on:click=browse><Icon name="folder" size=16/></button>
        </div>
    }
}

fn grant_editor(grant: RwSignal<AgentGrant>) -> impl IntoView {
    let has = move |tool| grant.with(|g| g.tools.contains(&tool));
    let profile = move || grant.with(|g| PRESETS.iter()
        .find(|(_, tools)| g.tools.len() == tools.len() && tools.iter().all(|t| g.tools.contains(t)))
        .map(|p|p.0).unwrap_or("Custom"));
    let transfers = move || has(SandboxUpload) || has(SandboxDownload);
    view! {
        <div class="grant-fields">
            <label>"Access profile"
                <select class="input plain" prop:value=profile on:change=move |ev| {
                    let name=event_target_value(&ev);
                    if let Some((_,tools))=PRESETS.iter().find(|(label,_)| *label==name) {
                        grant.update(|g|g.tools=tools.iter().copied().collect());
                    }
                }>
                    {PRESETS.iter().map(|(label,_)|view!{<option value=*label>{*label}</option>}).collect_view()}
                    <option value="Custom" disabled>"Custom"</option>
                </select>
            </label>
            <label>"Key lifetime"
                <select class="input plain" prop:value=move ||grant.with(|g|g.hours.unwrap_or(0).to_string())
                    on:change=move |ev|grant.update(|g|g.hours=event_target_value(&ev).parse().ok().filter(|&n|n!=0))>
                    <option value="0">"Until revoked"</option>
                    <option value="1">"1 hour"</option><option value="8">"8 hours"</option>
                    <option value="24">"24 hours"</option><option value="168">"7 days"</option>
                    <option value="720">"30 days"</option>
                </select>
            </label>
        </div>
        <div class="grant-heading row-between">
            <strong>"Permissions"</strong><span class="muted">{move || grant.with(|g|format!("{} of {} enabled",g.tools.len(),PERMISSIONS.len()))}</span>
        </div>
        <div class="grant-grid">
            {PERMISSIONS.iter().copied().map(|(tool,icon,label)| view!{
                <label class:allowed=move ||has(tool) class:required={tool==SandboxExec}>
                    <Icon name=icon size=16/><span>{label}</span>
                    {(tool==SandboxExec).then(||view!{<small>"Always"</small>})}
                    <input type="checkbox" aria-label=label disabled={tool==SandboxExec} prop:checked=move ||has(tool) on:change=move |ev|{
                        if tool==SandboxExec {return;}
                        let checked=event_target_checked(&ev);
                        grant.update(|g|{if checked {g.tools.insert(tool);} else {g.tools.remove(&tool);}});
                    }/>
                </label>
            }).collect_view()}
        </div>
        <Show when=transfers>
            <div class="grant-fields grant-paths">
                <Show when=move ||has(SandboxUpload)>
                    {transfer_folder(grant,true)}
                </Show>
                <Show when=move ||has(SandboxDownload)>
                    {transfer_folder(grant,false)}
                </Show>
                <label>"Limit per file (MiB)"<input type="number" min="1" max="1024" class="input plain"
                    prop:value=move ||grant.with(|g|g.max_mib.to_string())
                    on:input=move |ev|grant.update(|g|g.max_mib=event_target_value(&ev).parse().unwrap_or(0)) /></label>
            </div>
        </Show>
        <Show when=move ||has(SandboxSnapshotCreate)||has(SandboxSnapshotRestore)>
            <p class="field-hint">"Snapshots require a stopped sandbox and one-time desktop approval. Restoring replaces the entire private disk."</p>
        </Show>
        {move ||grant.with(|g|g.validate().err()).map(|e|view!{<p class="form-error">{e}</p>})}
    }
}

fn agent_access(p: Page, current: Memo<Option<Item>>, name: String) -> impl IntoView {
    let grant=RwSignal::new(current.get_untracked().and_then(|i|i.grant).unwrap_or_default());
    let client = RwSignal::new(current.with_untracked(|vm|vm.as_ref().and_then(|i|i.agent_client)).unwrap_or(AgentClient::Copilot));
    let saved = RwSignal::new(String::new());
    let error = RwSignal::new(String::new());
    let enabled = move || p.inventory.with(|v| v.as_ref().is_some_and(|i| i.mcp_enabled));
    let handed = move || current.with(|r| r.as_ref().is_some_and(|i| i.handed_over));
    let guest = guest_mcp::servers(p, current, name.clone());
    let preview = move || {
        p.inventory.with(|inv| {
            inv.as_ref()
                .map(|i| serde_json::to_string_pretty(&client.get().config(&i.adapter, &name, "<private key in saved file>")).unwrap())
                .unwrap_or_default()
        })
    };
    let submit = move |command: AgentAction| {
        if p.busy.get_untracked() {
            return;
        }
        p.busy.set(true);
        saved.set(String::new());
        error.set(String::new());
        leptos::task::spawn_local(async move {
            let result = api::call::<_, Option<String>>("sandbox_agent", &serde_json::json!({"command":command})).await;
            if p.busy.is_disposed() {
                return;
            }
            p.busy.set(false);
            p.refresh();
            match result {
                Ok(path) => {
                    saved.try_set(path.unwrap_or_else(|| "Access revoked. The old file no longer works.".into()));
                }
                Err(e) => {
                    error.try_set(e);
                }
            }
        });
    };
    view! {
        <section class="vm-agent">
            <div class="row-between">
                <span class="cell-main"><Icon name="link" size=17/><h3>"Hand over to agent"</h3></span>
                <span class="badge" class:ok=handed>{move ||if handed() {"Access granted"} else {"Single sandbox"}}</span>
            </div>
            <p class="muted">"Choose what the agent can do in this sandbox. No access to other instances or the desktop engine."</p>
            <fieldset class="vm-fields" disabled=move ||p.busy.get()>
                {grant_editor(grant)}
            </fieldset>
            {move ||current.get().filter(|v|v.handed_over).map(|v|{
                let active=v.grant.as_ref().map(|g|PERMISSIONS.iter().filter(|(t,_,_)|g.tools.contains(t)).map(|(_,_,name)|*name).collect::<Vec<_>>().join(", ")).unwrap_or_default();
                let until=v.expires_at.map(|t|js_sys::Date::new(&((t as f64)*1000.0).into()).to_locale_string("default",&wasm_bindgen::JsValue::UNDEFINED).as_string().unwrap_or_default()).unwrap_or_else(||"revoked".into());
                view!{<p class="field-hint"><strong>"Active key: "</strong>{active}" · Until "{until}". Replace the file to apply changes."</p>}
            })}
            <div class="grant-heading"><strong>"Agent configuration"</strong></div>
            <div class="seg">
                {[(AgentClient::Copilot,"GitHub Copilot CLI"),(AgentClient::Claude,"Claude Code"),(AgentClient::VsCode,"VS Code")].into_iter().map(|(kind,label)|view!{
                    <button class:on=move ||client.get()==kind disabled=move ||p.busy.get() on:click=move |_|{client.set(kind);saved.set(String::new());}>{label}</button>
                }).collect_view()}
            </div>
            <details><summary>"Preview MCP configuration and setup"</summary><pre class="pre selectable">{preview}</pre>
            <p class="field-hint">{move ||match client.get(){
                AgentClient::Copilot=>"Use the saved file with copilot --additional-mcp-config @<file> or merge into your private mcp-config.json.",
                AgentClient::Claude=>"Use claude --mcp-config <file> --strict-mcp-config to load this server only.",
                AgentClient::VsCode=>"Merge the saved servers entry into MCP: Open User Configuration in VS Code.",
            }}</p>
            </details>
            {mount_warning(current)}
            <div class="mcp-line">
                {move ||{
                    let Some(vm)=current.get() else {return view!{<span class="muted">"Instance no longer exists."</span>}.into_any();};
                    let Some(id)=vm.execution_id else {
                        let fit=&vm.workflows.tools_inside;
                        let reason=if fit.supported || fit.reason.is_empty() {"Agent access is unavailable for this sandbox.".to_owned()} else {fit.reason.clone()};
                        return view!{<span class="muted">{reason}</span>}.into_any();
                    };
                    if !enabled() {
                        return view! {<button class="btn" disabled=move ||p.busy.get() on:click=move |_|{
                            p.busy.set(true);
                            leptos::task::spawn_local(async move {
                                let result=api::call::<_,Option<String>>("mcp_admin",&serde_json::json!({"command":Admin::Enable{enabled:true}})).await;
                                if p.busy.is_disposed(){return;}
                                p.busy.set(false);
                                if let Err(e)=result {p.store.toast(ToastKind::Bad,e);}
                                p.refresh();
                            });
                        }>"Enable MCP"</button><span class="muted">"Required to issue a private key."</span>}.into_any();
                    }
                    view! {
                        <button class="btn primary" disabled=move ||p.busy.get() || grant.with(|g|g.validate().is_err()) on:click=move |_|{
                            submit(AgentAction::Export{name:vm.name.clone(),execution_id:id.clone(),client:client.get_untracked(),grant:grant.get_untracked()});
                        }><Icon name="save" size=15/>{if vm.handed_over {"Replace agent file"} else {"Save agent file to Downloads"}}</button>
                    }.into_any()
                }}
                {move ||current.get().filter(|v|v.handed_over).map(|v|view!{
                    <button class="btn danger" disabled=move ||p.busy.get() on:click=move |_|submit(AgentAction::Revoke{name:v.name.clone()})>"Revoke access"</button>
                })}
            </div>
            {move ||(!saved.get().is_empty()).then(||view!{
                <p class="selectable">{saved.get()}</p>
                {(api::is_tauri() && handed()).then(||view!{
                    <button class="btn sm" on:click=move |_|{
                        let path=saved.get_untracked();
                        leptos::task::spawn_local(async move {if let Err(e)=api::reveal_path(&path).await {p.store.toast(ToastKind::Bad,e);}});
                    }>"Show in folder"</button>
                })}
            })}
            {move ||(!error.get().is_empty()).then(||view!{<p class="form-error">{error.get()}</p>})}
            {guest}
        </section>
    }
}

fn mount_warning(current: Memo<Option<Item>>) -> impl IntoView {
    move || {
        let mounts = current.with(|vm| vm.as_ref().map(|v| v.mounts.clone()).unwrap_or_default());
        (!mounts.is_empty()).then(|| view! {
            <div class="live-mounts" role="note">
                <Icon name="alert" size=16/>
                <div>
                    <strong>"Live host folders"</strong>
                    <span>"With this key the agent reaches these folders on this PC directly, not a copy."</span>
                    <ul>{mounts.into_iter().map(|FolderMount { host, guest, writable }| view! {
                        <li>
                            <code class="selectable">{host}</code><span>{format!("→ {guest}")}</span>
                            <span class="badge" class:warn=writable>{if writable {"writable"} else {"read only"}}</span>
                        </li>
                    }).collect_view()}</ul>
                </div>
            </div>
        })
    }
}

fn vm_info(r: Item, current: Memo<Option<Item>>, instance: bool, show_agent: bool) -> impl IntoView {
    let status = move || if instance {
        current.with(|vm| vm.as_ref().map(|vm|vm.state.clone()).unwrap_or_else(||"removed".into()))
    } else {r.state.clone()};
    let network = r.network.clone();
    let live = live_level(r.live_mounts);
    let agent = (show_agent && (r.agent.is_some() || live.is_some())).then(|| {
        let command = guest_command(&r.command);
        view! {
            <section>
                <h4>"Agent"</h4>
                {r.agent.clone().map(|name| view! {
                    <div class="vm-workspace"><Icon name="terminal" size=17/><div><span>{name}</span></div></div>
                    {(!command.is_empty()).then(||view!{<div class="vm-command selectable" title="runtime.command">{command}</div>})}
                })}
                {live.map(|level| view! {<div class="vm-servers vm-live"><span class="badge" title="runtime.liveMounts">{format!("Live mounts: {level}")}</span></div>})}
            </section>
        }
    });
    let servers = (!r.mcp_servers.is_empty()).then(|| view! {
        <section>
            <h4>"MCP servers"</h4>
            <div class="vm-servers">{r.mcp_servers.iter().map(|name|view!{<span class="badge">{name.clone()}</span>}).collect_view()}</div>
        </section>
    });
    view! {
        <aside class="vm-info">
            <div class="vm-identity">
                <span class="vm-mark"><Icon name=if instance {"box"} else {"layers"} size=23/></span>
                <div><small>{if instance {"Sandbox profile"} else {"Based on"}}</small><strong>{r.profile}</strong></div>
                {move ||{let state=status();state_badge(&state,&state)}}
            </div>
            <section>
                <h4>"Resources"</h4>
                <dl class="vm-specs">
                    {[
                        ("cpu","Virtual CPUs",r.cpus.to_string()),
                        ("memory","Memory",mib(r.memory_mib)),
                        ("disk","Private disk",mib(r.disk_mib)),
                        ("clock","Idle pause",r.idle_pause.map(|n|format!("{n}s")).unwrap_or_else(||"Off".into())),
                        ("clock","Idle stop",r.idle_stop.map(|n|format!("{n}s")).unwrap_or_else(||"Off".into())),
                    ].into_iter().map(|(icon,label,value)|view!{
                        <dt><Icon name=icon size=16/>{label}</dt><dd>{value}</dd>
                    }).collect_view()}
                </dl>
            </section>
            {instance.then(||view!{
                <section>
                    <h4>"Workspace"</h4>
                    <div class="vm-workspace"><Icon name="folder" size=17/>
                        <div>{if r.workspace.is_empty() {view!{<span>{if r.mounts.is_empty() {"Private disk only"} else {"No Git copy"}}</span>}.into_any()} else {
                            view!{<span class="selectable">{r.workspace}</span><small>"Private copy · No live sync"</small>}.into_any()
                        }}</div>
                    </div>
                </section>
            })}
            {agent}
            {servers}
            <section>
                <h4>"Network & configuration"</h4>
                <div class="vm-policy">
                    <div class="cell-main"><Icon name="network" size=17/><strong>{network.clone()}</strong></div>
                    <div class="selectable">{r.details.lines().filter(|l|!l.is_empty()).map(|line|view!{<div>{line.to_owned()}</div>}).collect_view()}</div>
                </div>
            </section>
            {r.managed.then(|| view! {
                <p class="field-hint">"Temporary job sandbox. Its private disk is discarded when the job ends."</p>
            })}
        </aside>
    }
}

fn details(p: Page, r: Item) -> impl IntoView {
    let close = move || p.detail.set(None);
    let instance = !matches!(r.state.as_str(), "built-in" | "custom");
    let name = r.name.clone();
    let identity = r.execution_id.clone();
    let current = Memo::new(move |_| p.inventory.with(|i| {
        i.as_ref()?.sandboxes.iter().find(|s| s.name == name && s.execution_id == identity).cloned()
    }));
    let shareable = instance && !r.managed;
    let handover = shareable.then(|| agent_access(p, current, r.name.clone()));
    view! {
        <div class="modal-wrap" on:click=move |_|close()>
            <div class="modal mid" class:grant-modal=shareable role="dialog" aria-label="Sandbox details" on:click=|ev|ev.stop_propagation()>
                <div class="modal-head"><h3>{r.name.clone()}</h3><button class="btn ghost icon-only" title="Close" on:click=move |_|close()><Icon name="x"/></button></div>
                <div class="modal-body pad">
                    {vm_info(r,current,instance,true)}
                    {handover}
                </div>
            </div>
        </div>
    }
}

fn recipe_check(check: RwSignal<Option<Check>>, pending: RwSignal<bool>) -> impl IntoView {
    view! {
        <div class="field span-2 recipe-check" class:pending=move ||pending.get() aria-live="polite">
            {move || check.get().map(|c| if !c.error.is_empty() {
                view! {<div class="form-error">{c.error}</div>}.into_any()
            } else {
                let command = guest_command(&c.command);
                let launch = c.agent.clone()
                    .or_else(|| (!command.is_empty()).then(|| "Runtime command".to_owned()));
                view! {
                    <div class="recipe-fit">
                        {fits(&c.workflows).into_iter().enumerate().map(|(n, fit)| view! {
                            <div class:supported=fit.supported>
                                {fit_chip(n, fit, None)}
                                <span><strong>{WORKFLOWS[n]}</strong><small>{fit_text(fit).to_owned()}</small></span>
                            </div>
                        }).collect_view()}
                    </div>
                    {launch.map(|name| view! {
                        <div class="recipe-line" title="runtime.command">
                            <Icon name="terminal" size=15/><strong>{name}</strong>
                            {(!command.is_empty()).then(|| view! {<code class="selectable">{command.clone()}</code>})}
                        </div>
                    })}
                    {live_level(c.live_mounts).map(|level| view! {
                        <div class="recipe-line" title="runtime.liveMounts">
                            <Icon name="folder" size=15/><strong>"Live host mounts"</strong><span class="badge">{level}</span>
                        </div>
                    })}
                    {(!c.mcp_servers.is_empty()).then(|| view! {
                        <div class="recipe-line">
                            <Icon name="plug" size=15/><strong>"MCP servers"</strong>
                            <span class="vm-servers">{c.mcp_servers.iter().map(|name| view! {<span class="badge">{name.clone()}</span>}).collect_view()}</span>
                        </div>
                    })}
                }.into_any()
            })}
        </div>
    }
}

fn default_target(path: &str) -> String {
    match path.trim_end_matches(['\\', '/']).rsplit(['\\', '/']).next() {
        Some(name) if !name.is_empty() && !name.ends_with(':') => format!("/mnt/{name}"),
        _ => String::new(),
    }
}

/// Why a host folder cannot be mounted when the profile limits live folders (`runtime.liveMountPaths`); a folder still
/// being typed is not judged.
fn folder_problem(roots: &[String], host: &str) -> Option<String> {
    let host = host.trim();
    if host.is_empty() { None } else { cdsbx_spec::paths::problem(roots, host) }
}

fn folder_row(draft: RwSignal<Draft>, index: usize, allow_write: bool, roots: Memo<Vec<String>>) -> impl IntoView {
    let store = expect_context::<Store>();
    let row = move || draft.with(|d| d.mounts.get(index).cloned().unwrap_or_default());
    let problem = move || roots.with(|r| draft.with(|d| d.mounts.get(index).and_then(|m| folder_problem(r, &m.host))));
    let set_host = move |path: String| {
        draft.update(|d| {
            let m = &mut d.mounts[index];
            if m.guest.is_empty() || m.guest == default_target(&m.host) {
                m.guest = default_target(&path);
            }
            m.host = path;
        });
    };
    let browse = move |_| {
        let current = row().host;
        let start = if current.trim().is_empty() { roots.with(|r| r.first().cloned()) } else { Some(current.trim().to_owned()) };
        leptos::task::spawn_local(async move {
            match api::pick_path(true, "Choose a host folder", start.as_deref(), &[]).await {
                Ok(Some(path)) if draft.try_with_untracked(|d| d.mounts.get(index).is_some_and(|m| m.host == current)) == Some(true) => set_host(path),
                Ok(_) => {}
                Err(e) => store.toast(ToastKind::Bad, e),
            }
        });
    };
    view! {
        <div class="vm-folder">
            <div class="grant-folder">
                <label><span class="field-label">"Host folder"</span>
                    <input class="input" spellcheck="false" placeholder=crate::platform::example_folder()
                        aria-invalid=move ||problem().is_some().to_string()
                        prop:value=move ||row().host on:input=move |ev|set_host(event_target_value(&ev))/>
                </label>
                <button class="btn icon-only" title="Browse host folder" aria-label="Browse host folder" on:click=browse><Icon name="folder" size=16/></button>
            </div>
            <label class="field"><span class="field-label">"Sandbox path"</span>
                <input class="input" spellcheck="false" placeholder="/mnt/project" prop:value=move ||row().guest
                    on:input=move |ev|draft.update(|d|d.mounts[index].guest=event_target_value(&ev))/>
            </label>
            <label class="field"><span class="field-label">"Access"</span>
                <select class="input" disabled=!allow_write prop:value=move ||if row().writable {"rw"} else {"ro"}
                    on:change=move |ev|draft.update(|d|d.mounts[index].writable=allow_write && event_target_value(&ev)=="rw")>
                    <option value="ro">"Read-only"</option>
                    {allow_write.then(||view!{<option value="rw">"Read-write"</option>})}
                </select>
            </label>
            <button class="btn ghost icon-only" title="Remove folder" aria-label="Remove folder"
                on:click=move |_|draft.update(|d|{d.mounts.remove(index);})><Icon name="x" size=16/></button>
            {move ||problem().map(|e|view!{<span class="chip-error" role="alert">{e}</span>})}
        </div>
    }
}

fn host_folders(draft: RwSignal<Draft>, level: RwSignal<LiveMounts>, roots: Memo<Vec<String>>, existing: Vec<FolderMount>) -> impl IntoView {
    if draft.with_untracked(|d| d.editing) {
        return (!existing.is_empty()).then(|| view! {
            <div class="field span-2">
                <span class="field-label">"Host folders (fixed at creation)"</span>
                {existing.into_iter().map(|m|view!{<div class="field-hint selectable">{m.description()}</div>}).collect_view()}
            </div>
        }).into_any();
    }
    let count = Memo::new(move |_| draft.with(|d| d.mounts.len()));
    view! {
        <div class="field span-2">
            <div class="field-label-row">
                <span class="field-label">"Host folders"</span>
                <button class="btn sm" disabled=move ||level.get()==LiveMounts::Deny
                    on:click=move |_|draft.update(|d|d.mounts.push(FolderMount::default()))>
                    <Icon name="plus" size=14/>"Add folder"
                </button>
            </div>
            <p class="field-hint">{move ||match level.get() {
                LiveMounts::Deny => "This profile blocks live folders. Set runtime.liveMounts to read-only or read-write in a custom profile.",
                LiveMounts::ReadOnly => "Read-only live folders, including hidden and untracked files. Use /workspace or a path below /mnt.",
                LiveMounts::ReadWrite => "Live folders include hidden and untracked files. Use /workspace or a path below /mnt.",
            }}</p>
            {move ||{
                let folders = roots.get();
                (!folders.is_empty() && level.get()!=LiveMounts::Deny).then(||view!{
                    <p class="field-hint">"Folders must be inside: "<span class="selectable">{folders.join(", ")}</span></p>
                })
            }}
            {move || {
                let allow_write = level.get()==LiveMounts::ReadWrite;
                (0..count.get()).map(|i|folder_row(draft, i, allow_write, roots)).collect_view()
            }}
            {move ||draft.with(|d|d.mounts.iter().any(|m|m.writable)).then(||view!{
                <div class="live-mounts" role="note"><Icon name="alert" size=16/>
                    "Read-write access lets the sandbox change or delete files on this computer immediately."
                </div>
            })}
        </div>
    }.into_any()
}

fn editor(p: Page, mut initial: Draft) -> impl IntoView {
    let profile = initial.options.is_some();
    let editing = initial.editing;
    let title = match (profile, editing) {
        (true, true) => "Edit profile",
        (true, false) => "New profile",
        (false, true) => "Edit sandbox",
        (false, false) => "New sandbox",
    };
    let existing = std::mem::take(&mut initial.mounts);
    let draft = RwSignal::new(initial);
    if profile {
        // A rule can name a credential: ask which names to offer, and what the host says about each.
        crate::credentials::suggest(p.store, editing.then(|| draft.with_untracked(|d| d.name.clone())));
        leptos::task::spawn_local(async move {
            let _ = crate::credentials::load(p.store).await;
        });
    }
    let review = RwSignal::new(None::<Review>);
    let error = RwSignal::new(String::new());
    let close = move || {
        if !p.busy.get_untracked() {
            p.editor.set(None);
        }
    };
    let save = move |_| {
        let command = Manage::Save {
            draft: draft.get_untracked(),
            approval: review.get_untracked().map(|r| r.approval),
        };
        error.set(String::new());
        p.busy.set(true);
        leptos::task::spawn_local(async move {
            let result = manage(command).await;
            if p.busy.is_disposed() {
                return;
            }
            p.busy.set(false);
            match result {
                Ok(r) if !r.approval.is_empty() => review.set(Some(r)),
                Ok(_) => {
                    if !editing {
                        p.created.set(Some(draft.get_untracked()));
                    }
                    close();
                    p.refresh();
                    p.store
                        .toast(ToastKind::Info, if profile { "Profile saved" } else { "Sandbox saved" });
                }
                Err(e) => {
                    error.set(e);
                    review.set(None);
                }
            }
        });
    };
    let choices = p
        .inventory
        .with_untracked(|i| i.as_ref().map(|i| i.profiles.clone()).unwrap_or_default());
    let list = choices.clone();
    let level = RwSignal::new(draft.with_untracked(|d| {
        choices.iter().find(|r| r.name == d.profile).map(|r| r.live_mounts).unwrap_or_default()
    }));
    // The folders live mounts must be inside: the chosen profile's, which a profile being edited can only narrow.
    let roots = Memo::new(move |_| {
        draft.with(|d| {
            p.inventory.with(|i| {
                i.as_ref()
                    .and_then(|i| i.profiles.iter().find(|r| r.name == d.profile))
                    .map(|r| r.mount_paths.clone())
                    .unwrap_or_default()
            })
        })
    });
    let outside = move || roots.with(|r| draft.with(|d| d.mounts.iter().any(|m| folder_problem(r, &m.host).is_some())));
    let reviewing = move || review.with(Option::is_some);
    let check = RwSignal::new(None::<Check>);
    let pending = RwSignal::new(false);
    let invalid = Memo::new(move |_| draft.with(|d| d.options.as_deref().and_then(|o| Recipe::parse(o).err())));
    let visual = RwSignal::new(profile && invalid.with_untracked(Option::is_none));
    let show_visual = Memo::new(move |_| visual.get() && invalid.with(Option::is_none));
    let build_invalid = RwSignal::new(false);
    if profile {
        let generation = StoredValue::new(0u64);
        let inputs = Memo::new(move |_| {
            draft.with(|d| (d.profile.clone(), d.cpus, d.memory_mib, d.disk_mib, d.options.clone()))
        });
        Effect::new(move |_| {
            // Reading, not just tracking, makes the memo compute and follow the draft.
            inputs.with(|_| ());
            let run = generation.get_value() + 1;
            generation.set_value(run);
            pending.set(true);
            let current = move || generation.try_get_value() == Some(run);
            set_timeout(
                move || {
                    if !current() {
                        return;
                    }
                    let Some(draft) = draft.try_get_untracked() else { return };
                    leptos::task::spawn_local(async move {
                        let result = manage(Manage::Check { draft }).await;
                        if !current() {
                            return;
                        }
                        pending.set(false);
                        check.set(match result {
                            Ok(review) => review.check,
                            Err(error) => Some(Check { error, ..Check::default() }),
                        });
                    });
                },
                Duration::from_millis(400),
            );
        });
    }
    view! {
        <div class="modal-wrap" on:click=move |_|close()>
            <div class=if profile {"modal mid recipe-modal"} else {"modal mid"} role="dialog" aria-label=title on:click=|ev|ev.stop_propagation()>
                <div class="modal-head"><h3>{title}</h3><button class="btn ghost icon-only" title="Close" on:click=move |_|close()><Icon name="x"/></button></div>
                <div class="modal-body pad">
                    <fieldset class="form-grid vm-fields" disabled=move ||p.busy.get() class:hidden=reviewing>
                        <label class="field"><span class="field-label">"Name"</span>
                            <input class="input" disabled=editing maxlength=48 placeholder="example-dev" prop:value=move ||draft.with(|d|d.name.clone())
                                on:input=move |ev|draft.update(|d|d.name=event_target_value(&ev))/>
                        </label>
                        <label class="field"><span class="field-label">{if profile {"Extends"} else {"Profile"}}</span>
                            <select class="input" disabled=editing&&!profile on:change=move |ev|{
                                let name=event_target_value(&ev);
                                if let Some(row)=choices.iter().find(|r|r.name==name) {
                                    level.set(row.live_mounts);
                                    draft.update(|d|{
                                        d.profile=name;
                                        d.cpus=row.cpus;
                                        d.memory_mib=row.memory_mib;
                                        d.disk_mib=row.disk_mib;
                                        match row.live_mounts {
                                            LiveMounts::Deny => d.mounts.clear(),
                                            LiveMounts::ReadOnly => d.mounts.iter_mut().for_each(|m|m.writable=false),
                                            LiveMounts::ReadWrite => {}
                                        }
                                    });
                                }
                            }>
                                {list.into_iter().filter(|r|!(editing&&profile&&r.name==draft.with_untracked(|d|d.name.clone()))).map(|r|{
                                    let selected=draft.with_untracked(|d|d.profile==r.name);
                                    view! {<option selected=selected>{r.name}</option>}
                                }).collect_view()}
                            </select>
                        </label>
                        <label class="field"><span class="field-label">"Virtual CPUs"</span>
                            <input class="input" type="number" min="1" max="64" prop:value=move ||draft.with(|d|d.cpus.to_string())
                                on:input=move |ev|draft.update(|d|d.cpus=event_target_value(&ev).parse().unwrap_or_default())/>
                        </label>
                        <label class="field"><span class="field-label">"Memory (MiB)"</span>
                            <input class="input" type="number" min="512" prop:value=move ||draft.with(|d|d.memory_mib.to_string())
                                on:input=move |ev|draft.update(|d|d.memory_mib=event_target_value(&ev).parse().unwrap_or_default())/>
                        </label>
                        <label class="field" class:span-2=!profile><span class="field-label">"Private disk (MiB)"</span>
                            <input class="input" type="number" min="512" disabled=editing&&!profile prop:value=move ||draft.with(|d|d.disk_mib.to_string())
                                on:input=move |ev|draft.update(|d|d.disk_mib=event_target_value(&ev).parse().unwrap_or_default())/>
                        </label>
                        {if profile {view! {
                            <div class="field span-2 recipe-options">
                                <div class="field-label-row">
                                    <span class="field-label" id="profile-options">"Profile options"</span>
                                    <div class="seg" role="group" aria-label="Profile options editor">
                                        <button type="button" class:on=move ||show_visual.get() aria-pressed=move ||show_visual.get().to_string()
                                            disabled=move ||invalid.with(Option::is_some)
                                            title=move ||invalid.get().map(|e|format!("Fix the YAML first: {e}")).unwrap_or_else(||"Guided forms".into())
                                            on:click=move |_|visual.set(true)><Icon name="sliders" size=14/>"Visual"</button>
                                        <button type="button" class:on=move ||!show_visual.get() aria-pressed=move ||(!show_visual.get()).to_string()
                                            disabled=move ||build_invalid.get()
                                            title=move ||if build_invalid.get() {"Fix the Build fields first"} else {"Edit the recipe as YAML"}
                                            on:click=move |_|visual.set(false)><Icon name="code" size=14/>"YAML"</button>
                                    </div>
                                </div>
                                {move ||show_visual.get().then(||visual::visual(draft, visual, check, roots, build_invalid))}
                                <div class:hidden=move ||show_visual.get()>
                                    <YamlEditor
                                        value=move ||draft.with(|d|d.options.clone().unwrap_or_default())
                                        on_change=move |text: String|draft.update(|d|d.options=Some(text))
                                        schema={&PROFILE_OPTIONS as &'static dyn Schema}
                                        labelled_by="profile-options"
                                        rows=14/>
                                    <p class="field-hint">"Do not put secrets here. Saves a local recipe without overwriting external files or updating existing VMs."</p>
                                </div>
                            </div>
                            {recipe_check(check, pending)}
                        }.into_any()} else {view! {
                            <label class="field"><span class="field-label">"Pause after idle (seconds)"</span>
                                <input class="input" type="number" min="1" placeholder="Off" prop:value=move ||draft.with(|d|d.idle_pause.flatten().map(|n|n.to_string()).unwrap_or_default())
                                    on:input=move |ev|{
                                        let value=event_target_value(&ev);
                                        draft.update(|d|d.idle_pause=Some((!value.is_empty()).then(||value.parse().unwrap_or_default())));
                                    }/>
                            </label>
                            <label class="field"><span class="field-label">"Stop after idle (seconds)"</span>
                                <input class="input" type="number" min="1" placeholder="Off" prop:value=move ||draft.with(|d|d.idle_stop.map(|n|n.to_string()).unwrap_or_default())
                                    on:input=move |ev|{
                                        let value=event_target_value(&ev);
                                        draft.update(|d|d.idle_stop=(!value.is_empty()).then(||value.parse().unwrap_or_default()));
                                    }/>
                            </label>
                            <label class="field span-2"><span class="field-label">"Git workspace (optional)"</span>
                                <input class="input" disabled=editing placeholder=crate::platform::example_folder() prop:value=move ||draft.with(|d|d.workspace.clone())
                                    on:input=move |ev|draft.update(|d|d.workspace=event_target_value(&ev))/>
                                <p class="field-hint">{if editing {"Edits preserve the disk, profile and workspace. Stop the sandbox before editing."} else {"Only tracked files are copied, including any tracked secrets. This copy is not synced. Start the sandbox after creation."}}</p>
                            </label>
                            {host_folders(draft, level, roots, existing)}
                        }.into_any()}}
                    </fieldset>
                    {move || review.get().map(|r|view! {
                        <h3>"Review resolved permissions"</h3>
                        <pre class="pre selectable">{r.text}</pre>
                    })}
                    {move || (!error.get().is_empty()).then(||view! {<div class="form-error">{error.get()}</div>})}
                </div>
                <div class="modal-actions pad">
                    <button class="btn" disabled=move ||p.busy.get() on:click=move |_| if reviewing(){review.set(None)}else{close()}>
                        {move ||if reviewing() {"Back"} else {"Cancel"}}
                    </button>
                    <button class="btn primary" disabled=move ||p.busy.get() || draft.with(|d|d.name.is_empty()) || outside() || build_invalid.get() on:click=save>
                        {move || if p.busy.get() {"Working…"} else if !reviewing() {"Review"} else if profile {"Build and save"} else if editing {"Save changes"} else {"Create sandbox"}}
                    </button>
                </div>
            </div>
        </div>
    }
}

fn page() -> Page {
    let p = Page {
        store: expect_context(),
        inventory: RwSignal::new(None),
        busy: RwSignal::new(false),
        error: RwSignal::new(String::new()),
        editor: RwSignal::new(None),
        detail: RwSignal::new(None),
        created: RwSignal::new(None),
    };
    p.refresh();
    if let Ok(handle) = set_interval_with_handle(
        move || {
            if !p.busy.get_untracked() && !p.store.stats_paused.get_untracked() {
                p.refresh();
            }
        },
        Duration::from_secs(4),
    ) {
        on_cleanup(move || handle.clear());
    }
    let key = window_event_listener(leptos::ev::keydown, move |ev| {
        if ev.key() == "Escape" && !p.busy.get_untracked() {
            p.editor.set(None);
            p.detail.set(None);
        }
    });
    on_cleanup(move || key.remove());
    p
}

#[component]
pub fn Sandboxes(profiles: bool) -> impl IntoView {
    let p=page();
    let query = RwSignal::new(String::new());
    let filter = RwSignal::new("all");
    let available = move || p.inventory.with(|d| d.as_ref().is_some_and(|i| i.available));
    let all = Memo::new(move |_| {
        p.inventory.with(|d| {
            d.as_ref()
                .map(|i| if profiles { i.profiles.clone() } else { i.sandboxes.clone() })
                .unwrap_or_default()
        })
    });
    let rows = Memo::new(move |_| {
        let q = query.get().to_lowercase();
        let f = filter.get();
        all.with(|rows| {
            rows.iter()
                .filter(|r| {
                    (f == "all" || r.state == f)
                        && [&r.name, &r.profile, &r.workspace, &r.network]
                            .into_iter()
                            .chain(r.agent.as_ref())
                            .any(|v| v.to_lowercase().contains(&q))
                })
                .cloned()
                .collect::<Vec<_>>()
        })
    });
    let filters = if profiles {
        vec![("all", "All"), ("built-in", "Built-in"), ("custom", "Custom")]
    } else {
        vec![("all", "All"), ("running", "Running"), ("paused", "Paused"), ("stopped", "Stopped")]
    };
    let cols = ColumnSizes::new(&[
        (250., 160.),
        (112., 96.),
        (160., 104.),
        (140., 94.),
        (76., 60.),
        (104., 88.),
        (100., 88.),
        (116., 105.),
        // Five 28px actions, four 4px gaps and 14px padding on each side.
        (184., 184.),
    ]);
    view! {
        <div class="page fill">
            {page_head(if profiles {"Sandbox profiles"} else {"Sandboxes"},
                move ||all.with(|rows|if profiles {format!("{} profiles · reusable environments for private Linux VMs",rows.len())} else {
                    let live:Vec<_>=rows.iter().filter(|r|r.state!="stopped").collect();
                    format!("{} running · {} paused · {} RAM allocated · {} total",live.iter().filter(|r|r.state=="running").count(),
                        live.iter().filter(|r|r.state=="paused").count(),mib(live.iter().map(|r|r.memory_mib).sum()),rows.len())
                }),
                view! {
                    <button class="btn" title="Refresh" disabled=move ||p.busy.get() on:click=move |_|p.refresh()><Icon name="refresh" size=15/>"Refresh"</button>
                    <button class="btn primary" disabled=move || !available()||p.busy.get() on:click=move |_|p.new_item(profiles)>
                        <Icon name="plus" size=15/>{if profiles {"New profile"} else {"New sandbox"}}
                    </button>
                })}
            <div class="row-between vm-toolbar">
                <div class="input-wrap"><Icon name="search" size=16/>
                    <input class="input" placeholder="Search name, profile, agent, network…" on:input=move |ev|query.set(event_target_value(&ev))/>
                </div>
                <div class="seg">
                    {filters.into_iter().map(|(state,label)|view! {
                        <button class:on=move ||filter.get()==state on:click=move |_|filter.set(state)>{label}
                            <span class="count">{move ||all.with(|rows|rows.iter().filter(|r|state=="all"||r.state==state).count())}</span>
                        </button>
                    }).collect_view()}
                </div>
            </div>
            {move || (!p.error.get().is_empty()).then(||view! {<div class="form-error">{p.error.get()}</div>})}
            <div class="table-wrap" node_ref=cols.wrap()>
                {move || {
                    if p.inventory.with(Option::is_none) {return skeleton_rows(4).into_any();}
                    if !available() {return empty_state("box","Full edition required","The UI-only installer does not include the microVM runtime.").into_any();}
                    if rows.with(Vec::is_empty) {
                        if all.with(Vec::is_empty) {return empty_state("box","No sandboxes yet","Create a sandbox from a profile to get a private Linux VM.").into_any();}
                        return empty_state("search","No matches","Try another name or filter.").into_any();
                    }
                    view! {<table class=cols.table_class() style=cols.table_style()>
                        {cols.colgroup()}
                        <thead><tr>
                            <th>"Name"{cols.handle(0)}</th><th>{if profiles {"Type"} else {"Status"}}{cols.handle(1)}</th>
                            <th title="① Agent inside · ② Disposable jobs · ③ Tools inside">"Workflows"{cols.handle(2)}</th>
                            <th>{if profiles {"Base"} else {"Profile"}}{cols.handle(3)}</th><th>"CPUs"{cols.handle(4)}</th>
                            <th>"Memory"{cols.handle(5)}</th><th>"Disk"{cols.handle(6)}</th><th>"Network"{cols.handle(7)}</th>
                            <th class="right">"Actions"</th>
                        </tr></thead>
                        <tbody>{rows.get().into_iter().map(|r|row(p,r,profiles)).collect_view()}</tbody>
                    </table>}.into_any()
                }}
            </div>
        </div>
        {move ||p.editor.get().map(|d|editor(p,d))}
        {move ||p.detail.get().map(|r|details(p,r))}
    }
}

#[cfg(test)]
mod tests {
    use super::folder_problem;

    #[test]
    fn a_host_folder_must_be_inside_a_folder_the_profile_lists() {
        let roots = [r"C:\work", r"D:\reference"].map(String::from);
        for inside in [r"C:\work", r"C:\work\shop-web", r"c:\WORK\shop-web", r"D:\reference\docs", r"  C:\work\shop-web  ", ""] {
            assert_eq!(folder_problem(&roots, inside), None, "{inside:?}");
        }
        for outside in [r"C:\works", r"C:\workstation", r"D:\other", r"C:\", "shop-web"] {
            let why = folder_problem(&roots, outside).unwrap_or_default();
            assert!(why.contains("runtime.liveMountPaths") && why.ends_with(r"C:\work, D:\reference"), "{outside}: {why:?}");
        }
        assert_eq!(folder_problem(&[], r"D:\other"), None, "a profile without folders allows every folder");
    }
}
