use crate::{
    api,
    components::*,
    fmt,
    store::{Store, ToastKind},
};
use cd_models::{mcp::Admin, sandbox::*};
use leptos::prelude::*;
use std::time::Duration;

#[derive(Clone, Copy)]
struct Page {
    store: Store,
    inventory: RwSignal<Option<Inventory>>,
    busy: RwSignal<bool>,
    error: RwSignal<String>,
    editor: RwSignal<Option<Draft>>,
    detail: RwSignal<Option<Item>>,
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
            idle_stop: row.idle_stop,
            editing,
            options: profile.then(|| "runtime:\n  command: [/bin/sh, -i]\n# requiredHttps: [packages.example.org]".into()),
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
        <tr class="row clickable" on:click=move |_|p.detail.set(Some(detail.clone()))>
            <td><div class="cell-main">
                {if profiles {view! {<Icon name="layers" size=17/>}.into_any()} else {view! {<span class=format!("dot {}",r.state)></span>}.into_any()}}
                <span class="names" title=sub.clone()><strong>{name}</strong><span>{sub.clone()}</span></span>
                {r.managed.then(||view! {<span class="badge accent">"Job"</span>})}
                {r.handed_over.then(||view! {<span class="badge info">"Agent"</span>})}
            </div></td>
            <td>{if profiles {
                view! {<span class=if builtin {"badge"} else {"badge accent"}>{if builtin {"Built-in"} else {"Custom"}}</span>}.into_any()
            } else {state_badge(&r.state,&r.state).into_any()}}</td>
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

fn agent_access(p: Page, current: Memo<Option<Item>>, name: String) -> impl IntoView {
    let client = RwSignal::new(AgentClient::Copilot);
    let saved = RwSignal::new(String::new());
    let error = RwSignal::new(String::new());
    let enabled = move || p.inventory.with(|v| v.as_ref().is_some_and(|i| i.mcp_enabled));
    let handed = move || current.with(|r| r.as_ref().is_some_and(|i| i.handed_over));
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
            <p class="muted">"Give a trusted agent a private MCP file. It can start and stop this sandbox and run any command inside it, as often as needed. It cannot access other sandboxes or the desktop engine through this server."</p>
            <div class="seg">
                {[(AgentClient::Copilot,"GitHub Copilot CLI"),(AgentClient::Claude,"Claude Code"),(AgentClient::VsCode,"VS Code")].into_iter().map(|(kind,label)|view!{
                    <button class:on=move ||client.get()==kind disabled=move ||p.busy.get() on:click=move |_|{client.set(kind);saved.set(String::new());}>{label}</button>
                }).collect_view()}
            </div>
            <details><summary>"Preview MCP configuration"</summary><pre class="pre selectable">{preview}</pre></details>
            <p class="field-hint">{move ||match client.get(){
                AgentClient::Copilot=>"Use the saved file with copilot --additional-mcp-config @<file> or merge into your private mcp-config.json.",
                AgentClient::Claude=>"Use claude --mcp-config <file> --strict-mcp-config to load this server only.",
                AgentClient::VsCode=>"Merge the saved servers entry into MCP: Open User Configuration in VS Code.",
            }}</p>
            <p class="field-hint">"Container Desktop generates CD_MCP_TOKEN when you save. Nothing to enter. The key works across sandbox restarts until revoked, replaced, the sandbox is edited or deleted, or the desktop quits. Keep the file private."</p>
            <div class="mcp-line">
                {move ||{
                    let Some(vm)=current.get() else {return view!{<span class="muted">"Instance no longer exists."</span>}.into_any();};
                    let Some(id)=vm.execution_id else {
                        return view!{<span class="muted">"Agent access is unavailable with live host mounts."</span>}.into_any();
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
                        <button class="btn primary" disabled=move ||p.busy.get() on:click=move |_|{
                            submit(AgentAction::Export{name:vm.name.clone(),execution_id:id.clone(),client:client.get_untracked()});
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
        </section>
    }
}

fn details(p: Page, r: Item) -> impl IntoView {
    let close = move || p.detail.set(None);
    let instance = !matches!(r.state.as_str(), "built-in" | "custom");
    let name = r.name.clone();
    let current = Memo::new(move |_| p.inventory.with(|i| i.as_ref()?.sandboxes.iter().find(|s| s.name == name).cloned()));
    let handover = (instance && !r.managed).then(|| agent_access(p, current, r.name.clone()));
    view! {
        <div class="modal-wrap" on:click=move |_|close()>
            <div class="modal mid" role="dialog" aria-label="Sandbox details" on:click=|ev|ev.stop_propagation()>
                <div class="modal-head"><h3>{r.name}</h3><button class="btn ghost icon-only" title="Close" on:click=move |_|close()><Icon name="x"/></button></div>
                <div class="modal-body pad">
                    <dl class="kv">
                        <dt>"State"</dt><dd>{move ||if instance {current.get().map(|v|v.state).unwrap_or_else(||"removed".into())} else {r.state.clone()}}</dd><dt>"Profile"</dt><dd>{r.profile}</dd>
                        <dt>"Resources"</dt><dd>{format!("{} · {} RAM · {} disk",fmt::count(r.cpus as u64,"CPU"),mib(r.memory_mib),mib(r.disk_mib))}</dd>
                        <dt>"Workspace copy"</dt><dd class="selectable">{if r.workspace.is_empty() {"None".into()} else {r.workspace}}</dd>
                        <dt>"Idle stop"</dt><dd>{r.idle_stop.map(|n|format!("{n}s")).unwrap_or_else(||"Off".into())}</dd>
                    </dl>
                    <pre class="pre selectable">{r.details}</pre>
                    {r.managed.then(|| view! {
                        <p class="field-hint">"Temporary job sandbox. Its private disk is discarded when the job ends."</p>
                    })}
                    {handover}
                </div>
            </div>
        </div>
    }
}

fn editor(p: Page, initial: Draft) -> impl IntoView {
    let profile = initial.options.is_some();
    let editing = initial.editing;
    let title = match (profile, editing) {
        (true, true) => "Edit profile",
        (true, false) => "New profile",
        (false, true) => "Edit sandbox",
        (false, false) => "New sandbox",
    };
    let draft = RwSignal::new(initial);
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
    let reviewing = move || review.with(Option::is_some);
    view! {
        <div class="modal-wrap" on:click=move |_|close()>
            <div class="modal mid" role="dialog" aria-label=title on:click=|ev|ev.stop_propagation()>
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
                                    draft.update(|d|{d.profile=name;d.cpus=row.cpus;d.memory_mib=row.memory_mib;d.disk_mib=row.disk_mib;});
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
                        <label class="field"><span class="field-label">"Private disk (MiB)"</span>
                            <input class="input" type="number" min="512" disabled=editing&&!profile prop:value=move ||draft.with(|d|d.disk_mib.to_string())
                                on:input=move |ev|draft.update(|d|d.disk_mib=event_target_value(&ev).parse().unwrap_or_default())/>
                        </label>
                        {if profile {view! {
                            <label class="field span-2"><span class="field-label">"Profile options · YAML"</span>
                                <textarea class="input area" rows="7" spellcheck="false" prop:value=move ||draft.with(|d|d.options.clone().unwrap_or_default())
                                    on:input=move |ev|draft.update(|d|d.options=Some(event_target_value(&ev)))/>
                                <p class="field-hint">"Add description, build, runtime, environment, network or lockdown. Do not put secrets here. Saves a local recipe without overwriting external files or updating existing VMs."</p>
                            </label>
                        }.into_any()} else {view! {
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
                                <p class="field-hint">{if editing {"Edits preserve the disk, profile and workspace. Stop the sandbox before editing."} else {"Only tracked files are copied, including any tracked secrets. No live mount. Start the sandbox after creation."}}</p>
                            </label>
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
                    <button class="btn primary" disabled=move ||p.busy.get() || draft.with(|d|d.name.is_empty()) on:click=save>
                        {move || if p.busy.get() {"Working…"} else if !reviewing() {"Review"} else if profile {"Build and save"} else if editing {"Save changes"} else {"Create sandbox"}}
                    </button>
                </div>
            </div>
        </div>
    }
}

#[component]
pub fn Sandboxes(profiles: bool) -> impl IntoView {
    let p = Page {
        store: expect_context(),
        inventory: RwSignal::new(None),
        busy: RwSignal::new(false),
        error: RwSignal::new(String::new()),
        editor: RwSignal::new(None),
        detail: RwSignal::new(None),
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
                            .iter()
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
        (260., 160.),
        (118., 100.),
        (148., 94.),
        (80., 60.),
        (108., 88.),
        (105., 88.),
        (120., 105.),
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
                    <input class="input" placeholder="Search name, profile, network…" on:input=move |ev|query.set(event_target_value(&ev))/>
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
                            <th>{if profiles {"Base"} else {"Profile"}}{cols.handle(2)}</th><th>"CPUs"{cols.handle(3)}</th>
                            <th>"Memory"{cols.handle(4)}</th><th>"Disk"{cols.handle(5)}</th><th>"Network"{cols.handle(6)}</th>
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
