use super::*;
use crate::pages::{mcp, terminal::{TerminalTarget, TerminalView}};

const MODES: [(&str, &str, &str); 3] = [
    (
        "Agent inside",
        "terminal",
        "Run an installed agent in a private VM and interact in a terminal.",
    ),
    (
        "Disposable jobs",
        "layers",
        "Let an outside agent create short-lived VMs from approved profiles.",
    ),
    (
        "Tools inside",
        "link",
        "Give an outside agent MCP tools for one persistent sandbox.",
    ),
];

const AGENT_RECIPE: &str = "# Install your agent in build, then set how to call it and name it.
# build:
#   network: {mode: allowlist, domains: [dl-cdn.alpinelinux.org]}
#   packages: [bash, ripgrep]
runtime:
  command: [/bin/sh, -i]   # how the agent is called, e.g. [copilot, --allow-all-tools]
  agent: Shell             # its name; marks the profile for workflow ①
  # Let agents use sandboxes with live host mounts (deny, read-only or read-write):
  # liveMounts: read-only
# MCP servers inside the VM, also offered to outside agents in workflow ③:
# mcpServers:
#   repo:
#     description: Repository search
#     command: /usr/local/bin/repo-mcp
#     args: [--stdio]
# requiredHttps: [api.example.org]";

fn modes(choice: RwSignal<usize>) -> impl IntoView {
    view! {
        <nav class="agent-modes" aria-label="Agent workflows">
            {MODES.into_iter().enumerate().map(|(n,(title,icon,description))|view!{
                <button class:chosen=move ||choice.get()==n aria-pressed=move ||(choice.get()==n).to_string()
                    on:click=move |_|choice.set(n)>
                    <span class="agent-mode-title">
                        <b class=move ||if choice.get()==n {"chip tone-violet"}else{"chip tone-slate"}>{n+1}</b>
                        {title}<Icon name=icon size=19/>
                    </span>
                    <span class="agent-diagram" aria-hidden="true">
                        {(n!=0).then(||view!{<span class="agent-chip">"Agent"</span><span class="agent-wire">{if n==2 {"MCP"}else{"Jobs"}}</span>})}
                        {if n==1 {view!{
                            <span class="agent-machines">{(0..3).map(|_|view!{<span class="agent-vm">"VM"</span>}).collect_view()}</span>
                        }.into_any()} else {view!{
                            <span class="agent-vm">
                                <small>"microVM"</small>
                                {(n==0).then(||view!{<span class="agent-chip">"Agent"</span>})}
                                <span class="agent-tools">"Tools"</span>
                            </span>
                        }.into_any()}}
                    </span>
                    <span>{description}</span>
                </button>
            }).collect_view()}
        </nav>
    }
}

pub(super) fn guest_command(argv: &[String]) -> String {
    argv.iter()
        .map(|arg| {
            if !arg.is_empty()
                && arg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_@%+,:./-".contains(&b))
            {
                arg.clone()
            } else {
                format!("'{}'", arg.replace('\'', r"'\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn command_panel(
    store: Store,
    icon: &'static str,
    label: String,
    command: String,
) -> impl IntoView {
    let copy = command.clone();
    let copy_label = format!("Copy command: {label}");
    view! {
        <div class="mcp-code agent-command">
            <div class="row-between">
                <span class="cell-main"><Icon name=icon size=16/>{label}</span>
                <button class="btn ghost sm" aria-label=copy_label on:click=move |_|{
                    api::copy_text(&copy);
                    store.toast(ToastKind::Info,"Command copied");
                }><Icon name="copy" size=14/>"Copy"</button>
            </div>
            <pre class="selectable">{command}</pre>
        </div>
    }
}

fn launchable(vm: &Item) -> bool {
    vm.agent.is_some() && !vm.command.is_empty()
}

fn launcher(p: Page, vm: Item, terminal: RwSignal<Option<(String, String)>>) -> impl IntoView {
    let name = vm.name.clone();
    let attach = format!("cdsbx attach {name}");
    let cli = if vm.state == "stopped" {
        format!("cdsbx start {name}\n{attach}")
    } else {
        attach
    };
    let paused = vm.state == "paused";
    let command = guest_command(&vm.command);
    let id = vm.execution_id.clone();
    let title = vm.agent.clone().unwrap_or_else(|| "Launch agent".into());
    view! {
        <section class="vm-agent">
            <div class="row-between"><h3>{title}</h3><span class="badge info">"No MCP required"</span></div>
            <p class="muted">"The agent runs inside the VM with its installed tools and network policy. Sign in there, not in the profile recipe."</p>
            {command_panel(p.store, "box", format!("Agent command line · runtime.command in {}", vm.profile), command)}
            <div class="mcp-line">
                {if paused {
                    let name=vm.name.clone();
                    view!{<button class="btn primary" on:click=move |_|p.action(Manage::Resume{name:name.clone()})>"Resume sandbox"</button>}.into_any()
                } else {
                    view!{<button class="btn primary" disabled=move ||p.busy.get()
                        on:click=move |_|{
                            if let Some(id)=&id {terminal.set(Some((name.clone(),id.clone())));}
                        }><Icon name="terminal" size=16/>{if vm.state=="stopped" {"Start VM and launch agent"}else{"Launch agent"}}</button>}.into_any()
                }}
            </div>
            <p class="field-hint">"Watch and type in the live terminal. Closing it ends the command, not the VM."</p>
            {(!paused).then(|| command_panel(p.store, "terminal", "From the host CLI".into(), cli))}
        </section>
    }
}

fn instances(p: Page, inside: bool) -> impl IntoView {
    let selected = RwSignal::new(String::new());
    let terminal = RwSignal::new(None::<(String, String)>);
    let installed = RwSignal::new(None::<String>);
    let machines = Memo::new(move |_| {
        p.inventory.with(|inv| {
            inv.as_ref()
                .map(|v| {
                    v.sandboxes
                        .iter()
                        .filter(|vm| {
                            !vm.managed
                                && vm.execution_id.is_some()
                                && (!inside || launchable(vm))
                        })
                        .cloned()
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default()
        })
    });
    Effect::new(move |_| {
        if let Some(draft) = p.created.get() {
            if draft.options.is_some() {
                installed.set(Some(draft.name));
            } else {
                selected.set(draft.name);
            }
            p.created.set(None);
        } else if selected.get_untracked().is_empty() {
            if let Some(name) = machines.with(|v| v.first().map(|vm| vm.name.clone())) {
                selected.set(name);
            }
        }
    });
    let current = Memo::new(move |_| {
        machines.with(|v| {
            let name = selected.get();
            v.iter().find(|vm| vm.name == name).cloned()
        })
    });
    let target = Memo::new(move |_| {
        current.with(|vm| {
            vm.as_ref()
                .map(|v| (v.name.clone(), v.execution_id.clone(), v.state.clone()))
        })
    });
    let recipe = move || {
        p.new_item(true);
        p.editor.update(|draft|if let Some(draft)=draft{
            draft.options=Some(AGENT_RECIPE.into());
        });
    };
    let create = move |_| {
        if inside {
            let preferred = installed.get_untracked();
            let profile = p.inventory.with_untracked(|inv| {
                inv.as_ref()?
                    .profiles
                    .iter()
                    .filter(|r| launchable(r))
                    .max_by_key(|r| preferred.as_ref() == Some(&r.name))
                    .cloned()
            });
            if let Some(profile) = profile {
                p.edit(false, profile, false);
            } else {
                p.store.toast(
                    ToastKind::Info,
                    "Build a recipe that sets runtime.command and runtime.agent first",
                );
                recipe();
            }
        } else {
            p.new_item(false);
        }
    };
    view! {
        <section class="card agent-setup">
            <div class="row-between">
                <h3>{if inside {"Choose an agent sandbox"}else{"Choose a sandbox to share"}}</h3>
                <div class="cell-main">
                    {inside.then(||view!{<button class="btn sm" on:click=move |_|recipe()><Icon name="layers" size=15/>"New recipe"</button>})}
                    <button class="btn sm" on:click=create><Icon name="plus" size=15/>"New sandbox"</button>
                </div>
            </div>
            {inside.then(||view!{<p class="muted">"Use a profile recipe to preinstall your agent, set runtime.command to call it, name it in runtime.agent and choose network rules. Create a sandbox from that profile to launch it."</p>})}
            <select aria-label="Persistent sandbox" class="input plain" on:change=move |ev|selected.set(event_target_value(&ev))>
                <option value="" disabled selected=move ||current.with(Option::is_none)>"Select a persistent sandbox"</option>
                {move ||machines.get().into_iter().map(|vm|{
                    let name=vm.name.clone();
                    view!{<option value=vm.name.clone() selected=move ||current.with(|v|v.as_ref().is_some_and(|r|r.name==name))>
                        {format!("{} · {} · {}",vm.name,vm.profile,vm.state)}
                    </option>}
                }).collect_view()}
            </select>
            {move ||target.get().and_then(|_|current.get_untracked()).map(|vm|{
                let content=if inside {launcher(p,vm.clone(),terminal).into_any()}else{agent_access(p,current,vm.name.clone()).into_any()};
                view!{<div class="agent-split">{vm_info(vm,current,true,!inside)}{content}</div>}
            })}
            <Show when=move || current.with(Option::is_none)>
                <p class="muted">{if inside {"No eligible sandbox selected. Create one from a profile that sets runtime.command and runtime.agent."} else {"Select a persistent sandbox. Live host mounts need runtime.liveMounts in its profile; temporary job VMs cannot be shared."}}</p>
            </Show>
        </section>
        {move ||terminal.get().map(|(name,id)|view!{
            <div class="modal-wrap">
                <div class="modal wide tall agent-console" role="dialog" aria-label="Interactive agent">
                    <div class="modal-head"><h3>{format!("Agent · {name}")}</h3>
                        <button class="btn sm" on:click=move |_|{terminal.set(None);p.refresh();}>"End session"</button>
                    </div>
                    <TerminalView target=TerminalTarget::Agent { name, id } running=Signal::derive(||true)/>
                </div>
            </div>
        })}
    }
}

#[component]
pub fn Agents() -> impl IntoView {
    let p = page();
    let choice = RwSignal::new(0usize);
    view! {
        <div class="page agents">
            {page_head("Sandbox agents","Choose where the agent runs and what it can access.",view!{
                <button class="btn" on:click=move |_|p.refresh()><Icon name="refresh" size=15/>"Refresh"</button>
            })}
            {modes(choice)}
            {move ||(!p.error.get().is_empty()).then(||view!{<p class="form-error">{p.error.get()}</p>})}
            <Show when=move ||p.inventory.with(|i|i.as_ref().is_some_and(|v|v.available)) fallback=||skeleton_rows(3)>
                {move ||match choice.get(){
                    1=>mcp::disposable_jobs(p.inventory).into_any(),
                    n=>instances(p,n==0).into_any(),
                }}
            </Show>
        </div>
        {move ||p.editor.get().map(|d|editor(p,d))}
    }
}

#[test]
fn copied_command_preserves_guest_arguments() {
    let args = ["agent", "--prompt", "it's $HOME", ""].map(String::from);
    assert_eq!(guest_command(&args), r"agent --prompt 'it'\''s $HOME' ''");
}
