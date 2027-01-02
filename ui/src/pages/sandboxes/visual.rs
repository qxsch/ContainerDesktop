//! The visual profile editor: guided forms over the recipe YAML, which stays the source of truth.
use super::guest_mcp::{parse_env, split_args};
use super::*;
use cdsbx_spec::paths::{self, MAX_PATHS};
use crate::recipe::policy as rp;
use crate::recipe::{self, Net, Preset, Recipe, Server, MAX_SERVERS};

mod pick;
mod rules;

/// The parsed recipe; every change rewrites the draft's YAML from it.
#[derive(Clone, Copy)]
struct Ed {
    recipe: RwSignal<Recipe>,
    draft: RwSignal<Draft>,
    build_invalid: RwSignal<bool>,
}

impl Ed {
    fn set(self, change: impl FnOnce(&mut Recipe)) {
        self.recipe.update(change);
        let yaml = self.recipe.with_untracked(Recipe::to_yaml);
        self.draft.update(|d| d.options = Some(yaml));
    }

    fn memo<T: Clone + PartialEq + Send + Sync + 'static>(
        self,
        read: impl Fn(&Recipe) -> T + Send + Sync + 'static,
    ) -> Memo<T> {
        Memo::new(move |_| self.recipe.with(&read))
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Inherit,
    Offline,
    Allowlist,
    Denylist,
    Open,
    Hybrid,
    Brokered,
    Firewall,
    Advanced,
}

fn mode(net: &Net) -> Mode {
    match net {
        Net::Inherit => Mode::Inherit,
        Net::Offline => Mode::Offline,
        Net::Allowlist => Mode::Allowlist,
        Net::Denylist => Mode::Denylist,
        Net::Open => Mode::Open,
        Net::Policy(rp::Mode::Hybrid) => Mode::Hybrid,
        Net::Policy(rp::Mode::Brokered) => Mode::Brokered,
        Net::Policy(rp::Mode::Firewall) => Mode::Firewall,
        Net::Advanced(_) => Mode::Advanced,
    }
}

fn net(mode: Mode) -> Net {
    match mode {
        Mode::Offline => Net::Offline,
        Mode::Allowlist => Net::Allowlist,
        Mode::Denylist => Net::Denylist,
        Mode::Open => Net::Open,
        Mode::Hybrid => Net::Policy(rp::Mode::Hybrid),
        Mode::Brokered => Net::Policy(rp::Mode::Brokered),
        Mode::Firewall => Net::Policy(rp::Mode::Firewall),
        Mode::Inherit | Mode::Advanced => Net::Inherit,
    }
}

type Choice<T> = (T, &'static str, &'static str);

const NETWORK: [Choice<Mode>; 7] = [
    (Mode::Inherit, "Inherit", "Use the parent profile's network"),
    (Mode::Offline, "Offline", "No network access"),
    (Mode::Allowlist, "Allowlist", "HTTPS only to the listed domains"),
    (Mode::Denylist, "Denylist", "Everything except the listed domains"),
    (Mode::Hybrid, "Rules", "Default deny; write allow and deny rules for sites, addresses, host services, sandboxes and calls"),
    (Mode::Brokered, "Brokered", "Retired: migrate to rules"),
    (Mode::Firewall, "Firewall", "Retired: migrate to rules"),
];
const BUILD_NETWORK: [Choice<Mode>; 4] = [
    (Mode::Offline, "Offline", "The image builds without network access"),
    (Mode::Allowlist, "Allowlist", "HTTPS only to the listed domains while building"),
    (Mode::Open, "Allow all", "Any public address and protocol while building, with unfiltered DNS; private networks stay blocked"),
    (Mode::Advanced, "Custom", "Edit just the build network in YAML"),
];
const USERS: [Choice<&str>; 3] = [
    ("", "Default", "Use the parent profile's user"),
    ("user", "User", "Run as the unprivileged user"),
    ("root", "Root", "Run as root inside the VM"),
];
const LIVE: [Choice<Option<LiveMounts>>; 4] = [
    (None, "Inherit", "Use the parent profile's setting"),
    (Some(LiveMounts::Deny), "Deny", "Agents cannot use sandboxes with live host mounts"),
    (Some(LiveMounts::ReadOnly), "Read-only", "Agents may use sandboxes with read-only live host mounts"),
    (Some(LiveMounts::ReadWrite), "Read-write", "Agents may use sandboxes with writable live host mounts"),
];
const JOBS: [Choice<Option<bool>>; 3] = [
    (None, "Inherit", "Use the parent profile's setting"),
    (Some(true), "Allow", "You can grant paired agents disposable job VMs from this profile"),
    (Some(false), "Off", "Never offer this profile for disposable jobs"),
];
const TOOLS: [Choice<Option<bool>>; 3] = [
    (None, "Inherit", "Use the parent profile's setting"),
    (Some(true), "Allow", "You can hand sandboxes from this profile to an outside agent"),
    (Some(false), "Off", "Never hand over sandboxes from this profile; it cannot declare MCP servers"),
];

/// How a segmented control looks beyond its labels.
#[derive(Clone, Copy)]
struct Look<T> {
    class: &'static str,
    icon: fn(T) -> Option<&'static str>,
    /// Whether a choice is offered, given the current value.
    shown: fn(T, T) -> bool,
}

impl<T> Look<T> {
    const PLAIN: Look<T> = Look { class: "seg", icon: |_| None, shown: |_, _| true };
}

fn seg<T: Copy + PartialEq + Send + Sync + 'static>(
    label: &'static str,
    choices: &'static [Choice<T>],
    current: Memo<T>,
    disabled: Signal<bool>,
    pick: impl Fn(T) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    seg_with(label, choices, current, disabled, pick, Look::PLAIN)
}

fn seg_with<T: Copy + PartialEq + Send + Sync + 'static>(
    label: &'static str,
    choices: &'static [Choice<T>],
    current: Memo<T>,
    disabled: Signal<bool>,
    pick: impl Fn(T) + Copy + Send + Sync + 'static,
    look: Look<T>,
) -> impl IntoView {
    view! {
        <div class=look.class role="group" aria-label=label>
            {choices.iter().map(|&(value, text, tip)| view! {
                <button type="button" title=tip class:on=move || current.get() == value
                    class:hidden=move || !(look.shown)(value, current.get())
                    aria-pressed=move || (current.get() == value).to_string()
                    disabled=move || disabled.get() on:click=move |_| if current.get_untracked() != value { pick(value) }>
                    {(look.icon)(value).map(|name| view! {<Icon name=name size=13/>})}{text}</button>
            }).collect_view()}
        </div>
    }
}

/// A list of a policy rule.
#[derive(Clone, Copy, PartialEq)]
enum List {
    Domains,
    Destinations,
    Except,
    Ports,
    Methods,
    Paths,
    Peers,
}

impl List {
    fn of(self, rule: &rp::Rule) -> &Vec<String> {
        match self {
            List::Domains => &rule.domains,
            List::Destinations => &rule.destinations,
            List::Except => &rule.except,
            List::Ports => &rule.ports,
            List::Methods => &rule.methods,
            List::Paths => &rule.paths,
            List::Peers => &rule.peers,
        }
    }

    fn of_mut(self, rule: &mut rp::Rule) -> &mut Vec<String> {
        match self {
            List::Domains => &mut rule.domains,
            List::Destinations => &mut rule.destinations,
            List::Except => &mut rule.except,
            List::Ports => &mut rule.ports,
            List::Methods => &mut rule.methods,
            List::Paths => &mut rule.paths,
            List::Peers => &mut rule.peers,
        }
    }
}

/// Lists edited as chips.
#[derive(Clone, Copy, PartialEq)]
enum Field {
    Domains,
    /// The hybrid or brokered `domains` shorthand, which may name sets.
    Shorthand,
    RequiredHttps,
    Packages,
    Npm,
    Pypi,
    BuildDomains,
    Rule(usize, List),
    /// The query parameters that a call lets the sandbox add.
    CallQuery(usize),
}

static NO_ITEMS: Vec<String> = Vec::new();

impl Field {
    fn of(self, r: &Recipe) -> &Vec<String> {
        match self {
            Field::Domains | Field::Shorthand => &r.domains,
            Field::RequiredHttps => &r.required_https,
            Field::Packages => &r.packages,
            Field::Npm => &r.npm,
            Field::Pypi => &r.pypi,
            Field::BuildDomains => &r.build_domains,
            Field::Rule(i, list) => r.policy.rules.get(i).map_or(&NO_ITEMS, |rule| list.of(rule)),
            Field::CallQuery(j) => r.policy.calls.get(j).map_or(&NO_ITEMS, |call| &call.query),
        }
    }

    fn of_mut(self, r: &mut Recipe) -> Option<&mut Vec<String>> {
        Some(match self {
            Field::Domains | Field::Shorthand => &mut r.domains,
            Field::RequiredHttps => &mut r.required_https,
            Field::Packages => &mut r.packages,
            Field::Npm => &mut r.npm,
            Field::Pypi => &mut r.pypi,
            Field::BuildDomains => &mut r.build_domains,
            Field::Rule(i, list) => list.of_mut(r.policy.rules.get_mut(i)?),
            Field::CallQuery(j) => &mut r.policy.calls.get_mut(j)?.query,
        })
    }

    /// Changes the list, then keeps an edited rule's protocol valid for its kind.
    fn edit(self, r: &mut Recipe, change: impl FnOnce(&mut Vec<String>)) {
        let Some(list) = self.of_mut(r) else { return };
        change(list);
        if self == Field::BuildDomains && !list.is_empty() {
            r.build_network = Net::Allowlist;
        }
        if let (Field::Rule(i, _), Net::Policy(mode)) = (self, &r.network) {
            let mode = *mode;
            if let Some(rule) = r.policy.rules.get_mut(i) {
                rule.settle(mode);
            }
        }
    }

    fn parse(self, text: &str) -> Result<String, String> {
        match self {
            Field::Domains | Field::BuildDomains => recipe::domain(text, true).map_err(String::from),
            Field::RequiredHttps => recipe::domain(text, false).map_err(String::from),
            Field::Packages | Field::Npm | Field::Pypi => recipe::package(text).map_err(String::from),
            Field::Shorthand | Field::Rule(_, List::Domains) => rp::rule_domain(text),
            Field::Rule(_, List::Destinations | List::Except) => rp::destination(text),
            Field::Rule(_, List::Ports) => rp::port(text),
            Field::Rule(_, List::Methods) => rp::method(text),
            Field::Rule(_, List::Paths) => rp::path(text),
            Field::Rule(_, List::Peers) => rp::peer(text),
            Field::CallQuery(_) => rp::query_name(text),
        }
    }

    /// The `<datalist>` of `$set` names this list may use.
    fn sets(self) -> Option<&'static str> {
        match self {
            Field::Shorthand | Field::Rule(_, List::Domains) => Some("vsets-domain"),
            Field::Rule(_, List::Destinations | List::Except) => Some("vsets-destination"),
            Field::Rule(_, List::Ports) => Some("vsets-port"),
            _ => None,
        }
    }
}

/// Enter, comma or space adds; Backspace in the empty input removes the last chip.
fn chips(ed: Ed, field: Field, label: &'static str, placeholder: &'static str, disabled: Signal<bool>) -> impl IntoView {
    // Commas belong to Python extras and version ranges, e.g. uvicorn[standard]>=0.30,<1.
    let separator = move |c: char| c.is_whitespace() || c == ';' || (c == ',' && field != Field::Pypi);
    let items = ed.memo(move |r| field.of(r).clone());
    let text = RwSignal::new(String::new());
    let error = RwSignal::new(None::<String>);
    let input = NodeRef::<leptos::html::Input>::new();
    let commit = move |typed: String, all: bool| {
        let mut parts: Vec<&str> = typed.split(separator).collect();
        let rest = if all { "" } else { parts.pop().unwrap_or_default() };
        let (mut added, mut rejected, mut problem) = (Vec::new(), Vec::new(), None);
        for part in parts.into_iter().filter(|p| !p.trim().is_empty()) {
            match field.parse(part) {
                Ok(item) => added.push(item),
                Err(e) => {
                    problem = Some(e);
                    rejected.push(part.trim());
                }
            }
        }
        if !added.is_empty() {
            ed.set(|r| {
                field.edit(r, |list| {
                    for item in added {
                        if !list.contains(&item) {
                            list.push(item);
                        }
                    }
                })
            });
        }
        error.set(problem);
        let left: Vec<&str> = rejected.into_iter().chain(Some(rest)).filter(|s| !s.is_empty()).collect();
        text.set(left.join(" "));
    };
    view! {
        <div class="chip-field" class:invalid=move || error.with(Option::is_some) class:disabled=move || disabled.get()
            on:click=move |_| if let Some(el) = input.get() { let _ = el.focus(); }>
            {move || items.get().into_iter().enumerate().map(|(i, item)| view! {
                <span class=if rp::set_name(&item).is_some() {"chip tone-violet"} else {"chip tone-slate"}>{item.clone()}
                    <button type="button" class="chip-x" title="Remove" aria-label=format!("Remove {item}") disabled=move || disabled.get()
                        on:click=move |ev| {
                            ev.stop_propagation();
                            ed.set(|r| field.edit(r, |list| if i < list.len() { list.remove(i); }));
                        }><Icon name="x" size=11/></button>
                </span>
            }).collect_view()}
            <input class="input plain" node_ref=input aria-label=label spellcheck="false" disabled=move || disabled.get()
                list=field.sets()
                placeholder=move || if items.with(Vec::is_empty) { placeholder } else { "" }
                prop:value=move || text.get()
                on:input=move |ev| {
                    let value = event_target_value(&ev);
                    if value.contains(separator) { commit(value, false) } else { error.set(None); text.set(value) }
                }
                on:keydown=move |ev| match ev.key().as_str() {
                    "Enter" => { ev.prevent_default(); commit(text.get_untracked(), true) }
                    "Backspace" if text.with_untracked(String::is_empty) => ed.set(|r| field.edit(r, |list| { list.pop(); })),
                    _ => {}
                }
                on:blur=move |_| if !text.with_untracked(|t| t.trim().is_empty()) { commit(text.get_untracked(), true) }/>
        </div>
        {move || error.get().map(|e| view! {<span class="chip-error" role="alert">{e}</span>})}
    }
}

#[derive(Clone, Copy)]
enum Vars {
    Runtime,
    Build,
}

impl Vars {
    fn of(self, r: &Recipe) -> &Vec<(String, String)> {
        match self {
            Vars::Runtime => &r.environment,
            Vars::Build => &r.build_env,
        }
    }

    fn of_mut(self, r: &mut Recipe) -> &mut Vec<(String, String)> {
        match self {
            Vars::Runtime => &mut r.environment,
            Vars::Build => &mut r.build_env,
        }
    }
}

fn vars(ed: Ed, which: Vars) -> impl IntoView {
    let count = ed.memo(move |r| which.of(r).len());
    let secrets = ed.memo(move |r| {
        which.of(r).iter().map(|(k, _)| k.trim()).filter(|k| recipe::secret_like(k)).map(String::from).collect::<Vec<_>>()
    });
    let cell = move |i: usize, key: bool| {
        move || ed.recipe.with(|r| which.of(r).get(i).map(|(k, v)| if key { k.clone() } else { v.clone() }).unwrap_or_default())
    };
    view! {
        {move || (count.get() > 0).then(|| view! {
            <div class="rows">
                <div class="row-grid env row-head"><span>"Name"</span><span>"Value"</span><span></span></div>
                {(0..count.get()).map(|i| view! {
                    <div class="row-grid env">
                        <input class="input mono" placeholder="NAME" spellcheck="false" aria-label="Variable name" prop:value=cell(i, true)
                            aria-invalid=move || ed.recipe.with(|r| which.of(r).get(i).is_some_and(|(k, v)| {
                                if k.trim().is_empty() { !v.is_empty() } else { !recipe::env_name(k) }
                            })).to_string()
                            on:input=move |ev| { let v = event_target_value(&ev); ed.set(|r| if let Some(e) = which.of_mut(r).get_mut(i) { e.0 = v }) }/>
                        <input class="input mono" placeholder="value" spellcheck="false" aria-label="Value" prop:value=cell(i, false)
                            on:input=move |ev| { let v = event_target_value(&ev); ed.set(|r| if let Some(e) = which.of_mut(r).get_mut(i) { e.1 = v }) }/>
                        <button type="button" class="btn ghost icon-only sm" title="Remove" aria-label="Remove variable"
                            on:click=move |_| ed.set(|r| { let list = which.of_mut(r); if i < list.len() { list.remove(i); } })><Icon name="x" size=14/></button>
                    </div>
                }).collect_view()}
            </div>
        })}
        {move || { let names = secrets.get(); (!names.is_empty()).then(|| view! {
            <div class="recipe-note warn" role="note"><Icon name="alert" size=14/>
                <span>{names.join(", ")}" may hold a secret. Recipes are saved as plain text."</span></div>
        })}}
        <div class="vsect-actions">
            <button type="button" class="btn ghost sm" on:click=move |_| ed.set(|r| which.of_mut(r).push(Default::default()))>
                <Icon name="plus" size=14/>"Add variable"</button>
        </div>
    }
}

fn section(
    icon: &'static str,
    title: &'static str,
    open: bool,
    summary: impl Fn() -> String + Send + Sync + 'static,
    body: impl IntoView + 'static,
) -> impl IntoView {
    view! {
        <details class="vsect" open=open>
            <summary>
                <Icon name=icon size=16/><strong>{title}</strong>
                <span class="vsect-sum">{summary}</span>
                <span class="vsect-chev"><Icon name="chevron-down" size=14/></span>
            </summary>
            <div class="vsect-body">{body}</div>
        </details>
    }
}

fn general(ed: Ed) -> impl IntoView {
    let description = ed.memo(|r| r.description.clone());
    section(
        "file",
        "General",
        true,
        move || description.get(),
        view! {
            <label class="field"><span class="field-label">"Description"</span>
                <input class="input" maxlength="200" placeholder="What this profile is for" prop:value=move || description.get()
                    on:input=move |ev| { let v = event_target_value(&ev); ed.set(|r| r.description = v) }/>
            </label>
        },
    )
}

/// What is wrong with one folder of `runtime.liveMountPaths`. A blank row is still being filled in, and writing drops it.
fn path_problem(folder: &str) -> Option<&'static str> {
    let folder = folder.trim();
    if folder.is_empty() { None } else { paths::root_problem(folder) }
}

/// `runtime.liveMountPaths`: the folders that live host mounts must be inside, typed or chosen with the system dialog.
fn live_paths(ed: Ed, live: Memo<Option<LiveMounts>>, inherited: Memo<Vec<String>>) -> impl IntoView {
    let store = expect_context::<Store>();
    let count = ed.memo(|r| r.live_mount_paths.len());
    let full = ed.memo(|r| r.live_mount_paths.len() >= MAX_PATHS);
    let unset = ed.memo(|r| r.live_mount_paths.iter().all(|f| f.trim().is_empty()));
    let lockdown = ed.memo(|r| r.lockdown);
    let parent = Memo::new(move |_| ed.draft.with(|d| d.profile.clone()));
    let row = move |i: usize| ed.recipe.with(|r| r.live_mount_paths.get(i).cloned().unwrap_or_default());
    let choose = move |i: usize| {
        let before = row(i);
        leptos::task::spawn_local(async move {
            let start = before.trim();
            let start = (!start.is_empty() && path_problem(start).is_none()).then_some(start);
            match api::pick_path(true, "Choose a folder that live mounts must be inside", start, &[]).await {
                Ok(Some(path)) if ed.recipe.try_with_untracked(|r| r.live_mount_paths.get(i) == Some(&before)) == Some(true) => {
                    ed.set(|r| if let Some(folder) = r.live_mount_paths.get_mut(i) { *folder = path })
                }
                Ok(_) => {}
                Err(e) => store.toast(ToastKind::Bad, e),
            }
        });
    };
    let add = move |_| {
        let at = ed.recipe.with_untracked(|r| r.live_mount_paths.len());
        ed.set(|r| r.live_mount_paths.push(String::new()));
        choose(at);
    };
    view! {
        <div class="field">
            <span class="field-label">"Only inside these folders"</span>
            {move || (count.get() > 0).then(|| view! {
                <div class="rows">
                    {(0..count.get()).map(|i| {
                        let problem = move || path_problem(&row(i));
                        view! {
                            <div>
                                <div class="row-grid folders" class:invalid=move || problem().is_some()>
                                    <input class="input mono" spellcheck="false" placeholder=crate::platform::example_folder()
                                        aria-label=format!("Folder {}", i + 1) aria-invalid=move || problem().is_some().to_string()
                                        prop:value=move || row(i)
                                        on:input=move |ev| { let v = event_target_value(&ev); ed.set(|r| if let Some(folder) = r.live_mount_paths.get_mut(i) { *folder = v }) }/>
                                    <button type="button" class="btn sm" title="Choose a folder" aria-label=format!("Browse for folder {}", i + 1)
                                        on:click=move |_| choose(i)><Icon name="folder" size=14/>"Browse…"</button>
                                    <button type="button" class="btn ghost icon-only sm" title="Remove" aria-label=format!("Remove folder {}", i + 1)
                                        on:click=move |_| ed.set(|r| if i < r.live_mount_paths.len() { r.live_mount_paths.remove(i); })><Icon name="x" size=14/></button>
                                </div>
                                {move || problem().map(|e| view! {<span class="chip-error" role="alert">{e}</span>})}
                            </div>
                        }
                    }).collect_view()}
                </div>
            })}
            {move || unset.get().then(|| {
                let folders = inherited.get();
                if folders.is_empty() {
                    view! {<div class="muted">"Any folder is allowed."</div>}.into_any()
                } else {
                    view! {
                        <div class="recipe-note" role="note"><Icon name="info" size=14/>
                            <span>"Inherited from "<strong>{parent.get()}</strong>": "<code class="selectable">{folders.join(", ")}</code></span></div>
                    }.into_any()
                }
            })}
            <div class="vsect-actions vrule-add">
                <button type="button" class="btn ghost sm" disabled=move || full.get()
                    title=move || full.get().then(|| format!("At most {MAX_PATHS} folders"))
                    on:click=add><Icon name="plus" size=14/>"Add folder"</button>
            </div>
            {move || {
                let text = if lockdown.get() {
                    "Lockdown blocks live folders everywhere, the command line included."
                } else if live.get() == Some(LiveMounts::Deny) {
                    "Deny blocks live folders in the app and for agents. Commands and project files run with cdsbx can still mount folders from this list (any folder if it is empty); only Lockdown blocks those."
                } else {
                    return None;
                };
                Some(view! {<p class="field-hint">{text}</p>})
            }}
        </div>
    }
}

fn runtime(ed: Ed, line: RwSignal<String>, inherited: Memo<Vec<String>>) -> impl IntoView {
    let argv = ed.memo(|r| r.command.clone());
    let interactive = ed.memo(|r| r.interactive);
    let agent = ed.memo(|r| r.agent.clone());
    let user = ed.memo(|r| match r.user.as_str() {
        "user" => "user",
        "root" => "root",
        _ => "",
    });
    let workdir = ed.memo(|r| r.workdir.clone());
    let live = ed.memo(|r| r.live_mounts);
    let jobs = ed.memo(|r| r.disposable_jobs);
    let tools = ed.memo(|r| r.tools_inside);
    let lockdown = ed.memo(|r| r.lockdown);
    let typo = RwSignal::new(None::<&'static str>);
    let summary = move || {
        ed.recipe.with(|r| match (r.interactive && !r.agent.trim().is_empty(), r.command.is_empty()) {
            (true, _) => r.agent.trim().to_owned(),
            (false, false) => guest_command(&r.command),
            (false, true) => "Inherited".into(),
        })
    };
    let open = ed.recipe.with_untracked(|r| {
        !r.command.is_empty() || r.interactive || r.live_mounts.is_some() || !r.live_mount_paths.is_empty() || r.disposable_jobs.is_some() || r.tools_inside.is_some()
    });
    section("terminal", "Agent & runtime", open, summary, view! {
        <div class="field">
            <span class="field-label">"Launch command"</span>
            <input class="input mono" placeholder="copilot --allow-all-tools" spellcheck="false" aria-label="Launch command"
                prop:value=move || line.get()
                on:input=move |ev| {
                    let value = event_target_value(&ev);
                    line.set(value.clone());
                    match split_args(&value) {
                        Ok(args) => { typo.set(None); ed.set(|r| r.command = args) }
                        Err(e) => typo.set(Some(e)),
                    }
                }/>
            <div class="argv" aria-label="Arguments">
                {move || match typo.get() {
                    Some(e) => view! {<span class="chip-error">{e}</span>}.into_any(),
                    None => argv.get().into_iter().map(|arg| view! {<code>{arg}</code>}).collect_view().into_any(),
                }}
            </div>
        </div>
        <div class="vgrid">
            <div class="grant-grid one">
                <label class:allowed=move || interactive.get()>
                    <Icon name="zap" size=16/>
                    <span>"Interactive agent"<small>"Offer this profile for ① Agent inside"</small></span>
                    <input type="checkbox" prop:checked=move || interactive.get()
                        on:change=move |ev| {
                            let on = event_target_checked(&ev);
                            ed.set(|r| {
                                r.interactive = on;
                                if on && r.agent.trim().is_empty() {
                                    r.agent = r.command.first().and_then(|c| c.rsplit('/').next()).unwrap_or_default().to_owned();
                                }
                            })
                        }/>
                </label>
            </div>
            <label class="field"><span class="field-label">"Agent name"</span>
                <input class="input" maxlength="64" placeholder="GitHub Copilot CLI" disabled=move || !interactive.get()
                    prop:value=move || agent.get()
                    on:input=move |ev| { let v = event_target_value(&ev); ed.set(|r| r.agent = v) }/>
            </label>
            <div class="field"><span class="field-label">"Run as"</span>
                {seg("Run as", &USERS, user, Signal::stored(false), move |u| ed.set(|r| r.user = u.into()))}
            </div>
            <label class="field"><span class="field-label">"Working directory"</span>
                <input class="input mono" placeholder="/workspace" spellcheck="false" prop:value=move || workdir.get()
                    aria-invalid=move || workdir.with(|w| !w.trim().is_empty() && !w.trim().starts_with('/')).to_string()
                    on:input=move |ev| { let v = event_target_value(&ev); ed.set(|r| r.workdir = v) }/>
            </label>
        </div>
        <div class="field">
            <span class="field-label">"Agents and live host mounts"</span>
            <div class="vline">
                {seg_with("Agents and live host mounts", &LIVE, live, Signal::derive(move || lockdown.get()),
                    move |level| ed.set(|r| r.live_mounts = level),
                    Look { icon: |level| level.map(|l| access_mode(l).0), ..Look::PLAIN })}
                {move || (live.get() == Some(LiveMounts::ReadWrite)).then(|| view! {
                    <span class="chip tone-amber" title=format!("Sandboxes with writable live mounts let agents change files on {}, including scripts and programs the host runs.", crate::platform::os())>
                        <Icon name="alert" size=12/>{format!("Agents can change {} files", crate::platform::host())}</span>
                })}
                {move || lockdown.get().then(|| view! {<span class="chip tone-slate"><Icon name="shield" size=12/>"Lockdown: deny"</span>})}
            </div>
        </div>
        {live_paths(ed, live, inherited)}
        <div class="vgrid">
            <div class="field"><span class="field-label">"② Disposable jobs"</span>
                {seg("Disposable jobs", &JOBS, jobs, Signal::stored(false), move |on| ed.set(|r| r.disposable_jobs = on))}
            </div>
            <div class="field"><span class="field-label">"③ Tools inside"</span>
                {seg("Tools inside", &TOOLS, tools, Signal::stored(false), move |on| ed.set(|r| r.tools_inside = on))}
            </div>
        </div>
    })
}

fn lock_down(r: &mut Recipe) {
    r.lockdown = true;
    r.required_https.clear();
    if matches!(r.live_mounts, Some(LiveMounts::ReadOnly | LiveMounts::ReadWrite)) {
        r.live_mounts = Some(LiveMounts::Deny);
    }
}

fn mode_label(m: Mode) -> &'static str {
    NETWORK.iter().find(|c| c.0 == m).map_or("Custom", |c| c.1)
}

/// What `cdsbx validate` says about the network, with the line to look at; the same findings as the command line.
pub(super) fn findings(draft: RwSignal<Draft>) -> impl IntoView {
    let found = Memo::new(move |_| draft.with(|d| d.options.as_deref().map(recipe::diagnose).unwrap_or_default()));
    move || {
        let all = found.get();
        (!all.is_empty()).then(|| view! {
            <ul class="vfindings" aria-label="Network checks">
                {all.into_iter().map(|d| {
                    let error = d.severity == cdsbx_spec::Severity::Error;
                    view! {
                        <li class:error=error class:warn=!error>
                            <Icon name=if error {"alert"} else {"info"} size=14/>
                            <span>
                                {d.line.map(|line| view! {<code>{format!("line {line}")}</code>})}
                                {d.message}
                                {d.hint.map(|hint| view! {<small>{hint}</small>})}
                            </span>
                        </li>
                    }
                }).collect_view()}
            </ul>
        })
    }
}

fn network(ed: Ed, visual: RwSignal<bool>, error: Memo<String>, draft: RwSignal<Draft>) -> impl IntoView {
    let current = ed.memo(|r| mode(&r.network));
    let advanced = ed.memo(|r| match &r.network {
        Net::Advanced(mode) => Some(mode.clone()),
        _ => None,
    });
    let policy = ed.memo(|r| match r.network {
        Net::Policy(m) => Some(m),
        _ => None,
    });
    let retired = ed.memo(|r| matches!(r.network, Net::Policy(rp::Mode::Brokered | rp::Mode::Firewall)));
    let lockdown = ed.memo(|r| r.lockdown);
    // A switch that would drop rules waits for confirmation: (target, also lock down).
    let pending = RwSignal::new(None::<(Mode, bool)>);
    let apply = move |to: Mode, lock: bool| {
        pending.set(None);
        ed.set(|r| {
            if !(lock && matches!(r.network, Net::Advanced(_))) {
                r.switch_network(net(to));
            }
            if lock {
                lock_down(r);
            }
        });
    };
    let pick = move |to: Mode| {
        if ed.recipe.with_untracked(|r| r.switch_loses(&net(to))) {
            pending.set(Some((to, false)));
        } else {
            apply(to, false);
        }
    };
    let summary = move || {
        ed.recipe.with(|r| {
            let mut parts = vec![match &r.network {
                Net::Inherit => "Inherit".to_owned(),
                Net::Offline => "Offline".into(),
                Net::Allowlist => format!("Allowlist · {}", fmt::count(r.domains.len() as u64, "domain")),
                Net::Denylist => format!("Denylist · {}", fmt::count(r.domains.len() as u64, "domain")),
                Net::Open => "Allow all".into(),
                Net::Policy(m) => {
                    let rules = r.policy.rules.len() as u64;
                    let calls = r.policy.calls.len() as u64;
                    let mut text = mode_label(mode(&Net::Policy(*m))).to_owned();
                    if rules > 0 || calls == 0 {
                        text += &format!(" · {}", fmt::count(rules, "rule"));
                    }
                    if calls > 0 {
                        text += &format!(" · {}", fmt::count(calls, "call"));
                    }
                    text
                }
                Net::Advanced(mode) => mode.clone(),
            }];
            if !r.required_https.is_empty() {
                parts.push(fmt::count(r.required_https.len() as u64, "required host"));
            }
            if r.lockdown {
                parts.push("lockdown".into());
            }
            parts.join(" · ")
        })
    };
    let open = ed.recipe.with_untracked(|r| r.network != Net::Inherit || !r.required_https.is_empty() || r.lockdown);
    section("globe", "Network", open, summary, view! {
        <div class="field">
            <span class="field-label">"Runtime network"</span>
            {seg_with("Runtime network", &NETWORK, current, Signal::derive(move || lockdown.get()), pick, Look {
                // The retired brokered and firewall modes are shown only where they exist.
                shown: |m, now| !matches!(m, Mode::Brokered | Mode::Firewall) || m == now,
                ..Look::PLAIN
            })}
        </div>
        {move || retired.get().then(|| view! {
            <div class="recipe-note warn" role="note"><Icon name="alert" size=14/>
                <span>"Brokered and firewall networks are retired. Rules does everything they did, in one list."</span>
                <button type="button" class="btn sm" on:click=move |_| pick(Mode::Hybrid)>"Migrate to rules"</button>
            </div>
        })}
        {move || pending.get().map(|(to, lock)| view! {
            <div class="recipe-note warn" role="alert"><Icon name="alert" size=14/>
                <span>{if lock {
                    "Lockdown turns the network off, which drops its rules.".to_owned()
                } else {
                    format!("{} can't express everything this network says; switching drops the rest.", mode_label(to))
                }}</span>
                <button type="button" class="btn sm" on:click=move |_| apply(to, lock)>"Switch anyway"</button>
                <button type="button" class="btn ghost sm" on:click=move |_| pending.set(None)>"Cancel"</button>
            </div>
        })}
        {move || advanced.get().map(|m| view! {
            <div class="recipe-note"><Icon name="braces" size=14/>
                <span>"The "<code>{m}</code>" network and its rules stay as written."</span>
                <button type="button" class="btn ghost sm" disabled=move || ed.build_invalid.get() on:click=move |_| visual.set(false)>"Edit in YAML"</button>
            </div>
        })}
        {move || match current.get() {
            Mode::Allowlist | Mode::Denylist => Some(view! {
                <div class="field">
                    <span class="field-label">{if current.get_untracked() == Mode::Allowlist {"Allowed domains"} else {"Blocked domains"}}</span>
                    {chips(ed, Field::Domains, "Domains", "example.org, *.example.org", Signal::derive(move || lockdown.get()))}
                </div>
            }.into_any()),
            _ => None,
        }}
        {move || policy.get().map(|m| rules::editor(ed, m, error, visual))}
        {findings(draft)}
        <div class="field" title="Hosts the agent needs over HTTPS. Without a network block they become the allowlist.">
            <span class="field-label">"Required HTTPS hosts"</span>
            {chips(ed, Field::RequiredHttps, "Required HTTPS hosts", "api.example.org", Signal::derive(move || lockdown.get()))}
        </div>
        <div class="grant-grid one">
            <label class:allowed=move || lockdown.get()>
                <Icon name="shield" size=16/>
                <span>"Lockdown"<small>"No network adapter, live mounts or published ports"</small></span>
                <input type="checkbox" prop:checked=move || lockdown.get() on:change=move |ev| {
                    if !event_target_checked(&ev) {
                        ed.set(|r| r.lockdown = false);
                    } else if ed.recipe.with_untracked(|r| !matches!(r.network, Net::Advanced(_)) && r.switch_loses(&Net::Offline)) {
                        event_target::<web_sys::HtmlInputElement>(&ev).set_checked(false);
                        pending.set(Some((Mode::Offline, true)));
                    } else {
                        apply(Mode::Offline, true);
                    }
                }/>
            </label>
        </div>
    })
}

fn build_command(line: &str) -> Result<Vec<String>, &'static str> {
    let args = split_args(line)?;
    if args.first().is_none_or(String::is_empty) {
        return Err("Enter a program or remove this command");
    }
    if args.iter().any(|s| s.contains('\0')) {
        return Err("Arguments cannot contain NUL");
    }
    Ok(args)
}

fn commands(ed: Ed, lines: RwSignal<Vec<String>>) -> impl IntoView {
    let count = Memo::new(move |_| lines.with(Vec::len));
    let edit = move |change: &dyn Fn(&mut Vec<String>)| {
        lines.update(change);
        let parsed = lines.with_untracked(|rows| rows.iter().map(|s| build_command(s)).collect::<Result<Vec<_>, _>>());
        if let Ok(commands) = parsed {
            ed.set(|r| r.build_commands = commands);
        }
    };
    view! {
        <div class="field">
            <div class="field-label-row">
                <span class="field-label">"Build commands"</span>
                <button type="button" class="btn ghost sm" on:click=move |_| edit(&|rows| rows.push(String::new()))>
                    <Icon name="plus" size=14/>"Add command"</button>
            </div>
            <div class="build-commands">
                {move || (0..count.get()).map(|i| {
                    let line = Memo::new(move |_| lines.with(|v| v.get(i).cloned().unwrap_or_default()));
                    let error = Memo::new(move |_| line.with(|s| build_command(s).err()));
                    view! {
                        <div class="build-command">
                            <span class="muted">{i + 1}</span>
                            <textarea class="input mono" rows="1" spellcheck="false" placeholder="mkdir -p /opt/tools"
                                aria-label=format!("Build command {}", i + 1) aria-invalid=move || error.get().is_some().to_string()
                                prop:value=move || line.get()
                                on:input=move |ev| edit(&|v| v[i] = event_target_value(&ev))></textarea>
                            <div class="vrule-tools">
                                <button type="button" class="btn ghost icon-only sm" title="Move up" aria-label="Move command up" disabled=i == 0
                                    on:click=move |_| edit(&|v| v.swap(i, i - 1))><Icon name="arrow-up" size=14/></button>
                                <button type="button" class="btn ghost icon-only sm" title="Move down" aria-label="Move command down"
                                    disabled={move || i + 1 >= count.get()}
                                    on:click=move |_| edit(&|v| v.swap(i, i + 1))><Icon name="arrow-down" size=14/></button>
                                <button type="button" class="btn ghost icon-only sm" title="Remove" aria-label="Remove command"
                                    on:click=move |_| edit(&|v| { v.remove(i); })><Icon name="x" size=14/></button>
                            </div>
                            {move || error.get().map(|e| view! {<span class="chip-error" role="alert">{e}</span>})}
                        </div>
                    }
                }).collect_view()}
            </div>
        </div>
    }
}

fn build_mode(network: &Net, editing: bool) -> Mode {
    match network {
        // A new profile starts with an empty allowlist. No policy is written until a host is added.
        Net::Inherit if !editing => Mode::Allowlist,
        Net::Inherit => Mode::Offline,
        other => mode(other),
    }
}

fn build(ed: Ed, editing: bool) -> impl IntoView {
    let current = ed.memo(move |r| build_mode(&r.build_network, editing));
    let lines = RwSignal::new(ed.recipe.with_untracked(|r| r.build_commands.iter().map(|args| guest_command(args)).collect::<Vec<_>>()));
    let custom = RwSignal::new(ed.recipe.with_untracked(|r| matches!(r.build_network, Net::Advanced(_)).then(|| r.build_network_yaml())));
    let policy = Memo::new(move |_| custom.with(|text| {
        let text = text.as_deref()?;
        let block = serde_yaml::from_str::<serde_yaml::Value>(text).ok()?;
        (!recipe::build_network_report(&block).has_errors()).then_some(block)
    }));
    let edit_custom = move |text: String| {
        custom.set(Some(text));
        ed.set(|r| match policy.get_untracked() {
            Some(value) => r.set_custom_build_network(value),
            None => r.build_network = Net::Advanced("custom".into()),
        });
    };
    let pick = move |m| {
        if m == Mode::Advanced {
            edit_custom(custom.get_untracked().unwrap_or_else(|| ed.recipe.with_untracked(Recipe::build_network_yaml)));
        } else {
            ed.set(|r| r.build_network = net(m));
        }
    };
    // Keep unfinished quotes and YAML in their controls, never review an older valid draft.
    Effect::new(move |_| {
        let invalid = lines.with(|v| v.iter().any(|line| build_command(line).is_err()))
            || (current.get() == Mode::Advanced && policy.with(Option::is_none));
        ed.build_invalid.set(invalid);
    });
    let suggestions = ed.memo(recipe::build_suggestions);
    let summary = move || {
        ed.recipe.with(|r| {
            let mut parts = Vec::new();
            if !r.packages.is_empty() {
                parts.push(fmt::count(r.packages.len() as u64, "package"));
            }
            if !r.npm.is_empty() {
                parts.push(fmt::count(r.npm.len() as u64, "npm package"));
            }
            if !r.pypi.is_empty() {
                parts.push(fmt::count(r.pypi.len() as u64, "PyPI package"));
            }
            let count = lines.with(Vec::len);
            if count > 0 {
                parts.push(fmt::count(count as u64, "command"));
            }
            if !r.build_env.is_empty() {
                parts.push(fmt::count(r.build_env.len() as u64, "variable"));
            }
            if r.build_network == Net::Allowlist && !r.build_domains.is_empty() {
                parts.push(fmt::count(r.build_domains.len() as u64, "build host"));
            }
            if r.build_network == Net::Open {
                parts.push("any build host".into());
            }
            if matches!(r.build_network, Net::Advanced(_)) {
                parts.push("custom network".into());
            }
            if ed.build_invalid.get() {
                parts.push("needs attention".into());
            }
            if parts.is_empty() { "Nothing to install".into() } else { parts.join(" · ") }
        })
    };
    let open = ed.recipe.with_untracked(|r| !r.packages.is_empty() || !r.npm.is_empty() || !r.pypi.is_empty()
        || !r.build_commands.is_empty() || !r.build_env.is_empty() || matches!(r.build_network, Net::Advanced(_)));
    section("hammer", "Build", open, summary, view! {
        <div class="vgrid vpackages">
            <div class="field"><span class="field-label">"Alpine packages"</span>
                {chips(ed, Field::Packages, "Alpine packages", "git ripgrep", Signal::stored(false))}
            </div>
            <div class="field"><span class="field-label">"npm packages"</span>
                {chips(ed, Field::Npm, "npm packages", "@github/copilot", Signal::stored(false))}
            </div>
            <div class="field"><span class="field-label">"PyPI packages"</span>
                {chips(ed, Field::Pypi, "PyPI packages", "requests pytest", Signal::stored(false))}
            </div>
        </div>
        {commands(ed, lines)}
        <div class="field">
            <span class="field-label">"Build network"</span>
            <div class="vline">
                {seg("Build network", &BUILD_NETWORK, current, Signal::stored(false), pick)}
                {move || suggestions.get().into_iter().map(|host| view! {
                    <button type="button" class="chip tone-slate suggest" title="Allow while building"
                        on:click=move |_| ed.set(|r| {
                            r.build_network = Net::Allowlist;
                            if !r.build_domains.iter().any(|d| d == host) { r.build_domains.push(host.into()); }
                        })><Icon name="plus" size=11/>{host}</button>
                }).collect_view()}
            </div>
        </div>
        {move || (current.get() == Mode::Allowlist).then(|| view! {
            <div class="field"><span class="field-label">"Build hosts"</span>
                {chips(ed, Field::BuildDomains, "Build hosts", "dl-cdn.alpinelinux.org", Signal::stored(false))}
            </div>
        })}
        {move || (current.get() == Mode::Advanced).then(|| view! {
            <div class="field">
                <span class="field-label" id="build-network-yaml">"Build network YAML"</span>
                <YamlEditor value=move || custom.get().unwrap_or_default() on_change=edit_custom
                    schema={&recipe::options::BUILD_NETWORK as &'static dyn Schema} labelled_by="build-network-yaml" rows=6/>
                <p class="field-hint">"Only the contents of "<code>"build.network"</code>". Start with "<code>"mode: rules"</code>" and add a "<code>"rules:"</code>" list. Runtime access is unchanged."</p>
            </div>
        })}
        <div class="field"><span class="field-label">"Build variables"</span>{vars(ed, Vars::Build)}</div>
    })
}

fn environment(ed: Ed) -> impl IntoView {
    let summary = move || {
        ed.recipe.with(|r| match r.environment.iter().filter(|(k, _)| !k.trim().is_empty()).count() {
            0 => "None".into(),
            n => fmt::count(n as u64, "variable"),
        })
    };
    let open = ed.recipe.with_untracked(|r| !r.environment.is_empty());
    section("sliders", "Environment", open, summary, vars(ed, Vars::Runtime))
}

fn server_card(ed: Ed, i: usize) -> impl IntoView {
    let initial = ed.recipe.with_untracked(|r| r.servers.get(i).cloned().unwrap_or_default());
    let args = RwSignal::new(guest_command(&initial.args));
    let env = RwSignal::new(initial.env.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("\n"));
    let typo = RwSignal::new(None::<String>);
    let read = move |get: fn(&Server) -> &String| move || ed.recipe.with(|r| r.servers.get(i).map(|s| get(s).clone()).unwrap_or_default());
    let write = move |put: fn(&mut Server, String)| {
        move |ev: leptos::ev::Event| {
            let value = event_target_value(&ev);
            ed.set(|r| {
                if let Some(s) = r.servers.get_mut(i) {
                    put(s, value)
                }
            })
        }
    };
    let problem = move || {
        typo.get().or_else(|| {
            ed.recipe.with(|r| {
                let s = r.servers.get(i)?;
                if s.name.trim().is_empty() && s.command.trim().is_empty() {
                    return None;
                }
                if r.servers.iter().filter(|o| o.name.trim() == s.name.trim()).count() > 1 {
                    return Some(format!("{} is declared twice", s.name.trim()));
                }
                s.spec().validate().err().map(String::from)
            })
        })
    };
    view! {
        <div class="vserver">
            <div class="vserver-head">
                <Icon name="plug" size=15/>
                <input class="input mono" maxlength="24" placeholder="name" spellcheck="false" aria-label="Server name"
                    prop:value=read(|s| &s.name) on:input=write(|s, v| s.name = v)/>
                <input class="input" placeholder="Description" aria-label="Description"
                    prop:value=read(|s| &s.description) on:input=write(|s, v| s.description = v)/>
                <button type="button" class="btn ghost icon-only sm" title="Remove server" aria-label="Remove server"
                    on:click=move |_| ed.set(|r| if i < r.servers.len() { r.servers.remove(i); })><Icon name="trash" size=14/></button>
            </div>
            <div class="vgrid">
                <label class="field"><span class="field-label">"Command"</span>
                    <input class="input mono" placeholder="/usr/local/bin/repo-mcp" spellcheck="false"
                        prop:value=read(|s| &s.command) on:input=write(|s, v| s.command = v)/>
                </label>
                <label class="field"><span class="field-label">"Arguments"</span>
                    <input class="input mono" placeholder="--stdio" spellcheck="false" prop:value=move || args.get()
                        on:input=move |ev| {
                            let value = event_target_value(&ev);
                            args.set(value.clone());
                            match split_args(&value) {
                                Ok(list) => { typo.set(None); ed.set(|r| if let Some(s) = r.servers.get_mut(i) { s.args = list }) }
                                Err(e) => typo.set(Some(e.into())),
                            }
                        }/>
                </label>
                <label class="field"><span class="field-label">"Working directory"</span>
                    <input class="input mono" placeholder="/workspace" spellcheck="false"
                        prop:value=read(|s| &s.cwd) on:input=write(|s, v| s.cwd = v)/>
                </label>
                <label class="field"><span class="field-label">"Environment"</span>
                    <textarea class="input area" rows="1" placeholder="LOG_LEVEL=warn" spellcheck="false" prop:value=move || env.get()
                        on:input=move |ev| {
                            let value = event_target_value(&ev);
                            env.set(value.clone());
                            match parse_env(&value) {
                                Ok(map) => { typo.set(None); ed.set(|r| if let Some(s) = r.servers.get_mut(i) { s.env = map.into_iter().collect() }) }
                                Err(e) => typo.set(Some(e)),
                            }
                        }/>
                </label>
            </div>
            {move || problem().map(|e| view! {<span class="chip-error" role="alert">{e}</span>})}
        </div>
    }
}

fn servers(ed: Ed, check: RwSignal<Option<Check>>) -> impl IntoView {
    let count = ed.memo(|r| r.servers.len());
    // Turned off here, or inherited from the parent as the last check reports.
    let off = Memo::new(move |_| match ed.recipe.with(|r| r.tools_inside) {
        Some(on) => !on,
        None => check.with(|c| c.as_ref().is_some_and(|c| c.workflows.tools_inside.reason == cd_models::sandbox::TOOLS_OFF)),
    });
    let summary = move || {
        if off.get() && count.get() == 0 {
            return "Off · Tools inside is turned off".into();
        }
        ed.recipe.with(|r| {
            let names: Vec<&str> = r.servers.iter().map(|s| s.name.trim()).filter(|n| !n.is_empty()).collect();
            if names.is_empty() { "None".into() } else { names.join(", ") }
        })
    };
    let open = count.get_untracked() > 0;
    section("plug", "MCP servers", open, summary, view! {
        {move || off.get().then(|| view! {
            <div class="recipe-note"><Icon name="info" size=14/>
                <span>"③ Tools inside is turned off, so this profile cannot declare MCP servers."</span></div>
        })}
        <div class="vservers">
            {move || (0..count.get()).map(|i| server_card(ed, i)).collect_view()}
        </div>
        <div class="vsect-actions">
            <button type="button" class="btn ghost sm" disabled=move || { off.get() || count.get() >= MAX_SERVERS }
                title=move || off.get().then_some("Allow ③ Tools inside first")
                on:click=move |_| ed.set(|r| r.servers.push(Server::default()))><Icon name="plus" size=14/>"Add MCP server"</button>
        </div>
    })
}

/// Guided forms for the profile options. Only mounted while the YAML parses.
/// `inherited` are the live folders of the parent profile, which this profile can only narrow.
pub(super) fn visual(draft: RwSignal<Draft>, visual: RwSignal<bool>, check: RwSignal<Option<Check>>, inherited: Memo<Vec<String>>, build_invalid: RwSignal<bool>) -> impl IntoView {
    let error = Memo::new(move |_| check.with(|c| c.as_ref().map_or_else(String::new, |c| c.error.clone())));
    let source = draft.with_untracked(|d| d.options.clone().unwrap_or_default());
    let ed = Ed { recipe: RwSignal::new(Recipe::parse(&source).unwrap_or_default()), draft, build_invalid };
    let line = RwSignal::new(ed.recipe.with_untracked(|r| guest_command(&r.command)));
    let kept = ed.memo(Recipe::preserved);
    let editing = draft.with_untracked(|d| d.editing);
    let comments = Memo::new(move |_| editing && draft.with(|d| d.options.as_deref().is_some_and(recipe::has_comments)));
    let preset = move |which: Preset| {
        ed.set(|r| r.preset(which));
        line.set(ed.recipe.with_untracked(|r| guest_command(&r.command)));
    };
    view! {
        <div class="recipe-visual">
            <div class="recipe-presets">
                <span class="field-label">"Presets"</span>
                <button type="button" class="btn sm" title="An interactive shell as the agent" on:click=move |_| preset(Preset::Shell)>
                    <Icon name="terminal" size=14/>"Shell"</button>
                <button type="button" class="btn sm" title="Installs GitHub Copilot CLI with Node.js and Git while building, and requires HTTPS to GitHub's sign-in and Copilot API hosts at runtime" on:click=move |_| preset(Preset::Copilot)>
                    <Icon name="rocket" size=14/>"GitHub Copilot CLI"</button>
            </div>
            {move || { let keys = kept.get(); (!keys.is_empty()).then(|| view! {
                <div class="recipe-note"><Icon name="braces" size=14/>
                    <span>"Kept as written: "<code>{keys.join(", ")}</code></span>
                    <button type="button" class="btn ghost sm" disabled=move || build_invalid.get() on:click=move |_| visual.set(false)>"Edit in YAML"</button>
                </div>
            })}}
            {move || comments.get().then(|| view! {
                <div class="recipe-note"><Icon name="info" size=14/><span>"Changes here rewrite the YAML without its comments."</span></div>
            })}
            {general(ed)}
            {runtime(ed, line, inherited)}
            {network(ed, visual, error, draft)}
            {build(ed, editing)}
            {environment(ed)}
            {servers(ed, check)}
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::{build_command, build_mode, guest_command, net, path_problem, Field, Mode, Net, Recipe};

    #[test]
    fn new_build_starts_with_no_grants_and_keeps_explicit_offline() {
        let mut r = Recipe::parse("build: {npm: [typescript]}").unwrap();
        assert!(build_mode(&r.build_network, false) == Mode::Allowlist);
        assert!(build_mode(&r.build_network, true) == Mode::Offline);
        assert!(!r.to_yaml().contains("network:"));
        Field::BuildDomains.edit(&mut r, |hosts| hosts.push("packages.example.org".into()));
        let saved = Recipe::parse(&r.to_yaml()).unwrap();
        assert_eq!(saved.build_network, Net::Allowlist);
        assert_eq!(saved.build_domains, ["packages.example.org"]);
        assert_eq!(saved.network, Net::Inherit);
        r.build_network = net(Mode::Offline);
        let offline = Recipe::parse(&r.to_yaml()).unwrap();
        assert!(build_mode(&offline.build_network, false) == Mode::Offline);
        assert!(offline.build_domains.is_empty());
    }

    #[test]
    fn build_command_rows_keep_argument_boundaries_and_reject_incomplete_lines() {
        let args = ["echo", "don't split", "", "a,b", "$HOME", "line\nbreak"].map(String::from);
        assert_eq!(build_command(&guest_command(&args)).unwrap(), args);
        assert_eq!(build_command("/bin/sh -ec 'echo a > /opt/file'").unwrap(), ["/bin/sh", "-ec", "echo a > /opt/file"]);
        for bad in ["", "'' arg", "echo 'unclosed", "echo a\0b"] {
            assert!(build_command(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_folder_row_is_judged_once_it_has_text() {
        assert_eq!(path_problem(""), None);
        assert_eq!(path_problem("   "), None);
        assert_eq!(path_problem(r"  C:\work  "), None);
        assert_eq!(path_problem("/Users/me/work"), None);
        assert!(path_problem("reports").unwrap().contains("fully qualified"));
        assert!(path_problem(r"C:\work\..\other").is_some());
    }
}
