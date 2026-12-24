//! ③ Tools inside: MCP servers found inside one sandbox and forwarded to the outside agent.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

type Key = (McpSource, String);

fn source_label(source: McpSource) -> &'static str {
    match source {
        McpSource::Manual => "Manual",
        McpSource::Profile => "Profile",
        McpSource::System => "System",
        McpSource::User => "User",
        McpSource::Project => "Project",
        McpSource::VsCode => "VS Code",
        McpSource::Path => "PATH",
    }
}

fn state_tone(state: McpState) -> (&'static str, &'static str) {
    match state {
        McpState::Connected => ("badge ok", "Connected"),
        McpState::Failed => ("badge bad", "Failed"),
        McpState::Unsupported => ("badge warn", "Unsupported"),
        McpState::Disabled => ("badge", "Disabled"),
        McpState::Discovered => ("badge", "Discovered"),
        McpState::Suggestion => ("badge info", "Suggestion"),
    }
}

/// Servers in display order: by source, then name. PATH suggestions are listed separately.
fn ordered(servers: &[McpServer], suggestions: bool) -> Vec<Key> {
    let mut keys: Vec<Key> = servers
        .iter()
        .filter(|s| (s.state == McpState::Suggestion) == suggestions)
        .map(|s| (s.source, s.spec.name.clone()))
        .collect();
    keys.sort();
    keys
}

/// `KEY=value` lines; blank lines are ignored.
pub(super) fn parse_env(text: &str) -> Result<BTreeMap<String, String>, String> {
    let mut env = BTreeMap::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!("Use KEY=value on environment line {}", n + 1));
        };
        let key = key.trim();
        if env.insert(key.to_owned(), value.trim().to_owned()).is_some() {
            return Err(format!("{key} is set more than once"));
        }
    }
    Ok(env)
}

/// Shell-style argument splitting, the inverse of `guest_command`.
pub(super) fn split_args(text: &str) -> Result<Vec<String>, &'static str> {
    const OPEN: &str = "Close the quote in the arguments";
    let mut args = Vec::new();
    let mut arg = String::new();
    let mut started = false;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                started = true;
                loop {
                    match chars.next().ok_or(OPEN)? {
                        '\'' => break,
                        c => arg.push(c),
                    }
                }
            }
            '"' => {
                started = true;
                loop {
                    match chars.next().ok_or(OPEN)? {
                        '"' => break,
                        '\\' => match chars.next().ok_or(OPEN)? {
                            c @ ('"' | '\\' | '$' | '`') => arg.push(c),
                            c => {
                                arg.push('\\');
                                arg.push(c);
                            }
                        },
                        c => arg.push(c),
                    }
                }
            }
            '\\' => {
                started = true;
                if let Some(c) = chars.next() {
                    arg.push(c);
                }
            }
            c if c.is_whitespace() => {
                if started {
                    args.push(std::mem::take(&mut arg));
                    started = false;
                }
            }
            c => {
                started = true;
                arg.push(c);
            }
        }
    }
    if started {
        args.push(arg);
    }
    Ok(args)
}

#[derive(Clone, Debug, Default, PartialEq)]
struct Form {
    name: String,
    command: String,
    args: String,
    env: String,
    cwd: String,
    description: String,
}

impl Form {
    fn from_spec(spec: &McpServerSpec) -> Self {
        Self {
            name: spec.name.clone(),
            command: spec.command.clone(),
            args: guest_command(&spec.args),
            env: spec.env.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("\n"),
            cwd: spec.cwd.clone().unwrap_or_default(),
            description: spec.description.clone(),
        }
    }

    fn spec(&self) -> Result<McpServerSpec, String> {
        let cwd = self.cwd.trim();
        let spec = McpServerSpec {
            name: self.name.trim().into(),
            description: self.description.trim().into(),
            command: self.command.trim().into(),
            args: split_args(&self.args)?,
            env: parse_env(&self.env)?,
            cwd: (!cwd.is_empty()).then(|| cwd.into()),
        };
        spec.validate()?;
        Ok(spec)
    }
}

#[derive(Clone, Copy)]
struct Guest {
    p: Page,
    sandbox: StoredValue<String>,
    data: RwSignal<Option<McpInventory>>,
    failed: RwSignal<String>,
    busy: RwSignal<bool>,
    expanded: RwSignal<BTreeSet<Key>>,
    form: RwSignal<Option<Form>>,
}

impl Guest {
    /// `done` learns whether the request succeeded. `quiet` shows failures inline instead of as a toast.
    fn send(self, action: McpAction, quiet: bool, done: Option<Box<dyn FnOnce(bool)>>) {
        if self.busy.get_untracked() {
            if let Some(done) = done {
                done(false);
            }
            return;
        }
        self.busy.set(true);
        leptos::task::spawn_local(async move {
            let result =
                api::call::<_, McpInventory>("sandbox_mcp", &serde_json::json!({"command":action})).await;
            if self.busy.is_disposed() {
                return;
            }
            self.busy.set(false);
            let ok = result.is_ok();
            match result {
                Ok(inventory) => {
                    self.failed.set(String::new());
                    self.data.set(Some(inventory));
                }
                Err(e) if quiet => self.failed.set(e),
                Err(e) => self.p.store.toast(ToastKind::Bad, e),
            }
            if let Some(done) = done {
                done(ok);
            }
        });
    }

    fn name(self) -> String {
        self.sandbox.get_value()
    }
}

fn tool_row(g: Guest, server: Memo<Option<McpServer>>, server_name: String, tool: String) -> impl IntoView {
    let lookup = tool.clone();
    let info = Memo::new(move |_| {
        server.with(|s| s.as_ref().and_then(|s| s.tools.iter().find(|t| t.name == lookup).cloned()))
    });
    let on = move || info.with(|t| t.as_ref().is_some_and(|t| t.enabled));
    let server_on = move || server.with(|s| s.as_ref().is_some_and(|s| s.enabled));
    let label = format!("Forward {tool}");
    view! {
        <label class:allowed=move ||on() && server_on()>
            <Icon name="wrench" size=16/>
            <span>
                <strong>{move ||info.with(|t|t.as_ref().map(|t|if t.title.is_empty() {t.name.clone()} else {t.title.clone()}))}</strong>
                {move ||info.with(|t|t.as_ref().filter(|t|!t.description.is_empty()).map(|t|view!{<small>{t.description.clone()}</small>}))}
                <small class="mono guest-exposed">{move ||info.with(|t|t.as_ref().map(|t|t.exposed.clone()))}</small>
            </span>
            <input type="checkbox" aria-label=label disabled=move ||g.busy.get() || !server_on() prop:checked=on on:change=move |ev|{
                let input = event_target::<web_sys::HtmlInputElement>(&ev);
                let enabled = input.checked();
                g.send(
                    McpAction::SetTool {name:g.name(), server:server_name.clone(), tool:tool.clone(), enabled},
                    false,
                    Some(Box::new(move |ok: bool| if !ok {input.set_checked(!enabled)})),
                );
            }/>
        </label>
    }
}

fn server_row(g: Guest, key: Key) -> impl IntoView {
    let (source, name) = key.clone();
    let lookup = key.clone();
    let server = Memo::new(move |_| {
        g.data.with(|d| {
            d.as_ref()?
                .servers
                .iter()
                .find(|s| s.source == lookup.0 && s.spec.name == lookup.1)
                .cloned()
        })
    });
    let state = Memo::new(move |_| server.with(|s| s.as_ref().map(|s| s.state).unwrap_or_default()));
    let enabled = move || server.with(|s| s.as_ref().is_some_and(|s| s.enabled));
    let switchable = Memo::new(move |_| !matches!(state.get(), McpState::Suggestion | McpState::Unsupported));
    let tools = Memo::new(move |_| {
        server.with(|s| s.as_ref().map(|s| s.tools.iter().map(|t| t.name.clone()).collect::<Vec<_>>()).unwrap_or_default())
    });
    let open_key = key.clone();
    let open = Memo::new(move |_| g.expanded.with(|e| e.contains(&open_key)));
    let toggle = move |_| {
        let key = key.clone();
        g.expanded.update(|e| {
            if !e.remove(&key) {
                e.insert(key);
            }
        });
    };
    let subtitle = move || {
        server.with(|s| {
            s.as_ref()
                .map(|s| {
                    if s.spec.description.is_empty() {
                        std::iter::once(s.spec.command.clone()).chain(s.spec.args.iter().cloned()).collect::<Vec<_>>().join(" ")
                    } else {
                        s.spec.description.clone()
                    }
                })
                .unwrap_or_default()
        })
    };
    let origin = move || server.with(|s| s.as_ref().map(|s| s.origin.clone()).unwrap_or_default());
    let count = move || {
        server.with(|s| {
            s.as_ref()
                .filter(|s| !s.tools.is_empty())
                .map(|s| format!("{}/{} tools", s.tools.iter().filter(|t| t.enabled).count(), s.tools.len()))
        })
    };
    let server_name = name.clone();
    let switch_name = name.clone();
    let remove_name = name.clone();
    let expand_label = format!("Show tools of {name}");
    let switch_label = format!("Forward tools of {name}");
    let controls = move || {
        let mut out = Vec::new();
        if state.get() == McpState::Suggestion {
            out.push(view! {
                <button class="btn sm" disabled=move ||g.busy.get() on:click=move |_|{
                    if let Some(s) = server.get_untracked() {g.form.set(Some(Form::from_spec(&s.spec)));}
                }><Icon name="plus" size=14/>"Add"</button>
            }.into_any());
        }
        if source == McpSource::Manual {
            let name = remove_name.clone();
            out.push(view! {
                <button class="btn ghost icon-only sm" title="Remove" aria-label=format!("Remove {name}") disabled=move ||g.busy.get() on:click=move |_|{
                    let server = name.clone();
                    g.p.store.confirm(
                        format!("Remove {server}?"),
                        "The agent no longer gets its tools. Add it again to restore them.",
                        "Remove",
                        true,
                        move || g.send(McpAction::Remove {name:g.name(), server:server.clone()}, false, None),
                    );
                }><Icon name="trash" size=15/></button>
            }.into_any());
        }
        out
    };
    view! {
        <div class="guest-server" class:off=move ||switchable.get() && !enabled()>
            <div class="guest-server-head">
                <button class="btn ghost icon-only sm guest-expand" class:open=move ||open.get() aria-label=expand_label
                    aria-expanded=move ||open.get().to_string() disabled=move ||tools.with(Vec::is_empty) on:click=toggle>
                    <Icon name="chevron-right" size=15/>
                </button>
                <span class="names" title=origin><strong>{name.clone()}</strong><span>{subtitle}</span></span>
                <span class="badge" title=origin>{source_label(source)}</span>
                {move ||{let (class,label)=state_tone(state.get());view!{<span class=class>{label}</span>}}}
                <span class="guest-count">{count}</span>
                {controls}
                <Show when=move ||switchable.get()>
                    <button class="switch" role="switch" aria-label=switch_label.clone() aria-checked=move ||enabled().to_string()
                        class:on=enabled disabled=move ||g.busy.get() on:click={
                            let server = switch_name.clone();
                            move |_| g.send(McpAction::SetServer {name:g.name(), server:server.clone(), enabled:!enabled()}, false, None)
                        }/>
                </Show>
            </div>
            {move ||server.with(|s|s.as_ref().filter(|s|!s.error.is_empty()).map(|s|view!{<p class="guest-error selectable">{s.error.clone()}</p>}))}
            <Show when=move ||open.get() && !tools.with(Vec::is_empty)>
                <div class="grant-grid guest-tools">
                    <For each=move ||tools.get() key=|tool|tool.clone() children={
                        let server_name = server_name.clone();
                        move |tool| tool_row(g, server, server_name.clone(), tool)
                    }/>
                </div>
            </Show>
        </div>
    }
}

fn manual_form(g: Guest) -> impl IntoView {
    let field = move |label: &'static str, placeholder: &'static str, wide: bool, get: fn(&Form) -> String, set: fn(&mut Form, String)| {
        view! {
            <label class=if wide {"span-2"} else {""}>{label}
                <input class="input plain" spellcheck="false" placeholder=placeholder
                    prop:value=move ||g.form.with(|f|f.as_ref().map(get).unwrap_or_default())
                    on:input=move |ev|g.form.update(|f|if let Some(f)=f {set(f,event_target_value(&ev))})/>
            </label>
        }
    };
    let invalid = move || g.form.with(|f| f.as_ref().map(Form::spec).and_then(Result::err));
    let touched = move || g.form.with(|f| f.as_ref().is_some_and(|f| !f.name.is_empty() || !f.command.is_empty()));
    let submit = move |_| {
        let Some(Ok(spec)) = g.form.with_untracked(|f| f.as_ref().map(Form::spec)) else { return };
        g.send(McpAction::Add {name:g.name(), spec}, false, Some(Box::new(move |ok: bool| if ok {g.form.set(None)})));
    };
    view! {
        <div class="guest-form">
            <div class="grant-heading"><strong>"Add server manually"</strong></div>
            <div class="grant-fields">
                {field("Name", "my-server", false, |f| f.name.clone(), |f, v| f.name = v)}
                {field("Command", "/usr/local/bin/my-mcp", false, |f| f.command.clone(), |f, v| f.command = v)}
                {field("Arguments", "--stdio", false, |f| f.args.clone(), |f, v| f.args = v)}
                {field("Working directory", "/workspace", false, |f| f.cwd.clone(), |f, v| f.cwd = v)}
                {field("Description", "What the tools are for", true, |f| f.description.clone(), |f, v| f.description = v)}
                <label class="span-2">"Environment · KEY=value per line"
                    <textarea class="input plain area" rows="3" spellcheck="false" placeholder="LOG_LEVEL=warn"
                        prop:value=move ||g.form.with(|f|f.as_ref().map(|f|f.env.clone()).unwrap_or_default())
                        on:input=move |ev|g.form.update(|f|if let Some(f)=f {f.env=event_target_value(&ev)})/>
                </label>
            </div>
            {move ||invalid().filter(|_|touched()).map(|e|view!{<p class="form-error">{e}</p>})}
            <div class="mcp-line">
                <span class="muted">"Starts over stdio inside the sandbox."</span>
                <button class="btn" disabled=move ||g.busy.get() on:click=move |_|g.form.set(None)>"Cancel"</button>
                <button class="btn primary" disabled=move ||g.busy.get() || invalid().is_some() on:click=submit>
                    <Icon name="plus" size=15/>"Add server"
                </button>
            </div>
        </div>
    }
}

/// The "Additional MCP servers" part of ③ Tools inside.
pub(super) fn servers(p: Page, current: Memo<Option<Item>>, name: String) -> impl IntoView {
    let g = Guest {
        p,
        sandbox: StoredValue::new(name),
        data: RwSignal::new(None),
        failed: RwSignal::new(String::new()),
        busy: RwSignal::new(false),
        expanded: RwSignal::new(BTreeSet::new()),
        form: RwSignal::new(None),
    };
    g.send(McpAction::Inspect { name: g.name() }, true, None);
    let discover = move || {
        current.with(|vm| match vm {
            None => Err("Instance no longer exists".to_owned()),
            Some(vm) => match &vm.execution_id {
                None if !vm.workflows.tools_inside.supported && !vm.workflows.tools_inside.reason.is_empty() => {
                    Err(vm.workflows.tools_inside.reason.clone())
                }
                None => Err("Agent access is unavailable for this sandbox".to_owned()),
                Some(_) if vm.state != "running" => Err("Start the sandbox to discover servers".to_owned()),
                Some(id) => Ok(id.clone()),
            },
        })
    };
    let status = move || match discover() {
        Err(reason) => reason,
        Ok(_) => g.data.with(|d| match d.as_ref().and_then(|d| d.discovered_at) {
            Some(at) => format!("Last scan {}", fmt::ago_unix(at as i64)),
            None => "Not scanned yet".into(),
        }),
    };
    let summary = move || {
        g.data.with(|d| {
            let tools = d.iter().flat_map(|d| &d.servers).flat_map(|s| s.tools.iter().map(move |t| s.enabled && t.enabled));
            let (on, all) = tools.fold((0, 0), |(on, all), enabled| (on + usize::from(enabled), all + 1));
            format!("{on} of {all} tools forwarded")
        })
    };
    let active = move || g.data.with(|d| d.as_ref().map(|d| ordered(&d.servers, false)).unwrap_or_default());
    let suggested = move || g.data.with(|d| d.as_ref().map(|d| ordered(&d.servers, true)).unwrap_or_default());
    view! {
        <div class="guest-mcp">
            <div class="grant-heading row-between">
                <strong>"Additional MCP servers"</strong><span class="muted">{summary}</span>
            </div>
            <p class="muted">"Forwarded as guest_<server>_<tool> with the rights of Execute commands. Everything is on until you turn it off."</p>
            <div class="mcp-line">
                <button class="btn" disabled=move ||g.busy.get() || discover().is_err() on:click=move |_|{
                    if let Ok(execution_id) = discover() {g.send(McpAction::Discover {name:g.name(), execution_id}, false, None);}
                }><Icon name="search" size=15/>{move ||if g.busy.get() {"Working…"} else {"Discover"}}</button>
                <span class="muted">{status}</span>
                <button class="btn ghost sm" disabled=move ||g.busy.get() || g.form.with(Option::is_some)
                    on:click=move |_|g.form.set(Some(Form::default()))><Icon name="plus" size=14/>"Add server manually"</button>
            </div>
            {move ||(!g.failed.get().is_empty()).then(||view!{<p class="form-error">{g.failed.get()}</p>})}
            <Show when=move ||g.data.with(|d|d.as_ref().is_some_and(|d|d.servers.is_empty()))>
                <p class="muted">"No MCP servers found yet. Profile servers, /etc/cdsbx/mcp.d, ~/.config/cdsbx/mcp.d, .mcp.json and .vscode/mcp.json are scanned."</p>
            </Show>
            <div class="guest-servers">
                <For each=active key=|k|(k.0 as u8, k.1.clone()) children=move |k|server_row(g, k)/>
            </div>
            <Show when=move ||!suggested().is_empty()>
                <div class="grant-heading"><strong>"Suggestions from PATH"</strong></div>
                <div class="guest-servers">
                    <For each=suggested key=|k|(k.0 as u8, k.1.clone()) children=move |k|server_row(g, k)/>
                </div>
            </Show>
            {move ||g.form.with(Option::is_some).then(||manual_form(g))}
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn environment_lines_become_variables() {
        let env = parse_env("LOG_LEVEL=warn\n\n TOKEN_FILE = /run/token \nEMPTY=").unwrap();
        assert_eq!(env["LOG_LEVEL"], "warn");
        assert_eq!(env["TOKEN_FILE"], "/run/token");
        assert_eq!(env["EMPTY"], "");
        assert!(parse_env("A=1\nmissing").unwrap_err().contains("line 2"));
        assert!(parse_env("A=1\nA=2").is_err());
    }

    #[test]
    fn arguments_round_trip_through_the_copied_command() {
        let args = ["--root", "/work space", "it's $HOME", "", r#"say "hi""#].map(String::from);
        assert_eq!(split_args(&guest_command(&args)).unwrap(), args);
        assert_eq!(split_args(r#"-v "a \"b\"" c\ d"#).unwrap(), ["-v", r#"a "b""#, "c d"]);
        assert!(split_args("'open").is_err());
    }

    #[test]
    fn manual_form_validates_like_the_desktop() {
        let mut form = Form {
            name: "Repo".into(),
            command: "/usr/bin/repo-mcp".into(),
            args: "--stdio".into(),
            ..Form::default()
        };
        assert!(form.spec().is_err());
        form.name = "repo".into();
        form.cwd = "/workspace".into();
        let spec = form.spec().unwrap();
        assert_eq!(spec.args, ["--stdio"]);
        assert_eq!(Form::from_spec(&spec), Form { description: String::new(), ..form });
    }

    #[test]
    fn suggestions_are_listed_apart_and_sources_keep_their_order() {
        let server = |name: &str, source, state| McpServer {
            spec: McpServerSpec { name: name.into(), command: "x".into(), ..McpServerSpec::default() },
            source,
            origin: String::new(),
            enabled: true,
            state,
            error: String::new(),
            tools: Vec::new(),
        };
        let servers = [
            server("zeta", McpSource::Project, McpState::Connected),
            server("tool", McpSource::Path, McpState::Suggestion),
            server("repo", McpSource::Profile, McpState::Connected),
            server("alpha", McpSource::Project, McpState::Failed),
        ];
        let names = |s: bool| ordered(&servers, s).into_iter().map(|k| k.1).collect::<Vec<_>>();
        assert_eq!(names(false), ["repo", "alpha", "zeta"]);
        assert_eq!(names(true), ["tool"]);
    }
}
