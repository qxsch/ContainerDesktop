//! The form for one credential. It writes the YAML that `credentials.yaml` holds for the credential and shows it as it
//! goes, so that the form and the file explain each other.

use super::{plain, Page};
use crate::{components::*, platform, store::ToastKind};
use cd_models::sandbox::{CredentialAction, CredentialItem, ProviderItem};
use cdsbx_spec::credential::{self, Auth, Format, Grant, Grants};
use cdsbx_spec::scope::{parse_methods, Scope, METHODS};
use cdsbx_spec::Severity;
use leptos::prelude::*;
use std::collections::BTreeMap;

/// Where the secret comes from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Via {
    #[default]
    Store,
    Env,
    Provider,
    Command,
}

/// How the secret goes on the request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Style {
    /// What the provider says, and bearer when it says nothing.
    Inherit,
    #[default]
    Bearer,
    Basic,
    Header,
    /// The program says which headers to send.
    Headers,
}

impl Via {
    /// Whether a way of presenting the secret makes sense for the source.
    fn takes(self, style: Style) -> bool {
        match style {
            Style::Inherit => self == Via::Provider,
            Style::Headers => matches!(self, Via::Provider | Via::Command),
            Style::Bearer | Style::Basic | Style::Header => true,
        }
    }
}

/// Something the credential as written would be refused or warned about.
#[derive(Clone, Debug, PartialEq)]
pub struct Issue {
    pub error: bool,
    pub text: String,
    /// The form shows it where the mistake is, so that it is not listed again below.
    pub inline: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Form {
    /// The credential exists already, so saving changes it. A built-in credential is customized, not replaced.
    pub editing: bool,
    /// The credential is defined in `credentials.yaml`.
    pub replace: bool,
    pub name: String,
    pub description: String,
    pub via: Via,
    pub env: String,
    pub provider: String,
    /// Settings for the provider, such as `hostname`.
    pub settings: Vec<(String, String)>,
    /// The program and its arguments, one to a line.
    pub command: String,
    pub json: bool,
    pub scopes: Vec<String>,
    pub style: Style,
    pub user: String,
    pub header: String,
    pub prefix: String,
    pub allow: Vec<String>,
    pub ttl: String,
    pub expires: String,
}

fn given(text: &str) -> Option<String> {
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

impl Form {
    /// A credential to begin: with an empty row to write its first scope in.
    pub fn new() -> Self {
        Self { scopes: vec![String::new()], ..Self::default() }
    }

    fn words(&self) -> Vec<String> {
        self.command.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_owned).collect()
    }

    /// Changes where the secret comes from, and the way it is presented when that no longer fits.
    pub fn switch(&mut self, via: Via, first_provider: &str) {
        self.via = via;
        if via == Via::Provider {
            if self.provider.is_empty() {
                self.provider = first_provider.to_owned();
            }
            if self.style == Style::Bearer {
                self.style = Style::Inherit;
            }
        } else if !via.takes(self.style) {
            self.style = Style::Bearer;
        }
    }

    fn auth(&self) -> Option<Auth> {
        match self.style {
            Style::Inherit => None,
            Style::Bearer => (self.via == Via::Provider).then_some(Auth::Bearer),
            Style::Basic => Some(Auth::Basic(self.user.trim().to_owned())),
            Style::Header => Some(Auth::Header { name: self.header.trim().to_owned(), prefix: self.prefix.clone() }),
            Style::Headers => Some(Auth::Provider),
        }
    }

    /// The credential as `credentials.yaml` holds it: what the form does not use is left out.
    pub fn grant(&self) -> Grant {
        let provider = self.via == Via::Provider;
        Grant {
            description: given(&self.description),
            scopes: self.scopes.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).map(str::to_owned).collect(),
            env: (self.via == Via::Env).then(|| self.env.trim().to_owned()),
            provider: provider.then(|| self.provider.trim().to_owned()),
            with: if provider {
                self.settings
                    .iter()
                    .filter(|(k, v)| !k.trim().is_empty() && !v.trim().is_empty())
                    .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
                    .collect()
            } else {
                BTreeMap::new()
            },
            command: if self.via == Via::Command { self.words() } else { Vec::new() },
            format: (self.via == Via::Command && self.json).then_some(Format::Json),
            ttl: if matches!(self.via, Via::Provider | Via::Command) { given(&self.ttl) } else { None },
            expires: if self.via == Via::Store { given(&self.expires) } else { None },
            auth: self.auth(),
            allow_headers: if self.style == Style::Headers { self.allow.clone() } else { Vec::new() },
        }
    }

    /// What the host takes to define the credential: the YAML that follows its name.
    pub fn body(&self) -> String {
        serde_yaml::to_string(&self.grant()).unwrap_or_default()
    }

    /// The credential inside the file it would be written to, as far as it goes.
    pub fn preview(&self) -> String {
        let mut grants = Grants::default();
        let name = self.name.trim();
        grants.credentials.insert(if name.is_empty() { "my-credential".to_owned() } else { name.to_owned() }, self.grant());
        let text = serde_yaml::to_string(&grants).unwrap_or_default();
        text.find("credentials:").map_or_else(|| text.clone(), |at| text[at..].to_owned())
    }

    /// What the spec says about the credential as written, in the words of the form.
    pub fn issues(&self) -> Vec<Issue> {
        if self.via == Via::Command && self.words().is_empty() {
            return vec![Issue { error: true, text: "command: write the program, then its arguments, one to a line".into(), inline: false }];
        }
        let name = self.name.trim();
        let key = if name.is_empty() { "name" } else { name };
        let mut grants = Grants::default();
        grants.credentials.insert(key.to_owned(), self.grant());
        let Ok(doc) = serde_yaml::to_value(&grants) else { return Vec::new() };
        let lead = format!("credentials.{key}");
        credential::check_grants(&doc)
            .items
            .into_iter()
            .filter(|d| d.severity != Severity::Info)
            .map(|d| {
                let path = d.path.strip_prefix(&lead).unwrap_or(&d.path).trim_start_matches('.').to_owned();
                let mut text = if path.is_empty() { d.message.clone() } else { format!("{path}: {}", d.message) };
                if let Some(hint) = &d.hint {
                    text.push_str(&format!(" ({hint})"));
                }
                Issue { error: d.severity == Severity::Error, text, inline: d.code == "bad-scope" }
            })
            .collect()
    }

    /// The form of a credential that `credentials.yaml` defines.
    pub fn from_grant(name: &str, grant: &Grant, replace: bool) -> Self {
        let (via, env, provider, command) = if let Some(var) = &grant.env {
            (Via::Env, var.clone(), String::new(), String::new())
        } else if let Some(provider) = &grant.provider {
            (Via::Provider, String::new(), provider.clone(), String::new())
        } else if !grant.command.is_empty() {
            (Via::Command, String::new(), String::new(), grant.command.join("\n"))
        } else {
            (Via::Store, String::new(), String::new(), String::new())
        };
        let (style, user, header, prefix) = match &grant.auth {
            None if via == Via::Provider => (Style::Inherit, String::new(), String::new(), String::new()),
            None | Some(Auth::Bearer) => (Style::Bearer, String::new(), String::new(), String::new()),
            Some(Auth::Basic(user)) => (Style::Basic, user.clone(), String::new(), String::new()),
            Some(Auth::Header { name, prefix }) => (Style::Header, String::new(), name.clone(), prefix.clone()),
            Some(Auth::Provider) => (Style::Headers, String::new(), String::new(), String::new()),
        };
        Self {
            editing: true,
            replace,
            name: name.to_owned(),
            description: grant.description.clone().unwrap_or_default(),
            via,
            env,
            provider,
            settings: grant.with.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            command,
            json: grant.format == Some(Format::Json),
            scopes: grant.scopes.clone(),
            style,
            user,
            header,
            prefix,
            allow: grant.allow_headers.clone(),
            ttl: grant.ttl.clone().unwrap_or_default(),
            expires: grant.expires.clone().unwrap_or_default(),
        }
    }

    /// The form of the credential `name` in the text of `credentials.yaml`.
    pub fn from_text(name: &str, text: &str) -> Result<Self, String> {
        let grants: Grants = serde_yaml::from_str(text)
            .map_err(|e| format!("credentials.yaml cannot be read as a form: {e}. Edit the file as YAML instead."))?;
        let grant = grants.credentials.get(name).ok_or_else(|| format!("credentials.yaml has no credential named {name}"))?;
        // Each line of the form is one word of the command, so a word of several lines would be cut in pieces.
        if grant.command.iter().any(|word| word.contains('\n')) {
            return Err(format!("the command of {name} has a word of several lines, which the form cannot show. Edit the file as YAML instead."));
        }
        Ok(Self::from_grant(name, grant, true))
    }

    /// The form of a built-in credential, which saving adds to `credentials.yaml` under the same name.
    pub fn from_builtin(item: &CredentialItem) -> Self {
        let provider = item.detail.strip_prefix("provider ").unwrap_or_default().to_owned();
        Self {
            editing: true,
            replace: false,
            name: item.name.clone(),
            description: item.description.clone(),
            via: if provider.is_empty() { Via::Store } else { Via::Provider },
            provider,
            style: Style::Inherit,
            ..Self::default()
        }
    }
}

const VIA: &[(Via, &str, &str)] = &[
    (Via::Store, "Credential store", "The secret is kept in this computer's credential store; set it with the key button"),
    (Via::Env, "Environment", "The secret is read from an environment variable"),
    (Via::Provider, "Provider", "A program that fetches the secret when it is needed, such as the GitHub CLI"),
    (Via::Command, "Command", "Your own program, which prints the secret"),
];

const STYLE: &[(Style, &str, &str)] = &[
    (Style::Inherit, "Provider's own", "What the provider says; bearer when it says nothing"),
    (Style::Bearer, "Bearer", "Authorization: Bearer SECRET"),
    (Style::Basic, "Basic", "Authorization: Basic base64(USER:SECRET)"),
    (Style::Header, "Header", "A header of your choice, such as x-api-key"),
    (Style::Headers, "Headers from the program", "The program says which headers to send; only the ones allowed here are used"),
];

fn seg<T: Copy + PartialEq + Send + Sync + 'static>(
    label: &'static str,
    choices: &'static [(T, &'static str, &'static str)],
    current: Memo<T>,
    shown: impl Fn(T) -> bool + Copy + Send + Sync + 'static,
    pick: impl Fn(T) + Copy + Send + Sync + 'static,
) -> impl IntoView {
    view! {
        <div class="seg" role="group" aria-label=label>
            {choices.iter().map(|&(value, text, tip)| view! {
                <button type="button" title=tip class:on=move || current.get() == value class:hidden=move || !shown(value)
                    aria-pressed=move || (current.get() == value).to_string()
                    on:click=move |_| if current.get_untracked() != value { pick(value) }>{text}</button>
            }).collect_view()}
        </div>
    }
}

/// The methods and the URL of a scope as it is written: `GET|POST https://host/path` is `[GET, POST]` and
/// `https://host/path`. A scope that names no method allows every method.
fn split(text: &str) -> (Vec<&'static str>, String) {
    if let Some((first, rest)) = text.split_once(char::is_whitespace) {
        if !first.contains("://") {
            if let Ok(named) = parse_methods(first) {
                return (METHODS.into_iter().filter(|m| named.iter().any(|n| n == m)).collect(), rest.trim().to_owned());
            }
        }
    }
    (Vec::new(), text.trim().to_owned())
}

/// The scope that the methods and the URL of a row make. With no URL yet, the methods still stand.
fn join(methods: &[&str], url: &str) -> String {
    if methods.is_empty() {
        url.trim().to_owned()
    } else {
        format!("{} {}", methods.join("|"), url.trim())
    }
}

/// What is wrong with a scope that has been written, in the words of the spec. A row that is still empty is not.
fn scope_problem(text: &str) -> Option<String> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    Scope::parse(text).err()
}

/// One scope: the methods to pick, and the address. With no method picked, every method is allowed.
fn scope_row(form: RwSignal<Form>, i: usize) -> impl IntoView {
    let text = move || form.with(|f| f.scopes.get(i).cloned().unwrap_or_default());
    let methods = Memo::new(move |_| split(&text()).0);
    let problem = Memo::new(move |_| scope_problem(&text()));
    // An address that is still being typed is not called wrong until the field has been left.
    let left = RwSignal::new(false);
    let write = move |methods: &[&str], url: &str| {
        let row = join(methods, url);
        form.update(|f| {
            if let Some(scope) = f.scopes.get_mut(i) {
                *scope = row;
            }
        });
    };
    view! {
        <div class="cr-scope-item">
            <div class="cr-scope-row" class:invalid=move || left.get() && problem.with(Option::is_some)>
                <div class="chip-toggles" role="group" aria-label="Methods" title="The methods that may be used. With none picked, every method is allowed.">
                    {METHODS.into_iter().map(|m| view! {
                        <button type="button" class="chip-toggle" class:on=move || methods.with(|on| on.contains(&m))
                            aria-pressed=move || methods.with(|on| on.contains(&m)).to_string()
                            on:click=move |_| {
                                let mut now = methods.get_untracked();
                                match now.iter().position(|x| *x == m) {
                                    Some(at) => { now.remove(at); }
                                    None => now.push(m),
                                }
                                now.sort_by_key(|x| METHODS.iter().position(|y| y == x));
                                write(&now, &split(&text()).1);
                            }>{m}</button>
                    }).collect_view()}
                </div>
                <input class="input mono" placeholder="https://api.example.org/v1/**" spellcheck="false" autocomplete="off" aria-label="Address"
                    prop:value=move || split(&text()).1
                    on:input=move |ev| {
                        // `GET ` typed in front of the address picks the method.
                        let (typed, url) = split(&event_target_value(&ev));
                        let mut now = methods.get_untracked();
                        for m in typed {
                            if !now.contains(&m) { now.push(m); }
                        }
                        now.sort_by_key(|x| METHODS.iter().position(|y| y == x));
                        write(&now, &url);
                    }
                    on:blur=move |_| left.set(true)/>
                <button type="button" class="btn ghost icon-only sm" title="Remove" aria-label="Remove scope"
                    on:click=move |_| form.update(|f| if i < f.scopes.len() { f.scopes.remove(i); })><Icon name="x" size=14/></button>
            </div>
            {move || left.get().then(|| problem.get()).flatten().map(|e| view! { <span class="chip-error" role="alert">{e}</span> })}
        </div>
    }
}

/// The scopes of the credential, a row each.
fn scope_rows(form: RwSignal<Form>) -> impl IntoView {
    let count = Memo::new(move |_| form.with(|f| f.scopes.len()));
    view! {
        <div class="cr-scopes">
            {move || (0..count.get()).map(|i| scope_row(form, i)).collect_view()}
        </div>
        <div class="vsect-actions">
            <button type="button" class="btn ghost sm" disabled={move || count.get() >= credential::MAX_SCOPES}
                on:click=move |_| form.update(|f| f.scopes.push(String::new()))>
                <Icon name="plus" size=14/>"Add a scope"</button>
        </div>
    }
}

/// The headers a program may set, as chips. A comma, a space, `;` or Enter adds what is typed; Backspace in the empty
/// input removes the last one.
fn header_chips(form: RwSignal<Form>) -> impl IntoView {
    const SEPARATORS: &[char] = &[',', ';', ' ', '\n', '\r'];
    let items = Memo::new(move |_| form.with(|f| f.allow.clone()));
    let text = RwSignal::new(String::new());
    let error = RwSignal::new(None::<String>);
    let input = NodeRef::<leptos::html::Input>::new();
    let commit = move |typed: String| {
        let mut left: Vec<String> = Vec::new();
        let mut problem = None;
        for part in typed.split(SEPARATORS).map(str::trim).filter(|p| !p.is_empty()) {
            match credential::check_header_name(part) {
                Ok(()) => form.update(|f| {
                    if !f.allow.iter().any(|h| h == part) {
                        f.allow.push(part.to_owned());
                    }
                }),
                Err(e) => {
                    problem = Some(e);
                    left.push(part.to_owned());
                }
            }
        }
        error.set(problem);
        text.set(left.join("; "));
    };
    view! {
        <div class="chip-field" class:invalid=move || error.with(Option::is_some)
            on:click=move |_| if let Some(el) = input.get() { let _ = el.focus(); }>
            {move || items.get().into_iter().enumerate().map(|(i, item)| view! {
                <span class="chip tone-slate cr-chip">{item.clone()}
                    <button type="button" class="chip-x" title="Remove" aria-label=format!("Remove {item}")
                        on:click=move |ev| {
                            ev.stop_propagation();
                            form.update(|f| if i < f.allow.len() { f.allow.remove(i); });
                        }><Icon name="x" size=11/></button>
                </span>
            }).collect_view()}
            <input class="input plain" node_ref=input aria-label="Headers the program may set" spellcheck="false"
                placeholder=move || if items.with(Vec::is_empty) { "Authorization" } else { "" }
                prop:value=move || text.get()
                on:input=move |ev| {
                    let value = event_target_value(&ev);
                    if value.contains(SEPARATORS) { commit(value) } else { error.set(None); text.set(value) }
                }
                on:keydown=move |ev| match ev.key().as_str() {
                    "Enter" => { ev.prevent_default(); commit(text.get_untracked()) }
                    "Backspace" if text.with_untracked(String::is_empty) => form.update(|f| { f.allow.pop(); }),
                    _ => {}
                }
                on:blur=move |_| if !text.with_untracked(|t| t.trim().is_empty()) { commit(text.get_untracked()) }/>
        </div>
        {move || error.get().map(|e| view! { <span class="chip-error" role="alert">{e}</span> })}
    }
}

fn provider_fields(form: RwSignal<Form>, providers: Memo<Vec<ProviderItem>>) -> impl IntoView {
    let current = Memo::new(move |_| {
        let name = form.with(|f| f.provider.clone());
        providers.with(|all| all.iter().find(|p| p.name == name).cloned())
    });
    let settings = Memo::new(move |_| form.with(|f| f.settings.len()));
    let declared = move || current.with(|p| p.as_ref().map(|p| p.parameters.clone()).unwrap_or_default());
    let unused = move || {
        let taken: Vec<String> = form.with(|f| f.settings.iter().map(|(k, _)| k.clone()).collect());
        declared().into_keys().find(|k| !taken.contains(k))
    };
    view! {
        <label class="field"><span class="field-label">"Provider"</span>
            <select class="input" aria-label="Provider"
                on:change=move |ev| {
                    let name = event_target_value(&ev);
                    form.update(|f| { f.provider = name; f.settings.clear(); });
                }>
                {move || providers.get().into_iter().map(|p| {
                    let value = p.name.clone();
                    let label = p.name;
                    view! { <option value=value.clone() selected=move || form.with(|f| f.provider == value)>{label}</option> }
                }).collect_view()}
                {move || {
                    let chosen = form.with(|f| f.provider.clone());
                    (!chosen.is_empty() && providers.with(|all| !all.iter().any(|p| p.name == chosen)))
                        .then(|| view! { <option value=chosen.clone() selected=true>{format!("{chosen} (unknown)")}</option> })
                }}
            </select>
        </label>
        <label class="field"><span class="field-label">"Reuse for"</span>
            <input class="input mono" placeholder=move || current.with(|p| p.as_ref().map(|p| p.ttl.clone()).filter(|t| !t.is_empty()).unwrap_or_else(|| "5m".into()))
                spellcheck="false" aria-label="How long a token is reused"
                prop:value=move || form.with(|f| f.ttl.clone())
                on:input=move |ev| form.update(|f| f.ttl = event_target_value(&ev))/>
        </label>
        {move || current.get().map(|p| {
            let runs = credential::command_summary(&p.command);
            let scopes = if p.scopes.is_empty() { String::new() } else { format!(" It is sent to {} unless you list scopes below.", p.scopes.join(" and ")) };
            view! {
                <div class="field span-2 recipe-note" role="note"><Icon name="info" size=14/>
                    <span>
                        {plain(&p.description)}" Runs "<code>{runs}</code>" when a rule needs the secret."{scopes}
                        {(!p.installed).then(|| view! {
                            <strong class="cr-missing">" Not installed. "{plain(&p.setup.clone().unwrap_or_default())}</strong>
                        })}
                    </span>
                </div>
            }
        })}
        <div class="field span-2">
            <div class="field-label-row"><span class="field-label">"Settings"</span>
                <button type="button" class="btn ghost sm" disabled=move || unused().is_none()
                    on:click=move |_| if let Some(key) = unused() { form.update(|f| f.settings.push((key, String::new()))) }>
                    <Icon name="plus" size=14/>"Add setting"</button>
            </div>
            {move || (settings.get() == 0).then(|| view! {
                <p class="field-hint">{move || {
                    let all = declared();
                    if all.is_empty() {
                        "This provider takes no settings.".to_owned()
                    } else {
                        format!("Settings of this provider, with their defaults: {}.", all.into_iter().map(|(k, v)| format!("{k} ({v})")).collect::<Vec<_>>().join(", "))
                    }
                }}</p>
            })}
            {move || (0..settings.get()).map(|i| {
                let key = move || form.with(|f| f.settings.get(i).map(|(k, _)| k.clone()).unwrap_or_default());
                view! {
                    <div class="row-grid settings">
                        <select class="input mono" aria-label="Setting"
                            on:change=move |ev| { let v = event_target_value(&ev); form.update(|f| if let Some(e) = f.settings.get_mut(i) { e.0 = v }) }>
                            {move || {
                                let mut names: Vec<String> = declared().into_keys().collect();
                                let now = key();
                                if !names.contains(&now) { names.push(now); }
                                names.into_iter().map(|n| { let value = n.clone(); let label = n.clone(); view! { <option value=n selected=move || key() == value>{label}</option> } }).collect_view()
                            }}
                        </select>
                        <input class="input mono" spellcheck="false" aria-label="Value"
                            placeholder=move || declared().get(&key()).cloned().unwrap_or_default()
                            prop:value=move || form.with(|f| f.settings.get(i).map(|(_, v)| v.clone()).unwrap_or_default())
                            on:input=move |ev| { let v = event_target_value(&ev); form.update(|f| if let Some(e) = f.settings.get_mut(i) { e.1 = v }) }/>
                        <button type="button" class="btn ghost icon-only sm" title="Remove" aria-label="Remove setting"
                            on:click=move |_| form.update(|f| if i < f.settings.len() { f.settings.remove(i); })><Icon name="x" size=14/></button>
                    </div>
                }
            }).collect_view()}
        </div>
    }
}

fn store_fields(form: RwSignal<Form>) -> impl IntoView {
    view! {
        <label class="field span-2"><span class="field-label">"Reminder: the secret stops working on"</span>
            <input class="input" type="date" aria-label="Expiry date" prop:value=move || form.with(|f| f.expires.clone())
                on:input=move |ev| form.update(|f| f.expires = event_target_value(&ev))/>
            <p class="field-hint">{format!("The secret goes to the {} under cdsbx:NAME once you store it with the key button. Nothing is sent before you do, and the date is only a reminder; the service decides when a secret stops.", platform::secret_store())}</p>
        </label>
    }
}

fn env_fields(form: RwSignal<Form>) -> impl IntoView {
    view! {
        <label class="field span-2"><span class="field-label">"Environment variable"</span>
            <input class="input mono" placeholder="MODEL_API_KEY" spellcheck="false" aria-label="Environment variable"
                prop:value=move || form.with(|f| f.env.clone())
                on:input=move |ev| form.update(|f| f.env = event_target_value(&ev))/>
            <p class="field-hint">"Read from the environment of the process that runs the sandbox, each time a request needs it."</p>
        </label>
    }
}

fn command_fields(form: RwSignal<Form>) -> impl IntoView {
    view! {
        <label class="field span-2"><span class="field-label">"Program and arguments, one to a line"</span>
            <textarea class="input mono cr-command" rows="3" placeholder="op\nread\nop://vault/model/key" spellcheck="false" aria-label="Command"
                prop:value=move || form.with(|f| f.command.clone())
                on:input=move |ev| form.update(|f| f.command = event_target_value(&ev))></textarea>
            <p class="field-hint">"Run without a shell. It prints the secret, or with JSON the secret and when it stops working."</p>
        </label>
        <div class="field">
            <span class="field-label">"It prints"</span>
            <div class="seg" role="group" aria-label="What the command prints">
                <button type="button" class:on=move || !form.with(|f| f.json) aria-pressed=move || (!form.with(|f| f.json)).to_string()
                    on:click=move |_| form.update(|f| f.json = false)>"The secret"</button>
                <button type="button" class:on=move || form.with(|f| f.json) aria-pressed=move || form.with(|f| f.json).to_string()
                    on:click=move |_| form.update(|f| f.json = true)>"JSON"</button>
            </div>
        </div>
        <label class="field"><span class="field-label">"Reuse for"</span>
            <input class="input mono" placeholder="5m" spellcheck="false" aria-label="How long a secret is reused"
                prop:value=move || form.with(|f| f.ttl.clone())
                on:input=move |ev| form.update(|f| f.ttl = event_target_value(&ev))/>
        </label>
    }
}

fn style_fields(form: RwSignal<Form>) -> impl IntoView {
    let style = Memo::new(move |_| form.with(|f| f.style));
    view! {
        {move || match style.get() {
            Style::Basic => view! {
                <label class="field span-2"><span class="field-label">"User name"</span>
                    <input class="input mono" placeholder="ci" spellcheck="false" aria-label="Basic user name"
                        prop:value=move || form.with(|f| f.user.clone())
                        on:input=move |ev| form.update(|f| f.user = event_target_value(&ev))/>
                    <p class="field-hint">"Sent as Authorization: Basic, with this user name and the secret as the password."</p>
                </label>
            }.into_any(),
            Style::Header => view! {
                <label class="field"><span class="field-label">"Header"</span>
                    <input class="input mono" placeholder="x-api-key" spellcheck="false" aria-label="Header name"
                        prop:value=move || form.with(|f| f.header.clone())
                        on:input=move |ev| form.update(|f| f.header = event_target_value(&ev))/>
                </label>
                <label class="field"><span class="field-label">"Text before the secret"</span>
                    <input class="input mono" placeholder="Token " spellcheck="false" aria-label="Text before the secret"
                        prop:value=move || form.with(|f| f.prefix.clone())
                        on:input=move |ev| form.update(|f| f.prefix = event_target_value(&ev))/>
                </label>
            }.into_any(),
            Style::Headers => view! {
                <div class="field span-2"><span class="field-label">"Headers the program may set"</span>
                    {header_chips(form)}
                    <p class="field-hint">"Leave it empty to allow Authorization only."</p>
                </div>
            }.into_any(),
            Style::Inherit | Style::Bearer => ().into_any(),
        }}
    }
}

pub fn dialog(p: Page, initial: Form) -> impl IntoView {
    let editing = initial.editing;
    let title = if editing { "Edit credential" } else { "New credential" };
    let untouched = initial.clone();
    let form = RwSignal::new(initial);
    let error = RwSignal::new(String::new());
    let name_field = NodeRef::<leptos::html::Input>::new();
    Effect::new(move |_| {
        if let Some(input) = name_field.get().filter(|_| !editing) {
            let _ = input.focus();
        }
    });
    let providers = Memo::new(move |_| p.store.credentials.with(|c| c.as_ref().map(|c| c.providers.clone()).unwrap_or_default()));
    let via = Memo::new(move |_| form.with(|f| f.via));
    let style = Memo::new(move |_| form.with(|f| f.style));
    let issues = Memo::new(move |_| form.with(Form::issues));
    // A new, empty form is not told what is missing before the user has begun; the button is held back meanwhile.
    let begun = Memo::new(move |_| editing || form.with(|f| *f != untouched));
    let preview = Memo::new(move |_| form.with(Form::preview));
    let blocked = move || issues.with(|all| all.iter().any(|i| i.error)) || form.with(|f| f.name.trim().is_empty());
    let close = move || {
        if !p.busy.get_untracked() {
            p.form.set(None);
        }
    };
    let save = move |_| {
        let f = form.get_untracked();
        let name = f.name.trim().to_owned();
        let stored = f.via == Via::Store;
        error.set(String::new());
        p.busy.set(true);
        leptos::task::spawn_local(async move {
            let result = p.apply(CredentialAction::Define { name: name.clone(), yaml: f.body(), replace: f.replace }).await;
            if p.busy.is_disposed() {
                return;
            }
            p.busy.set(false);
            match result {
                Ok(reply) => {
                    p.form.set(None);
                    for warning in reply.warnings {
                        p.store.toast(ToastKind::Info, plain(&warning));
                    }
                    p.store.toast(ToastKind::Ok, format!("Credential {name} saved"));
                    // A new secret in the credential store is what the user does next.
                    if stored && !f.editing {
                        p.secret.set(Some(name));
                    }
                }
                Err(e) => error.set(plain(&e)),
            }
        });
    };
    view! {
        <div class="modal-wrap" on:click=move |_| close()>
            <div class="modal mid recipe-modal" role="dialog" aria-label=title on:click=|ev| ev.stop_propagation()>
                <div class="modal-head"><h3>{title}</h3><button class="btn ghost icon-only" title="Close" on:click=move |_| close()><Icon name="x"/></button></div>
                <div class="modal-body pad">
                    <fieldset class="form-grid vm-fields" disabled=move || p.busy.get()>
                        <label class="field"><span class="field-label">"Name"</span>
                            <input class="input mono" disabled=editing maxlength=48 placeholder="github" spellcheck="false" aria-label="Credential name" node_ref=name_field
                                prop:value=move || form.with(|f| f.name.clone())
                                on:input=move |ev| form.update(|f| f.name = event_target_value(&ev))/>
                            <p class="field-hint">"What a rule writes after credential:"</p>
                        </label>
                        <label class="field"><span class="field-label">"Description"</span>
                            <input class="input" maxlength=200 placeholder="What it is for" aria-label="Description"
                                prop:value=move || form.with(|f| f.description.clone())
                                on:input=move |ev| form.update(|f| f.description = event_target_value(&ev))/>
                        </label>
                        <div class="field span-2">
                            <span class="field-label">"Where the secret comes from"</span>
                            {seg("Where the secret comes from", VIA, via, |_| true, move |value| {
                                let first = providers.with_untracked(|all| all.first().map(|p| p.name.clone()).unwrap_or_default());
                                form.update(|f| f.switch(value, &first));
                            })}
                        </div>
                        {move || match via.get() {
                            Via::Store => store_fields(form).into_any(),
                            Via::Env => env_fields(form).into_any(),
                            Via::Provider => provider_fields(form, providers).into_any(),
                            Via::Command => command_fields(form).into_any(),
                        }}
                        <div class="field span-2">
                            <span class="field-label">"Where it may be sent"</span>
                            {scope_rows(form)}
                            <p class="field-hint">
                                {move || if via.get() == Via::Provider {
                                    "Optional: a provider brings its own. Scopes you list here replace them. "
                                } else {
                                    "Optional: with none, the secret may be sent to any address with any method. List scopes to limit it; a call that uses the credential must stay inside them. "
                                }}
                                "Pick the methods that may be used; with none picked every method is allowed. In the path "<code>"*"</code>" is one segment and "<code>"**"</code>" everything below."
                            </p>
                        </div>
                        <div class="field span-2">
                            <span class="field-label">"How it is sent"</span>
                            {seg("How the secret is sent", STYLE, style, move |value| via.get().takes(value), move |value| form.update(|f| f.style = value))}
                        </div>
                        {style_fields(form)}
                    </fieldset>
                    <div class="field cr-preview-wrap">
                        <span class="field-label">"In credentials.yaml"</span>
                        <pre class="pre selectable cr-preview">{move || preview.get()}</pre>
                    </div>
                    {move || begun.get().then(|| issues.get().into_iter().filter(|i| !i.inline).map(|i| if i.error {
                        view! { <div class="form-error">{plain(&i.text)}</div> }.into_any()
                    } else {
                        view! { <div class="recipe-note warn" role="note"><Icon name="alert" size=14/><span>{plain(&i.text)}</span></div> }.into_any()
                    }).collect_view())}
                    {move || (!error.get().is_empty()).then(|| view! { <div class="form-error">{error.get()}</div> })}
                </div>
                <div class="modal-actions pad">
                    <button class="btn" disabled=move || p.busy.get() on:click=move |_| close()>"Cancel"</button>
                    <button class="btn primary" disabled=move || p.busy.get() || blocked() on:click=save>
                        {move || if p.busy.get() { "Working…" } else if editing { "Save changes" } else { "Add credential" }}
                    </button>
                </div>
            </div>
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored(name: &str, scope: &str) -> Form {
        Form { name: name.into(), scopes: vec![scope.into()], ..Form::default() }
    }

    fn errors(form: &Form) -> Vec<String> {
        form.issues().into_iter().filter(|i| i.error).map(|i| i.text).collect()
    }

    #[test]
    fn a_credential_without_scopes_may_go_anywhere_and_says_so() {
        let mut form = Form { name: "team".into(), ..Form::default() };
        assert!(errors(&form).is_empty(), "no scopes is allowed: {:?}", errors(&form));
        let all = form.issues();
        assert_eq!(all.len(), 1, "{all:?}");
        assert!(
            !all[0].error && all[0].text.starts_with("scopes: `team` names no scopes, so its secret may be sent to any address, with any method"),
            "{all:?}"
        );
        form.scopes.push("GET https://api.example.org/**".into());
        assert!(form.issues().is_empty(), "{:?}", form.issues());
        assert_eq!(form.body(), "scopes:\n- GET https://api.example.org/**\n");
        assert!(form.preview().starts_with("credentials:\n  team:\n"), "{}", form.preview());
    }

    #[test]
    fn names_are_checked_as_the_spec_checks_them() {
        let all = errors(&stored("Bad Name", "GET https://a.org/**"));
        assert_eq!(all.len(), 1, "{all:?}");
        assert!(all[0].contains("is not a credential name"), "{all:?}");
        assert!(errors(&stored("", "GET https://a.org/**")).is_empty(), "an empty name is the form's to hold back");
    }

    #[test]
    fn a_broad_scope_is_a_warning_and_not_an_error() {
        let all = stored("wide", "https://api.example.org/**").issues();
        assert_eq!(all.len(), 1, "{all:?}");
        assert!(!all[0].error && all[0].text.contains("is broad"), "{all:?}");
    }

    #[test]
    fn what_the_source_does_not_use_is_left_out() {
        let mut form = Form {
            name: "x".into(),
            via: Via::Env,
            env: " MODEL_API_KEY ".into(),
            provider: "gh".into(),
            command: "op\nread".into(),
            json: true,
            ttl: "5m".into(),
            expires: "2027-01-01".into(),
            settings: vec![("hostname".into(), "ghe.example.org".into())],
            scopes: vec!["POST https://api.example.org/v1/chat".into()],
            ..Form::default()
        };
        let g = form.grant();
        assert_eq!(g.env.as_deref(), Some("MODEL_API_KEY"));
        assert!(g.provider.is_none() && g.command.is_empty() && g.format.is_none() && g.ttl.is_none() && g.expires.is_none() && g.with.is_empty());
        assert!(form.issues().is_empty(), "{:?}", form.issues());
        form.switch(Via::Command, "gh");
        let g = form.grant();
        assert_eq!((g.command.clone(), g.format, g.ttl.as_deref()), (vec!["op".to_owned(), "read".to_owned()], Some(Format::Json), Some("5m")));
        assert!(g.env.is_none() && g.expires.is_none());
        form.switch(Via::Store, "gh");
        assert_eq!(form.grant().expires.as_deref(), Some("2027-01-01"));
    }

    #[test]
    fn a_provider_brings_its_scopes_and_its_way_of_sending() {
        let mut form = Form { name: "github".into(), ..Form::default() };
        form.switch(Via::Provider, "gh");
        assert_eq!((form.provider.as_str(), form.style), ("gh", Style::Inherit), "the first provider, and what it says");
        assert!(form.issues().is_empty(), "{:?}", form.issues());
        assert_eq!(form.body(), "provider: gh\n");
        form.settings.push(("hostname".into(), "ghe.example.org".into()));
        form.settings.push(("blank".into(), " ".into()));
        assert_eq!(form.body(), "provider: gh\nwith:\n  hostname: ghe.example.org\n");
        form.style = Style::Bearer;
        assert!(form.body().contains("auth: bearer"), "an explicit choice is written: {}", form.body());
        // Away from a provider, its own way is bearer.
        form.switch(Via::Env, "gh");
        assert_eq!(form.style, Style::Bearer);
        form.style = Style::Headers;
        form.switch(Via::Store, "gh");
        assert_eq!(form.style, Style::Bearer, "a store has no headers to send");
    }

    #[test]
    fn a_command_needs_words_and_a_header_needs_a_name() {
        let mut form = Form { name: "x".into(), via: Via::Command, scopes: vec!["GET https://a.org/x".into()], ..Form::default() };
        assert_eq!(errors(&form), ["command: write the program, then its arguments, one to a line"]);
        form.command = " op \n\n read ".into();
        assert!(form.issues().is_empty(), "{:?}", form.issues());
        assert_eq!(form.grant().command, ["op", "read"]);
        form.style = Style::Header;
        let all = errors(&form);
        assert_eq!(all.len(), 1, "{all:?}");
        form.header = "x-api-key".into();
        form.prefix = "Token ".into();
        assert!(form.issues().is_empty(), "{:?}", form.issues());
        assert!(form.body().contains("header: x-api-key") && form.body().contains("prefix: 'Token '"), "{}", form.body());
        form.style = Style::Basic;
        assert_eq!(errors(&form).len(), 1, "a user name is needed");
        form.user = "ci".into();
        assert!(form.issues().is_empty());
    }

    #[test]
    fn a_form_and_the_file_agree() {
        let text = "version: 1
kind: Credentials
credentials:
  registry:
    description: The CI registry
    env: REGISTRY_TOKEN
    auth:
      basic: ci
    scopes:
    - GET|POST https://registry.example.org/v2/**
  azure:
    provider: azure
    with:
      tenant: contoso.onmicrosoft.com
    ttl: 30m
    auth: provider
    allowHeaders: [Authorization, x-ms-version]
  model-api:
    scopes: [POST https://api.example.org/v1/chat]
    expires: 2027-03-01
    auth: {header: x-api-key, prefix: 'Key '}
";
        for name in ["registry", "azure", "model-api"] {
            let form = Form::from_text(name, text).unwrap();
            assert!(form.editing && form.replace, "{name}");
            let grants: Grants = serde_yaml::from_str(text).unwrap();
            assert_eq!(form.grant(), grants.credentials[name], "{name}: what the form writes is what the file says");
            assert!(form.issues().iter().all(|i| !i.error), "{name}: {:?}", form.issues());
        }
        let registry = Form::from_text("registry", text).unwrap();
        assert_eq!((registry.via, registry.style, registry.user.as_str()), (Via::Env, Style::Basic, "ci"));
        let azure = Form::from_text("azure", text).unwrap();
        assert_eq!((azure.via, azure.style, azure.allow.len()), (Via::Provider, Style::Headers, 2));
        assert!(Form::from_text("nope", text).unwrap_err().contains("no credential named nope"));
        assert!(Form::from_text("x", "credentials: [").unwrap_err().contains("cannot be read as a form"));
    }

    #[test]
    fn a_built_in_credential_is_customized_by_adding_it_to_the_file() {
        let item = CredentialItem {
            name: "github".into(),
            origin: "builtin".into(),
            description: "GitHub".into(),
            detail: "provider gh".into(),
            ..CredentialItem::default()
        };
        let form = Form::from_builtin(&item);
        assert!(form.editing && !form.replace, "it is not in the file yet");
        assert_eq!((form.via, form.provider.as_str(), form.style), (Via::Provider, "gh", Style::Inherit));
        assert_eq!(form.body(), "description: GitHub\nprovider: gh\n");
    }

    #[test]
    fn a_scope_row_is_its_methods_and_its_address() {
        let url = |text: &str| text.to_owned();
        assert_eq!(split("GET|POST https://api.example.org/**"), (vec!["GET", "POST"], url("https://api.example.org/**")));
        assert_eq!(split("post|get https://a.org/x"), (vec!["GET", "POST"], url("https://a.org/x")), "in the order of the spec, however it was typed");
        assert_eq!(split("https://a.org/x"), (vec![], url("https://a.org/x")), "no method: every method");
        assert_eq!(split("GET "), (vec!["GET"], String::new()), "a method that is picked before the address is written");
        assert_eq!(split("GET"), (vec![], url("GET")), "nothing tells that this is a method");
        assert_eq!(split("FETCH https://a.org/x").0, Vec::<&str>::new(), "a word that is not a method is left alone");
        assert_eq!(join(&["GET", "POST"], " https://a.org/x "), "GET|POST https://a.org/x");
        assert_eq!(join(&[], " https://a.org/x "), "https://a.org/x");
        assert_eq!(join(&["GET"], ""), "GET ");
        for text in ["GET https://a.org/x", "GET|POST https://a.org/v1/**", "https://a.org/**", "DELETE https://*.a.org/x/*"] {
            let (methods, address) = split(text);
            assert_eq!(join(&methods, &address), text, "a row reads back as it was written");
        }
    }

    #[test]
    fn empty_rows_are_not_scopes_and_a_half_written_one_is_an_error() {
        let mut form = Form::new();
        form.name = "team".into();
        form.scopes.push("  ".into());
        assert!(form.grant().scopes.is_empty(), "a row nobody wrote in is left out");
        assert!(errors(&form).is_empty(), "rows that are empty leave the secret free to go anywhere: {:?}", errors(&form));
        assert!(form.issues()[0].text.starts_with("scopes: `team` names no scopes"), "{:?}", form.issues());
        assert_eq!(scope_problem(""), None);
        assert!(scope_problem("GET").unwrap().contains("a scope is"));
        form.scopes[0] = "GET ".into();
        assert!(form.issues().iter().any(|i| i.error && i.inline), "the row says it, the list below does not: {:?}", form.issues());
        form.scopes[0] = "GET https://api.example.org/**".into();
        assert!(form.issues().is_empty(), "{:?}", form.issues());
        assert_eq!(form.grant().scopes, ["GET https://api.example.org/**"]);
    }

    #[test]
    fn a_command_word_of_several_lines_cannot_be_shown_as_lines() {
        let text = "version: 1\nkind: Credentials\ncredentials:\n  x:\n    command: [pwsh, -Command, \"a\\nb\"]\n    scopes: ['GET https://a.org/**']\n";
        assert!(Form::from_text("x", text).unwrap_err().contains("several lines"));
    }

    #[test]
    fn a_header_that_a_program_may_set_is_checked_as_it_is_typed() {
        assert!(credential::check_header_name("x-api-key").is_ok());
        assert!(credential::check_header_name("proxy-authorization").is_err());
    }
}
