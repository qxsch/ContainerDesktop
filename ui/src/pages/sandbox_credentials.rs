//! Sandbox credentials: the names that rules use, where the secret of each one comes from, and the programs that fetch
//! secrets. A secret stays in this computer's credential store; this page only ever sees names and states.

mod form;

use crate::credentials as host;
use crate::credentials::{needs_attention, plain, state_class};
use crate::editor::{ends_with, FieldSchema, Finding, Named, Schema, YamlEditor};
use crate::{
    api,
    components::*,
    fmt, platform,
    store::{Store, ToastKind},
};
use cd_models::sandbox::{CredentialAction, CredentialItem, CredentialTest, Credentials, ProviderItem, SecretText};
use cdsbx_spec::credential;
use leptos::prelude::*;
use serde_yaml::Value;
use std::time::Duration;

const DOCS: &str = "https://github.com/qxsch/ContainerDesktop/blob/main/docs/cdsbx-credentials.md";

#[derive(Clone, Copy)]
struct Page {
    store: Store,
    busy: RwSignal<bool>,
    error: RwSignal<String>,
    /// The credential whose secret is being stored.
    secret: RwSignal<Option<String>>,
    form: RwSignal<Option<form::Form>>,
    /// The text of `credentials.yaml`, while it is edited.
    file: RwSignal<Option<String>>,
    /// The file of a provider, while it is written.
    provider: RwSignal<Option<ProviderEdit>>,
}

/// A provider file being written.
#[derive(Clone)]
struct ProviderEdit {
    /// The provider whose file it is. `None` for a new provider, which its text names.
    name: Option<String>,
    /// The provider is built in, so that saving writes a file that takes its place.
    builtin: bool,
    text: String,
}

impl Page {
    fn refresh(self) {
        leptos::task::spawn_local(async move {
            let reply = host::load(self.store).await;
            if self.busy.is_disposed() {
                return;
            }
            match reply {
                Ok(_) => self.error.set(String::new()),
                Err(e) => self.error.set(plain(&e)),
            }
        });
    }

    /// Asks the host to change something. The answer is the list as it is afterwards, which replaces the one shown.
    async fn apply(self, action: CredentialAction) -> Result<Credentials, String> {
        let reply = host::ask(action).await?;
        host::keep_providers(&reply.providers);
        host::keep_scopes(&reply);
        self.store.credentials.set(Some(reply.clone()));
        Ok(reply)
    }

    /// A change from the list: what the host had to say, and then that it is done.
    fn change(self, action: CredentialAction, done: String) {
        if self.busy.get_untracked() {
            return;
        }
        self.busy.set(true);
        leptos::task::spawn_local(async move {
            let result = self.apply(action).await;
            if self.busy.is_disposed() {
                return;
            }
            self.busy.set(false);
            match result {
                Ok(reply) => {
                    for warning in reply.warnings {
                        self.store.toast(ToastKind::Info, plain(&warning));
                    }
                    self.store.toast(ToastKind::Ok, done);
                }
                Err(e) => self.store.toast(ToastKind::Bad, plain(&e)),
            }
        });
    }

    fn test(self, name: String) {
        if self.busy.get_untracked() {
            return;
        }
        self.busy.set(true);
        leptos::task::spawn_local(async move {
            let result = host::ask(CredentialAction::Test { name: name.clone() }).await;
            if self.busy.is_disposed() {
                return;
            }
            self.busy.set(false);
            match result {
                Ok(Credentials { test: Some(test), .. }) => {
                    self.store.toast(if test.ok { ToastKind::Ok } else { ToastKind::Bad }, test_text(&test))
                }
                Ok(_) => self.store.toast(ToastKind::Bad, format!("{name}: the host gave no answer")),
                Err(e) => self.store.toast(ToastKind::Bad, plain(&e)),
            }
        });
    }

    fn edit_file(self) {
        if self.busy.get_untracked() {
            return;
        }
        self.busy.set(true);
        leptos::task::spawn_local(async move {
            let result = host::ask(CredentialAction::Text).await;
            if self.busy.is_disposed() {
                return;
            }
            self.busy.set(false);
            match result {
                Ok(reply) => self.file.set(Some(reply.text)),
                Err(e) => self.store.toast(ToastKind::Bad, plain(&e)),
            }
        });
    }

    /// Opens the dialog for the file of a provider, read from the host. A built-in provider opens as the file that would
    /// take its place.
    fn edit_provider(self, name: String, builtin: bool) {
        if self.busy.get_untracked() {
            return;
        }
        self.busy.set(true);
        leptos::task::spawn_local(async move {
            let result = host::ask(CredentialAction::ProviderText { name: name.clone() }).await;
            if self.busy.is_disposed() {
                return;
            }
            self.busy.set(false);
            match result {
                Ok(reply) => self.provider.set(Some(ProviderEdit { name: Some(name), builtin, text: reply.text })),
                Err(e) => self.store.toast(ToastKind::Bad, plain(&e)),
            }
        });
    }

    /// Opens the dialog for a provider that does not exist yet, starting from a file that passes the checks.
    fn new_provider(self) {
        self.provider.set(Some(ProviderEdit { name: None, builtin: false, text: credential::provider_skeleton("my-tool") }));
    }

    /// Opens the form for a credential, read from the file it is defined in.
    fn edit(self, item: CredentialItem) {
        if item.origin == "builtin" {
            self.form.set(Some(form::Form::from_builtin(&item)));
            return;
        }
        if self.busy.get_untracked() {
            return;
        }
        self.busy.set(true);
        leptos::task::spawn_local(async move {
            let text = host::ask(CredentialAction::Text).await;
            if self.busy.is_disposed() {
                return;
            }
            self.busy.set(false);
            match text.and_then(|reply| form::Form::from_text(&item.name, &reply.text)) {
                Ok(form) => self.form.set(Some(form)),
                Err(e) => self.store.toast(ToastKind::Bad, plain(&e)),
            }
        });
    }

    fn button(self, icon: &'static str, label: &'static str, act: impl Fn() + 'static) -> impl IntoView {
        view! {
            <button class="btn ghost icon-only sm" title=label aria-label=label disabled=move || self.busy.get()
                on:click=move |ev| { ev.stop_propagation(); act(); }><Icon name=icon size=15/></button>
        }
    }
}

/// What a test found, in one line for a toast.
fn test_text(t: &CredentialTest) -> String {
    let mut text = format!("{}: {}", t.name, plain(&t.message));
    if t.ok {
        if !t.headers.is_empty() {
            text.push_str(&format!(". It sets {}", t.headers.join(", ")));
        }
        if let Some(secs) = t.expires_in {
            text.push_str(&format!(". It stops working in {}", fmt::duration_ms(secs * 1000)));
        }
    }
    text
}

fn state_label(c: &CredentialItem) -> &'static str {
    host::state_label(&c.state, &c.source)
}

/// Whether the day `expires` (YYYY-MM-DD) is before `today`. Both are ISO dates, which compare as text.
fn expired(expires: &str, today: &str) -> bool {
    !today.is_empty() && expires.len() == 10 && expires < today
}

fn today() -> String {
    if !cfg!(target_arch = "wasm32") {
        return String::new();
    }
    let now: String = js_sys::Date::new_0().to_iso_string().into();
    now.get(..10).unwrap_or_default().to_owned()
}

/// A list for a cell: the first entries, and how many more there are.
fn few(items: &[String], shown: usize) -> String {
    match items.len() {
        0 => String::new(),
        n if n <= shown => items.join(", "),
        n => format!("{} +{}", items[..shown].join(", "), n - shown),
    }
}

fn matches(c: &CredentialItem, filter: &str, query: &str) -> bool {
    let kept = match filter {
        "attention" => needs_attention(&c.state),
        "unused" => c.used_by.is_empty(),
        _ => true,
    };
    let q = query.trim().to_lowercase();
    kept && (q.is_empty()
        || [&c.name, &c.description, &c.detail, &c.auth, &c.state]
            .into_iter()
            .chain(&c.used_by)
            .chain(&c.scopes)
            .any(|v| v.to_lowercase().contains(&q)))
}

fn row(p: Page, c: CredentialItem, today: String) -> impl IntoView {
    let name = c.name.clone();
    let builtin = c.origin == "builtin";
    let stored = c.source == "stored";
    let sub = if !c.description.is_empty() {
        plain(&c.description)
    } else if builtin {
        "Built in".to_owned()
    } else {
        "In credentials.yaml".to_owned()
    };
    let secret = stored.then(|| {
        let name = name.clone();
        p.button("credential", "Store the secret", move || p.secret.set(Some(name.clone())))
    });
    let clear = (stored && c.state == "ready").then(|| {
        let name = name.clone();
        p.button("x-circle", "Remove the stored secret", move || {
            let action = CredentialAction::Clear { name: name.clone() };
            let done = format!("Secret of {name} removed");
            p.store.confirm(
                format!("Remove the secret of {name}?"),
                "The credential stays defined. Rules that name it get no secret until you store a new one.",
                "Remove secret",
                true,
                move || p.change(action.clone(), done.clone()),
            );
        })
    });
    let test = {
        let name = name.clone();
        p.button("zap", "Test: ask for the secret now", move || p.test(name.clone()))
    };
    let edit = {
        let item = c.clone();
        p.button("edit", if builtin { "Customize in credentials.yaml" } else { "Edit" }, move || p.edit(item.clone()))
    };
    let remove = (!builtin).then(|| {
        let name = name.clone();
        p.button("trash", "Remove from credentials.yaml", move || {
            let action = CredentialAction::Remove { name: name.clone(), keep_secret: false };
            let done = format!("Credential {name} removed");
            p.store.confirm(
                format!("Remove {name}?"),
                "Its definition leaves credentials.yaml and its stored secret is deleted. Rules that name it are refused until it is defined again.",
                "Remove",
                true,
                move || p.change(action.clone(), done.clone()),
            );
        })
    });
    let scopes = if c.scopes.is_empty() { "—".to_owned() } else { few(&c.scopes, 1) };
    let uses = if c.used_by.is_empty() { "Not used".to_owned() } else { few(&c.used_by, 2) };
    let lapsed = stored && c.expires.as_deref().is_some_and(|date| expired(date, &today));
    let note = plain(&c.note.clone().unwrap_or_default());
    let note_title = note.clone();
    view! {
        <tr class="row">
            <td><div class="cell-main">
                <Icon name="credential" size=17/>
                <span class="names" title=sub.clone()><strong>{name}</strong><span>{sub.clone()}</span></span>
                {builtin.then(|| view! { <span class="badge">"Built in"</span> })}
            </div></td>
            <td><div class="cell-main"><span class="names" title=c.detail.clone()><strong>{c.detail.clone()}</strong><span>{format!("sent as {}", c.auth)}</span></span></div></td>
            <td><div class="cell-main"><span class="names" title=c.scopes.join("\n")><strong class="mono cr-scope">{scopes}</strong>
                <span>{if c.scopes.len() > 1 { format!("{} allowed requests", c.scopes.len()) } else { String::new() }}</span></span></div></td>
            <td><div class="cell-main"><span class="names" title=c.used_by.join("\n")><strong class=if c.used_by.is_empty() { "cr-unused" } else { "" }>{uses}</strong></span></div></td>
            <td><div class="cr-state" title=note_title>
                <span class=state_class(&c.state)>{state_label(&c)}</span>
                {(!note.is_empty()).then(|| view! { <span class="cr-note">{note.clone()}</span> })}
                {lapsed.then(|| view! { <span class="cr-note cr-expired">{format!("Reminder: expired {}", c.expires.clone().unwrap_or_default())}</span> })}
                {(!lapsed && stored).then(|| c.expires.clone().map(|date| view! { <span class="cr-note">{format!("Expires {date}")}</span> })).flatten()}
            </div></td>
            <td class="right"><span class="row-actions pinned">{secret}{test}{clear}{edit}{remove}</span></td>
        </tr>
    }
}

fn provider_row(p: Page, item: ProviderItem, users: Vec<String>) -> impl IntoView {
    let runs = credential::command_summary(&item.command);
    let full = item.command.join(" ");
    let reuse = if item.ttl.is_empty() { "each time".to_owned() } else { format!("for {}", item.ttl) };
    let setup = plain(&item.setup.clone().unwrap_or_default());
    let name = item.name.clone();
    let builtin = item.origin == "builtin";
    let edit = {
        let name = name.clone();
        p.button("edit", if builtin { "Customize: save it as a file in providers/" } else { "Edit the provider file" }, move || {
            p.edit_provider(name.clone(), builtin)
        })
    };
    let remove = (!builtin).then(|| {
        let replaces = item.replaces_builtin;
        let name = name.clone();
        let label = if replaces { "Remove the file and use the built-in provider again" } else { "Remove the provider file" };
        p.button("trash", label, move || {
            let action = CredentialAction::RemoveProvider { name: name.clone() };
            let done = format!("Provider {name} removed");
            let (message, list) = if replaces {
                (format!("providers/{name}.yaml is removed and the built-in provider {name} is used again. The file is kept as {name}.yaml.bak."), Vec::new())
            } else if users.is_empty() {
                (format!("providers/{name}.yaml is removed. The file is kept as {name}.yaml.bak."), Vec::new())
            } else {
                (format!("providers/{name}.yaml is removed, kept as {name}.yaml.bak. These credentials get no secret until it is defined again:"), users.clone())
            };
            p.store.confirm_list(format!("Remove {name}?"), message, list, "Remove", true, move || p.change(action.clone(), done.clone()));
        })
    });
    view! {
        <tr class="row">
            <td><div class="cell-main"><Icon name="plug" size=17/>
                <span class="names" title=plain(&item.description)><strong>{item.name.clone()}</strong><span>{plain(&item.description)}</span></span>
                {builtin.then(|| view! { <span class="badge">"Built in"</span> })}
                {item.replaces_builtin.then(|| view! { <span class="badge" title="The file takes the place of the built-in provider of this name">"Replaces built-in"</span> })}
            </div></td>
            <td class="ellipsis mono cr-runs" title=full>{runs}</td>
            <td><div class="cell-main"><span class="names"><strong>{reuse}</strong><span>{format!("sent as {}", if item.auth.is_empty() { "bearer" } else { item.auth.as_str() })}</span></span></div></td>
            <td><div class="cr-state" title=setup.clone()>
                <span class=if item.installed { "badge ok" } else { "badge warn" }>{if item.installed { "Installed" } else { "Not installed" }}</span>
                {(!item.installed && !setup.is_empty()).then(|| view! { <span class="cr-note">{setup.clone()}</span> })}
            </div></td>
            <td class="right"><span class="row-actions pinned">{edit}{remove}</span></td>
        </tr>
    }
}

fn secret_dialog(p: Page, name: String) -> impl IntoView {
    let value = RwSignal::new(String::new());
    let shown = RwSignal::new(false);
    let error = RwSignal::new(String::new());
    let field = NodeRef::<leptos::html::Input>::new();
    Effect::new(move |_| {
        if let Some(input) = field.get() {
            let _ = input.focus();
        }
    });
    let close = move || {
        if !p.busy.get_untracked() {
            value.set(String::new());
            p.secret.set(None);
        }
    };
    let target = name.clone();
    let save = Callback::new(move |()| {
        let secret = value.get_untracked();
        if secret.is_empty() {
            error.set("Paste the secret first".into());
            return;
        }
        error.set(String::new());
        p.busy.set(true);
        let name = target.clone();
        leptos::task::spawn_local(async move {
            let result = p.apply(CredentialAction::Set { name: name.clone(), secret: SecretText(secret) }).await;
            if p.busy.is_disposed() {
                return;
            }
            p.busy.set(false);
            match result {
                Ok(_) => {
                    value.set(String::new());
                    p.secret.set(None);
                    p.store.toast(ToastKind::Ok, format!("Secret of {name} stored"));
                }
                Err(e) => error.set(plain(&e)),
            }
        });
    });
    let title = format!("Store the secret of {name}");
    let label = title.clone();
    let hint = format!(
        "The secret goes to the {} of this computer as cdsbx:{name}. It is never shown again, and it is never written to credentials.yaml, to a profile or to a log.",
        platform::secret_store()
    );
    view! {
        <div class="modal-wrap" on:click=move |_| close()>
            <div class="modal mid narrow" role="dialog" aria-label=label on:click=|ev| ev.stop_propagation()>
                <div class="modal-head"><h3>{title}</h3><button class="btn ghost icon-only" title="Close" on:click=move |_| close()><Icon name="x"/></button></div>
                <div class="modal-body pad">
                    <label class="field"><span class="field-label">"Secret"</span>
                        <div class="cr-secret">
                            <input class="input mono" autocomplete="off" spellcheck="false" aria-label="Secret" node_ref=field
                                type=move || if shown.get() { "text" } else { "password" }
                                prop:value=move || value.get() disabled=move || p.busy.get()
                                on:input=move |ev| { error.set(String::new()); value.set(event_target_value(&ev)) }
                                on:keydown=move |ev| if ev.key() == "Enter" { ev.prevent_default(); save.run(()) }/>
                            <button type="button" class="btn ghost icon-only" title=move || if shown.get() { "Hide" } else { "Show" }
                                aria-label="Show or hide the secret" on:click=move |_| shown.update(|s| *s = !*s)>
                                {move || if shown.get() { view! { <Icon name="eye-off" size=15/> }.into_any() } else { view! { <Icon name="eye" size=15/> }.into_any() }}
                            </button>
                        </div>
                        <p class="field-hint">{hint}</p>
                    </label>
                    {move || (!error.get().is_empty()).then(|| view! { <div class="form-error">{error.get()}</div> })}
                </div>
                <div class="modal-actions pad">
                    <button class="btn" disabled=move || p.busy.get() on:click=move |_| close()>"Cancel"</button>
                    <button class="btn primary" disabled=move || p.busy.get() || value.with(String::is_empty) on:click=move |_| save.run(())>
                        {move || if p.busy.get() { "Working…" } else { "Store secret" }}
                    </button>
                </div>
            </div>
        </div>
    }
}

const AUTH: Named = &[
    ("bearer", "Authorization: Bearer SECRET (the default)"),
    ("provider", "the provider or the command says which headers to send"),
];
const AUTH_KEYS: Named = &[
    ("basic", "Authorization: Basic base64(USER:SECRET); the value is the user name"),
    ("header", "the header that carries the secret, such as x-api-key"),
    ("prefix", "text before the secret in that header, such as `Token `"),
];
const SCOPES: Named = &[
    ("GET https://", "read requests to a host"),
    ("GET|POST https://", "reads and writes; in the path `*` is one segment and `**` everything below"),
    ("POST https://", "write requests to a host"),
];

/// The key of a credential that a path leads to: `credentials.github.auth` is `auth`.
fn key_of(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("credentials.")?;
    let (_, key) = rest.split_once('.')?;
    (!key.contains('.')).then_some(key)
}

fn values(path: &str) -> Option<Named> {
    Some(match key_of(path)? {
        "auth" => AUTH,
        "scopes" => SCOPES,
        _ => return None,
    })
}

fn dynamic(path: &str, _text: &str) -> Option<Vec<(String, String)>> {
    (key_of(path) == Some("provider")).then(host::providers_offered)
}

fn keys(path: &str) -> Option<Named> {
    (key_of(path) == Some("auth") || ends_with(path, "auth")).then_some(AUTH_KEYS)
}

/// What the spec says about the text of `credentials.yaml`. Nothing when the text is not YAML: the editor says that.
fn check(text: &str) -> Vec<Finding> {
    let Ok(doc) = serde_yaml::from_str::<Value>(text) else { return Vec::new() };
    let mut report = credential::check_grants(&doc);
    report.locate(text);
    report.items.into_iter().map(Finding::from).collect()
}

static CREDENTIALS_FILE: FieldSchema = FieldSchema {
    root: credential::FILE,
    hidden: &[],
    retired: &[],
    exclusive: &[],
    values,
    dynamic,
    keys,
    check,
};

fn file_dialog(p: Page, initial: String) -> impl IntoView {
    let text = RwSignal::new(initial);
    let error = RwSignal::new(String::new());
    let close = move || {
        if !p.busy.get_untracked() {
            p.file.set(None);
        }
    };
    let save = move |_| {
        let body = text.get_untracked();
        error.set(String::new());
        p.busy.set(true);
        leptos::task::spawn_local(async move {
            let result = p.apply(CredentialAction::Save { text: body }).await;
            if p.busy.is_disposed() {
                return;
            }
            p.busy.set(false);
            match result {
                Ok(reply) => {
                    p.file.set(None);
                    for warning in reply.warnings {
                        p.store.toast(ToastKind::Info, plain(&warning));
                    }
                    p.store.toast(ToastKind::Ok, "credentials.yaml saved");
                }
                Err(e) => error.set(plain(&e)),
            }
        });
    };
    view! {
        <div class="modal-wrap" on:click=move |_| close()>
            <div class="modal mid recipe-modal" role="dialog" aria-label="Edit credentials.yaml" on:click=|ev| ev.stop_propagation()>
                <div class="modal-head"><h3>"Edit credentials.yaml"</h3><button class="btn ghost icon-only" title="Close" on:click=move |_| close()><Icon name="x"/></button></div>
                <div class="modal-body pad">
                    <div class="field">
                        <span class="field-label" id="credentials-file">"credentials.yaml"</span>
                        <YamlEditor
                            value=move || text.get()
                            on_change=move |body: String| text.set(body)
                            schema={&CREDENTIALS_FILE as &'static dyn Schema}
                            labelled_by="credentials-file"
                            disabled=Signal::derive(move || p.busy.get())
                            rows=18/>
                        <p class="field-hint">"Only the names and where the secrets come from belong here; a secret never does. The version you replace is kept as credentials.yaml.bak."</p>
                    </div>
                    {move || (!error.get().is_empty()).then(|| view! { <div class="form-error">{error.get()}</div> })}
                </div>
                <div class="modal-actions pad">
                    <button class="btn" disabled=move || p.busy.get() on:click=move |_| close()>"Cancel"</button>
                    <button class="btn primary" disabled=move || p.busy.get() on:click=save>
                        {move || if p.busy.get() { "Working…" } else { "Save file" }}
                    </button>
                </div>
            </div>
        </div>
    }
}

fn provider_values(path: &str) -> Option<Named> {
    match path {
        "auth" => Some(AUTH),
        "scopes" => Some(SCOPES),
        _ => None,
    }
}

fn provider_keys(path: &str) -> Option<Named> {
    (path == "auth" || ends_with(path, "auth")).then_some(AUTH_KEYS)
}

fn no_values(_path: &str, _text: &str) -> Option<Vec<(String, String)>> {
    None
}

/// What the spec says about the text of a provider file. Nothing when the text is not YAML: the editor says that.
fn check_provider(text: &str) -> Vec<Finding> {
    let Ok(doc) = serde_yaml::from_str::<Value>(text) else { return Vec::new() };
    let mut report = credential::check_provider(&doc);
    report.locate(text);
    report.items.into_iter().map(Finding::from).collect()
}

/// A provider that has a file keeps its name, which is the name of the file: what the text says otherwise is an error
/// on its `name:` line.
fn check_kept_name(kept: &str, text: &str) -> Vec<Finding> {
    let Ok(doc) = serde_yaml::from_str::<Value>(text) else { return Vec::new() };
    let mut report = credential::check_provider_name(kept, &doc);
    report.locate(text);
    report.items.into_iter().map(Finding::from).collect()
}

static PROVIDER_FILE: FieldSchema = FieldSchema {
    root: credential::PROVIDER,
    hidden: &[],
    retired: &[],
    exclusive: &[],
    values: provider_values,
    dynamic: no_values,
    keys: provider_keys,
    check: check_provider,
};

/// The `name:` a provider file gives itself, which is also the name of its file.
fn provider_name(text: &str) -> Option<String> {
    let doc = serde_yaml::from_str::<Value>(text).ok()?;
    doc.get("name")?.as_str().map(str::to_owned).filter(|name| !name.is_empty())
}

fn provider_dialog(p: Page, edit: ProviderEdit) -> impl IntoView {
    let ProviderEdit { name, builtin, text: initial } = edit;
    let text = RwSignal::new(initial);
    let error = RwSignal::new(String::new());
    let (title, hint) = match (&name, builtin) {
        (None, _) => (
            "New provider".to_owned(),
            "A provider runs a program that prints a secret. It is saved as providers/NAME.yaml, named after `name:`, and a credential uses it with `provider: NAME`.".to_owned(),
        ),
        (Some(name), true) => (
            format!("Customize {name}"),
            format!("{name} is built in. Saving writes providers/{name}.yaml, which takes its place; removing that file brings the built-in provider back."),
        ),
        (Some(name), false) => (
            format!("Edit {name}"),
            format!("Saved as providers/{name}.yaml, which keeps saying `name: {name}`. The version you replace is kept as {name}.yaml.bak."),
        ),
    };
    let file = {
        let name = name.clone();
        move || format!("providers/{}.yaml", name.clone().or_else(|| provider_name(&text.get())).unwrap_or_else(|| "NAME".into()))
    };
    // A new provider is named by its text; one that has a file cannot be renamed here.
    let kept = name.clone();
    let extra_check = Callback::new(move |body: String| kept.as_deref().map(|kept| check_kept_name(kept, &body)).unwrap_or_default());
    let close = move || {
        if !p.busy.get_untracked() {
            p.provider.set(None);
        }
    };
    let target = name.clone();
    let save = move |_| {
        let body = text.get_untracked();
        let name = target.clone();
        error.set(String::new());
        p.busy.set(true);
        leptos::task::spawn_local(async move {
            let result = p.apply(CredentialAction::SaveProvider { name: name.clone(), text: body.clone() }).await;
            if p.busy.is_disposed() {
                return;
            }
            p.busy.set(false);
            match result {
                Ok(reply) => {
                    p.provider.set(None);
                    for warning in reply.warnings {
                        p.store.toast(ToastKind::Info, plain(&warning));
                    }
                    let saved = name.or_else(|| provider_name(&body)).unwrap_or_default();
                    p.store.toast(ToastKind::Ok, format!("Provider {saved} saved"));
                }
                Err(e) => error.set(plain(&e)),
            }
        });
    };
    let label = title.clone();
    view! {
        <div class="modal-wrap" on:click=move |_| close()>
            <div class="modal mid recipe-modal" role="dialog" aria-label=label on:click=|ev| ev.stop_propagation()>
                <div class="modal-head"><h3>{title}</h3><button class="btn ghost icon-only" title="Close" on:click=move |_| close()><Icon name="x"/></button></div>
                <div class="modal-body pad">
                    <div class="field">
                        <span class="field-label mono" id="provider-file">{file}</span>
                        <YamlEditor
                            value=move || text.get()
                            on_change=move |body: String| text.set(body)
                            schema={&PROVIDER_FILE as &'static dyn Schema}
                            extra_check=extra_check
                            labelled_by="provider-file"
                            disabled=Signal::derive(move || p.busy.get())
                            rows=18/>
                        <p class="field-hint">{hint}</p>
                    </div>
                    {move || (!error.get().is_empty()).then(|| view! { <div class="form-error">{error.get()}</div> })}
                </div>
                <div class="modal-actions pad">
                    <button class="btn" disabled=move || p.busy.get() on:click=move |_| close()>"Cancel"</button>
                    <button class="btn primary" disabled=move || p.busy.get() on:click=save>
                        {move || if p.busy.get() { "Working…" } else { "Save provider" }}
                    </button>
                </div>
            </div>
        </div>
    }
}

fn page() -> Page {
    let p = Page {
        store: expect_context(),
        busy: RwSignal::new(false),
        error: RwSignal::new(String::new()),
        secret: RwSignal::new(None),
        form: RwSignal::new(None),
        file: RwSignal::new(None),
        provider: RwSignal::new(None),
    };
    p.refresh();
    if let Ok(handle) = set_interval_with_handle(
        move || {
            let editing = p.secret.with_untracked(Option::is_some)
                || p.form.with_untracked(Option::is_some)
                || p.file.with_untracked(Option::is_some)
                || p.provider.with_untracked(Option::is_some);
            if !p.busy.get_untracked() && !editing && !p.store.stats_paused.get_untracked() {
                p.refresh();
            }
        },
        Duration::from_secs(6),
    ) {
        on_cleanup(move || handle.clear());
    }
    let key = window_event_listener(leptos::ev::keydown, move |ev| {
        if ev.key() == "Escape" && !p.busy.get_untracked() {
            p.secret.set(None);
            p.form.set(None);
            p.file.set(None);
            p.provider.set(None);
        }
    });
    on_cleanup(move || key.remove());
    p
}

#[component]
pub fn SandboxCredentials() -> impl IntoView {
    let p = page();
    let query = RwSignal::new(String::new());
    let filter = RwSignal::new("all");
    let list = p.store.credentials;
    let all = Memo::new(move |_| list.with(|l| l.as_ref().map(|l| l.credentials.clone()).unwrap_or_default()));
    let providers = Memo::new(move |_| list.with(|l| l.as_ref().map(|l| l.providers.clone()).unwrap_or_default()));
    let broken = Memo::new(move |_| list.with(|l| l.as_ref().and_then(|l| l.broken.clone())));
    let problems = Memo::new(move |_| list.with(|l| l.as_ref().map(|l| l.problems.clone()).unwrap_or_default()));
    let folder = Memo::new(move |_| list.with(|l| l.as_ref().map(|l| l.folder.clone()).unwrap_or_default()));
    let rows = Memo::new(move |_| {
        let (f, q) = (filter.get(), query.get());
        all.with(|rows| rows.iter().filter(|c| matches(c, f, &q)).cloned().collect::<Vec<_>>())
    });
    let counts = Memo::new(move |_| {
        all.with(|rows| {
            (
                rows.len(),
                rows.iter().filter(|c| needs_attention(&c.state)).count(),
                rows.iter().filter(|c| c.used_by.is_empty()).count(),
                rows.iter().filter(|c| c.state == "ready").count(),
            )
        })
    });
    let cols = ColumnSizes::new(&[(250., 160.), (200., 130.), (250., 150.), (170., 110.), (210., 130.), (184., 184.)]);
    let provider_cols = ColumnSizes::new(&[(230., 170.), (310., 180.), (150., 120.), (230., 150.), (96., 96.)]);
    let filters = [("all", "All"), ("attention", "Needs attention"), ("unused", "Not used")];
    let reveal = move |_| {
        let folder = folder.get_untracked();
        if !folder.is_empty() {
            leptos::task::spawn_local(async move {
                let _ = api::reveal_path(&folder).await;
            });
        }
    };
    let docs = move |_| {
        leptos::task::spawn_local(async move {
            let _ = api::open_url(DOCS).await;
        });
    };
    view! {
        <div class="page">
            {page_head("Credentials",
                move || {
                    let (n, attention, _, ready) = counts.get();
                    if list.with(Option::is_none) { "Reading the credentials…".to_owned() } else {
                        format!("{} · {ready} ready · {attention} need attention · rules name a credential, the secret stays on this computer", fmt::count(n as u64, "credential"))
                    }
                },
                view! {
                    <button class="btn" title="How credentials work" on:click=docs><Icon name="external" size=15/>"Docs"</button>
                    <button class="btn" title="Read the credentials again" disabled=move || p.busy.get() on:click=move |_| p.refresh()><Icon name="refresh" size=15/>"Refresh"</button>
                    <button class="btn" title="Edit credentials.yaml as YAML" disabled=move || p.busy.get() on:click=move |_| p.edit_file()><Icon name="code" size=15/>"Edit YAML"</button>
                    <button class="btn primary" disabled=move || p.busy.get() on:click=move |_| p.form.set(Some(form::Form::new()))>
                        <Icon name="plus" size=15/>"New credential"</button>
                })}
            <div class="row-between vm-toolbar">
                <div class="input-wrap"><Icon name="search" size=16/>
                    <input class="input" placeholder="Search name, source, scope, profile…" aria-label="Search credentials" on:input=move |ev| query.set(event_target_value(&ev))/>
                </div>
                <div class="seg">
                    {filters.into_iter().map(|(key, label)| view! {
                        <button class:on=move || filter.get() == key on:click=move |_| filter.set(key)>{label}
                            <span class="count">{move || { let (n, attention, unused, _) = counts.get(); match key { "attention" => attention, "unused" => unused, _ => n } }}</span>
                        </button>
                    }).collect_view()}
                </div>
            </div>
            {move || (!p.error.get().is_empty()).then(|| view! { <div class="form-error">{p.error.get()}</div> })}
            {move || broken.get().map(|why| view! {
                <div class="cr-banner" role="alert"><Icon name="alert" size=16/>
                    <div><strong>"credentials.yaml cannot be used."</strong><span>{format!(" Rules that name a credential are refused until it is fixed: {}", plain(&why))}</span></div>
                    <button class="btn" disabled=move || p.busy.get() on:click=move |_| p.edit_file()>"Edit the file"</button>
                </div>
            })}
            <div class="table-wrap" node_ref=cols.wrap()>
                {move || {
                    if list.with(Option::is_none) {
                        return if p.error.get().is_empty() { skeleton_rows(4).into_any() } else {
                            empty_state("credential", "Credentials are not available", "Sandboxes need the full edition.").into_any()
                        };
                    }
                    if all.with(Vec::is_empty) {
                        return empty_state("credential", "No credentials yet", "Add one, or name the built-in github credential in a rule.").into_any();
                    }
                    if rows.with(Vec::is_empty) {
                        return empty_state("search", "No matches", "Try another search or filter.").into_any();
                    }
                    let today = today();
                    view! {
                        <table class=cols.table_class() style=cols.table_style()>
                            {cols.colgroup()}
                            <thead><tr>
                                <th>"Credential"{cols.handle(0)}</th>
                                <th title="Where the secret comes from, and how it goes on the request">"Secret from"{cols.handle(1)}</th>
                                <th title="The requests the secret may be sent with">"Allowed requests"{cols.handle(2)}</th>
                                <th title="The profiles and sandboxes whose rules name it">"Used by"{cols.handle(3)}</th>
                                <th>"State"{cols.handle(4)}</th>
                                <th class="right">"Actions"</th>
                            </tr></thead>
                            <tbody>{rows.get().into_iter().map(|c| row(p, c, today.clone())).collect_view()}</tbody>
                        </table>
                    }.into_any()
                }}
            </div>
            {move || (!providers.with(Vec::is_empty)).then(|| view! {
                <div class="cr-heading">
                    <h2 title="Programs that fetch a secret when it is needed, so that nothing is stored">"Providers"</h2>
                    <div class="cr-heading-actions">
                        <button class="btn ghost icon-only sm" title="Show the folder with credentials.yaml and the provider files" aria-label="Show the folder"
                            on:click=reveal><Icon name="folder" size=15/></button>
                        <button class="btn sm" title="Write a provider file" disabled=move || p.busy.get() on:click=move |_| p.new_provider()>
                            <Icon name="plus" size=14/>"New provider"</button>
                    </div>
                </div>
                <div class="table-wrap cr-providers" node_ref=provider_cols.wrap()>
                    <table class=provider_cols.table_class() style=provider_cols.table_style()>
                        {provider_cols.colgroup()}
                        <thead><tr>
                            <th>"Provider"{provider_cols.handle(0)}</th>
                            <th title="The program cdsbx runs to get a secret">"Runs"{provider_cols.handle(1)}</th>
                            <th title="How long a secret is kept before the program is asked again, and how it goes on the request">"Token"{provider_cols.handle(2)}</th>
                            <th>"Status"{provider_cols.handle(3)}</th>
                            <th class="right">"Actions"</th>
                        </tr></thead>
                        <tbody>{
                            let credentials = all.get();
                            providers.get().into_iter().map(|item| {
                                let wanted = format!("provider {}", item.name);
                                let users = credentials.iter().filter(|c| c.detail == wanted).map(|c| c.name.clone()).collect();
                                provider_row(p, item, users)
                            }).collect_view()
                        }</tbody>
                    </table>
                </div>
            })}
            {move || {
                let found = problems.get();
                (!found.is_empty()).then(|| view! {
                    <div class="cr-problems">
                        {found.into_iter().map(|(file, why)| {
                            let name = file.strip_suffix(".yaml").filter(|n| credential::check_name(n).is_ok()).map(str::to_owned);
                            view! {
                                <div class="recipe-note warn" role="note"><Icon name="alert" size=14/><span><code>{format!("providers/{file}")}</code>" cannot be used: "{plain(&why)}</span>
                                    {name.map(|name| view! {
                                        <button class="btn sm" disabled=move || p.busy.get() on:click=move |_| p.edit_provider(name.clone(), false)>"Edit the file"</button>
                                    })}
                                </div>
                            }
                        }).collect_view()}
                    </div>
                })
            }}
        </div>
        {move || p.secret.get().map(|name| secret_dialog(p, name))}
        {move || p.form.get().map(|f| form::dialog(p, f))}
        {move || p.file.get().map(|text| file_dialog(p, text))}
        {move || p.provider.get().map(|edit| provider_dialog(p, edit))}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::editor::Schema;

    fn item(name: &str, state: &str, source: &str) -> CredentialItem {
        CredentialItem { name: name.into(), origin: "file".into(), state: state.into(), source: source.into(), ..CredentialItem::default() }
    }

    fn labels(marked: &str, explicit: bool) -> Vec<String> {
        let caret = marked.rfind('|').expect("a caret");
        let text = format!("{}{}", &marked[..caret], &marked[caret + 1..]);
        CREDENTIALS_FILE.complete(&text, caret, explicit).map(|c| c.items.into_iter().map(|i| i.label).collect()).unwrap_or_default()
    }

    #[test]
    fn states_are_told_in_the_words_of_what_to_do() {
        let label = |state, source| state_label(&item("x", state, source));
        assert_eq!(
            [label("ready", "stored"), label("missing", "stored"), label("missing", "env"), label("missing", "provider"), label("unchecked", "provider"), label("invalid", "")],
            ["Ready", "No secret", "Not set", "Not ready", "Not checked", "Invalid"]
        );
        assert!(needs_attention("missing") && needs_attention("error") && !needs_attention("ready") && !needs_attention("unchecked"));
        assert_eq!((state_class("ready"), state_class("missing"), state_class("unchecked")), ("badge ok", "badge warn", "badge"));
    }

    #[test]
    fn the_list_is_filtered_and_searched() {
        let mut a = item("github", "unchecked", "provider");
        a.used_by = vec!["profile dev".into()];
        a.scopes = vec!["https://api.github.com/**".into()];
        let b = item("model-api", "missing", "stored");
        assert!(matches(&a, "all", "") && matches(&b, "all", ""));
        assert!(!matches(&a, "attention", "") && matches(&b, "attention", ""));
        assert!(matches(&a, "all", "PROFILE dev") && !matches(&b, "all", "profile dev"), "the profiles that use it");
        assert!(matches(&a, "all", "api.github.com") && !matches(&b, "all", "api.github.com"), "the scopes");
        assert!(!matches(&a, "unused", "") && matches(&b, "unused", ""));
    }

    #[test]
    fn lists_in_a_cell_end_with_how_many_more() {
        let list = |n: usize| (1..=n).map(|i| format!("profile p{i}")).collect::<Vec<_>>();
        assert_eq!(few(&list(0), 2), "");
        assert_eq!(few(&list(2), 2), "profile p1, profile p2");
        assert_eq!(few(&list(5), 2), "profile p1, profile p2 +3");
    }

    #[test]
    fn a_reminder_is_over_after_its_day() {
        assert!(expired("2026-01-31", "2026-02-01"));
        assert!(!expired("2026-02-01", "2026-02-01") && !expired("2027-03-01", "2026-02-01"));
        assert!(!expired("2026-01-31", ""), "without a date of today nothing is over");
        assert!(!expired("soon", "2026-02-01"));
    }

    #[test]
    fn a_test_says_what_was_asked_and_what_would_be_sent() {
        let ok = CredentialTest { name: "github".into(), ok: true, message: "a secret was found and would be sent as bearer".into(), expires_in: Some(300), headers: vec!["Authorization".into()] };
        assert_eq!(test_text(&ok), "github: a secret was found and would be sent as bearer. It sets Authorization. It stops working in 5 min 00 s");
        let bad = CredentialTest { name: "x".into(), ok: false, message: "credential `x` has no secret".into(), expires_in: Some(5), headers: vec!["Authorization".into()] };
        assert_eq!(test_text(&bad), "x: credential x has no secret");
    }

    #[test]
    fn the_editor_of_the_file_knows_the_credential_keys() {
        assert_eq!(labels("|", true), ["version", "kind", "credentials"]);
        let keys = labels("version: 1\nkind: Credentials\ncredentials:\n  github:\n    |", true);
        assert_eq!(&keys[..4], ["description", "scopes", "env", "provider"], "{keys:?}");
        assert_eq!(labels("credentials:\n  x:\n    auth: |", false), ["bearer", "provider"]);
        assert_eq!(labels("credentials:\n  x:\n    auth:\n      |", true), ["basic", "header", "prefix"]);
        assert_eq!(labels("credentials:\n  x:\n    format: |", false), ["text", "json"]);
        assert_eq!(labels("credentials:\n  x:\n    scopes:\n      - GET|P|", false), ["GET|POST https://"]);
    }

    #[test]
    fn the_editor_offers_the_providers_of_the_host() {
        use cd_models::sandbox::ProviderItem;
        host::keep_providers(&[
            ProviderItem { name: "gh".into(), description: "GitHub CLI".into(), ..ProviderItem::default() },
            ProviderItem { name: "azure".into(), ..ProviderItem::default() },
        ]);
        assert_eq!(labels("credentials:\n  x:\n    provider: |", false), ["gh", "azure"]);
        assert_eq!(labels("credentials:\n  x:\n    provider: a|", false), ["azure"]);
        assert!(labels("credentials:\n  x:\n    env: |", false).is_empty());
    }

    #[test]
    fn the_file_is_checked_as_cdsbx_validate_checks_it() {
        let found = |text: &str| check(text).into_iter().map(|f| (f.level, f.line, f.message)).collect::<Vec<_>>();
        assert!(found("version: 1\nkind: Credentials\ncredentials:\n  github:\n    provider: gh\n").is_empty());
        let all = found("version: 1\nkind: Credentials\ncredentials:\n  Bad:\n    env: X\n    scopes: [GET https://a.org/**]\n");
        assert_eq!(all.len(), 1, "{all:?}");
        assert_eq!(all[0].1, Some(4), "{all:?}");
        assert!(found("credentials: [").is_empty(), "text that is not YAML is the editor's to report");
    }

    #[test]
    fn a_provider_that_has_a_file_cannot_be_renamed_in_its_editor() {
        use crate::editor::Level;
        let text = credential::provider_skeleton("azure");
        assert!(check_kept_name("azure", &text).is_empty());
        let found = check_kept_name("azure", &text.replace("name: azure", "name: azure2"));
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!((found[0].level, found[0].line), (Level::Error, Some(4)), "the `name:` line: {found:?}");
        assert!(found[0].message.contains("not `azure2`") && found[0].hint.as_deref().is_some_and(|h| h.contains("create the new one")), "{found:?}");
        assert!(check_kept_name("azure", "name: [").is_empty(), "text that is not YAML is the editor's to report");
    }
}
