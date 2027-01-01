//! The credentials that rules name. The host keeps them (`credentials.yaml`, the secrets in its credential store and the
//! providers); the UI only ever sees names, states and descriptions, never a secret.
//!
//! Two things come from the host: the list, for the page and for the hints of the editors, and the names to offer where
//! a rule takes a credential. The names are kept where a YAML editor, which asks for suggestions synchronously, can
//! read them.
use crate::recipe::policy::{Call, Rule};
use crate::store::Store;
use cd_models::sandbox::{CredentialAction, CredentialSuggestion, Credentials, ProviderItem};
use cdsbx_spec::credential::check_name;
use cdsbx_spec::pathpat::Pattern;
use cdsbx_spec::scope::{check_host, uncovered, Scope, METHODS};
use leptos::prelude::{Set, WithUntracked};
use std::cell::RefCell;
use std::collections::BTreeMap;

thread_local! {
    /// The names the host last offered, as the editors read them.
    static OFFERED: RefCell<Vec<CredentialSuggestion>> = const { RefCell::new(Vec::new()) };
    /// The providers of the host, as the editor of `credentials.yaml` offers them.
    static PROVIDERS: RefCell<Vec<(String, String)>> = const { RefCell::new(Vec::new()) };
    /// Where each credential of the host may be sent, as the checks of a policy read it. A credential that the host
    /// does not know is not here, and one that names no scopes has an empty list: it may be sent anywhere.
    static SCOPES: RefCell<BTreeMap<String, Vec<Scope>>> = const { RefCell::new(BTreeMap::new()) };
}

/// Asks the host. The answer never holds a secret.
pub async fn ask(action: CredentialAction) -> Result<Credentials, String> {
    crate::api::call("sandbox_credentials", &serde_json::json!({ "command": action })).await
}

/// Keeps the names to offer where the editors read them.
pub fn keep(list: Vec<CredentialSuggestion>) {
    OFFERED.with_borrow_mut(|offered| *offered = list);
}

/// Keeps the providers to offer where a credential takes one.
pub fn keep_providers(providers: &[ProviderItem]) {
    let list = providers.iter().map(|p| (p.name.clone(), p.description.clone())).collect();
    PROVIDERS.with_borrow_mut(|kept| *kept = list);
}

/// Keeps where each credential may be sent, for the checks of a policy: what a call or a rule sends with a credential
/// must stay inside it. Nothing is kept while `credentials.yaml` cannot be used, because nothing can be checked then.
pub fn keep_scopes(list: &Credentials) {
    let scopes = match list.broken {
        Some(_) => BTreeMap::new(),
        None => list
            .credentials
            .iter()
            .map(|c| (c.name.clone(), c.scopes.iter().filter_map(|s| Scope::parse(s).ok()).collect()))
            .collect(),
    };
    SCOPES.with_borrow_mut(|kept| *kept = scopes);
}

/// Where the credential `name` may be sent; `None` when the host does not know it.
pub fn scopes_of(name: &str) -> Option<Vec<Scope>> {
    SCOPES.with_borrow(|kept| kept.get(name).cloned())
}

/// What is said when a request goes beyond what the credential allows, or `None` when `want` stays inside `allowed`.
pub fn refusal(name: &str, allowed: &[Scope], want: &Scope) -> Option<String> {
    uncovered(allowed, want).map(|refused| {
        format!(
            "Credential {name} does not allow {}, so the host refuses these requests. Narrow the address to what the credential allows, or widen the scopes of the credential.",
            refused.text()
        )
    })
}

/// The providers of the host, with what each one is.
pub fn providers_offered() -> Vec<(String, String)> {
    PROVIDERS.with_borrow(Clone::clone)
}

/// Keeps the names to offer, for the editors that are open and the ones that open later.
pub fn remember(store: Store, list: Vec<CredentialSuggestion>) {
    keep(list.clone());
    store.credential_names.set(list);
}

/// Asks which names the editors should offer. `profile` is the profile being edited, or `None` for a new one: what its
/// saved version names does not count as another profile's.
pub fn suggest(store: Store, profile: Option<String>) {
    leptos::task::spawn_local(async move {
        if let Ok(reply) = ask(CredentialAction::Suggest { profile, here: Vec::new() }).await {
            remember(store, reply.suggestions);
        }
    });
}

/// Keeps what the host offers where the checks and the editors read it: the scopes, the providers and the list itself,
/// for the page and for the hints of the editors.
pub fn keep_list(store: Store, reply: &Credentials) {
    keep_providers(&reply.providers);
    keep_scopes(reply);
    if store.credentials.with_untracked(|old| old.as_ref() != Some(reply)) {
        store.credentials.set(Some(reply.clone()));
    }
}

/// Asks for what the host offers and keeps it, for the page and for the hints of the editors.
pub async fn load(store: Store) -> Result<Credentials, String> {
    let reply = ask(CredentialAction::List).await?;
    keep_list(store, &reply);
    Ok(reply)
}

/// The names that a document gives to credentials: what follows `credential:` on any line. The text may be half typed,
/// so it is read as lines and not as YAML.
pub fn named_in(text: &str) -> Vec<String> {
    const KEY: &str = "credential:";
    let mut found: Vec<String> = Vec::new();
    for line in text.lines() {
        let mut rest = line.split(" #").next().unwrap_or_default();
        while let Some(at) = rest.find(KEY) {
            rest = &rest[at + KEY.len()..];
            let name: String = rest
                .trim_start()
                .trim_start_matches(['"', '\''])
                .chars()
                .take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
                .collect();
            if check_name(&name).is_ok() && !found.contains(&name) {
                found.push(name);
            }
        }
    }
    found
}

fn few(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [only] => only.clone(),
        [a, b] => format!("{a} and {b}"),
        [a, b, rest @ ..] => format!("{a}, {b} and {} more", rest.len()),
    }
}

fn describe(s: &CredentialSuggestion, here: bool) -> String {
    let mut parts: Vec<String> = Vec::new();
    if here {
        parts.push("used in this profile".into());
    }
    if !s.used_by.is_empty() {
        parts.push(format!("used by {}", few(&s.used_by)));
    }
    parts.push(
        match s.origin.as_deref() {
            Some("builtin") => "built in",
            Some(_) => "credentials.yaml",
            None => "not defined yet",
        }
        .into(),
    );
    parts.join(" · ")
}

/// The names to offer where a rule takes a credential, for the document `text`: what the document names already comes
/// first, then what other profiles and sandboxes use, the most used first, then what the host defines and nothing uses.
pub fn offered(text: &str) -> Vec<(String, String)> {
    ranked(&named_in(text))
}

/// Host messages quote names with backticks for the terminal; in a page they read as plain text.
pub fn plain(text: &str) -> String {
    text.replace('`', "")
}

/// Something to tell about a credential that a rule names. Never blocking: the host decides when a request is made.
#[derive(Clone, Debug, PartialEq)]
pub struct Note {
    pub warning: bool,
    pub text: String,
}

/// What the host's list says about the credential `name`: not defined, or no secret yet. Where it may be sent is not a
/// note: what goes beyond it is an error of the call or the rule (see [`refusal`]).
pub fn check(name: &str, list: &Credentials) -> Vec<Note> {
    let name = name.trim();
    if name.is_empty() {
        return Vec::new();
    }
    if let Some(broken) = &list.broken {
        return vec![Note { warning: true, text: format!("credentials.yaml cannot be used, so {name} is not available: {}", plain(broken)) }];
    }
    let Some(item) = list.credentials.iter().find(|c| c.name == name) else {
        return vec![Note {
            warning: true,
            text: format!("No credential is named {name}. Define it in credentials.yaml, under Sandboxes > Credentials."),
        }];
    };
    let mut notes = Vec::new();
    if matches!(item.state.as_str(), "missing" | "invalid" | "error") {
        let why = plain(item.note.as_deref().unwrap_or("it is not ready"));
        notes.push(Note { warning: true, text: format!("Credential {name}: {why}") });
    }
    notes
}

/// What a call asks of its credential: the methods of each address on its host and path. An address that is not one yet
/// asks nothing.
pub fn wants_of(call: &Call) -> Vec<Scope> {
    call.addresses
        .iter()
        .filter_map(|address| {
            let path = Pattern::parse(address.path()).ok()?;
            let methods: Vec<String> = address.methods().into_iter().map(String::from).collect();
            (!address.host().is_empty() && !methods.is_empty()).then(|| Scope { methods, host: address.host().to_owned(), path })
        })
        .collect()
}

/// What the list says about the credential of a call.
pub fn call_notes(call: &Call, list: &Credentials) -> Vec<Note> {
    check(&call.credential, list)
}

/// What an inspected rule sends with its credential: its methods on its hosts and paths. A host that is a `$set`, or not
/// a name yet, is left out; the host checks what remains when a request is made.
pub fn wants_of_rule(rule: &Rule) -> Vec<Scope> {
    let named: Vec<String> = rule.methods.iter().map(|m| m.trim().to_ascii_uppercase()).collect();
    let mut methods: Vec<String> = named.iter().filter(|m| METHODS.contains(&m.as_str())).cloned().collect();
    if !named.is_empty() && methods.is_empty() {
        return Vec::new();
    }
    methods.sort_by_key(|m| METHODS.iter().position(|known| known == m));
    methods.dedup();
    let paths: Vec<Pattern> = if rule.paths.is_empty() {
        Pattern::parse("/**").into_iter().collect()
    } else {
        rule.paths.iter().filter_map(|p| Pattern::parse(p.trim()).ok()).collect()
    };
    rule.domains
        .iter()
        .map(|d| d.trim())
        .filter(|d| check_host(d).is_ok())
        .flat_map(|host| {
            let methods = &methods;
            paths.iter().map(move |path| Scope { methods: methods.clone(), host: host.to_owned(), path: path.clone() })
        })
        .collect()
}

/// What the list says about the credential that a rule adds.
pub fn rule_notes(rule: &Rule, list: &Credentials) -> Vec<Note> {
    check(&rule.inject, list)
}

/// A path that the pattern lets through, as a hint of what to type: `*` becomes `name` and `**` becomes `a/b`.
pub fn example_of(pattern: &str) -> String {
    pattern.split('/').map(|segment| match segment {
        "*" => "name",
        "**" => "a/b",
        other => other,
    }).collect::<Vec<_>>().join("/")
}

/// Whether the call lets a request through, written as `METHOD https://host/path?query` (`GET` when the method is left
/// out), or the first reason it does not. One of its addresses has to allow the method and the path.
pub fn tries(call: &Call, request: &str) -> Result<(), String> {
    let request = request.trim();
    let (method, url) = match request.split_once(char::is_whitespace) {
        Some((first, rest)) if !first.contains("://") => (first.to_ascii_uppercase(), rest.trim()),
        _ => ("GET".to_owned(), request),
    };
    let rest = url.strip_prefix("https://").ok_or("write the request as METHOD https://host/path")?;
    let (host, target) = rest.find(['/', '?']).map_or((rest, "/"), |at| (&rest[..at], &rest[at..]));
    let target = if target.starts_with('?') { format!("/{target}") } else { target.to_owned() };
    let methods: Vec<&str> = METHODS.into_iter().filter(|m| call.addresses.iter().any(|a| a.methods().contains(m))).collect();
    if methods.is_empty() {
        return Err("choose the methods of the call first".into());
    }
    if !methods.contains(&method.as_str()) {
        return Err(format!("{method} is not one of the methods of this call: {}", methods.join(", ")));
    }
    if !host.eq_ignore_ascii_case(call.host()) {
        return Err(format!("the call is for {}, not {host}", call.host()));
    }
    let path = cdsbx_spec::pathpat::canonical(&target).ok_or("the host refuses this path: it is ambiguous or not absolute")?;
    // The addresses that allow the method, and whether the path is one of theirs.
    let (mut patterns, mut unreadable, mut found) = (Vec::new(), None, false);
    for address in call.addresses.iter().filter(|a| a.methods().contains(&method.as_str())) {
        match Pattern::parse(address.path()) {
            Ok(pattern) if pattern.matches(&path) => {
                found = true;
                break;
            }
            Ok(pattern) => patterns.push(pattern.to_string()),
            Err(e) => unreadable = Some(e),
        }
    }
    if !found {
        return Err(match (patterns.is_empty(), unreadable) {
            (true, Some(e)) => format!("the path of the call is not valid yet: {e}"),
            _ => format!("{path} does not match {}", patterns.join(" or ")),
        });
    }
    let query = target.split_once('?').map_or("", |(_, q)| q);
    for name in query.split('&').filter(|pair| !pair.is_empty()).map(|pair| pair.split('=').next().unwrap_or_default()) {
        if !call.query.iter().any(|allowed| allowed == name) {
            return Err(format!("the query parameter {name} is not listed under Query parameters, so the host refuses it"));
        }
    }
    Ok(())
}

/// The names to offer for a credential field, with what each is, when the document names `here` already.
pub fn ranked(here: &[String]) -> Vec<(String, String)> {
    OFFERED.with_borrow(|list| rank(list, here))
}

/// The same for a list that the caller holds, such as the one in the store that an editor watches.
pub fn rank(offered: &[CredentialSuggestion], here: &[String]) -> Vec<(String, String)> {
    let mut list = offered.to_vec();
    for name in here {
        if !list.iter().any(|s| s.name == *name) {
            list.push(CredentialSuggestion { name: name.clone(), ..CredentialSuggestion::default() });
        }
    }
    list.sort_by(|a, b| {
        here.contains(&b.name)
            .cmp(&here.contains(&a.name))
            .then(b.used_by.len().cmp(&a.used_by.len()))
            .then(a.name.cmp(&b.name))
    });
    list.iter().map(|s| (s.name.clone(), describe(s, here.contains(&s.name)))).collect()
}

/// The credentials that a recipe names: what its calls and its rules use.
pub fn used_by(recipe: &crate::recipe::Recipe) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let named = recipe.policy.calls.iter().map(|c| c.credential.trim()).chain(recipe.policy.rules.iter().map(|r| r.inject.trim()));
    for name in named.filter(|n| !n.is_empty()) {
        if !names.iter().any(|known| known == name) {
            names.push(name.to_owned());
        }
    }
    names
}

/// Whether a credential in this state needs something done before it works.
pub fn needs_attention(state: &str) -> bool {
    matches!(state, "missing" | "invalid" | "error")
}

/// A state in words; for a credential that cannot be had yet, what is missing.
pub fn state_label(state: &str, source: &str) -> &'static str {
    match (state, source) {
        ("ready", _) => "Ready",
        ("missing", "stored") => "No secret",
        ("missing", "env") => "Not set",
        ("missing", _) => "Not ready",
        ("unchecked", _) => "Not checked",
        ("invalid", _) => "Invalid",
        ("error", _) => "Error",
        _ => "Unknown",
    }
}

pub fn state_class(state: &str) -> &'static str {
    match state {
        "ready" => "badge ok",
        "missing" => "badge warn",
        "invalid" | "error" => "badge bad",
        _ => "badge",
    }
}

/// A credential to choose from where a rule takes one, with what the host says about it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Pick {
    pub name: String,
    pub description: String,
    /// `builtin` or `file`. `None` when nothing defines it yet, which is a name that a profile brought along.
    pub origin: Option<String>,
    /// The profile being edited names it already.
    pub here: bool,
    /// The other profiles and sandboxes that name it, such as `profile dev`.
    pub used_by: Vec<String>,
    /// `ready`, `missing`, … and the source of the secret, as the host lists it. `None` for a name nothing defines.
    pub state: Option<(String, String)>,
    /// What is wrong, or what to do about it.
    pub note: Option<String>,
    /// The requests it may be used for, such as `GET https://api.github.com/**`.
    pub scopes: Vec<String>,
    /// Whether its scopes allow everything that the rule sends. `None` when that is not known: the rule has no address
    /// yet, or nothing defines the credential.
    pub fits: Option<bool>,
}

impl Pick {
    /// Whether the name, the description or a scope has the words of `query` in it.
    pub fn matches(&self, query: &str) -> bool {
        let query = query.trim().to_lowercase();
        query.is_empty()
            || [self.name.as_str(), self.description.as_str()]
                .into_iter()
                .chain(self.scopes.iter().map(String::as_str))
                .any(|text| text.to_lowercase().contains(&query))
    }

    /// What the list says beside the name: what it is, and who uses it.
    pub fn says(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if !self.description.is_empty() {
            parts.push(plain(&self.description));
        }
        if self.here {
            parts.push("used in this profile".into());
        }
        if !self.used_by.is_empty() {
            parts.push(format!("used by {}", few(&self.used_by)));
        }
        match self.origin.as_deref() {
            None => parts.push("not defined yet".into()),
            Some("builtin") => parts.push("built in".into()),
            Some(_) => {}
        }
        parts.join(" · ")
    }

    /// The first requests that it may be used for, and how many more there are.
    pub fn allows(&self) -> String {
        match self.scopes.len() {
            0..=2 => self.scopes.join(" · "),
            n => format!("{} +{}", self.scopes[..2].join(" · "), n - 2),
        }
    }
}

/// The credentials to choose from, for a rule of the profile that names `here` already and that sends `wants`. What
/// fits the request comes first, then what this profile names, then what the host defines, then what other profiles
/// use most. A name that nothing defines is still offered when a profile names it, so that a choice made elsewhere
/// can be kept.
pub fn picks(offered: &[CredentialSuggestion], list: Option<&Credentials>, here: &[String], wants: &[Scope]) -> Vec<Pick> {
    let defined = |name: &str| list.and_then(|l| l.credentials.iter().find(|c| c.name == name));
    let mut names: Vec<&str> = Vec::new();
    let all = offered
        .iter()
        .map(|s| s.name.as_str())
        .chain(list.into_iter().flat_map(|l| l.credentials.iter().map(|c| c.name.as_str())))
        .chain(here.iter().map(String::as_str));
    for name in all.filter(|n| !n.is_empty()) {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    let mut picks: Vec<Pick> = names
        .into_iter()
        .map(|name| {
            let suggestion = offered.iter().find(|s| s.name == name);
            let item = defined(name);
            let description = item
                .map(|c| c.description.clone())
                .filter(|d| !d.is_empty())
                .or_else(|| suggestion.map(|s| s.description.clone()))
                .unwrap_or_default();
            let used_by = suggestion.map(|s| s.used_by.clone()).or_else(|| item.map(|c| c.used_by.clone())).unwrap_or_default();
            let fits = item.filter(|_| !wants.is_empty()).map(|c| {
                let allowed: Vec<Scope> = c.scopes.iter().filter_map(|s| Scope::parse(s).ok()).collect();
                wants.iter().all(|want| uncovered(&allowed, want).is_none())
            });
            Pick {
                name: name.to_owned(),
                description,
                origin: item.map(|c| c.origin.clone()).or_else(|| suggestion.and_then(|s| s.origin.clone())),
                here: here.iter().any(|n| n == name),
                used_by,
                state: item.map(|c| (c.state.clone(), c.source.clone())),
                note: item.and_then(|c| c.note.clone()),
                scopes: item.map(|c| c.scopes.clone()).unwrap_or_default(),
                fits,
            }
        })
        .collect();
    let fit_rank = |p: &Pick| match p.fits {
        Some(true) => 0,
        None => 1,
        Some(false) => 2,
    };
    picks.sort_by_key(|p| (fit_rank(p), !p.here, p.origin.is_none(), std::cmp::Reverse(p.used_by.len()), p.name.clone()));
    picks
}

/// The addresses that the scopes of a credential offer a call to begin with, as `(methods, address)`: the methods are
/// empty when the scope allows every method. A scope whose host has a wildcard is left out, because a call names one
/// exact host.
pub fn starts(scopes: &[String]) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = Vec::new();
    for scope in scopes.iter().filter_map(|s| Scope::parse(s).ok()).filter(|s| !s.host.contains('*')) {
        let start = (scope.methods.join("|"), format!("https://{}{}", scope.host, scope.path));
        if !found.contains(&start) {
            found.push(start);
        }
    }
    found
}

/// The same for the credential `name` of the host's list: nothing while the list is not known or cannot be used, or when
/// no credential has that name.
pub fn starts_of(list: Option<&Credentials>, name: &str) -> Vec<(String, String)> {
    list.filter(|list| list.broken.is_none())
        .and_then(|list| list.credentials.iter().find(|c| c.name == name.trim()))
        .map(|c| starts(&c.scopes))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recipe::policy::Address;
    use cd_models::sandbox::CredentialItem;

    fn item(name: &str, state: &str, scopes: &[&str], note: Option<&str>) -> CredentialItem {
        CredentialItem {
            name: name.into(),
            origin: "file".into(),
            state: state.into(),
            scopes: scopes.iter().map(|s| (*s).into()).collect(),
            note: note.map(Into::into),
            ..CredentialItem::default()
        }
    }

    fn call(method: &str, url: &str, credential: &str) -> Call {
        let mut call = Call::new();
        call.addresses = vec![Address { method: method.into(), url: url.into() }];
        call.credential = credential.into();
        call
    }

    #[test]
    fn a_document_names_its_credentials_in_block_and_flow_style() {
        let text = "network:\n  rules:\n    - call: GET https://api.github.com/**\n      as: GH\n      credential: github\n    - allow: https://api.example.org\n      inspect: true\n      inject: {credential: \"model-api\"}  # the model\n    - call: GET https://a.org/x\n      as: X\n      credential: github\n      credential: gi";
        assert_eq!(named_in(text), ["github", "model-api", "gi"]);
        assert!(named_in("credentials:\n  github:\n    provider: gh\n").is_empty(), "the file that defines them names none");
    }

    #[test]
    fn names_are_ranked_for_the_document_being_edited() {
        let suggestion = |name: &str, used_by: &[&str], origin: Option<&str>| CredentialSuggestion {
            name: name.into(),
            used_by: used_by.iter().map(|s| (*s).into()).collect(),
            origin: origin.map(Into::into),
            ..CredentialSuggestion::default()
        };
        keep(vec![
            suggestion("a-popular", &["profile dev", "profile ci", "sandbox x"], Some("file")),
            suggestion("b-lonely", &["profile dev"], Some("file")),
            suggestion("github", &[], Some("builtin")),
            suggestion("z-unused", &[], Some("file")),
        ]);
        let names = |text: &str| offered(text).into_iter().map(|(n, _)| n).collect::<Vec<_>>();
        assert_eq!(names(""), ["a-popular", "b-lonely", "github", "z-unused"]);
        assert_eq!(names("credential: z-unused"), ["z-unused", "a-popular", "b-lonely", "github"], "the document's own names first");
        assert_eq!(names("credential: not-known-yet")[0], "not-known-yet", "a name the host does not define is still the document's");
        let all = offered("credential: github");
        assert_eq!(all[0], ("github".to_owned(), "used in this profile · built in".to_owned()));
        assert_eq!(all[1].1, "used by profile dev, profile ci and 1 more · credentials.yaml");
        assert_eq!(offered("credential: not-known-yet")[0].1, "used in this profile · not defined yet");
    }

    #[test]
    fn a_request_is_tried_against_the_call_with_the_reason_it_fails() {
        let mut issues = call("GET|POST", "https://api.github.com/repos/*/*/issues/**", "github");
        issues.query = vec!["state".into(), "per_page".into()];
        for ok in [
            "GET https://api.github.com/repos/acme/app/issues",
            "post https://API.github.com/repos/acme/app/issues/7/comments",
            "https://api.github.com/repos/acme/app/issues?state=open&per_page=5",
        ] {
            assert_eq!(tries(&issues, ok), Ok(()), "{ok}");
        }
        for (request, why) in [
            ("DELETE https://api.github.com/repos/acme/app/issues/7", "DELETE is not one of the methods of this call: GET, POST"),
            ("GET https://uploads.github.com/repos/acme/app/issues", "the call is for api.github.com, not uploads.github.com"),
            ("GET https://api.github.com/repos/acme/issues", "/repos/acme/issues does not match /repos/*/*/issues/**"),
            ("GET https://api.github.com/repos/a/b/issues?sort=created", "the query parameter sort is not listed under Query parameters, so the host refuses it"),
            ("GET https://api.github.com/repos/a/%2e%2e/issues", "the host refuses this path: it is ambiguous or not absolute"),
            ("GET http://api.github.com/repos/a/b/issues", "write the request as METHOD https://host/path"),
        ] {
            assert_eq!(tries(&issues, request), Err(why.to_owned()), "{request}");
        }
        assert_eq!(tries(&call("", "https://a.org/x", ""), "GET https://a.org/x"), Err("choose the methods of the call first".into()));
        assert_eq!(example_of("/repos/*/*/issues/**"), "/repos/name/name/issues/a/b");
        assert_eq!((example_of("/"), example_of("/**")), ("/".to_owned(), "/a/b".to_owned()));
        assert_eq!(tries(&issues, &format!("GET https://api.github.com{}", example_of(issues.addresses[0].path()))), Ok(()), "the hint passes");
        let exact = call("GET", "https://a.org/v1/models", "");
        assert_eq!(tries(&exact, "GET https://a.org"), Err("/ does not match /v1/models".into()), "a host alone asks for /");
    }

    #[test]
    fn a_call_with_several_addresses_lets_a_request_through_when_one_of_them_does() {
        let mut several = call("GET", "https://api.github.com/user", "github");
        several.addresses.push(Address { method: "GET|POST".into(), url: "https://api.github.com/repos/*/issues/**".into() });
        several.addresses.push(Address { method: "DELETE".into(), url: "https://api.github.com/repos/*/*/git/refs/**".into() });
        for ok in [
            "GET https://api.github.com/user",
            "POST https://api.github.com/repos/acme/issues/7/comments",
            "DELETE https://api.github.com/repos/acme/app/git/refs/heads/x",
        ] {
            assert_eq!(tries(&several, ok), Ok(()), "{ok}");
        }
        for (request, why) in [
            ("PUT https://api.github.com/user", "PUT is not one of the methods of this call: GET, POST, DELETE"),
            ("POST https://api.github.com/user", "/user does not match /repos/*/issues/**"),
            ("GET https://api.github.com/repos", "/repos does not match /user or /repos/*/issues/**"),
            ("DELETE https://api.github.com/user", "/user does not match /repos/*/*/git/refs/**"),
            ("GET https://uploads.github.com/user", "the call is for api.github.com, not uploads.github.com"),
        ] {
            assert_eq!(tries(&several, request), Err(why.to_owned()), "{request}");
        }
        several.query = vec!["page".into()];
        assert_eq!(tries(&several, "GET https://api.github.com/user?page=2"), Ok(()), "the query belongs to the whole call");
        assert_eq!(
            wants_of(&several).iter().map(Scope::text).collect::<Vec<_>>(),
            ["GET https://api.github.com/user", "GET|POST https://api.github.com/repos/*/issues/**", "DELETE https://api.github.com/repos/*/*/git/refs/**"],
            "each address asks for its own scope",
        );
        several.addresses.push(Address { method: String::new(), url: "https://api.github.com/x".into() });
        assert_eq!(wants_of(&several).len(), 3, "an address with no methods yet asks for nothing");
    }

    #[test]
    fn an_inspected_rule_is_checked_like_a_call() {
        let rule = |text: &str| -> Rule {
            let recipe = crate::recipe::Recipe::parse(&format!("network:\n  mode: rules\n  rules:\n    - {text}")).unwrap();
            recipe.policy.rules[0].clone()
        };
        let list = Credentials {
            credentials: vec![item("reader", "ready", &["GET https://api.example.org/v1/**"], None)],
            ..Credentials::default()
        };
        let wants = |r: &Rule| wants_of_rule(r).iter().map(Scope::text).collect::<Vec<_>>();
        let model = rule("{action: allow, protocol: https, domains: [api.example.org, '*.example.net'], inspect: true, methods: [POST, GET], paths: ['/v1/**'], inject: {credential: reader}}");
        assert_eq!(model.inject, "reader");
        assert_eq!(wants(&model), ["GET|POST https://api.example.org/v1/**", "GET|POST https://*.example.net/v1/**"]);
        assert!(rule_notes(&model, &list).is_empty(), "where it may be sent is an error of the rule, not a note");
        keep_scopes(&list);
        let mut policy = crate::recipe::policy::Policy::default();
        policy.rules = vec![model.clone()];
        let found: Vec<_> = policy
            .issues(crate::recipe::policy::Mode::Hybrid, &[])
            .into_iter()
            .filter(|i| i.rule == Some(0) && i.text.starts_with("Credential reader does not allow"))
            .collect();
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found.iter().all(|i| !i.warning), "the host refuses these requests, so it blocks the save: {found:?}");
        assert!(found[0].text.contains("does not allow POST https://api.example.org/v1/**"), "{found:?}");
        assert!(found[1].text.contains("GET|POST https://*.example.net/v1/**"), "{found:?}");
        let open = rule("{allow: 'https://api.example.org', inspect: true, inject: {credential: reader}}");
        assert_eq!(wants(&open), ["https://api.example.org/**"], "no methods and no paths ask for everything");
        let sets = rule("{action: allow, protocol: https, domains: ['$corp'], inspect: true, inject: {credential: reader}}");
        assert_eq!(wants(&sets), Vec::<String>::new(), "a set is the host's to read");
        let head = rule("{action: allow, protocol: https, domains: [api.example.org], inspect: true, methods: [HEAD], inject: {credential: reader}}");
        assert_eq!(wants(&head), Vec::<String>::new(), "a method that no credential covers asks nothing of it");
        assert!(rule_notes(&rule("{allow: 'https://api.example.org', inspect: true}"), &list).is_empty(), "no credential, nothing to say");
        keep_scopes(&Credentials::default());
    }

    #[test]
    fn the_names_a_recipe_uses_come_from_its_calls_and_its_rules() {
        let recipe = crate::recipe::Recipe::parse(
            "network:\n  mode: rules\n  rules:\n    - call: GET https://a.org/x\n      as: A\n      credential: github\n    - allow: https://b.org\n      inspect: true\n      inject: {credential: model-api}\n    - call: GET https://a.org/y\n      as: B\n      credential: github\n    - call: GET https://a.org/z\n      as: C\n",
        )
        .unwrap();
        assert_eq!(used_by(&recipe), ["github", "model-api"]);
        let offered = vec![
            CredentialSuggestion { name: "a-other".into(), used_by: vec!["profile ci".into()], origin: Some("file".into()), ..CredentialSuggestion::default() },
            CredentialSuggestion { name: "model-api".into(), origin: Some("file".into()), ..CredentialSuggestion::default() },
        ];
        let names: Vec<String> = rank(&offered, &used_by(&recipe)).into_iter().map(|(n, _)| n).collect();
        assert_eq!(names, ["github", "model-api", "a-other"], "this profile's names come first, even one that nothing defines");
    }

    #[test]
    fn a_call_is_checked_against_what_the_list_says() {
        let list = Credentials {
            credentials: vec![
                item("github", "unchecked", &["https://api.github.com/**"], None),
                item("reader", "ready", &["GET https://api.example.org/v1/**"], None),
                item("empty", "missing", &["https://api.example.org/**"], Some("store it with `cdsbx credential set empty`")),
            ],
            ..Credentials::default()
        };
        assert!(call_notes(&call("GET|POST", "https://api.github.com/repos/*/issues/**", "github"), &list).is_empty());
        assert!(call_notes(&call("GET", "https://api.example.org/anything", ""), &list).is_empty(), "no credential, nothing to say");
        let unknown = call_notes(&call("GET", "https://api.example.org/x", "nope"), &list);
        assert!(unknown[0].text.starts_with("No credential is named nope"), "{unknown:?}");
        assert!(
            call_notes(&call("GET|POST", "https://api.example.org/v1/run", "reader"), &list).is_empty(),
            "where it may be sent is an error of the call, not a note"
        );
        let empty = call_notes(&call("GET", "https://api.example.org/x", "empty"), &list);
        assert_eq!(empty[0].text, "Credential empty: store it with cdsbx credential set empty");
        let broken = Credentials { broken: Some("line 3".into()), ..Credentials::default() };
        assert!(call_notes(&call("GET", "https://api.example.org/x", "github"), &broken)[0].text.contains("line 3"));
    }

    #[test]
    fn what_a_credential_allows_is_kept_for_the_checks_and_what_goes_beyond_it_is_refused_in_words() {
        let list = Credentials {
            credentials: vec![
                item("reader", "ready", &["GET https://api.example.org/v1/**"], None),
                item("anywhere", "ready", &[], None),
                item("odd", "ready", &["not a scope"], None),
            ],
            ..Credentials::default()
        };
        keep_scopes(&list);
        assert_eq!(scopes_of("reader").map(|s| s.iter().map(Scope::text).collect::<Vec<_>>()), Some(vec!["GET https://api.example.org/v1/**".to_owned()]));
        assert_eq!(scopes_of("anywhere"), Some(Vec::new()), "a credential without scopes is known, and allows everything");
        assert_eq!(scopes_of("odd"), Some(Vec::new()), "what cannot be read is the host's to report");
        assert_eq!(scopes_of("nope"), None, "a credential that the host does not know has nothing to check against");
        let reader = scopes_of("reader").unwrap();
        let want = Scope::parse("GET|POST https://api.example.org/v1/run").unwrap();
        assert_eq!(
            refusal("reader", &reader, &want).as_deref(),
            Some("Credential reader does not allow POST https://api.example.org/v1/run, so the host refuses these requests. Narrow the address to what the credential allows, or widen the scopes of the credential.")
        );
        assert_eq!(refusal("reader", &reader, &Scope::parse("GET https://api.example.org/v1/x").unwrap()), None);
        assert_eq!(refusal("anywhere", &[], &want), None, "no scopes allow any address and any method");
        keep_scopes(&Credentials { broken: Some("line 3".into()), credentials: list.credentials.clone(), ..Credentials::default() });
        assert_eq!(scopes_of("reader"), None, "nothing is checked while credentials.yaml cannot be used");
    }

    #[test]
    fn an_address_beyond_the_scopes_of_its_credential_is_an_error_of_its_row() {
        let text = "network:\n  mode: rules\n  rules:\n    - call:\n        - GET https://api.example.org/v1/a\n        - POST https://api.example.org/v1/b\n        - DELETE https://api.example.org/v1/c\n      as: READER\n      credential: reader\n";
        let recipe = crate::recipe::Recipe::parse(text).unwrap();
        let rows = |recipe: &crate::recipe::Recipe| {
            let issues = recipe.policy.issues(crate::recipe::policy::Mode::Hybrid, &[]);
            issues.into_iter().filter(|i| i.call == Some(0)).map(|i| (i.row, i.warning)).collect::<Vec<_>>()
        };
        assert_eq!(rows(&recipe), Vec::new(), "nothing is known about the credential yet, so nothing is checked");
        assert!(recipe.check().is_ok());

        let list = Credentials { credentials: vec![item("reader", "ready", &["GET https://api.example.org/v1/**"], None)], ..Credentials::default() };
        keep_scopes(&list);
        assert_eq!(rows(&recipe), [(Some(1), false), (Some(2), false)], "the rows beyond the scopes are flagged, and block the save");
        let refused = recipe.check().unwrap_err();
        assert!(refused.contains("Credential reader does not allow POST https://api.example.org/v1/b"), "{refused}");

        keep_scopes(&Credentials { credentials: vec![item("reader", "ready", &[], None)], ..Credentials::default() });
        assert!(recipe.check().is_ok(), "a credential without scopes allows every address");
        keep_scopes(&Credentials::default());
    }

    #[test]
    fn where_a_credential_may_be_sent_is_offered_from_the_list_of_the_host() {
        let list = Credentials {
            credentials: vec![item("reader", "ready", &["GET https://api.example.org/v1/**", "https://*.example.org/**"], None), item("anywhere", "ready", &[], None)],
            ..Credentials::default()
        };
        assert_eq!(starts_of(Some(&list), " reader "), [("GET".to_owned(), "https://api.example.org/v1/**".to_owned())]);
        assert!(starts_of(Some(&list), "anywhere").is_empty(), "no scopes name no address to begin with");
        assert!(starts_of(Some(&list), "nope").is_empty());
        assert!(starts_of(None, "reader").is_empty(), "the list is not known yet");
        let broken = Credentials { broken: Some("line 3".into()), ..list };
        assert!(starts_of(Some(&broken), "reader").is_empty(), "nothing is offered while credentials.yaml cannot be used");
    }

    fn defined(name: &str, description: &str, scopes: &[&str], state: &str) -> CredentialItem {
        CredentialItem { description: description.into(), ..item(name, state, scopes, None) }
    }

    fn suggestion(name: &str, used_by: &[&str], origin: Option<&str>) -> CredentialSuggestion {
        CredentialSuggestion {
            name: name.into(),
            used_by: used_by.iter().map(|s| (*s).into()).collect(),
            origin: origin.map(Into::into),
            ..CredentialSuggestion::default()
        }
    }

    #[test]
    fn the_picker_offers_what_fits_first_and_keeps_the_names_nothing_defines() {
        let list = Credentials {
            credentials: vec![
                CredentialItem {
                    origin: "builtin".into(),
                    ..defined("github", "GitHub", &["https://api.github.com/**", "https://uploads.github.com/**"], "unchecked")
                },
                defined("model-api", "The model", &["POST https://api.example.org/v1/**"], "missing"),
                defined("registry", "", &["GET https://registry.example.org/v2/**"], "ready"),
            ],
            ..Credentials::default()
        };
        let offered = vec![
            suggestion("registry", &["profile ci", "sandbox x"], Some("file")),
            suggestion("team-only", &["profile ci"], None),
            suggestion("github", &[], Some("builtin")),
        ];
        let names = |picks: &[Pick]| picks.iter().map(|p| p.name.clone()).collect::<Vec<_>>();

        let nothing_asked = picks(&offered, Some(&list), &[], &[]);
        assert_eq!(names(&nothing_asked), ["registry", "github", "model-api", "team-only"], "defined names before a name nothing defines, the most used first");
        assert!(nothing_asked.iter().all(|p| p.fits.is_none()), "nothing is asked of them yet");

        let here = vec!["team-only".to_owned(), "model-api".to_owned()];
        assert_eq!(names(&picks(&offered, Some(&list), &here, &[])), ["model-api", "team-only", "registry", "github"], "this profile's names first, a defined one before one that is not");

        let wants = vec![Scope::parse("POST https://api.example.org/v1/run").unwrap()];
        let asked = picks(&offered, Some(&list), &here, &wants);
        assert_eq!(names(&asked), ["model-api", "team-only", "registry", "github"]);
        let fits = |name: &str| asked.iter().find(|p| p.name == name).unwrap().fits;
        assert_eq!((fits("model-api"), fits("github"), fits("registry"), fits("team-only")), (Some(true), Some(false), Some(false), None));

        let wants = vec![Scope::parse("GET https://api.github.com/user").unwrap()];
        let asked = picks(&offered, Some(&list), &here, &wants);
        assert_eq!(names(&asked), ["github", "team-only", "model-api", "registry"], "what fits comes before what the profile names, and what is unknown before what does not fit");

        let github = asked.iter().find(|p| p.name == "github").unwrap();
        assert_eq!((github.description.as_str(), github.origin.as_deref(), github.here), ("GitHub", Some("builtin"), false));
        assert_eq!(github.state, Some(("unchecked".to_owned(), String::new())));
        let team = asked.iter().find(|p| p.name == "team-only").unwrap();
        assert_eq!((team.origin.clone(), team.state.clone(), team.used_by.clone(), team.here), (None, None, vec!["profile ci".to_owned()], true));

        let before_the_host_answered = picks(&[], None, &["kept".to_owned()], &wants);
        assert_eq!(names(&before_the_host_answered), ["kept"], "a name in the profile is kept whatever the host says");
    }

    #[test]
    fn a_credential_is_found_by_what_it_says_about_itself() {
        let pick = Pick {
            name: "github".into(),
            description: "The GitHub CLI's login".into(),
            scopes: vec!["https://api.github.com/**".into()],
            ..Pick::default()
        };
        assert!(pick.matches("") && pick.matches("  GIT ") && pick.matches("cli's login") && pick.matches("api.github"));
        assert!(!pick.matches("gitlab"));
    }

    #[test]
    fn an_option_says_what_it_is_and_who_uses_it() {
        let mut pick = Pick { name: "github".into(), origin: Some("builtin".into()), ..Pick::default() };
        assert_eq!((pick.says().as_str(), pick.allows().as_str()), ("built in", ""));
        pick.description = "GitHub".into();
        pick.here = true;
        pick.used_by = vec!["profile dev".into(), "profile ci".into(), "sandbox x".into()];
        pick.scopes = vec!["https://api.github.com/**".into(), "https://uploads.github.com/**".into(), "GET https://x.org/a".into()];
        assert_eq!(pick.says(), "GitHub · used in this profile · used by profile dev, profile ci and 1 more · built in");
        assert_eq!(pick.allows(), "https://api.github.com/** · https://uploads.github.com/** +1");
        pick.origin = Some("file".into());
        pick.scopes.truncate(2);
        assert_eq!(pick.allows(), "https://api.github.com/** · https://uploads.github.com/**");
        assert!(!pick.says().contains("built in"));
        pick.origin = None;
        assert!(pick.says().ends_with("not defined yet"));
        pick.description = "GitHub, through the login (`gh auth login`).".into();
        assert!(pick.says().starts_with("GitHub, through the login (gh auth login). · "));
    }

    #[test]
    fn the_scopes_of_a_credential_are_addresses_to_begin_with() {
        let scopes: Vec<String> = [
            "https://api.github.com/**",
            "GET|POST https://uploads.github.com/repos/*/releases",
            "https://*.example.org/**",
            "GET https://api.github.com/**",
            "https://api.github.com/**",
            "not a scope",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert_eq!(
            starts(&scopes),
            [
                (String::new(), "https://api.github.com/**".to_owned()),
                ("GET|POST".to_owned(), "https://uploads.github.com/repos/*/releases".to_owned()),
                ("GET".to_owned(), "https://api.github.com/**".to_owned()),
            ],
            "a wildcard host cannot be a call, and a repeat is offered once"
        );
        assert!(starts(&[]).is_empty());
    }
}
