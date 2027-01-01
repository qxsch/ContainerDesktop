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

thread_local! {
    /// The names the host last offered, as the editors read them.
    static OFFERED: RefCell<Vec<CredentialSuggestion>> = const { RefCell::new(Vec::new()) };
    /// The providers of the host, as the editor of `credentials.yaml` offers them.
    static PROVIDERS: RefCell<Vec<(String, String)>> = const { RefCell::new(Vec::new()) };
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

/// Asks for what the host offers and keeps it, for the page and for the hints of the editors.
pub async fn load(store: Store) -> Result<Credentials, String> {
    let reply = ask(CredentialAction::List).await?;
    keep_providers(&reply.providers);
    if store.credentials.with_untracked(|old| old.as_ref() != Some(&reply)) {
        store.credentials.set(Some(reply.clone()));
    }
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

/// What the host's list says about the credential `name` for rules that want to send `wants`: not defined, no secret
/// yet, or not allowing the request.
pub fn check(name: &str, wants: &[Scope], list: &Credentials) -> Vec<Note> {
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
    let allowed: Vec<Scope> = item.scopes.iter().filter_map(|s| Scope::parse(s).ok()).collect();
    for want in wants {
        if let Some(refused) = uncovered(&allowed, want) {
            notes.push(Note {
                warning: true,
                text: format!("Credential {name} does not allow {}, so the host refuses these requests.", refused.text()),
            });
        }
    }
    notes
}

/// What a call asks of its credential: its methods on its host and path. Nothing while the address is not one yet.
pub fn wants_of(call: &Call) -> Vec<Scope> {
    let Ok(path) = Pattern::parse(call.path()) else { return Vec::new() };
    if call.host().is_empty() {
        return Vec::new();
    }
    vec![Scope { methods: call.methods().into_iter().map(String::from).collect(), host: call.host().to_owned(), path }]
}

/// What the list says about the credential of a call.
pub fn call_notes(call: &Call, list: &Credentials) -> Vec<Note> {
    check(&call.credential, &wants_of(call), list)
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
    check(&rule.inject, &wants_of_rule(rule), list)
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
/// out), or the first reason it does not.
pub fn tries(call: &Call, request: &str) -> Result<(), String> {
    let request = request.trim();
    let (method, url) = match request.split_once(char::is_whitespace) {
        Some((first, rest)) if !first.contains("://") => (first.to_ascii_uppercase(), rest.trim()),
        _ => ("GET".to_owned(), request),
    };
    let rest = url.strip_prefix("https://").ok_or("write the request as METHOD https://host/path")?;
    let (host, target) = rest.find(['/', '?']).map_or((rest, "/"), |at| (&rest[..at], &rest[at..]));
    let target = if target.starts_with('?') { format!("/{target}") } else { target.to_owned() };
    let methods = call.methods();
    if methods.is_empty() {
        return Err("choose the methods of the call first".into());
    }
    if !methods.contains(&method.as_str()) {
        return Err(format!("{method} is not one of the methods of this call: {}", methods.join(", ")));
    }
    if !host.eq_ignore_ascii_case(call.host()) {
        return Err(format!("the call is for {}, not {host}", call.host()));
    }
    let pattern = Pattern::parse(call.path()).map_err(|e| format!("the path of the call is not valid yet: {e}"))?;
    let path = cdsbx_spec::pathpat::canonical(&target).ok_or("the host refuses this path: it is ambiguous or not absolute")?;
    if !pattern.matches(&path) {
        return Err(format!("{path} does not match {pattern}"));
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

#[cfg(test)]
mod tests {
    use super::*;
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
        call.method = method.into();
        call.url = url.into();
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
        assert_eq!(tries(&issues, &format!("GET https://api.github.com{}", example_of(issues.path()))), Ok(()), "the hint passes");
        let exact = call("GET", "https://a.org/v1/models", "");
        assert_eq!(tries(&exact, "GET https://a.org"), Err("/ does not match /v1/models".into()), "a host alone asks for /");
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
        let notes = rule_notes(&model, &list);
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(notes[0].text.contains("does not allow POST https://api.example.org/v1/**"), "{notes:?}");
        assert!(notes[1].text.contains("GET|POST https://*.example.net/v1/**"), "{notes:?}");
        let open = rule("{allow: 'https://api.example.org', inspect: true, inject: {credential: reader}}");
        assert_eq!(wants(&open), ["https://api.example.org/**"], "no methods and no paths ask for everything");
        let sets = rule("{action: allow, protocol: https, domains: ['$corp'], inspect: true, inject: {credential: reader}}");
        assert_eq!(wants(&sets), Vec::<String>::new(), "a set is the host's to read");
        let head = rule("{action: allow, protocol: https, domains: [api.example.org], inspect: true, methods: [HEAD], inject: {credential: reader}}");
        assert_eq!(wants(&head), Vec::<String>::new(), "a method that no credential covers asks nothing of it");
        assert!(rule_notes(&rule("{allow: 'https://api.example.org', inspect: true}"), &list).is_empty(), "no credential, nothing to say");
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
        let narrow = call_notes(&call("GET|POST", "https://api.example.org/v1/run", "reader"), &list);
        assert_eq!(narrow.len(), 1, "{narrow:?}");
        assert_eq!(narrow[0].text, "Credential reader does not allow POST https://api.example.org/v1/run, so the host refuses these requests.");
        let elsewhere = call_notes(&call("GET", "https://api.example.org/v2/run", "reader"), &list);
        assert!(elsewhere[0].text.contains("GET https://api.example.org/v2/run"), "{elsewhere:?}");
        let empty = call_notes(&call("GET", "https://api.example.org/x", "empty"), &list);
        assert_eq!(empty[0].text, "Credential empty: store it with cdsbx credential set empty");
        let broken = Credentials { broken: Some("line 3".into()), ..Credentials::default() };
        assert!(call_notes(&call("GET", "https://api.example.org/x", "github"), &broken)[0].text.contains("line 3"));
    }
}
