//! The canonical form of a `network:` block.
//!
//! Authors write the readable forms: `mode: rules`, one string per rule, scalars where a list of one would do,
//! `any`, `call:` rules. The engine reads one canonical form, so everything that is not canonical is rewritten
//! here, before the strict parser sees it. The visual editor uses the same function, which is what keeps the two
//! editors saying the same thing.
use crate::credential;
use crate::diag::{closest, Diagnostic, Report, Severity};
use crate::pathpat::Pattern;
use crate::scope::{check_host, parse_methods, Scope};
use crate::target::{self, Target, ANY, TARGET_KEYS};
use serde_yaml::{Mapping, Value};
use std::collections::BTreeMap;

/// The modes to write in new files.
pub const MODES: [&str; 4] = ["none", "allowlist", "denylist", "rules"];
/// Other spellings of `rules`.
pub const RULES_ALIASES: [&str; 2] = ["advanced", "hybrid"];
/// Modes that still load, and that `cdsbx fmt --upgrade` rewrites to `rules`.
pub const LEGACY_MODES: [&str; 3] = ["brokered", "firewall", "services"];

pub fn is_rules(mode: &str) -> bool {
    mode == "rules" || RULES_ALIASES.contains(&mode)
}

/// Keys of a rule whose value may be written as a single item instead of a list.
const RULE_LISTS: [&str; 7] = ["domains", "destinations", "except", "ports", "methods", "paths", "peers"];

pub fn rule_has_shorthand(rule: &Mapping) -> bool {
    rule.contains_key("allow") || rule.contains_key("deny") || rule.contains_key("call")
}

fn listed(value: &mut Value) {
    if !value.is_sequence() && !value.is_null() {
        *value = Value::Sequence(vec![std::mem::take(value)]);
    }
}

/// Ports written as `"80,443"` are several ports.
fn split_ports(value: &mut Value) {
    if let Value::Sequence(items) = value {
        let mut all = Vec::with_capacity(items.len());
        for item in items.drain(..) {
            match item {
                Value::String(s) if s.contains(',') => {
                    all.extend(s.split(',').map(|p| {
                        let p = p.trim();
                        p.parse::<u64>().map_or_else(|_| Value::String(p.into()), |n| Value::Number(n.into()))
                    }));
                }
                other => all.push(other),
            }
        }
        *items = all;
    }
}

/// Lists written as single items, and `any` among the destinations, in the long form of a rule.
fn normalise_rule(rule: &mut Mapping) {
    for key in RULE_LISTS {
        if let Some(value) = rule.get_mut(key) {
            listed(value);
        }
    }
    if let Some(value) = rule.get_mut("ports") {
        split_ports(value);
    }
    if let Some(Value::Sequence(items)) = rule.get_mut("destinations") {
        if items.iter().any(|v| v.as_str().is_some_and(|s| s.eq_ignore_ascii_case("any"))) {
            let mut expanded: Vec<Value> = Vec::new();
            for item in items.drain(..) {
                if item.as_str().is_some_and(|s| s.eq_ignore_ascii_case("any")) {
                    for net in ANY {
                        if !expanded.iter().any(|v| v.as_str() == Some(net)) {
                            expanded.push(net.into());
                        }
                    }
                } else {
                    expanded.push(item);
                }
            }
            *items = expanded;
        }
    }
}

/// A rule written as `allow:` or `deny:` plus modifiers, in the long form the engine reads.
pub fn desugar(rule: &Mapping, at: &str) -> Result<Mapping, Diagnostic> {
    let fail = |code, path: &str, message: String| Diagnostic::new(Severity::Error, code, path, message);
    let (action, value) = match (rule.get("allow"), rule.get("deny")) {
        (Some(_), Some(_)) => {
            return Err(fail(
                "two-actions",
                at,
                "a rule either allows or denies; write two rules".into(),
            ))
        }
        (Some(v), None) => ("allow", v),
        (None, Some(v)) => ("deny", v),
        (None, None) => return Ok(rule.clone()),
    };
    let here = format!("{at}.{action}");
    let clash: Vec<&str> = ["action"]
        .into_iter()
        .chain(TARGET_KEYS)
        .filter(|k| rule.contains_key(*k))
        .collect();
    if !clash.is_empty() {
        return Err(fail(
            "shorthand-clash",
            &here,
            format!(
                "`{action}:` already says the protocol, hosts and ports; remove {}",
                clash.iter().map(|k| format!("`{k}`")).collect::<Vec<_>>().join(", ")
            ),
        ));
    }
    let texts: Vec<&str> = match value {
        Value::String(s) => vec![s.as_str()],
        Value::Sequence(items) => items
            .iter()
            .map(|v| v.as_str())
            .collect::<Option<_>>()
            .ok_or_else(|| fail("target-type", &here, "each target is a string such as https://api.example.org".into()))?,
        _ => {
            return Err(fail(
                "target-type",
                &here,
                "a target is a string such as https://api.example.org, or a list of them".into(),
            ))
        }
    };
    if texts.is_empty() {
        return Err(fail("target-empty", &here, "expected at least one target".into()));
    }
    let targets = texts
        .iter()
        .map(|t| Target::parse(t))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|m| fail("bad-target", &here, m))?;
    if action == "allow" {
        if let Some(t) = targets.iter().find(|t| t.scheme == target::Scheme::Any && matches!(t.host, target::Host::Name(_))) {
            return Err(fail(
                "bad-target",
                &here,
                format!("{} needs a protocol to allow: write https://… or tcp://…:PORT; `any://` only works in a `deny:`", t.format()),
            ));
        }
    }
    let expanded = target::expand(&targets).map_err(|m| fail("bad-target", &here, m))?;
    let mut long = Mapping::new();
    if let Some(name) = rule.get("name") {
        long.insert("name".into(), name.clone());
    }
    long.insert("action".into(), action.into());
    long.extend(expanded);
    for (k, v) in rule {
        if !matches!(k.as_str(), Some("allow" | "deny" | "name")) {
            long.insert(k.clone(), v.clone());
        }
    }
    normalise_rule(&mut long);
    Ok(long)
}

/// One address a call may reach: some methods on an exact host, at a path pattern, on port 443.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub methods: Vec<String>,
    pub host: String,
    pub path: Pattern,
}

impl Address {
    /// As the scope of a credential, to ask whether the credential allows it.
    pub fn scope(&self) -> Scope {
        Scope {
            methods: self.methods.clone(),
            host: self.host.clone(),
            path: self.path.clone(),
        }
    }

    /// The `METHODS https://HOST/PATH` line that says it.
    pub fn text(&self) -> String {
        self.scope().text()
    }
}

/// One `call:` rule, read: the addresses it names, and what they share.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    pub name: String,
    /// One or more, all on one host.
    pub addresses: Vec<Address>,
    pub credential: Option<String>,
    /// The query parameters the sandbox may add to any of the addresses.
    pub query: Vec<String>,
    /// Plain headers the host adds to requests to any of the addresses.
    pub send: BTreeMap<String, String>,
}

impl Call {
    /// The one host the addresses share.
    pub fn host(&self) -> &str {
        self.addresses.first().map_or("", |a| a.host.as_str())
    }

    /// What the call asks of its credential: one scope for each address.
    pub fn scopes(&self) -> Vec<Scope> {
        self.addresses.iter().map(Address::scope).collect()
    }
}

/// The keys of a call rule.
pub const CALL_KEYS: [&str; 5] = ["call", "as", "credential", "query", "send"];
/// The most addresses that one call names.
pub const MAX_ADDRESSES: usize = 32;
/// The most query parameters and headers that one call names.
pub const MAX_QUERY: usize = 16;
pub const MAX_SEND: usize = 8;
/// What to do about a [`call_conflict`].
pub const CALL_CONFLICT_HINT: &str = "calls that share a name share a host and a credential; use another name";

/// Why `call` cannot have the name of `first`, a call that came before it: calls that share a name are one service, so
/// they share a host and a credential.
pub fn call_conflict(first: &Call, call: &Call) -> Option<String> {
    (first.host() != call.host() || first.credential != call.credential).then(|| {
        format!(
            "`{}` already names calls to {} with {}",
            call.name,
            first.host(),
            first.credential.as_deref().map_or("no credential".to_owned(), |c| format!("credential `{c}`")),
        )
    })
}

fn hinted(mut d: Diagnostic, hint: &str) -> Diagnostic {
    d.hint(hint);
    d
}

/// Read one `METHODS https://HOST/PATH` address of a call, written at `at`. The error says what to write instead.
pub fn parse_address(text: &str, at: &str) -> Result<Address, Diagnostic> {
    let fail = |message: String| Diagnostic::new(Severity::Error, "bad-call", at, message);
    let (method_text, url) = text
        .trim()
        .split_once(char::is_whitespace)
        .map(|(m, u)| (m.trim(), u.trim()))
        .ok_or_else(|| fail("write the method and the URL: `call: GET|POST https://api.example.org/v1/**`".into()))?;
    let methods = parse_methods(method_text).map_err(&fail)?;
    let rest = url.strip_prefix("https://").ok_or_else(|| fail("a call is an https:// URL".into()))?;
    let (host, path) = rest.find('/').map_or((rest, "/"), |i| (&rest[..i], &rest[i..]));
    if host.contains('*') {
        return Err(fail("a call names one exact host; only the path takes `*` and `**`".into()));
    }
    check_host(host).map_err(&fail)?;
    let path = Pattern::parse(path).map_err(&fail)?;
    Ok(Address {
        methods,
        host: host.to_owned(),
        path,
    })
}

/// Read a `call:` rule. The error says what to write instead.
pub fn parse_call(rule: &Mapping, at: &str) -> Result<Call, Diagnostic> {
    let fail = |path: String, message: String| Diagnostic::new(Severity::Error, "bad-call", path, message);
    let here = format!("{at}.call");
    for key in rule.keys().filter_map(Value::as_str) {
        if key == "bearer" {
            return Err(hinted(
                fail(format!("{at}.bearer"), "`bearer` is gone: a call names a credential".into()),
                "write `credential: github`; the host keeps the secret and says where it may go",
            ));
        }
        if !CALL_KEYS.contains(&key) {
            return Err(fail(
                format!("{at}.{key}"),
                format!("`{key}` does not apply to a call; a call takes {}", CALL_KEYS.join(", ")),
            ));
        }
    }
    let entries: Vec<(String, &str)> = match rule.get("call") {
        Some(Value::String(text)) => vec![(here.clone(), text.as_str())],
        Some(Value::Sequence(items)) => {
            if items.is_empty() || items.len() > MAX_ADDRESSES {
                return Err(fail(here, format!("a call names 1 to {MAX_ADDRESSES} addresses")));
            }
            let mut entries = Vec::with_capacity(items.len());
            for (i, item) in items.iter().enumerate() {
                let path = format!("{here}[{i}]");
                let text = item
                    .as_str()
                    .ok_or_else(|| fail(path.clone(), "an address is text: `GET|POST https://api.example.org/v1/**`".into()))?;
                entries.push((path, text));
            }
            entries
        }
        _ => {
            return Err(fail(
                here,
                "write the request as `call: GET https://api.example.org/v1/**`, or several as a list".into(),
            ))
        }
    };
    let mut addresses: Vec<Address> = Vec::with_capacity(entries.len());
    for (path, text) in &entries {
        let address = parse_address(text, path)?;
        if let Some(first) = addresses.first().filter(|first| first.host != address.host) {
            return Err(hinted(
                Diagnostic::new(
                    Severity::Error,
                    "call-host",
                    path.clone(),
                    format!("a call has one host: this one is {}, the first is {}", address.host, first.host),
                ),
                "write a second call for the other host; the sandbox gets one base URL, CDSBX_NAME_BASE, for each call",
            ));
        }
        addresses.push(address);
    }
    let name = rule
        .get("as")
        .and_then(Value::as_str)
        .ok_or_else(|| fail(format!("{at}.as"), "name the call with `as:`; the sandbox gets it as the variable CDSBX_NAME_BASE".into()))?;
    if name.is_empty() || name.len() > 48 || !name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_') {
        return Err(fail(
            format!("{at}.as"),
            format!("{name:?} is not a name; use A-Z, 0-9 and _, for example MODEL (the sandbox gets CDSBX_MODEL_BASE)"),
        ));
    }
    let credential = match rule.get("credential") {
        None => None,
        Some(Value::String(name)) => {
            credential::check_name(name).map_err(|m| fail(format!("{at}.credential"), m))?;
            Some(name.clone())
        }
        Some(_) => return Err(fail(format!("{at}.credential"), "a credential is named by text, such as `github`".into())),
    };
    let mut query = Vec::new();
    if let Some(value) = rule.get("query") {
        let items: Vec<&Value> = match value {
            Value::Sequence(items) => items.iter().collect(),
            single => vec![single],
        };
        for item in items {
            let word = item.as_str().filter(|w| {
                (1..=64).contains(&w.len()) && w.bytes().all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
            });
            let word = word.ok_or_else(|| fail(format!("{at}.query"), "a query parameter is a name of letters, digits and `. _ ~ -`".into()))?;
            if !query.iter().any(|q| q == word) {
                query.push(word.to_owned());
            }
        }
        if query.len() > MAX_QUERY {
            return Err(fail(format!("{at}.query"), format!("at most {MAX_QUERY} query parameters")));
        }
    }
    let mut send = BTreeMap::new();
    if let Some(value) = rule.get("send") {
        let Value::Mapping(map) = value else {
            return Err(fail(format!("{at}.send"), "`send` is a mapping of header names to values: `send: {Accept: application/json}`".into()));
        };
        for (key, value) in map {
            let name = key.as_str().unwrap_or_default();
            let value = match value {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                _ => return Err(fail(format!("{at}.send.{name}"), "a header value is text; quote it if it is a number or a date".into())),
            };
            credential::check_static_header(name, &value).map_err(|m| fail(format!("{at}.send.{name}"), m))?;
            let clash = send.keys().any(|k: &String| k.eq_ignore_ascii_case(name));
            if clash {
                return Err(fail(format!("{at}.send.{name}"), format!("`{name}` is there twice")));
            }
            send.insert(name.to_owned(), value);
        }
        if send.len() > MAX_SEND {
            return Err(fail(format!("{at}.send"), format!("at most {MAX_SEND} headers")));
        }
    }
    Ok(Call {
        name: name.to_owned(),
        addresses,
        credential,
        query,
        send,
    })
}

/// The calls that share a name, as the one service the engine runs: each address of each call is an operation.
fn service(calls: &[Call]) -> Mapping {
    let first = &calls[0];
    let mut service = Mapping::new();
    service.insert("name".into(), first.name.clone().into());
    service.insert("domain".into(), first.host().into());
    if let Some(credential) = &first.credential {
        service.insert("credential".into(), credential.clone().into());
    }
    let operations = calls
        .iter()
        .flat_map(|call| call.addresses.iter().map(move |address| (call, address)))
        .map(|(call, address)| {
            let mut op = Mapping::new();
            op.insert("methods".into(), Value::Sequence(address.methods.iter().map(|m| m.clone().into()).collect()));
            op.insert("path".into(), address.path.as_str().into());
            if !call.query.is_empty() {
                op.insert("query".into(), Value::Sequence(call.query.iter().map(|q| q.clone().into()).collect()));
            }
            if !call.send.is_empty() {
                let mut headers = Mapping::new();
                for (name, value) in &call.send {
                    headers.insert(name.clone().into(), value.clone().into());
                }
                op.insert("send".into(), Value::Mapping(headers));
            }
            Value::Mapping(op)
        })
        .collect();
    service.insert("operations".into(), Value::Sequence(operations));
    service
}

/// `inject:` names a credential; the host decides how it is sent.
fn check_inject(value: &Value, at: &str) -> Result<(), Diagnostic> {
    let fail = |path: String, message: String| Diagnostic::new(Severity::Error, "bad-inject", path, message);
    let Value::Mapping(map) = value else {
        return Err(fail(at.to_owned(), "`inject` is a mapping: `inject: {credential: github}`".into()));
    };
    for key in map.keys().filter_map(Value::as_str) {
        if matches!(key, "bearer" | "header") {
            return Err(hinted(
                fail(format!("{at}.{key}"), format!("`{key}` is gone from `inject`: name a credential")),
                "write `inject: {credential: github}`; the credential says how the secret is sent and where",
            ));
        }
        if key != "credential" {
            return Err(fail(format!("{at}.{key}"), format!("`{key}` does not apply to `inject`; it takes only `credential`")));
        }
    }
    match map.get("credential") {
        Some(Value::String(name)) => credential::check_name(name).map_err(|m| fail(format!("{at}.credential"), m)),
        _ => Err(fail(at.to_owned(), "name the credential: `inject: {credential: github}`".into())),
    }
}

/// Rewrite `value` (a network block) to the canonical form and report what was wrong or deprecated.
///
/// Errors stop the policy from loading; warnings do not.
pub fn canonicalize(value: &mut Value, at: &str) -> Report {
    let mut report = Report::default();
    let Some(map) = value.as_mapping_mut() else {
        report.error("not-a-mapping", at, "the network block is a mapping with a `mode`")
            .hint("for example `mode: allowlist` and `domains: [api.example.org]`");
        return report;
    };
    let mut rules_mode = false;
    let mode = map.get("mode").cloned();
    match &mode {
        None => {}
        Some(Value::String(mode)) => match mode.as_str() {
            m if is_rules(m) => {
                rules_mode = true;
                map.insert("mode".into(), "hybrid".into());
            }
            m @ ("brokered" | "firewall" | "services") => {
                let instead = if m == "services" {
                    "`call:` rules in `mode: rules`"
                } else {
                    "`mode: rules`"
                };
                report
                    .warning("deprecated-mode", &format!("{at}.mode"), format!("`{m}` is replaced by {instead}"))
                    .hint("`cdsbx fmt --write` rewrites the file");
            }
            "none" | "allowlist" | "denylist" => {}
            other => {
                let known = MODES.iter().chain(&LEGACY_MODES).chain(&RULES_ALIASES).copied();
                let mut d = Diagnostic::new(
                    Severity::Error,
                    "unknown-mode",
                    format!("{at}.mode"),
                    format!("unknown variant `{other}`; use one of: {}", MODES.join(", ")),
                );
                if let Some(c) = closest(other, known) {
                    d.hint(format!("did you mean `{}`?", if is_rules(c) { "rules" } else { c }));
                }
                report.push(d);
            }
        },
        Some(_) => {
            report.error("mode-type", &format!("{at}.mode"), format!("mode is one of: {}", MODES.join(", ")));
        }
    }
    if let Some(domains) = map.get_mut("domains") {
        listed(domains);
    }
    // `dns` is off, policy or open everywhere. Rules mode reads those words; the firewall mode reads a boolean.
    let firewall = matches!(&mode, Some(Value::String(m)) if m == "firewall");
    let dns = match map.get("dns") {
        Some(Value::Bool(on)) if rules_mode => Some(Value::from(if *on { "open" } else { "off" })),
        Some(Value::String(word)) if firewall => match word.as_str() {
            "open" => Some(Value::Bool(true)),
            "off" => Some(Value::Bool(false)),
            "policy" => {
                report
                    .error("dns-policy", &format!("{at}.dns"), "`dns: policy` needs `mode: rules`: only the broker can answer from the rules")
                    .hint("`cdsbx fmt --write` rewrites a firewall policy to `mode: rules`");
                None
            }
            _ => None,
        },
        _ => None,
    };
    if let Some(dns) = dns {
        map.insert("dns".into(), dns);
    }
    if rules_mode && map.get("default").and_then(Value::as_str) == Some("allow") {
        report
            .error("default-allow", &format!("{at}.default"), "rules mode denies everything that no rule allows; `default: allow` does not exist here")
            .hint("write `allow: any` as a rule to open every address, and add deny rules for the exceptions");
    }
    let mut calls: Vec<(String, Call)> = Vec::new();
    if let Some(rules) = map.get_mut("rules") {
        match rules {
            Value::Sequence(items) => {
                let mut kept = Vec::with_capacity(items.len());
                for (i, item) in items.drain(..).enumerate() {
                    let here = format!("{at}.rules[{i}]");
                    let mut rule = match item {
                        Value::Mapping(rule) => rule,
                        other => {
                            report.error("rule-type", &here, "a rule is a mapping, for example `allow: https://api.example.org`");
                            kept.push(other);
                            continue;
                        }
                    };
                    if rules_mode && rule.contains_key("call") {
                        match parse_call(&rule, &here) {
                            Ok(call) => calls.push((here, call)),
                            Err(d) => report.push(d),
                        }
                        continue;
                    }
                    if let Some(inject) = rule.get("inject") {
                        if let Err(d) = check_inject(inject, &format!("{here}.inject")) {
                            report.push(d);
                        }
                    }
                    if rules_mode && rule_has_shorthand(&rule) {
                        match desugar(&rule, &here) {
                            Ok(long) => rule = long,
                            Err(d) => report.push(d),
                        }
                    } else {
                        normalise_rule(&mut rule);
                    }
                    kept.push(Value::Mapping(rule));
                }
                *items = kept;
            }
            _ => {
                report.error("rules-type", &format!("{at}.rules"), "rules is a list");
            }
        }
    }
    // Calls with the same name are one service with several operations.
    let mut services = Vec::new();
    let mut groups: Vec<Vec<Call>> = Vec::new();
    for (here, call) in calls {
        match groups.iter_mut().find(|g| g[0].name == call.name) {
            Some(group) => match call_conflict(&group[0], &call) {
                Some(message) => {
                    report.error("call-conflict", &format!("{here}.as"), message).hint(CALL_CONFLICT_HINT);
                }
                None => group.push(call),
            },
            None => groups.push(vec![call]),
        }
    }
    services.extend(groups.iter().map(|g| Value::Mapping(service(g))));
    if !services.is_empty() {
        let others = map
            .get("rules")
            .and_then(Value::as_sequence)
            .is_some_and(|r| !r.is_empty())
            || map.contains_key("domains");
        if others {
            report
                .error("calls-with-rules", &format!("{at}.rules"), "call rules cannot share a policy with allow or deny rules yet")
                .hint("a call-only policy gives the sandbox no network except the calls; keep the calls in their own sandbox");
        } else {
            // Calls are always default-deny, so `default: deny` says nothing new; any other option is not theirs.
            if map.get("default").and_then(Value::as_str) == Some("deny") {
                map.remove("default");
            }
            let stray = map.keys().filter_map(Value::as_str).find(|k| !matches!(*k, "mode" | "rules")).map(str::to_owned);
            if let Some(key) = stray {
                report
                    .error("calls-with-options", &format!("{at}.{key}"), format!("a policy of calls takes no `{key}`"))
                    .hint("a call-only policy is just `mode: rules` and the calls");
            }
            map.remove("rules");
            map.insert("mode".into(), "services".into());
            map.insert("services".into(), Value::Sequence(services));
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canonical(text: &str) -> (Value, Report) {
        let mut value = serde_yaml::from_str(text).unwrap();
        let report = canonicalize(&mut value, "network");
        (value, report)
    }

    fn same(a: &str, b: &str) {
        let (a, ra) = canonical(a);
        let (b, rb) = canonical(b);
        assert!(!ra.has_errors() && !rb.has_errors(), "{ra:?} {rb:?}");
        assert_eq!(a, b);
    }

    #[test]
    fn rules_hybrid_and_advanced_are_one_mode() {
        let (value, report) = canonical("mode: rules\nrules: []");
        assert!(report.items.is_empty());
        assert_eq!(value["mode"], "hybrid");
        same("mode: advanced\ndomains: a.org", "mode: hybrid\ndomains: [a.org]");
    }

    #[test]
    fn shorthand_rules_equal_their_long_form() {
        same(
            "mode: rules\nrules:\n  - allow: https://api.github.com\n    methods: GET\n  - name: db\n    deny: tcp://10.0.0.0/8:5432,5433",
            "mode: hybrid\nrules:\n  - {action: allow, protocol: https, domains: [api.github.com], methods: [GET]}\n  - {name: db, action: deny, protocol: tcp, destinations: [10.0.0.0/8], ports: [5432, 5433]}",
        );
        same(
            "mode: rules\nrules: [{allow: any}]",
            "mode: hybrid\nrules: [{action: allow, destinations: [0.0.0.0/0, '::/0']}]",
        );
        same(
            "mode: rules\nrules: [{action: allow, protocol: tcp, destinations: any, ports: '80,443'}]",
            "mode: hybrid\nrules: [{action: allow, protocol: tcp, destinations: [0.0.0.0/0, '::/0'], ports: [80, 443]}]",
        );
    }

    #[test]
    fn mistakes_name_the_rule_and_say_what_to_write() {
        for (text, code, needle) in [
            ("mode: rules\ndefault: allow", "default-allow", "allow: any"),
            ("mode: rules\nrules: [{allow: https://a.org, deny: https://b.org}]", "two-actions", "two rules"),
            ("mode: rules\nrules: [{allow: https://a.org, protocol: https}]", "shorthand-clash", "remove `protocol`"),
            ("mode: rules\nrules: [{allow: a.org}]", "bad-target", "expected a URL"),
            ("mode: rules\nrules: [{allow: [https://a.org, tcp://b.org:22]}]", "bad-target", "separate rules"),
            ("mode: rulez", "unknown-mode", "did you mean `rules`"),
            ("mode: rules\nrules: [{call: POST https://api.example.org/v1/run}]", "bad-call", "as:"),
            ("mode: rules\nrules: [{call: POST https://a.org/x, as: M, paths: [/x]}]", "bad-call", "does not apply"),
            ("mode: rules\nrules: [{call: POST https://a.org/x, as: M, bearer: dev}]", "bad-call", "`bearer` is gone"),
            ("mode: rules\nrules: [{call: TRACE https://a.org/x, as: M}]", "bad-call", "not a method"),
            ("mode: rules\nrules: [{call: GET https://a.org/x, as: model}]", "bad-call", "is not a name"),
            ("mode: rules\nrules: [{call: GET https://*.a.org/x, as: M}]", "bad-call", "one exact host"),
            ("mode: rules\nrules: [{call: GET https://A.org/x, as: M}]", "bad-call", "lowercase"),
            ("mode: rules\nrules: [{call: GET https://a.org/x*, as: M}]", "bad-call", "whole segment"),
            ("mode: rules\nrules: [{call: GET https://a.org/x?y=1, as: M}]", "bad-call", "no `?`"),
            ("mode: rules\nrules: [{call: GET https://a.org/x, as: M, credential: Work}]", "bad-call", "not a credential name"),
            ("mode: rules\nrules: [{call: GET https://a.org/x, as: M, query: 'a b'}]", "bad-call", "a query parameter"),
            ("mode: rules\nrules: [{call: GET https://a.org/x, as: M, send: {Authorization: abc}}]", "bad-call", "secret"),
            ("mode: rules\nrules: [{call: GET https://a.org/x, as: M, send: {Accept: [a]}}]", "bad-call", "header value is text"),
            ("mode: rules\nrules: [{call: GET https://a.org/x, as: M},{call: GET https://b.org/x, as: M}]", "call-conflict", "share a host"),
            ("mode: rules\nrules: [{call: GET https://a.org/x, as: M, credential: a},{call: GET https://a.org/y, as: M}]", "call-conflict", "credential `a`"),
            ("mode: rules\nrules: [{call: [GET https://a.org/x, GET https://b.org/x], as: M}]", "call-host", "one host"),
            ("mode: rules\nrules: [{call: [], as: M}]", "bad-call", "1 to 32 addresses"),
            ("mode: rules\nrules: [{call: [GET https://a.org/x, 5], as: M}]", "bad-call", "an address is text"),
            ("mode: rules\nrules: [{call: {a: b}, as: M}]", "bad-call", "or several as a list"),
            ("mode: rules\nrules: [{call: [GET https://a.org/x, TRACE https://a.org/y], as: M}]", "bad-call", "not a method"),
            ("mode: rules\nrules: [{allow: https://a.org, inspect: true, inject: {bearer: work}}]", "bad-inject", "name a credential"),
            ("mode: rules\nrules: [{allow: https://a.org, inspect: true, inject: {header: Authorization, credential: work}}]", "bad-inject", "`header` is gone"),
            ("mode: rules\nrules: [{allow: https://a.org, inspect: true, inject: {credential: Work}}]", "bad-inject", "not a credential name"),
            ("mode: rules\nrules: [{allow: https://a.org, inspect: true, inject: work}]", "bad-inject", "is a mapping"),
            ("mode: rules\nrules: [{allow: https://a.org, inspect: true, inject: {}}]", "bad-inject", "name the credential"),
            ("mode: rules\ndomains: [a.org]\nrules: [{call: GET https://a.org/x, as: M}]", "calls-with-rules", "own sandbox"),
            ("mode: rules\ndns: open\nrules: [{call: GET https://a.org/x, as: M}]", "calls-with-options", "just `mode: rules`"),
        ] {
            let (_, report) = canonical(text);
            let found = report.items.iter().find(|d| d.code == code).unwrap_or_else(|| panic!("{text}: {report:?}"));
            assert!(found.text().contains(needle), "{}", found.text());
            if !matches!(code, "unknown-mode" | "default-allow" | "calls-with-rules" | "calls-with-options") {
                assert!(found.path.starts_with("network.rules["), "{}", found.path);
            }
        }
    }

    #[test]
    fn calls_become_services() {
        let (value, report) = canonical("mode: rules\ndefault: deny\nrules:\n  - call: post https://api.example.org/v1/run\n    as: MODEL\n    credential: dev");
        assert!(report.items.is_empty(), "{report:?}");
        let expected: Value = serde_yaml::from_str(
            "{mode: services, services: [{name: MODEL, domain: api.example.org, credential: dev, operations: [{methods: [POST], path: /v1/run}]}]}",
        )
        .unwrap();
        assert_eq!(value, expected);
    }

    #[test]
    fn calls_with_one_name_are_one_service_with_many_operations() {
        let (value, report) = canonical(
            "mode: rules\nrules:\n  - call: GET https://api.github.com/user\n    as: GITHUB\n    credential: github\n  - call: GET|POST https://api.github.com/repos/*/*/issues/**\n    as: GITHUB\n    credential: github\n    query: [state, per_page]\n    send: {Accept: application/vnd.github+json, X-GitHub-Api-Version: '2022-11-28'}\n  - call: GET https://api.example.org/v1/models\n    as: MODELS",
        );
        assert!(report.items.is_empty(), "{report:?}");
        let expected: Value = serde_yaml::from_str(
            "{mode: services, services: [
              {name: GITHUB, domain: api.github.com, credential: github, operations: [
                {methods: [GET], path: /user},
                {methods: [GET, POST], path: '/repos/*/*/issues/**', query: [state, per_page],
                 send: {Accept: application/vnd.github+json, X-GitHub-Api-Version: '2022-11-28'}}]},
              {name: MODELS, domain: api.example.org, operations: [{methods: [GET], path: /v1/models}]}]}",
        )
        .unwrap();
        assert_eq!(value, expected);
    }

    #[test]
    fn a_call_reads_into_its_parts() {
        let rule: Mapping = serde_yaml::from_str("{call: 'post|get https://api.example.org', as: M, query: page, credential: k}").unwrap();
        let call = parse_call(&rule, "r").unwrap();
        let [address] = call.addresses.as_slice() else { panic!("one address: {call:?}") };
        assert_eq!(
            (address.methods.as_slice(), address.host.as_str(), address.path.as_str()),
            (&["GET".to_owned(), "POST".to_owned()][..], "api.example.org", "/")
        );
        assert_eq!(address.text(), "GET|POST https://api.example.org/");
        assert_eq!((call.query, call.credential.as_deref()), (vec!["page".to_owned()], Some("k")));
    }

    #[test]
    fn a_call_names_one_address_or_a_list_of_them() {
        let (value, report) = canonical(
            "mode: rules\nrules:\n  - call:\n      - GET|POST https://api.github.com/repos/*/*/issues/**\n      - GET https://api.github.com/user\n    as: GITHUB\n    credential: github\n    query: [page]\n    send: {Accept: application/vnd.github+json}",
        );
        assert!(report.items.is_empty(), "{report:?}");
        let expected: Value = serde_yaml::from_str(
            "{mode: services, services: [{name: GITHUB, domain: api.github.com, credential: github, operations: [
                {methods: [GET, POST], path: '/repos/*/*/issues/**', query: [page], send: {Accept: application/vnd.github+json}},
                {methods: [GET], path: /user, query: [page], send: {Accept: application/vnd.github+json}}]}]}",
        )
        .unwrap();
        assert_eq!(value, expected);
        // A list of one is the address alone, and a list is the same as one rule for each address.
        same("mode: rules\nrules: [{call: [GET https://a.org/x], as: M}]", "mode: rules\nrules: [{call: GET https://a.org/x, as: M}]");
        same(
            "mode: rules\nrules: [{call: [GET https://a.org/x, POST https://a.org/y], as: M, credential: k}]",
            "mode: rules\nrules: [{call: GET https://a.org/x, as: M, credential: k}, {call: POST https://a.org/y, as: M, credential: k}]",
        );
    }

    #[test]
    fn a_mistake_in_a_list_points_at_its_entry() {
        for (text, path) in [
            ("mode: rules\nrules: [{call: [GET https://a.org/x, TRACE https://a.org/y], as: M}]", "network.rules[0].call[1]"),
            ("mode: rules\nrules: [{call: [GET https://a.org/x, GET https://b.org/x], as: M}]", "network.rules[0].call[1]"),
            ("mode: rules\nrules: [{call: [GET https://a.org/x, 5], as: M}]", "network.rules[0].call[1]"),
            ("mode: rules\nrules: [{call: TRACE https://a.org/x, as: M}]", "network.rules[0].call"),
        ] {
            let (_, report) = canonical(text);
            assert_eq!(report.items[0].path, path, "{text}");
        }
    }

    #[test]
    fn dns_is_off_policy_or_open_in_every_mode() {
        same("mode: rules\ndns: true", "mode: hybrid\ndns: open");
        same("mode: rules\ndns: false", "mode: hybrid\ndns: off");
        let (value, _) = canonical("mode: firewall\ndns: open");
        assert_eq!(value["dns"], Value::Bool(true));
        let (value, _) = canonical("mode: firewall\ndns: off");
        assert_eq!(value["dns"], Value::Bool(false));
        let (_, report) = canonical("mode: firewall\ndns: policy");
        assert_eq!(report.first_error().map(|d| d.code), Some("dns-policy"));
    }

    #[test]
    fn retired_modes_load_with_a_warning() {
        for mode in ["brokered", "firewall"] {
            let (value, report) = canonical(&format!("mode: {mode}\ndomains: a.org"));
            assert_eq!(value["mode"], mode);
            assert_eq!(report.items[0].code, "deprecated-mode");
            assert_eq!(report.items[0].severity, Severity::Warning);
        }
    }
}
