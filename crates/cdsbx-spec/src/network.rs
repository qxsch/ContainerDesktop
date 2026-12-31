//! The canonical form of a `network:` block.
//!
//! Authors write the readable forms: `mode: rules`, one string per rule, scalars where a list of one would do,
//! `any`, `call:` rules. The engine reads one canonical form, so everything that is not canonical is rewritten
//! here, before the strict parser sees it. The visual editor uses the same function, which is what keeps the two
//! editors saying the same thing.
use crate::diag::{closest, Diagnostic, Report, Severity};
use crate::target::{self, Target, ANY, TARGET_KEYS};
use serde_yaml::{Mapping, Value};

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

/// A `call:` rule as the service the engine runs.
pub fn call(rule: &Mapping, at: &str) -> Result<Mapping, Diagnostic> {
    let fail = |path: String, message: String| Diagnostic::new(Severity::Error, "bad-call", path, message);
    let here = format!("{at}.call");
    for key in rule.keys().filter_map(Value::as_str) {
        if !matches!(key, "call" | "as" | "bearer") {
            return Err(fail(
                format!("{at}.{key}"),
                format!("`{key}` does not apply to a call; a call is one fixed request: call, as and bearer"),
            ));
        }
    }
    let text = rule
        .get("call")
        .and_then(Value::as_str)
        .ok_or_else(|| fail(here.clone(), "write the request as `call: POST https://api.example.org/v1/run`".into()))?;
    let (method, url) = text
        .split_once(char::is_whitespace)
        .map(|(m, u)| (m.trim(), u.trim()))
        .ok_or_else(|| fail(here.clone(), "write the method and the URL: `call: POST https://api.example.org/v1/run`".into()))?;
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| fail(here.clone(), "a call is an exact https:// URL".into()))?;
    let (domain, path) = rest.split_once('/').map_or((rest, ""), |(d, p)| (d, p));
    if domain.is_empty() || domain.contains(':') || path.contains(['?', '#']) {
        return Err(fail(
            here,
            "use an exact host and path without a port or a query".into(),
        ));
    }
    let name = rule
        .get("as")
        .and_then(Value::as_str)
        .ok_or_else(|| fail(format!("{at}.as"), "name the call with `as:`; the sandbox gets it as the variable CDSBX_NAME_URL".into()))?;
    if name.is_empty() || name.len() > 48 || !name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_') {
        return Err(fail(
            format!("{at}.as"),
            format!("{name:?} is not a name; use A-Z, 0-9 and _, for example MODEL (the sandbox gets CDSBX_MODEL_URL)"),
        ));
    }
    if !matches!(method.to_ascii_uppercase().as_str(), "GET" | "POST") {
        return Err(fail(here, format!("a call is a GET or a POST, not {method:?}")));
    }
    if domain.contains('*') || domain != domain.to_ascii_lowercase() {
        return Err(fail(here, "a call needs one exact, lowercase host name".into()));
    }
    if path.contains("//")
        || path.split('/').any(|s| matches!(s, "." | ".."))
        || !path.bytes().all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b))
    {
        return Err(fail(here, "use an exact path of letters, digits, `/`, `_`, `-` and `.`".into()));
    }
    let mut service = Mapping::new();
    service.insert("name".into(), name.into());
    service.insert("domain".into(), domain.into());
    service.insert("path".into(), format!("/{path}").into());
    service.insert("method".into(), method.to_ascii_uppercase().into());
    if let Some(bearer) = rule.get("bearer") {
        service.insert("bearer".into(), bearer.clone());
    }
    Ok(service)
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
    let mut services = Vec::new();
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
                        match call(&rule, &here) {
                            Ok(service) => services.push(Value::Mapping(service)),
                            Err(d) => report.push(d),
                        }
                        continue;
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
            ("mode: rules\nrules: [{call: DELETE https://a.org/x, as: M}]", "bad-call", "GET or a POST"),
            ("mode: rules\nrules: [{call: GET https://a.org/x, as: model}]", "bad-call", "is not a name"),
            ("mode: rules\nrules: [{call: GET https://*.a.org/x, as: M}]", "bad-call", "exact, lowercase"),
            ("mode: rules\ndomains: [a.org]\nrules: [{call: GET https://a.org/x, as: M}]", "calls-with-rules", "own sandbox"),
            ("mode: rules\ndns: open\nrules: [{call: GET https://a.org/x, as: M}]", "calls-with-options", "just `mode: rules`"),
        ] {
            let (_, report) = canonical(text);
            let found = report.items.iter().find(|d| d.code == code).unwrap_or_else(|| panic!("{text}: {report:?}"));
            assert!(found.text().contains(needle), "{}", found.text());
            if !matches!(code, "unknown-mode" | "default-allow" | "calls-with-rules" | "calls-with-options") {
                assert!(found.path.starts_with("network.rules[0]"), "{}", found.path);
            }
        }
    }

    #[test]
    fn calls_become_services() {
        let (value, report) = canonical("mode: rules\ndefault: deny\nrules:\n  - call: post https://api.example.org/v1/run\n    as: MODEL\n    bearer: dev");
        assert!(report.items.is_empty(), "{report:?}");
        let expected: Value = serde_yaml::from_str(
            "{mode: services, services: [{name: MODEL, domain: api.example.org, path: /v1/run, method: POST, bearer: dev}]}",
        )
        .unwrap();
        assert_eq!(value, expected);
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
