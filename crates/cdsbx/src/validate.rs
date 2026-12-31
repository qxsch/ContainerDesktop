//! `cdsbx validate`, `fmt` and `init` as a library: everything that can be said about a sandbox YAML file without
//! starting anything or needing a runtime pack. The command line prints the findings; the desktop app and agents read
//! them as data.
use crate::{profiles, Policy};
use cdsbx_spec::{
    closest,
    schema::{self, Kind},
    Diagnostic, Report, Severity,
};
use serde_yaml::Value;

const MAX_BYTES: usize = 1024 * 1024;

/// What a file is, judged by its `kind`, or by its keys when it is a bare network policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileKind {
    Sandbox,
    Profile,
    /// A `network:` block on its own, as `cdsbx network explain` reads it.
    Network,
}

impl FileKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Sandbox => "Sandbox",
            Self::Profile => "Profile",
            Self::Network => "network",
        }
    }
}

#[derive(Debug)]
pub struct Checked {
    pub kind: Option<FileKind>,
    pub report: Report,
}

fn syntax(text: &str, error: &serde_yaml::Error) -> Diagnostic {
    let full = error.to_string();
    let message = full
        .rsplit_once(" at line ")
        .map_or(full.as_str(), |(m, _)| m)
        .to_owned();
    let mut d = Diagnostic::new(Severity::Error, "yaml-syntax", "", message.clone());
    if let Some(at) = error.location() {
        d.line = Some(at.line());
        d.column = Some(at.column());
    }
    if message.contains("did not find expected alphabetic or numeric character")
        || message.contains("unexpected character: `*`")
    {
        d.hint("quote names that start with `*`, for example '*.example.org'");
    } else if message.contains("unknown escape character") {
        d.hint("in double quotes a backslash is an escape; use single quotes or forward slashes for Windows paths");
    } else if message.contains("found character that cannot start any token") && text.contains('\t') {
        d.hint("YAML indents with spaces, not tabs");
    }
    d
}

/// The report of a `network:` block: schema findings, deprecations, then what the policy engine says.
fn check_network_block(block: &Value, at: &str, build: bool, report: &mut Report) {
    let local = schema::network_report(block, at);
    let blocked = local.has_errors();
    report.extend(local);
    if blocked {
        return;
    }
    match Policy::from_yaml(block.clone()) {
        Ok(policy) => {
            if build {
                if let Err(e) = policy.check_build() {
                    report.error("policy", at, format!("{e:#}"));
                    return;
                }
            }
            for line in policy.describe() {
                if let Some(warning) = line.strip_prefix("WARNING: ") {
                    report.warning("policy-warning", at, warning);
                }
            }
        }
        Err(e) => {
            let message = format!("{e:#}");
            let (path, message) = split_path(&message, at);
            report.error("policy", &path, message);
        }
    }
}

/// Engine errors lead with where they are, such as `network.rules[2].allow: ...`. Rules the engine numbers for its
/// own paths (`broker.rules`) do not match the file, so those are reported at the rules list.
fn split_path(message: &str, at: &str) -> (String, String) {
    let Some((head, rest)) = message.split_once(": ") else {
        return (at.to_owned(), message.to_owned());
    };
    // A head such as `network.tests[1] expected allow, got deny [default]` is a path followed by words.
    let (place, words) = match head.split_once(' ') {
        Some((place, words)) => (place, Some(words)),
        None => (head, None),
    };
    let Some(tail) = place.strip_prefix("network") else {
        return (at.to_owned(), message.to_owned());
    };
    let rest = match words {
        Some(words) => format!("{words}: {rest}"),
        None => rest.to_owned(),
    };
    let simple = tail
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '[' | ']' | '_'));
    if !simple || tail.contains(".broker.") || tail.contains(".firewall.") {
        let rules = if tail.contains("rules") { format!("{at}.rules") } else { at.to_owned() };
        return (rules, rest);
    }
    (format!("{at}{tail}"), rest)
}

fn parse(text: &str, report: &mut Report) -> Option<Value> {
    if text.len() > MAX_BYTES {
        report.error("too-large", "", "the file exceeds 1 MiB");
        return None;
    }
    match serde_yaml::from_str::<Value>(text) {
        Ok(Value::Mapping(map)) => Some(Value::Mapping(map)),
        Ok(Value::Null) => {
            report
                .error("empty", "", "the file is empty")
                .hint("start from `cdsbx init sandbox`");
            None
        }
        Ok(_) => {
            report.error("not-a-mapping", "", "the file is a mapping of keys, such as `version: 1`");
            None
        }
        Err(e) => {
            report.push(syntax(text, &e));
            None
        }
    }
}

/// Check the text of a sandbox, a profile or a network policy.
pub fn check(text: &str) -> Checked {
    let mut report = Report::default();
    let Some(doc) = parse(text, &mut report) else {
        return Checked { kind: None, report };
    };
    let kind = match doc.get("kind") {
        Some(Value::String(k)) => match Kind::parse(k) {
            Some(Kind::Sandbox) => Some(FileKind::Sandbox),
            Some(Kind::Profile) => Some(FileKind::Profile),
            None => {
                let d = report.error("unknown-kind", "kind", format!("kind is Sandbox or Profile, not `{k}`"));
                if let Some(c) = closest(k, ["Sandbox", "Profile"]) {
                    d.hint(format!("did you mean `{c}`?"));
                }
                None
            }
        },
        Some(_) => {
            report.error("unknown-kind", "kind", "kind is Sandbox or Profile");
            None
        }
        None if doc.get("mode").is_some() || doc.get("network").is_some() => Some(FileKind::Network),
        None => {
            report
                .error("unknown-file", "", "this is neither a sandbox, a profile nor a network policy")
                .hint("a sandbox starts with `version: 1` and `kind: Sandbox`; a policy with `mode:`");
            None
        }
    };
    let Some(kind) = kind else {
        report.locate(text);
        return Checked { kind: None, report };
    };
    match kind {
        FileKind::Sandbox | FileKind::Profile => {
            let spec_kind = if kind == FileKind::Sandbox { Kind::Sandbox } else { Kind::Profile };
            report.extend(schema::check(spec_kind, &doc));
            // Findings inside a network block come from the network pass, which also knows the engine.
            report
                .items
                .retain(|d| !(d.path == "network" || d.path.starts_with("network.") || d.path.starts_with("network[")));
            report.items.retain(|d| !d.path.starts_with("build.network"));
            if let Some(block) = doc.get("network") {
                check_network_block(block, "network", false, &mut report);
            }
            if let Some(block) = doc.get("build").and_then(|b| b.get("network")) {
                check_network_block(block, "build.network", true, &mut report);
            }
            if !report.has_errors() {
                if let Err(e) = profiles::check_offline(kind.name(), doc.clone()) {
                    report.error("invalid", "", format!("{e:#}"));
                }
            }
        }
        FileKind::Network => {
            let wrapped = doc.get("network").is_some();
            match profiles::network_block(doc.clone()) {
                Ok(block) => {
                    let mut inner = Report::default();
                    check_network_block(&block, "network", false, &mut inner);
                    if !wrapped {
                        // A bare policy has no `network:` line to name.
                        for d in &mut inner.items {
                            d.path = d.path.strip_prefix("network").unwrap_or(&d.path).trim_start_matches('.').to_owned();
                        }
                    }
                    report.extend(inner);
                }
                Err(e) => {
                    report.error("invalid", "", format!("{e:#}"));
                }
            }
        }
    }
    report.locate(text);
    Checked { kind: Some(kind), report }
}

/// One line that [`upgrade`] rewrote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub line: usize,
    pub from: String,
    pub to: String,
}

#[derive(Debug)]
pub struct Upgraded {
    pub text: String,
    pub changes: Vec<Change>,
    /// Why the file needs a hand: the rewritten text did not validate, so nothing was changed.
    pub blocked: Option<Report>,
}

const RETIRED: [&str; 4] = ["hybrid", "advanced", "brokered", "firewall"];

fn is_boundary_before(line: &str, at: usize) -> bool {
    at == 0 || line[..at].ends_with(|c: char| c.is_whitespace() || c == '{' || c == ',')
}

/// Replace `key: old` by `key: new` wherever it stands as a YAML key in a block or flow line.
fn replace_value(line: &str, key: &str, olds: &[&str], new: &str) -> Option<String> {
    let needle = format!("{key}:");
    let mut from = 0;
    while let Some(found) = line[from..].find(&needle) {
        let start = from + found;
        from = start + needle.len();
        if !is_boundary_before(line, start) {
            continue;
        }
        let rest = &line[from..];
        let value = rest.trim_start();
        let value_start = from + (rest.len() - value.len());
        let word_end = value
            .find(|c: char| c.is_whitespace() || matches!(c, ',' | '}' | '#'))
            .unwrap_or(value.len());
        if olds.contains(&&value[..word_end]) {
            return Some(format!(
                "{}{new}{}",
                &line[..value_start],
                &line[value_start + word_end..]
            ));
        }
    }
    None
}

/// Rewrite retired spellings in place, keeping comments and layout: `mode: hybrid|advanced|brokered|firewall` becomes
/// `mode: rules`, and a firewall's `dns: true|false` becomes `dns: open|off`. When the rewritten file would not
/// validate, nothing is changed and the reason is returned.
pub fn upgrade(text: &str) -> Upgraded {
    let mut changes = Vec::new();
    let mut lines: Vec<String> = text.split('\n').map(str::to_owned).collect();
    let mut firewall = false;
    for (i, line) in lines.iter_mut().enumerate() {
        if let Some(new) = replace_value(line, "mode", &RETIRED, "rules") {
            firewall |= line.contains("firewall");
            changes.push(Change { line: i + 1, from: line.trim().to_owned(), to: new.trim().to_owned() });
            *line = new;
        }
    }
    if firewall {
        for (i, line) in lines.iter_mut().enumerate() {
            for (old, new) in [("true", "open"), ("false", "off")] {
                if let Some(next) = replace_value(line, "dns", &[old], new) {
                    changes.push(Change { line: i + 1, from: line.trim().to_owned(), to: next.trim().to_owned() });
                    *line = next;
                }
            }
        }
    }
    if changes.is_empty() {
        return Upgraded { text: text.to_owned(), changes, blocked: None };
    }
    let upgraded = lines.join("\n");
    let before = check(text);
    let after = check(&upgraded);
    if after.report.has_errors() && !before.report.has_errors() {
        return Upgraded { text: text.to_owned(), changes: Vec::new(), blocked: Some(after.report) };
    }
    Upgraded { text: upgraded, changes, blocked: None }
}

/// A starting point to edit; every template validates cleanly.
pub fn template(what: &str, name: &str) -> Option<String> {
    Some(match what {
        "sandbox" => format!(
            "# A cdsbx sandbox. Check it with `cdsbx validate cdsbx.yaml`, preview it with `cdsbx plan`, start it with `cdsbx up`.\n\
version: 1\n\
kind: Sandbox\n\
name: {name}\n\
profile: dev\n\
resources:\n  cpus: 2\n  memory: 4GiB\n\
workspace:\n  source: .\n  mode: copy\n\
network:\n  mode: rules\n  rules:\n    - allow: https://api.github.com\n    - allow: [https://github.com, https://*.githubusercontent.com]\n\
lifecycle:\n  idle: {{pause: 30m, stop: 8h}}\n"
        ),
        "profile" => format!(
            "# A cdsbx profile: an image to build once and start sandboxes from.\n\
version: 1\n\
kind: Profile\n\
name: {name}\n\
extends: dev\n\
build:\n  packages: [ripgrep]\n  network:\n    mode: allowlist\n    domains: [dl-cdn.alpinelinux.org]\n\
runtime:\n  command: [/bin/sh, -i]\n"
        ),
        "network" => "# A network policy. Try it: cdsbx network test https://api.github.com/ -f policy.yaml\n\
mode: rules\n\
rules:\n  - allow: https://api.github.com\n  - allow: tcp://github.com:22\n\
tests:\n  - {request: 'https://api.github.com/', expect: allow}\n  - {request: 'https://example.org/', expect: deny}\n"
            .to_owned(),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn codes(text: &str) -> Vec<(&'static str, String)> {
        check(text).report.items.into_iter().map(|d| (d.code, d.path)).collect()
    }

    #[test]
    fn the_templates_are_clean() {
        for what in ["sandbox", "profile", "network"] {
            let text = template(what, "demo").unwrap();
            let checked = check(&text);
            assert!(checked.report.items.is_empty(), "{what}: {:?}", checked.report);
        }
        assert!(template("other", "x").is_none());
    }

    #[test]
    fn findings_carry_lines_and_come_together() {
        let text = "version: 1\nkind: Sandbox\nname: demo\nprofile: dev\nresource: {cpus: 2}\nnetwork:\n  mode: rules\n  rules:\n    - allow: https://a.org\n    - allow: b.org\n    - alow: https://c.org\n";
        let checked = check(text);
        let found: Vec<_> = checked.report.items.iter().map(|d| (d.code, d.path.as_str(), d.line)).collect();
        assert!(found.contains(&("unknown-key", "resource", Some(5))), "{found:?}");
        assert!(found.contains(&("bad-target", "network.rules[1].allow", Some(10))), "{found:?}");
        assert!(found.contains(&("unknown-key", "network.rules[2].alow", Some(11))), "{found:?}");
    }

    #[test]
    fn engine_errors_are_placed_in_the_file() {
        let text = "version: 1\nkind: Sandbox\nname: demo\nprofile: dev\nnetwork:\n  mode: rules\n  rules:\n    - allow: https://a.org\n      methods: GET\n";
        let found = check(text).report;
        let d = found.first_error().expect("an error");
        assert_eq!(d.code, "policy");
        assert!(d.message.contains("protocol: http"), "{d:?}");
        assert!(d.line.is_some());
    }

    #[test]
    fn a_failed_test_says_which_one_and_what_happened() {
        let text = "mode: rules\nrules:\n  - allow: https://api.github.com\ntests:\n  - {request: \"https://example.org/\", expect: allow}\n";
        let found = check(text).report;
        let d = found.first_error().expect("an error");
        assert_eq!(d.path, "tests[0]");
        assert!(d.message.starts_with("expected allow, got deny"), "{d:?}");
        assert_eq!(d.line, Some(5));
    }

    #[test]
    fn syntax_traps_get_a_hint() {
        let star = check("version: 1\nnetwork:\n  mode: allowlist\n  domains: [*.example.org]\n");
        assert_eq!(star.report.items[0].code, "yaml-syntax");
        assert!(star.report.items[0].hint.as_deref().unwrap().contains("quote"));
        assert!(star.report.items[0].line.is_some());
        let path = check("version: 1\nkind: Sandbox\nname: a\nprofile: dev\nworkspace: {source: \"C:\\work\", mode: copy}\n");
        assert!(path.report.items[0].hint.as_deref().unwrap().contains("single quotes"), "{:?}", path.report);
    }

    #[test]
    fn network_files_may_be_bare_or_wrapped() {
        assert!(check("mode: rules\nrules:\n  - allow: https://a.org\n").report.items.is_empty());
        assert!(check("network:\n  mode: rules\n  rules:\n    - allow: https://a.org\n").report.items.is_empty());
        assert_eq!(codes("mode: rules\nrules:\n  - allow: a.org\n"), [("bad-target", "rules[0].allow".to_owned())]);
        assert_eq!(check("hello: 1\n").kind, None);
    }

    #[test]
    fn retired_modes_warn_and_upgrade_keeps_comments() {
        let text = "mode: brokered # was\ndefault: deny\nrules:\n  - {action: allow, protocol: https, domains: [a.org]}\n";
        assert_eq!(codes(text), [("deprecated-mode", "mode".to_owned())]);
        let up = upgrade(text);
        assert!(up.blocked.is_none());
        assert_eq!(up.text, text.replace("brokered", "rules"));
        assert_eq!(up.changes.len(), 1);
        assert!(check(&up.text).report.items.is_empty(), "{:?}", check(&up.text).report);
        let flow = upgrade("network: {mode: hybrid, domains: [a.org]}\n");
        assert_eq!(flow.text, "network: {mode: rules, domains: [a.org]}\n");
        assert!(upgrade("mode: rules\ndomains: [a.org]\n").changes.is_empty());
    }

    #[test]
    fn firewall_dns_moves_with_the_mode_and_unsafe_upgrades_are_refused() {
        let up = upgrade("mode: firewall\ndns: true\nrules:\n  - {action: allow, protocol: tcp, destinations: [93.184.216.12], ports: [22]}\n");
        assert!(up.blocked.is_none(), "{:?}", up.blocked);
        assert!(up.text.contains("mode: rules") && up.text.contains("dns: open"), "{}", up.text);
        let open = "mode: brokered\ndefault: allow\ndomains: [a.org]\n";
        let up = upgrade(open);
        assert_eq!(up.text, open);
        assert!(up.blocked.unwrap().items.iter().any(|d| d.code == "default-allow"));
    }
}
