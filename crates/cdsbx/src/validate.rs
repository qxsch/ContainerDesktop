//! `cdsbx validate`, `fmt` and `init` as a library: everything that can be said about a sandbox YAML file without
//! starting anything or needing a runtime pack. The command line prints the findings; the desktop app and agents read
//! them as data.
use crate::{credentials::Book, profiles, store, Policy};
use cdsbx_spec::{
    closest, credential,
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
    /// The host's `credentials.yaml`.
    Credentials,
    /// A file of the host's `providers` folder.
    CredentialProvider,
}

impl FileKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Sandbox => "Sandbox",
            Self::Profile => "Profile",
            Self::Network => "network",
            Self::Credentials => credential::KIND,
            Self::CredentialProvider => credential::PROVIDER_KIND,
        }
    }

    /// The name of its published JSON Schema, as `cdsbx schema` takes it.
    pub fn schema_name(self) -> &'static str {
        match self {
            Self::Sandbox => "sandbox",
            Self::Profile => "profile",
            Self::Network => "network",
            Self::Credentials => "credentials",
            Self::CredentialProvider => "provider",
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

/// What a complaint of the offline checks is about, as a place in the file. Those checks say what is wrong rather than
/// where, so the field is read from the words and from the document. A complaint that is not recognised is reported
/// as it is, without a place.
fn place_fault(kind: FileKind, doc: &Value, message: &str) -> Option<String> {
    const FIELDS: &[(&str, &str)] = &[
        ("expected version: 1", "version"),
        ("a profile cannot extend itself", "extends"),
        ("cpus must be", "resources.cpus"),
        ("memory must be", "resources.memory"),
        ("disk must be", "resources.disk"),
        ("runtime.liveMountPaths", "runtime.liveMountPaths"),
        ("runtime.liveMounts", "runtime.liveMounts"),
        ("runtime.user", "runtime.user"),
        ("runtime.agent", "runtime.agent"),
        ("use an absolute Linux workdir", "runtime.workdir"),
        ("workspace target", "workspace.target"),
        ("workspace mode", "workspace.mode"),
        ("at most 32 published ports", "publish"),
        ("cannot publish protected guest port", "publish"),
        ("invalid publish credential alias", "publishAuth"),
        ("duplicate publish authentication", "publishAuth"),
        ("publish authentication requires a mapping", "publishAuth"),
        ("write idle: {pause, stop} alone", "lifecycle"),
        ("idle.pause", "idle.pause"),
        ("idle.stop", "idle.stop"),
    ];
    if let Some((_, path)) = FIELDS.iter().find(|(words, _)| message.starts_with(words)) {
        return Some((*path).to_owned());
    }
    let has = |path: &str| path.split('.').try_fold(doc, |v, key| v.get(key)).is_some();
    let text = |v: &Value, key: &str| v.get(key).and_then(Value::as_str).map(str::to_owned);
    let number = |v: &Value, key: &str| v.get(key).and_then(Value::as_u64);
    // The first entry of a list that `bad` objects to: `mounts[1].mode`.
    let item = |list: &str, leaf: &str, bad: &dyn Fn(&Value) -> bool| {
        let at = doc.get(list)?.as_sequence()?.iter().position(bad)?;
        Some(format!("{list}[{at}]{leaf}"))
    };
    if message.starts_with("use a lowercase sandbox name") {
        let invalid = |key: &str| text(doc, key).is_some_and(|v| store::valid(&v).is_err());
        let other = if kind == FileKind::Sandbox { "profile" } else { "extends" };
        return ["name", other].into_iter().find(|key| invalid(key)).map(str::to_owned);
    }
    if message.starts_with("runtime.disposableJobs and runtime.toolsInside") {
        return ["runtime.disposableJobs", "runtime.toolsInside"].into_iter().find(|p| has(p)).map(str::to_owned);
    }
    if message.starts_with("mount mode must be") {
        return item("mounts", ".mode", &|m| text(m, "mode").is_some_and(|mode| profiles::writable(&mode).is_none()));
    }
    if message.starts_with("only TCP can be published") {
        return item("publish", ".protocol", &|p| text(p, "protocol").is_some_and(|p| p != "tcp"));
    }
    if message.starts_with("port zero is not allowed") {
        return item("publish", "", &|p| number(p, "host") == Some(0) || number(p, "guest") == Some(0));
    }
    if let Some(port) = message.strip_prefix("duplicate host port ") {
        let port: u64 = port.trim().parse().ok()?;
        // Reported at the second mapping, the one that has to change.
        let seen = std::cell::Cell::new(false);
        return item("publish", ".host", &|p| {
            let same = number(p, "host") == Some(port);
            let late = same && seen.get();
            seen.set(seen.get() || same);
            late
        });
    }
    if message.starts_with("idle pause must precede") || message.starts_with("idle timeouts must be positive") {
        return Some(if has("idle") { "idle" } else { "lifecycle" }.to_owned());
    }
    if message.starts_with("expected a non-empty command argument list") {
        return Some(if has("runtime.command") { "runtime.command" } else { "build.commands" }.to_owned());
    }
    if message.starts_with("invalid package name") {
        let odd = |key: &str| {
            let names = doc.get("build").and_then(|b| b.get(key)).and_then(Value::as_sequence);
            names.is_some_and(|l| l.iter().filter_map(Value::as_str).any(|s| s.is_empty() || s.starts_with('-') || s.contains(char::is_whitespace)))
        };
        return ["packages", "npm", "pypi"].into_iter().find(|key| odd(key)).map(|key| format!("build.{key}"));
    }
    None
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

/// Keys that only a sandbox or a profile has: a file with one of them and no `kind` forgot its `kind`.
fn looks_like_a_sandbox(doc: &Value) -> bool {
    schema::SANDBOX
        .iter()
        .chain(schema::PROFILE)
        .filter(|f| !matches!(f.name, "version" | "kind" | "network"))
        .any(|f| doc.get(f.name).is_some())
}

/// The kind that a file without `kind` was meant to be, when only one of them has its keys.
fn guess_kind(doc: &Value) -> Option<Kind> {
    let has = |fields: &[schema::Field]| fields.iter().any(|f| doc.get(f.name).is_some() && !shared(f.name));
    match (has(schema::SANDBOX), has(schema::PROFILE)) {
        (true, false) => Some(Kind::Sandbox),
        (false, true) => Some(Kind::Profile),
        _ => None,
    }
}

fn shared(key: &str) -> bool {
    schema::SANDBOX.iter().any(|f| f.name == key) && schema::PROFILE.iter().any(|f| f.name == key)
}

/// Check the text of a sandbox, a profile or a network policy.
pub fn check(text: &str) -> Checked {
    let mut report = Report::default();
    let Some(doc) = parse(text, &mut report) else {
        return Checked { kind: None, report };
    };
    let kind = match doc.get("kind") {
        Some(Value::String(k)) if k == credential::KIND => Some(FileKind::Credentials),
        Some(Value::String(k)) if k == credential::PROVIDER_KIND => Some(FileKind::CredentialProvider),
        Some(Value::String(k)) => match Kind::parse(k) {
            Some(Kind::Sandbox) => Some(FileKind::Sandbox),
            Some(Kind::Profile) => Some(FileKind::Profile),
            None => {
                let d = report.error(
                    "unknown-kind",
                    "kind",
                    format!("kind is Sandbox, Profile, {} or {}, not `{k}`", credential::KIND, credential::PROVIDER_KIND),
                );
                if let Some(c) = closest(k, ["Sandbox", "Profile", credential::KIND, credential::PROVIDER_KIND]) {
                    d.hint(format!("did you mean `{c}`?"));
                }
                None
            }
        },
        Some(_) => {
            report.error("unknown-kind", "kind", "kind is Sandbox or Profile");
            None
        }
        None if doc.get("mode").is_some() || (doc.get("network").is_some() && !looks_like_a_sandbox(&doc)) => {
            Some(FileKind::Network)
        }
        None if looks_like_a_sandbox(&doc) => {
            let guess = guess_kind(&doc);
            report
                .error("missing-kind", "", "this file has no `kind`")
                .hint(match guess {
                    Some(kind) => format!("add `kind: {}` after `version: 1`", kind.name()),
                    None => "add `kind: Sandbox` for a sandbox or `kind: Profile` for a profile, after `version: 1`".to_owned(),
                });
            None
        }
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
                    let message = format!("{e:#}");
                    let path = place_fault(kind, &doc, &message).unwrap_or_default();
                    report.error("invalid", &path, message);
                }
            }
        }
        FileKind::Credentials => report.extend(credential::check_grants(&doc)),
        FileKind::CredentialProvider => report.extend(credential::check_provider(&doc)),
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

/// What the credentials that the rules of a file name need on this host: that they are defined, allow what the rules
/// send, and have a secret or a program to ask. Only the rules written in the file are read, not those of a profile
/// it extends. Problems here are warnings about this host, not about the file, except a name nothing defines.
pub fn check_credentials(text: &str, book: &Book) -> Report {
    let mut report = Report::default();
    if let Ok(doc) = serde_yaml::from_str::<Value>(text) {
        report.extend(crate::credentials::inventory::check(&credential::needs(&doc), book));
        report.locate(text);
    }
    report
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

fn is_boundary_before(line: &str, at: usize) -> bool {
    at == 0 || line[..at].ends_with(|c: char| c.is_whitespace() || c == '{' || c == ',')
}

/// Replace `key: old` by `key: new` wherever it stands as a YAML key in a block or flow line.
fn replace_value(line: &str, key: &str, old: &str, new: &str) -> Option<String> {
    let needle = format!("{key}:");
    let mut from = 0;
    while let Some(found) = line[from..].find(&needle) {
        let start = from + found;
        if line[..start].contains('#') {
            return None;
        }
        from = start + needle.len();
        if !is_boundary_before(line, start) {
            continue;
        }
        let rest = &line[from..];
        let value = rest.trim_start();
        let value_start = from + (rest.len() - value.len());
        let word_end = value
            .find(|c: char| c.is_whitespace() || matches!(c, ',' | '}' | ']' | '#'))
            .unwrap_or(value.len());
        let word = &value[..word_end];
        if word == old || (key == "mode" && (word == format!("'{old}'") || word == format!("\"{old}\"")))
            || (key == "dns" && word.eq_ignore_ascii_case(old))
        {
            return Some(format!(
                "{}{new}{}",
                &line[..value_start],
                &line[value_start + word_end..]
            ));
        }
    }
    None
}

/// Replace a top-level `lifecycle:` block by `idle:`, keeping its comments above the new line.
fn upgrade_lifecycle(idle: &Value, lines: &mut Vec<String>, changes: &mut Vec<Change>) {
    let timers: Vec<_> = ["pause", "stop"].into_iter().filter_map(|key| {
        idle.get(key)?.as_str().map(|v| format!("{key}: {v}"))
    }).collect();
    let new = format!("idle: {{{}}}", timers.join(", "));
    let Some(start) = lines.iter().position(|l| l.starts_with("lifecycle:")) else { return };
    let indented = |l: &str| l.starts_with([' ', '\t']);
    let mut end = start + 1;
    while end < lines.len() {
        if indented(&lines[end]) {
            end += 1;
        } else if lines[end].trim().is_empty()
            && lines[end..].iter().find(|l| !l.trim().is_empty()).is_some_and(|l| indented(l))
        {
            end += 1;
        } else {
            break;
        }
    }
    let block: Vec<String> = lines[start..end].to_vec();
    let eol = if block[0].ends_with('\r') { "\r" } else { "" };
    let head = block[0].trim_end();
    let rest = &head["lifecycle:".len()..];
    let trailing = rest
        .char_indices()
        .find(|(at, c)| *c == '#' && (*at == 0 || rest[..*at].ends_with([' ', '\t'])))
        .map(|(at, _)| rest[rest[..at].trim_end().len()..].to_owned())
        .unwrap_or_default();
    let mut replacement: Vec<String> = block[1..]
        .iter()
        .filter_map(|l| l.find('#').map(|at| l[at..].trim_end().to_owned() + eol))
        .collect();
    replacement.push(format!("{new}{trailing}{eol}"));
    let from = match block.iter().filter(|l| !l.trim().is_empty()).count() {
        1 => head.to_owned(),
        n => format!("lifecycle: ({n} lines)"),
    };
    changes.push(Change { line: start + 1, from, to: new });
    lines.splice(start..end, replacement);
}

/// Rewrite older spellings in place, keeping comments and layout: `mode: hybrid|advanced|brokered|firewall` becomes
/// `mode: rules`, `dns: true|false` becomes `dns: open|off`, a folder's `mode: ro|rw` becomes `read-only|read-write`
/// and a sandbox's `lifecycle:` becomes `idle: {pause, stop}`. When the rewritten file would not validate, nothing is
/// changed and the reason is returned.
pub fn upgrade(text: &str) -> Upgraded {
    let unchanged = |blocked| Upgraded { text: text.to_owned(), changes: Vec::new(), blocked };
    let before = check(text);
    if before.report.has_errors() {
        return unchanged(Some(before.report));
    }
    let mut report = Report::default();
    let Some(mut expected) = parse(text, &mut report) else { return unchanged(Some(report)) };
    let mut changes = Vec::new();
    let mut lines: Vec<String> = text.split('\n').map(str::to_owned).collect();
    // Target real fields, never lookalikes in commands, comments, or environment variables.
    let mut rewrite = |block: &mut Value, at: &str, key: &str| {
        let Some(value) = block.get_mut(key) else { return };
        let (old, new) = match (key, &*value) {
            ("dns", Value::Bool(true)) => ("true", "open"),
            ("dns", Value::Bool(false)) => ("false", "off"),
            ("mode", Value::String(s)) => match s.as_str() {
                "hybrid" | "advanced" | "brokered" | "firewall" => (s.as_str(), "rules"),
                "ro" => ("ro", "read-only"),
                "rw" => ("rw", "read-write"),
                _ => return,
            },
            _ => return,
        };
        let path = if at.is_empty() { key.to_owned() } else { format!("{at}.{key}") };
        if let Some((n, _)) = cdsbx_spec::locate::locate(text, &path) {
            let line = &mut lines[n - 1];
            if let Some(next) = replace_value(line, key, old, new) {
                changes.push(Change { line: n, from: line.trim().to_owned(), to: next.trim().to_owned() });
                *line = next;
            }
        }
        *value = new.into();
    };
    if let Some(workspace) = expected.get_mut("workspace") {
        rewrite(workspace, "workspace", "mode");
    }
    if let Some(mounts) = expected.get_mut("mounts").and_then(Value::as_sequence_mut) {
        for (i, mount) in mounts.iter_mut().enumerate() {
            rewrite(mount, &format!("mounts[{i}]"), "mode");
        }
    }
    for key in ["mode", "dns"] {
        rewrite(&mut expected, "", key);
        if let Some(block) = expected.get_mut("network") {
            rewrite(block, "network", key);
        }
        if let Some(block) = expected.get_mut("build").and_then(|b| b.get_mut("network")) {
            rewrite(block, "build.network", key);
        }
    }
    if let Some(lifecycle) = expected.get("lifecycle") {
        match profiles::legacy_idle(lifecycle) {
            Ok(idle) => {
                upgrade_lifecycle(&idle, &mut lines, &mut changes);
                expected.as_mapping_mut().unwrap().remove("lifecycle");
                expected["idle"] = idle;
            }
            Err(e) => {
                report.error("invalid", "lifecycle", e.to_string());
                return unchanged(Some(report));
            }
        }
    }
    // One line can carry several rewrites, such as `{mode: firewall, dns: true}`: report it once.
    changes.sort_by_key(|c| c.line);
    let mut merged: Vec<Change> = Vec::new();
    for change in changes {
        match merged.last_mut() {
            Some(last) if last.line == change.line && last.to == change.from => last.to = change.to,
            _ => merged.push(change),
        }
    }
    let upgraded = lines.join("\n");
    // A flow mapping may share a line with unrelated values. Refuse any unintended edit.
    if parse(&upgraded, &mut report).as_ref() != Some(&expected) {
        report.error("manual-format", "", "cannot safely rewrite this layout; put each older setting on its own line");
        return unchanged(Some(report));
    }
    if merged.is_empty() {
        return unchanged(None);
    }
    let after = check(&upgraded);
    if after.report.has_errors() {
        return unchanged(Some(after.report));
    }
    Upgraded { text: upgraded, changes: merged, blocked: None }
}

/// A starting point to edit; every template validates cleanly, with or without its commented options. `profile` is the
/// profile a sandbox starts from, or the one a profile extends.
pub fn template(what: &str, name: &str, profile: &str) -> anyhow::Result<String> {
    let header = |kind: &str| format!("# yaml-language-server: $schema={}\n", schema::schema_url(kind));
    Ok(match what {
        "sandbox" => {
            crate::store::valid(name)?;
            crate::store::valid(profile)?;
            format!(
                "{}# A cdsbx sandbox. Remove the `# ` before an option to use it.\n\
# Check it with `cdsbx validate cdsbx.yaml`, preview it with `cdsbx plan`, start it with `cdsbx up`.\n\
version: 1\n\
kind: Sandbox\n\
name: {name}\n\
profile: {profile}\n\
resources:\n  cpus: 2\n  memory: 4GiB\n  # disk: 16GiB\n\
workspace:\n  source: .\n  mode: copy          # clone adds the Git history; read-only and read-write share the live folder\n\
# runtime:\n#   command: [/bin/sh, -i]\n#   workdir: /workspace\n\
# environment: {{EXAMPLE: value}}\n\
# mounts:\n#   - {{source: ./docs, target: /mnt/docs, mode: read-only}}\n\
network:\n  mode: rules\n  rules:\n    - allow: https://api.github.com\n    - allow: [https://github.com, https://*.githubusercontent.com]\n\
# publish:\n#   - {{host: 8080, guest: 3000}}\n\
idle:\n  pause: 30m\n  stop: 8h\n",
                header("sandbox")
            )
        }
        "profile" => profiles::profile_example(name, profile)?,
        "network" => format!(
            "{}# A network policy. Try it: cdsbx network test https://api.github.com/ -f policy.yaml\n\
mode: rules\n\
# dns: policy        # off, policy (answers only the names the rules allow) or open\n\
rules:\n  - allow: https://api.github.com\n  - allow: tcp://github.com:22\n  # - allow: [https://github.com, https://*.githubusercontent.com]\n\
tests:\n  - {{request: 'https://api.github.com/', expect: allow}}\n  - {{request: 'https://example.org/', expect: deny}}\n",
            header("network")
        ),
        other => anyhow::bail!("unknown template {other:?}; use sandbox, profile or network"),
    })
}
#[cfg(test)]
mod tests {
    use super::*;

    fn codes(text: &str) -> Vec<(&'static str, String)> {
        check(text).report.items.into_iter().map(|d| (d.code, d.path)).collect()
    }

    /// Every option a template shows as a comment works when it is uncommented.
    fn uncommented(text: &str) -> String {
        let mut body = 0;
        for line in text.split_inclusive('\n') {
            if !line.starts_with('#') {
                break;
            }
            body += line.len();
        }
        let mut out = text[..body].to_owned();
        for line in text[body..].lines() {
            let indent = line.len() - line.trim_start().len();
            let rest = &line[indent..];
            match rest.strip_prefix("# ") {
                Some(option) if !option.starts_with("lockdown") => {
                    out.push_str(&line[..indent]);
                    out.push_str(option);
                }
                _ => out.push_str(line),
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn the_templates_are_clean_with_and_without_their_options() {
        for what in ["sandbox", "profile", "network"] {
            let text = template(what, "demo", "dev").unwrap();
            assert!(text.starts_with(&format!("# yaml-language-server: $schema={}", schema::schema_url(what))), "{text}");
            let checked = check(&text);
            assert!(checked.report.items.is_empty(), "{what}: {:?}", checked.report);
            let all = uncommented(&text);
            assert_ne!(all, text, "{what} shows no options");
            let checked = check(&all);
            assert!(checked.report.items.is_empty(), "{what}:\n{all}\n{:?}", checked.report);
        }
        assert!(template("sandbox", "demo", "docker").unwrap().contains("\nprofile: docker\n"));
        assert!(template("profile", "demo", "docker").unwrap().contains("\nextends: docker\n"));
        assert!(template("sandbox", "Demo", "dev").is_err());
        assert!(template("other", "x", "dev").is_err());
    }

    #[test]
    fn a_published_port_can_require_a_credential() {
        let text = "version: 1\nkind: Sandbox\nname: a\nprofile: dev\npublish: [{host: 8080, guest: 3000}]\npublishAuth: {8080: web-key}\n";
        for spelling in [text.to_owned(), text.replace("{8080:", "{'8080':")] {
            assert!(check(&spelling).report.items.is_empty(), "{spelling}\n{:?}", check(&spelling).report);
        }
        assert!(check(&text.replace("{8080:", "{0:")).report.has_errors());
    }

    #[test]
    fn the_yaml_overview_examples_are_clean() {
        let page = include_str!("../../../docs/cdsbx-yaml.md").replace("\r\n", "\n");
        let mut kinds = vec![];
        for block in page.split("```yaml\n").skip(1) {
            let yaml = block.split("```").next().unwrap();
            if yaml.contains("\nverification:") {
                continue;
            }
            let checked = check(yaml);
            let deprecated: Vec<_> = checked.report.items.iter().filter(|d| d.code.starts_with("deprecated")).collect();
            assert!(!checked.report.has_errors() && deprecated.is_empty(), "{yaml}\n{:?}", checked.report);
            kinds.push(checked.kind.map(FileKind::name));
        }
        assert_eq!(kinds, [Some("Sandbox"), Some("Profile"), Some("network"), Some("network"), Some("network")]);
    }

    #[test]
    fn the_credentials_guide_examples_are_clean() {
        let page = include_str!("../../../docs/cdsbx-credentials.md").replace("\r\n", "\n");
        let mut kinds = vec![];
        for block in page.split("```yaml\n").skip(1) {
            let yaml = block.split("```").next().unwrap();
            let checked = check(yaml);
            assert!(checked.report.items.iter().all(|d| d.severity != Severity::Error && !d.code.starts_with("deprecated")), "{yaml}\n{:?}", checked.report);
            kinds.push(checked.kind.map(FileKind::name));
        }
        assert_eq!(
            kinds,
            [Some("Profile"), Some("network"), Some("network"), Some("Credentials"), Some("CredentialProvider"), Some("Credentials"), Some("CredentialProvider")]
        );
    }

    #[test]
    fn a_sandbox_without_a_kind_is_told_to_add_one() {
        let text = "version: 1\nname: webapp\nprofile: dev\nnetwork:\n  mode: rules\n  rules:\n    - allow: https://a.org\n";
        let checked = check(text);
        assert_eq!(checked.kind, None);
        let d = &checked.report.items[0];
        assert_eq!((d.code, d.line), ("missing-kind", Some(1)));
        assert_eq!(d.hint.as_deref(), Some("add `kind: Sandbox` after `version: 1`"));
        let profile = check("version: 1\nname: tools\nextends: dev\n");
        assert!(profile.report.items[0].hint.as_deref().unwrap().contains("kind: Profile"));
        let either = check("version: 1\nname: tools\n");
        assert!(either.report.items[0].hint.as_deref().unwrap().contains("or `kind: Profile`"));
        assert_eq!(check("version: 1\nnetwork: {mode: none}\n").kind, Some(FileKind::Network));
    }

    #[test]
    fn older_spellings_upgrade_to_the_current_ones() {
        let text = "version: 1\nkind: Sandbox\nname: a\nprofile: dev\nworkspace: {source: ., mode: rw}\nmounts:\n  - {source: d, target: /mnt/d, mode: ro}\nnetwork: {mode: firewall, dns: false, rules: [{action: allow, protocol: tcp, destinations: [93.184.216.12], ports: [22]}]}\n# timers\nlifecycle:   # when idle\n  # pause first\n  idle: {after: 15m, action: pause}\n\n  stopAfter: 2h\npublish: [{host: 8080, guest: 3000}]\n";
        let warnings: Vec<_> = check(text).report.items.iter().map(|d| d.code).collect();
        assert_eq!(warnings, ["deprecated-spelling", "deprecated-spelling", "deprecated-spelling", "deprecated-mode", "deprecated-key"]);
        let up = upgrade(text);
        assert!(up.blocked.is_none(), "{:?}", up.blocked);
        assert_eq!(
            up.text,
            "version: 1\nkind: Sandbox\nname: a\nprofile: dev\nworkspace: {source: ., mode: read-write}\nmounts:\n  - {source: d, target: /mnt/d, mode: read-only}\nnetwork: {mode: rules, dns: off, rules: [{action: allow, protocol: tcp, destinations: [93.184.216.12], ports: [22]}]}\n# timers\n# pause first\nidle: {pause: 15m, stop: 2h}   # when idle\npublish: [{host: 8080, guest: 3000}]\n"
        );
        let lines: Vec<_> = up.changes.iter().map(|c| c.line).collect();
        assert_eq!(lines, [5, 7, 8, 10]);
        assert_eq!(up.changes[2].to, "network: {mode: rules, dns: off, rules: [{action: allow, protocol: tcp, destinations: [93.184.216.12], ports: [22]}]}");
        assert_eq!(up.changes[3].from, "lifecycle: (4 lines)");
        assert!(check(&up.text).report.items.is_empty(), "{:?}", check(&up.text).report);
        let crlf = upgrade(&text.replace('\n', "\r\n"));
        assert_eq!(crlf.text, up.text.replace('\n', "\r\n"));
        // Two stop timers are a mistake to fix by hand, not to guess.
        let both = "version: 1\nkind: Sandbox\nname: a\nprofile: dev\nlifecycle: {idle: {stop: 1h}, stopAfter: 2h}\n";
        assert!(upgrade(both).changes.is_empty());
    }

    #[test]
    fn formatting_only_changes_deprecated_fields() {
        let text = "version: 1\nkind: Sandbox\nname: a\nprofile: dev\n# use mode: ro for backups\nruntime: {command: [echo, 'say mode: ro please']}\nenvironment: {mode: rw}\nmounts: [{source: a, target: /mnt/a, mode: ro}, {source: b, target: /mnt/b, mode: 'ro'}]\nlifecycle:\n  stopAfter: 2h # keep the disk\n";
        let up = upgrade(text);
        assert!(up.blocked.is_none(), "{:?}", up.blocked);
        assert!(up.text.starts_with(text.split("mounts:").next().unwrap()));
        assert_eq!(up.text.matches("mode: read-only").count(), 2);
        assert!(up.text.ends_with("# keep the disk\nidle: {stop: 2h}\n"));
        assert!(upgrade(&up.text).changes.is_empty());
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

    /// Where the first error of a sandbox that starts with `head` and goes on with `body` is: its code, path and line.
    fn fault(head: &str, body: &str) -> (&'static str, String, Option<usize>) {
        let text = format!("version: 1\nkind: Sandbox\n{head}{body}");
        let found = check(&text).report;
        let d = found.first_error().unwrap_or_else(|| panic!("no error in\n{text}"));
        (d.code, d.path.clone(), d.line)
    }

    #[test]
    fn mistakes_the_offline_checks_find_are_placed_at_their_field() {
        let ok = "name: demo\nprofile: dev\n";
        assert_eq!(fault("name: Web App\nprofile: dev\n", ""), ("invalid", "name".to_owned(), Some(3)));
        assert_eq!(fault("name: demo\nprofile: Dev Tools\n", ""), ("invalid", "profile".to_owned(), Some(4)));
        assert_eq!(fault(ok, "resources: {cpus: 99}\n"), ("invalid", "resources.cpus".to_owned(), Some(5)));
        assert_eq!(fault(ok, "resources:\n  memory: 100MiB\n"), ("invalid", "resources.memory".to_owned(), Some(6)));
        assert_eq!(fault(ok, "idle: {pause: 2h, stop: 15m}\n"), ("invalid", "idle".to_owned(), Some(5)));
        assert_eq!(fault(ok, "idle: {pause: 15m}\nlifecycle: {stopAfter: 2h}\n"), ("invalid", "lifecycle".to_owned(), Some(6)));
        assert_eq!(
            fault(ok, "publish:\n  - {host: 8080, guest: 3000}\n  - {host: 8080, guest: 3001}\n"),
            ("invalid", "publish[1].host".to_owned(), Some(7))
        );
        assert_eq!(fault(ok, "publishAuth: {8080: web-key}\n"), ("invalid", "publishAuth".to_owned(), Some(5)));
        assert_eq!(fault(ok, "runtime: {liveMounts: read-only}\n"), ("invalid", "runtime.liveMounts".to_owned(), Some(5)));
        assert_eq!(fault(ok, "runtime: {liveMountPaths: ['C:\\work']}\n"), ("invalid", "runtime.liveMountPaths".to_owned(), Some(5)));
        let profile = check("version: 1\nkind: Profile\nname: tools\nextends: Dev Tools\n");
        let d = profile.report.first_error().expect("an error");
        assert_eq!((d.path.as_str(), d.line), ("extends", Some(4)));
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
