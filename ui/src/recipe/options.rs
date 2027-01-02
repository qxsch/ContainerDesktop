//! The profile options as the YAML editor knows them: the keys and values of the field tables of `cdsbx_spec`, and
//! everything that can be said about a text before the profile is saved.
use super::{secret_like, Recipe, FORM_KEYS};
use crate::editor::{ends_with, FieldSchema, Finding, Level, Named};
use cdsbx_spec::schema::{self, Kind, PROFILE};
use serde_yaml::Value;

pub static PROFILE_OPTIONS: FieldSchema = FieldSchema {
    root: PROFILE,
    hidden: &FORM_KEYS,
    retired: &["default", "services", "logging", "presets"],
    exclusive: &[&["allow", "deny", "call", "action"]],
    values,
    dynamic,
    keys,
    check,
};

/// The contents of `build.network`, without the surrounding profile keys.
pub static BUILD_NETWORK: FieldSchema = FieldSchema {
    root: schema::NETWORK,
    hidden: &["auditLog"],
    retired: &["default", "services", "logging", "presets", "inject", "host", "peers", "call", "credential"],
    exclusive: PROFILE_OPTIONS.exclusive,
    values: |path| values(&format!("network.{path}")),
    dynamic: |_, _| None,
    keys: |path| keys(&format!("network.{path}")),
    check: |text| {
        let Ok(block) = serde_yaml::from_str::<Value>(text) else { return Vec::new() };
        let mut report = super::build_network_report(&block);
        for d in &mut report.items {
            d.path = d.path.strip_prefix("build.network.").unwrap_or("").to_owned();
        }
        report.locate(text);
        report.items.into_iter().map(Finding::from).collect()
    },
};

const MODES: Named = &[
    ("none", "no network at all"),
    ("allowlist", "only the listed domains"),
    ("denylist", "everything except the listed domains"),
    ("rules", "grants, denies and calls, by rule"),
];
const DNS: Named = &[
    ("off", "the sandbox resolves nothing (default)"),
    ("policy", "the broker answers from the rules"),
    ("open", "the gateway resolves names"),
];
const TARGETS: Named = &[
    ("https://", "a host or URL over HTTPS"),
    ("http://", "a host or URL over HTTP"),
    ("tcp://", "a host, address or network with a port"),
    ("udp://", "a host, address or network with a port"),
    ("icmp://", "ping a host or network"),
    ("any://", "any protocol, to a host or network"),
    ("any", "every address"),
];
const CALLS: Named = &[
    ("GET https://", "the host fetches this URL for the sandbox"),
    ("POST https://", "the host sends this request for the sandbox"),
    ("GET|POST https://", "several methods in one call; `*` is one path segment and `**` everything below"),
    ("PUT https://", "the host sends this request for the sandbox"),
    ("PATCH https://", "the host sends this request for the sandbox"),
    ("DELETE https://", "the host sends this request for the sandbox"),
];
const METHODS: Named = &[
    ("GET", ""),
    ("HEAD", ""),
    ("POST", ""),
    ("PUT", ""),
    ("PATCH", ""),
    ("DELETE", ""),
    ("OPTIONS", ""),
];
const VERDICTS: Named = &[("allow", "the policy lets it through"), ("deny", "the policy blocks it")];
const UPSTREAM: Named = &[("direct", "the host connects without a proxy")];
const QUIC: Named = &[("block", "refuse QUIC, so that clients fall back to TCP")];
const LIMITS: Named = &[
    ("requestsPerMinute", "requests the grant allows each minute"),
    ("bytesPerSecond", "bandwidth of the grant"),
    ("uploadBytes", "bytes the sandbox may send in all"),
];
const TESTS: Named = &[
    ("request", "the URL to try, such as https://api.example.org/"),
    ("expect", "allow or deny"),
    ("method", "an HTTP method; GET by default"),
    ("resolved", "the addresses the name resolves to"),
];

/// What the tables leave open for a key: the values that make sense for it.
fn values(path: &str) -> Option<Named> {
    Some(match path {
        p if ends_with(p, "network.mode") => MODES,
        p if ends_with(p, "network.dns") => DNS,
        p if ends_with(p, "network.upstream") => UPSTREAM,
        p if ends_with(p, "network.quic") => QUIC,
        p if ends_with(p, "rules[].allow") || ends_with(p, "rules[].deny") => TARGETS,
        p if ends_with(p, "rules[].call") => CALLS,
        p if ends_with(p, "rules[].methods") || ends_with(p, "tests[].method") => METHODS,
        p if ends_with(p, "tests[].expect") => VERDICTS,
        _ => return None,
    })
}

/// The values that come from outside the tables: the credentials a rule may name, ranked for the document being
/// edited, from the profiles and sandboxes of the host.
fn dynamic(path: &str, text: &str) -> Option<Vec<(String, String)>> {
    (ends_with(path, "rules[].credential") || ends_with(path, "rules[].inject.credential")).then(|| crate::credentials::offered(text))
}

/// What the tables leave open for a mapping: its keys.
fn keys(path: &str) -> Option<Named> {
    Some(match path {
        p if ends_with(p, "rules[].limits") => LIMITS,
        p if ends_with(p, "network.tests[]") => TESTS,
        _ => return None,
    })
}

fn at(text: &str, path: &str, level: Level, message: impl Into<String>) -> Finding {
    let place = cdsbx_spec::locate::locate(text, path);
    Finding::new(level, place.map(|p| p.0), place.map(|p| p.1), message)
}

/// The dotted path that a message starts with: `runtime.command` in `runtime.command must be a list`.
fn lead(message: &str) -> &str {
    let end = message
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '[' | ']')))
        .unwrap_or(message.len());
    &message[..end]
}

/// Where a message of the backend belongs. It names a path (`runtime.user must be…`), a key of a block
/// (`transparent: true requires…`), a key somewhere in the sentence (`direct connections cannot use proxy auth`) or
/// the value that is wrong (`invalid domain: bad_name`), in that order of trust.
fn place(text: &str, message: &str) -> Option<(usize, usize)> {
    use cdsbx_spec::locate::locate;
    const BLOCKS: [&str; 4] = ["", "network.", "runtime.", "build."];
    // `locate` falls back to the parent of a key that is not there; here only the key itself counts.
    let exact = |path: &str| {
        let at = locate(text, path)?;
        let parent = path.rfind(['.', '[']).map_or("", |i| &path[..i]);
        (parent.is_empty() || locate(text, parent) != Some(at)).then_some(at)
    };
    let find = |name: &str| {
        if name.is_empty() {
            return None;
        }
        BLOCKS.iter().find_map(|block| exact(&format!("{block}{name}")))
    };
    let named = lead(message);
    let words = || message.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' |     '[' | ']'))).filter(|w| w.len() > 2);
    find(named)
        .or_else(|| if named.contains('.') { locate(text, named) } else { None })
        .or_else(|| words().find_map(find))
        .or_else(|| {
            let value = message.rsplit(' ').next().filter(|v| v.len() > 2)?;
            text.lines().enumerate().find_map(|(i, line)| line.find(value).map(|col| (i + 1, line[..col].chars().count() + 1)))
        })
}

fn in_network(path: &str) -> bool {
    ["network", "build.network"].iter().any(|n| path == *n || path.strip_prefix(n).is_some_and(|r| r.starts_with(['.', '['])))
}

/// What `cdsbx validate` says about a profile, and what the visual editor and the backend refuse. Nothing when the
/// text is not valid YAML: the editor reports that itself.
fn check(text: &str) -> Vec<Finding> {
    let Ok(doc) = serde_yaml::from_str::<Value>(text) else { return Vec::new() };
    let map = match doc {
        Value::Null => return Vec::new(),
        Value::Mapping(map) => map,
        _ => return vec![at(text, "", Level::Error, "Write the profile options as YAML keys and values")],
    };
    let mut found: Vec<Finding> = Vec::new();

    // The form above sets these; the backend refuses them here.
    for key in FORM_KEYS {
        if map.contains_key(key) {
            found.push(at(text, key, Level::Error, format!("`{key}` is set by the form, so it does not belong in the options")));
        }
    }

    // The tables describe a whole profile, so the keys of the form are filled in and the network is left to its own
    // report, which also knows what the rules mean.
    let mut options = map.clone();
    for key in FORM_KEYS {
        options.remove(key);
    }
    options.insert("version".into(), 1.into());
    options.insert("kind".into(), "Profile".into());
    options.insert("name".into(), "options".into());
    let mut report = schema::check(Kind::Profile, &Value::Mapping(options));
    report.items.retain(|d| !in_network(&d.path));
    for (path, block) in [("network", map.get("network")), ("build.network", map.get("build").and_then(|b| b.get("network")))] {
        if let Some(block) = block {
            report.extend(schema::network_report(block, path));
        }
    }
    report.locate(text);
    found.extend(report.items.into_iter().map(Finding::from));

    for (scope, vars) in [("environment", map.get("environment")), ("build.environment", map.get("build").and_then(|b| b.get("environment")))] {
        let Some(Value::Mapping(vars)) = vars else { continue };
        for name in vars.keys().filter_map(Value::as_str).filter(|name| secret_like(name)) {
            let message = format!("{name} may hold a secret. Recipes are saved as plain text.");
            found.push(at(text, &format!("{scope}.{name}"), Level::Warning, message));
        }
    }

    // What the visual editor reads and the backend checks beyond the tables: types and rules that span keys.
    let problem = match Recipe::parse(text) {
        Err(message) => Some((message, true)),
        Ok(recipe) if !found.iter().any(|f| f.level == Level::Error) => recipe.check().err().map(|message| (message, false)),
        Ok(_) => None,
    };
    if let Some((message, parse)) = problem {
        let spot = place(text, &message);
        let finding = Finding::new(Level::Error, spot.map(|p| p.0), spot.map(|p| p.1), message);
        // A wrong type is usually reported by the tables already, on the same line.
        let known = parse && finding.line.is_some_and(|line| found.iter().any(|f| f.line == Some(line)));
        if !known {
            found.push(finding);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo_sandboxes::{AGENT_DEV, SHARED_DEV, SHOP_CI};
    use crate::editor::Schema;

    fn found(text: &str) -> Vec<(Level, Option<usize>, String)> {
        PROFILE_OPTIONS.validate(text).into_iter().map(|f| (f.level, f.line, f.message)).collect()
    }

    #[test]
    fn what_the_demo_profiles_say_is_fine() {
        for text in [
            SHOP_CI,
            AGENT_DEV,
            SHARED_DEV,
            "network:\n  mode: allowlist\n  domains: [example.org]",
            "",
            "# only a comment\n",
            "build:\n  packages: [git]\n  network:\n    mode: allowlist\n    domains: [dl-cdn.alpinelinux.org]\nenvironment:\n  LOG_LEVEL: debug\n",
        ] {
            assert_eq!(found(text), vec![], "{text}");
        }
    }

    #[test]
    fn keys_of_the_form_do_not_belong_here() {
        let all = found("name: x\nruntime:\n  agent: A\nextends: base\n");
        let lines: Vec<_> = all.iter().map(|f| (f.0, f.1)).collect();
        assert_eq!(lines, [(Level::Error, Some(1)), (Level::Error, Some(4))], "{all:?}");
        assert!(all[0].2.contains("`name` is set by the form"), "{all:?}");
    }

    #[test]
    fn unknown_keys_and_values_point_at_their_lines() {
        let all = found("runtim:\n  agent: x\nruntime:\n  liveMounts: yes\n");
        assert_eq!(all.len(), 2, "{all:?}");
        assert_eq!((all[0].1, all[1].1), (Some(1), Some(4)));
        assert!(all[0].2.contains("unknown key `runtim`"), "{all:?}");
        // The tables and the parser both object to the value; it is reported once.
        assert!(all[1].2.contains("liveMounts"), "{all:?}");
    }

    #[test]
    fn the_network_is_checked_in_the_runtime_and_in_the_build() {
        let all = found("network:\n  mode: rules\n  rules:\n    - allow: internet\nbuild:\n  network:\n    mode: nothing\n");
        let lines: Vec<_> = all.iter().filter(|f| f.0 == Level::Error).map(|f| f.1).collect();
        assert_eq!(lines, [Some(4), Some(7)], "{all:?}");
    }

    #[test]
    fn scoped_build_network_checks_and_completes_only_the_inner_policy() {
        let valid = "mode: rules\nrules:\n  - allow: https://example.org";
        assert!(BUILD_NETWORK.validate(valid).is_empty());
        assert_eq!(BUILD_NETWORK.validate("mode: rules\nrules:\n  - allow: internet")[0].line, Some(3));
        assert!(BUILD_NETWORK.validate("network: {mode: none}").iter().any(|f| f.level == Level::Error));
        let text = "mode: ";
        let modes = BUILD_NETWORK.complete(text, text.len(), true).unwrap();
        assert_eq!(modes.items.iter().map(|i| i.label.as_str()).collect::<Vec<_>>(), ["none", "allowlist", "denylist", "rules"]);
    }

    #[test]
    fn what_the_backend_refuses_is_pinned_to_the_key_it_names() {
        let line_of = |text: &str, needle: &str| {
            let all = found(text);
            assert_eq!(all.len(), 1, "{all:?}");
            assert_eq!(all[0].1, Some(text.lines().position(|l| l.contains(needle)).unwrap() + 1), "{all:?}");
            all[0].2.clone()
        };
        let m = line_of("network:\n  mode: rules\n  transparent: true\n  rules:\n    - allow: any\n", "transparent");
        assert_eq!(m, "transparent: true requires dns: policy");
        line_of("network:\n  mode: rules\n  upstream: nonsense\n  rules:\n    - allow: any\n", "upstream");
        line_of("network:\n  mode: rules\n  upstream: direct\n  auth: ntlm\n  rules:\n    - allow: any\n", "auth");
        line_of("network:\n  mode: allowlist\n  domains: [bad_name]\n", "domains");
        let folder = line_of("runtime:\n  liveMountPaths:\n    - C:\\work\n    - reports\n", "reports");
        assert!(folder.contains("fully qualified"), "{folder}");
    }

    #[test]
    fn secrets_and_the_checks_of_the_backend() {
        let all = found("environment:\n  API_TOKEN: x\n");
        assert_eq!(all, [(Level::Warning, Some(2), "API_TOKEN may hold a secret. Recipes are saved as plain text.".into())]);
        let all = found("runtime:\n  workdir: relative\n");
        assert_eq!(all.len(), 1, "{all:?}");
        assert!(all[0].2.contains("absolute"), "{all:?}");
        let all = found("- not\n- a mapping\n");
        assert_eq!(all, [(Level::Error, Some(1), "Write the profile options as YAML keys and values".into())]);
        // Text that is not YAML is the editor's to report.
        assert!(found("runtime: [").is_empty());
    }

    /// The labels offered where the caret `|` is (the last one: block scalars use the character too), and what the
    /// first one inserts.
    fn offered(marked: &str, explicit: bool) -> Option<(Vec<String>, String)> {
        let caret = marked.rfind('|').expect("a caret");
        let text = format!("{}{}", &marked[..caret], &marked[caret + 1..]);
        let c = PROFILE_OPTIONS.complete(&text, caret, explicit)?;
        Some((c.items.iter().map(|i| i.label.clone()).collect(), c.items[0].insert.clone()))
    }

    fn labels(marked: &str, explicit: bool) -> Vec<String> {
        offered(marked, explicit).map(|o| o.0).unwrap_or_default()
    }

    #[test]
    fn credentials_are_offered_from_the_host_and_ranked_for_the_document() {
        use cd_models::sandbox::CredentialSuggestion;
        let suggestion = |name: &str, used_by: &[&str], origin: &str| CredentialSuggestion {
            name: name.into(),
            used_by: used_by.iter().map(|s| (*s).into()).collect(),
            origin: Some(origin.into()),
            ..CredentialSuggestion::default()
        };
        crate::credentials::keep(vec![
            suggestion("github", &[], "builtin"),
            suggestion("model-api", &["profile dev", "profile ci"], "file"),
            suggestion("registry", &["profile ci"], "file"),
        ]);
        let call = "network:\n  mode: rules\n  rules:\n    - call: GET https://a.org/x\n      as: X\n      credential: ";
        assert_eq!(labels(&format!("{call}|"), false), ["model-api", "registry", "github"], "the most used first");
        assert_eq!(labels(&format!("{call}re|"), false), ["registry"]);
        // What the document names already comes first, even when other profiles use something else more.
        let named = "network:\n  mode: rules\n  rules:\n    - call: GET https://b.org/y\n      as: Y\n      credential: github\n    - call: GET https://a.org/x\n      as: X\n      credential: ";
        assert_eq!(labels(&format!("{named}|"), false)[0], "github");
        // `inject` of an inspected rule names a credential the same way.
        let inject = "network:\n  mode: rules\n  rules:\n    - allow: https://api.example.org\n      inspect: true\n      inject:\n        credential: ";
        assert_eq!(labels(&format!("{inject}|"), false)[0], "model-api");
        // Only the keys that take a credential do.
        assert!(labels("network:\n  mode: rules\n  rules:\n    - call: GET https://a.org/x\n      as: |", false).is_empty());
    }

    #[test]
    fn keys_are_offered_for_the_mapping_at_the_caret() {
        // The form's keys are not offered at the top.
        assert_eq!(
            labels("|", true),
            ["description", "build", "runtime", "mcpServers", "environment", "requiredHttps", "network", "lockdown"]
        );
        // Typing a word offers what it starts, without asking; an empty line only when asked.
        assert_eq!(labels("net|", false), ["network"]);
        assert!(offered("|", false).is_none());
        assert_eq!(offered("net|", false).unwrap().1, "network:\n  ");
        assert_eq!(offered("lock|", false).unwrap().1, "lockdown: ");
        assert_eq!(offered("mcp|", false).unwrap().1, "mcpServers:\n  ");
        assert_eq!(
            labels("network:\n  |", true),
            ["mode", "domains", "rules", "dns", "transparent", "enforce", "upstream", "auth", "enterpriseRoots", "auditLog", "quic", "tests", "sets"]
        );
        assert_eq!(offered("network:\n  ru|", false).unwrap(), (vec!["rules".to_owned()], "rules:\n    - ".to_owned()));
        // A key that is there already is not offered again, above or below the caret.
        assert!(labels("network:\n  mode: rules\n  mo|", false).is_empty());
        assert!(labels("network:\n  mo|\n  mode: rules", false).is_empty());
        assert_eq!(
            labels("runtime:\n  liveMounts: deny\n  |\n  user: root", true),
            ["command", "workdir", "agent", "liveMountPaths", "disposableJobs", "toolsInside"]
        );
        // The folders come next to the level of live mounts, with what they do.
        assert_eq!(labels("runtime:\n  liveM|", false), ["liveMounts", "liveMountPaths"]);
        assert!(labels("runtime:\n  liveMountPaths:\n    - C:\\work\n  liveMountP|", false).is_empty());
    }

    #[test]
    fn rules_offer_their_keys_in_every_way_of_writing_a_list() {
        for list in ["network:\n  rules:\n    - ", "network:\n  rules:\n  - ", "network:\n  rules:\n        - "] {
            let all = labels(&format!("{list}al|"), false);
            assert_eq!(all, ["allow"], "{list:?}");
        }
        let item = labels("network:\n  rules:\n    - |", false);
        assert_eq!(&item[..4], ["name", "allow", "deny", "call"], "{item:?}");
        // One verb is enough for a rule.
        let rest = labels("network:\n  rules:\n    - allow: https://a.org\n      |", true);
        for verb in ["allow", "deny", "call", "action"] {
            assert!(!rest.iter().any(|l| l == verb), "{verb} in {rest:?}");
        }
        assert!(rest.iter().any(|l| l == "methods") && rest.iter().any(|l| l == "inspect"), "{rest:?}");
        // The second rule starts over.
        assert!(labels("network:\n  rules:\n    - allow: https://a.org\n    - |", false).iter().any(|l| l == "deny"));
        // Under a list key without its dash, an item is started.
        assert_eq!(offered("network:\n  rules:\n    al|", false).unwrap(), (vec!["allow".to_owned()], "- allow: ".to_owned()));
        // Keys that the tables leave open come from the schema.
        assert_eq!(labels("network:\n  tests:\n    - |", false), ["request", "expect", "method", "resolved"]);
        assert_eq!(labels("network:\n  rules:\n    - allow: any\n      limits:\n        |", true), ["requestsPerMinute", "bytesPerSecond", "uploadBytes"]);
    }

    #[test]
    fn values_are_offered_for_what_the_key_takes() {
        assert_eq!(labels("network:\n  mode: |", false), ["none", "allowlist", "denylist", "rules"]);
        assert_eq!(labels("network:\n  mode: ru|", false), ["rules"]);
        assert_eq!(offered("network:\n  mode:|", false).unwrap().1, " none");
        assert!(labels("network:\n  mode: rules|", false).is_empty());
        assert_eq!(labels("build:\n  network:\n    mode: d|", false), ["denylist"]);
        assert_eq!(labels("network:\n  dns: |", false), ["off", "policy", "open"]);
        assert_eq!(labels("runtime:\n  liveMounts: |", false), ["deny", "read-only", "read-write"]);
        assert_eq!(labels("runtime:\n  user: |", false), ["user", "root"]);
        assert_eq!(labels("lockdown: |", false), ["true", "false"]);
        assert_eq!(labels("network:\n  rules:\n    - private: t|", false), ["true"]);
        assert_eq!(labels("network:\n  rules:\n    - allow: |", false)[0], "https://");
        assert_eq!(labels("network:\n  rules:\n    - deny: ht|", false), ["https://", "http://"]);
        assert_eq!(labels("network:\n  rules:\n    - allow:\n        - tc|", false), ["tcp://"]);
        // A value typed in full is not offered again unless asked for, and is then the first choice.
        assert!(labels("network:\n  rules:\n    - allow: any|", false).is_empty());
        assert_eq!(labels("network:\n  rules:\n    - allow: any|", true), ["any", "any://"]);
        assert_eq!(labels("network:\n  rules:\n    - call: P|", false), ["POST https://", "PUT https://", "PATCH https://"]);
        assert_eq!(labels("network:\n  rules:\n    - call: GET|", true), ["GET https://", "GET|POST https://"]);
        assert_eq!(labels("network:\n  rules:\n    - allow: any\n      methods: |", false)[0], "GET");
        assert_eq!(labels("network:\n  tests:\n    - expect: |", false), ["allow", "deny"]);
        assert_eq!(labels("network:\n  rules:\n    - protocol: |", false), ["https", "http", "tcp", "udp", "icmp", "any"]);
        // Values chosen by the user are not the editor's business.
        assert!(labels("description: |", false).is_empty());
        assert!(labels("runtime:\n  command: [|", true).is_empty());
    }

    #[test]
    fn nothing_is_offered_where_the_text_is_not_structure() {
        for marked in [
            "# net|",
            "description: \"net|",
            "network: {mo|",
            "network: {\n  mo|",
            "runtime:\n  command: |\n    mod|",
            "network:\n  mo|de: rules",
            "network:\n  rules:\n    -|",
        ] {
            assert!(offered(marked, true).is_none(), "{marked}");
        }
        // The block scalar ends where the indent returns.
        assert_eq!(labels("runtime:\n  command: |\n    text\n  us|", false), ["user"]);
    }
}
