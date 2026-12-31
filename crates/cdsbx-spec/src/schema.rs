//! The shape of the sandbox files, as data: the keys, what they mean, and the values they take.
//!
//! One table drives three things: the unknown-key and wrong-type findings of `cdsbx validate`, the JSON Schema that
//! editors and agents read (`cdsbx schema`), and the short descriptions the visual editor shows.
use crate::diag::{closest, Report};
use serde_json::{json, Value as Json};
use serde_yaml::Value;

#[derive(Clone, Copy)]
pub enum Ty {
    Str,
    Int,
    Bool,
    /// A number of MiB, or text such as `512MiB` or `4GiB`.
    Size,
    Enum(&'static [&'static str]),
    /// One of the words, or an older spelling of one as `(old, word)`. An old spelling still loads, with a
    /// `deprecated-spelling` warning; `true` and `false` stand for the YAML booleans.
    Words(&'static [&'static str], &'static [(&'static str, &'static str)]),
    Any,
}

/// Where the published JSON Schemas live, one per kind: `sandbox`, `profile` and `network`.
pub const SCHEMA_URL: &str = "https://raw.githubusercontent.com/qxsch/ContainerDesktop/main/docs/schemas/";

/// The address of a published schema, for `# yaml-language-server: $schema=...`.
pub fn schema_url(kind: &str) -> String {
    format!("{SCHEMA_URL}{kind}.schema.json")
}

#[derive(Clone, Copy)]
pub enum Node {
    Scalar(Ty),
    Map(&'static [Field]),
    List(&'static Node),
    /// One item or a list of them.
    Many(&'static Node),
    /// Any keys, one shape of value.
    Dict(&'static Node),
    Network,
}

#[derive(Clone, Copy)]
pub struct Field {
    pub name: &'static str,
    pub doc: &'static str,
    pub node: Node,
    pub required: bool,
}

const fn field(name: &'static str, doc: &'static str, node: Node) -> Field {
    Field { name, doc, node, required: false }
}
const fn required(name: &'static str, doc: &'static str, node: Node) -> Field {
    Field { name, doc, node, required: true }
}

const TEXT: Node = Node::Scalar(Ty::Str);
const FLAG: Node = Node::Scalar(Ty::Bool);
const NUMBER: Node = Node::Scalar(Ty::Int);
const ANY: Node = Node::Scalar(Ty::Any);
const TEXTS: Node = Node::List(&TEXT);

/// `dns:` in every mode that has it. The firewall mode took a boolean, which still loads.
pub const DNS: Ty = Ty::Words(&["off", "policy", "open"], &[("false", "off"), ("true", "open")]);
/// How a host folder is shared: `read-only` or `read-write`, formerly `ro` and `rw`.
pub const ACCESS: [&str; 2] = ["read-only", "read-write"];
const ACCESS_ALIASES: &[(&str, &str)] = &[("ro", "read-only"), ("rw", "read-write")];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Sandbox,
    Profile,
}

impl Kind {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "Sandbox" => Some(Self::Sandbox),
            "Profile" => Some(Self::Profile),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Sandbox => "Sandbox",
            Self::Profile => "Profile",
        }
    }
}

pub const RULE: &[Field] = &[
    field("name", "A label for logs and `cdsbx network explain`.", TEXT),
    field("allow", "Let the sandbox reach this. A URL such as https://api.example.org or tcp://10.0.0.5:5432, a list of them, or `any` for every address.", Node::Many(&TEXT)),
    field("deny", "Block this, even if another rule allows it. Same forms as `allow`.", Node::Many(&TEXT)),
    field("call", "A fixed request the host performs for the sandbox: `POST https://api.example.org/v1/run`. The sandbox never sees the credential.", TEXT),
    field("as", "With `call`: the name of the call; the sandbox gets CDSBX_NAME_URL.", TEXT),
    field("bearer", "With `call`: the credential alias whose token the host sends.", TEXT),
    field("action", "Long form of `allow`/`deny`: allow or deny.", Node::Scalar(Ty::Enum(&["allow", "deny"]))),
    field("protocol", "Long form: https, http, tcp, udp, icmp or any.", Node::Scalar(Ty::Enum(&["https", "http", "tcp", "udp", "icmp", "any"]))),
    field("domains", "Long form: DNS names, `*.example.org` or `$set` references.", Node::Many(&TEXT)),
    field("destinations", "Long form: IP addresses or CIDR networks, or `any` for every address.", Node::Many(&TEXT)),
    field("except", "Networks carved out of `destinations`.", Node::Many(&TEXT)),
    field("ports", "Ports or ranges: 443, \"8000-8100\".", Node::Many(&ANY)),
    field("methods", "HTTP methods, for http rules and inspected https.", Node::Many(&TEXT)),
    field("paths", "URL path patterns, for http rules and inspected https.", Node::Many(&TEXT)),
    field("private", "Allow private networks listed in `destinations`.", FLAG),
    field("expires", "A date (UTC) or RFC 3339 time after which the grant stops applying.", TEXT),
    field("limits", "requestsPerMinute, bytesPerSecond, uploadBytes for this grant.", ANY),
    field("host", "Long form of `tcp://host.cdsbx.internal:PORT`.", FLAG),
    field("peers", "Long form of `tcp://NAME.peer.cdsbx.internal:PORT`.", Node::Many(&TEXT)),
    field("inspect", "Terminate TLS on the host to apply `headers`, `git`, `inject` and `content`.", FLAG),
    field("headers", "Header rules for inspected https.", ANY),
    field("git", "Git operation rules for inspected https.", ANY),
    field("inject", "Credentials the host adds to inspected requests.", ANY),
    field("content", "Content rules for inspected https.", ANY),
];

pub const NETWORK: &[Field] = &[
    required("mode", "none (no network), allowlist, denylist, or rules (everything else).", Node::Scalar(Ty::Enum(&["none", "allowlist", "denylist", "rules", "advanced", "hybrid", "brokered", "firewall", "services"]))),
    field("domains", "For allowlist and denylist: the DNS names; `*.example.org` matches subdomains. With `rules`: names allowed over https.", Node::Many(&TEXT)),
    field("rules", "For `rules`: grants and denies, each an `allow:`, `deny:` or `call:`.", Node::List(&Node::Map(RULE))),
    field("default", "Retired: allowlist implies deny and denylist implies allow. In `rules`, use `allow: any`.", Node::Scalar(Ty::Enum(&["allow", "deny"]))),
    field("dns", "For `rules`: off (default), policy (the broker answers from the rules) or open (Windows resolves, unfiltered). `false` and `true` are older spellings of off and open.", Node::Scalar(DNS)),
    field("transparent", "For `rules`: route all TCP through the broker without proxy settings; needs dns: policy.", FLAG),
    field("enforce", "For `rules`: `enforce` or `audit` (allow and log what would be denied).", Node::Scalar(Ty::Enum(&["enforce", "audit"]))),
    field("upstream", "For `rules`: how the host reaches the internet: direct or a named proxy.", TEXT),
    field("auth", "For `rules`: how the broker signs in to an authenticating upstream proxy as the signed-in user: negotiate (Kerberos, preferred) or ntlm (Windows over IPsec only). No secret is stored.", Node::Scalar(Ty::Enum(&["negotiate", "ntlm"]))),
    field("enterpriseRoots", "For `rules`: trust the Windows enterprise roots when inspecting.", FLAG),
    field("auditLog", "For `rules`: write the SIEM audit log.", FLAG),
    field("quic", "For `rules`: must be `block`.", TEXT),
    field("tests", "Assertions that `validate` runs: {request: 'https://a.org/', expect: allow}.", Node::List(&ANY)),
    field("sets", "Named lists of domains or networks to reference as `$name`.", Node::Dict(&ANY)),
    field("services", "Retired: write `call:` rules.", Node::List(&ANY)),
    field("logging", "Retired: per-connection logging for brokered.", ANY),
    field("presets", "Not supported; list each required endpoint.", ANY),
];

const RESOURCES: &[Field] = &[
    field("cpus", "Virtual CPUs, 1 to 64.", NUMBER),
    field("memory", "Memory: 4096 (MiB) or 4GiB.", Node::Scalar(Ty::Size)),
    field("disk", "Disk: 20480 (MiB) or 20GiB.", Node::Scalar(Ty::Size)),
];

const RUNTIME: &[Field] = &[
    field("command", "The command that starts the sandbox, as a list.", TEXTS),
    field("user", "user or root.", Node::Scalar(Ty::Enum(&["user", "root"]))),
    field("workdir", "An absolute Linux directory.", TEXT),
    field("agent", "Display name of the agent the command launches.", TEXT),
    field("liveMounts", "Profiles: may agents use live host mounts: deny, read-only, read-write.", Node::Scalar(Ty::Enum(&["deny", "read-only", "read-write"]))),
    field("disposableJobs", "Profiles: may a paired agent start disposable jobs.", FLAG),
    field("toolsInside", "Profiles: may an outside agent take over this sandbox.", FLAG),
];

const WORKSPACE: &[Field] = &[
    required("source", "A folder on the host, relative to this file.", TEXT),
    required("mode", "copy (tracked files, private), clone (copy plus Git history), read-only or read-write (the live folder).", Node::Scalar(Ty::Words(&["copy", "clone", "read-only", "read-write"], ACCESS_ALIASES))),
    field("target", "Where it appears in the sandbox; always /workspace.", TEXT),
];

const MOUNT: &[Field] = &[
    required("source", "A folder on the host, relative to this file.", TEXT),
    required("target", "Where it appears in the sandbox: /workspace or a folder below /mnt.", TEXT),
    required("mode", "read-only or read-write; the folder is shared live.", Node::Scalar(Ty::Words(&ACCESS, ACCESS_ALIASES))),
];

const PUBLISH: &[Field] = &[
    required("host", "The port on the host.", NUMBER),
    required("guest", "The port in the sandbox.", NUMBER),
    field("protocol", "tcp, the default and the only protocol that can be published.", Node::Scalar(Ty::Enum(&["tcp"]))),
];

/// `idle: {pause: 15m, stop: 2h}`.
const IDLE_TIMERS: &[Field] = &[
    field("pause", "Pause after this much idle time, such as 15m: the processes and memory stay, the CPUs stop.", TEXT),
    field("stop", "Stop after this much idle time, such as 2h, counted from the last activity and including time paused. The private disk stays.", TEXT),
];

const IDLE: &[Field] = &[
    field("pause", "Pause the sandbox after this much idle time, such as 30m.", TEXT),
    field("stop", "Stop the sandbox after this much idle time, such as 2h.", TEXT),
    field("after", "Long form: the idle time; use with `action`.", TEXT),
    field("action", "Long form: pause or stop.", Node::Scalar(Ty::Enum(&["pause", "stop"]))),
];

const LIFECYCLE: &[Field] = &[
    field("idle", "What to do when the sandbox is idle.", Node::Map(IDLE)),
    field("stopAfter", "Stop after this much idle time (a duration such as 8h); the same as `idle.stop`.", TEXT),
];

const BUILD: &[Field] = &[
    field("packages", "Alpine packages to install.", TEXTS),
    field("npm", "npm packages to install globally.", TEXTS),
    field("commands", "Commands to run, each a list.", Node::List(&TEXTS)),
    field("network", "The network while the profile is built.", Node::Network),
    field("environment", "Variables for the build.", Node::Dict(&TEXT)),
];

const MCP_SERVER: &[Field] = &[
    field("description", "What the server offers.", TEXT),
    field("command", "The program to start.", TEXT),
    field("args", "Its arguments.", TEXTS),
    field("env", "Its environment.", Node::Dict(&TEXT)),
    field("cwd", "The working directory of the server: an absolute guest path.", TEXT),
];

pub const SANDBOX: &[Field] = &[
    required("version", "Always 1.", NUMBER),
    required("kind", "Sandbox.", Node::Scalar(Ty::Enum(&["Sandbox"]))),
    required("name", "The sandbox name.", TEXT),
    required("profile", "The profile to start from: base, dev, docker or one you built.", TEXT),
    field("resources", "CPU, memory and disk.", Node::Map(RESOURCES)),
    field("runtime", "The command, user and working directory.", Node::Map(RUNTIME)),
    field("environment", "Environment variables.", Node::Dict(&TEXT)),
    field("workspace", "The project folder: a private copy or clone, or the live folder.", Node::Map(WORKSPACE)),
    field("mounts", "More host folders, shared live.", Node::List(&Node::Map(MOUNT))),
    field("network", "What the sandbox can reach.", Node::Network),
    field("lockdown", "Refuse every grant: no network, mounts or published ports.", FLAG),
    field("publish", "Ports to publish on 127.0.0.1.", Node::List(&Node::Map(PUBLISH))),
    field("publishAuth", "Credential aliases for published ports, by host port.", Node::Dict(&TEXT)),
    field("idle", "Pause or stop the sandbox when nothing has used it for a while: {pause: 15m, stop: 2h}.", Node::Map(IDLE_TIMERS)),
    field("lifecycle", "Older spelling of `idle`; `cdsbx fmt --write` rewrites it.", Node::Map(LIFECYCLE)),
];

pub const PROFILE: &[Field] = &[
    required("version", "Always 1.", NUMBER),
    required("kind", "Profile.", Node::Scalar(Ty::Enum(&["Profile"]))),
    required("name", "The profile name.", TEXT),
    field("extends", "The profile to build on: base, dev, docker or one you built.", TEXT),
    field("description", "What the profile is for.", TEXT),
    field("resources", "CPU, memory and disk.", Node::Map(RESOURCES)),
    field("build", "How the image is built.", Node::Map(BUILD)),
    field("runtime", "The command, user and working directory.", Node::Map(RUNTIME)),
    field("mcpServers", "MCP servers inside the sandbox.", Node::Dict(&Node::Map(MCP_SERVER))),
    field("environment", "Environment variables.", Node::Dict(&TEXT)),
    field("requiredHttps", "Domains the profile needs over https.", TEXTS),
    field("network", "The network sandboxes of this profile are limited to.", Node::Network),
    field("lockdown", "Refuse every grant.", FLAG),
];

pub fn fields(kind: Kind) -> &'static [Field] {
    match kind {
        Kind::Sandbox => SANDBOX,
        Kind::Profile => PROFILE,
    }
}

fn kind_of(value: &Value) -> &'static str {
    match value {
        Value::Null => "nothing",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "text",
        Value::Sequence(_) => "a list",
        Value::Mapping(_) => "a mapping",
        Value::Tagged(_) => "a tagged value",
    }
}

fn check_map(fields: &[Field], value: &Value, at: &str, report: &mut Report) {
    let Value::Mapping(map) = value else {
        report.error("wrong-type", at, format!("expected a mapping, found {}", kind_of(value)));
        return;
    };
    for (key, child) in map {
        let Some(key) = key.as_str() else {
            report.error("unknown-key", at, "keys are text");
            continue;
        };
        let here = if at.is_empty() { key.to_owned() } else { format!("{at}.{key}") };
        match fields.iter().find(|f| f.name == key) {
            Some(f) => check_node(&f.node, child, &here, report),
            None => {
                let valid = fields.iter().map(|f| f.name).collect::<Vec<_>>();
                let d = report.error("unknown-key", &here, format!("unknown key `{key}`"));
                match closest(key, valid.iter().copied()) {
                    Some(c) => d.hint(format!("did you mean `{c}`?")),
                    None => d.hint(format!("valid keys here: {}", valid.join(", "))),
                };
            }
        }
    }
    for f in fields.iter().filter(|f| f.required) {
        if !map.contains_key(f.name) {
            report.error("missing-key", at, format!("missing `{}`", f.name)).hint(f.doc);
        }
    }
}

fn check_node(node: &Node, value: &Value, at: &str, report: &mut Report) {
    match node {
        Node::Scalar(ty) => check_scalar(*ty, value, at, report),
        Node::Map(fields) => check_map(fields, value, at, report),
        Node::List(item) => match value {
            Value::Sequence(items) => {
                for (i, v) in items.iter().enumerate() {
                    check_node(item, v, &format!("{at}[{i}]"), report);
                }
            }
            Value::Null => {}
            _ => {
                report.error("wrong-type", at, format!("expected a list, found {}", kind_of(value)));
            }
        },
        Node::Many(item) => match value {
            Value::Sequence(items) => {
                for (i, v) in items.iter().enumerate() {
                    check_node(item, v, &format!("{at}[{i}]"), report);
                }
            }
            other => check_node(item, other, at, report),
        },
        Node::Dict(item) => match value {
            Value::Mapping(map) => {
                for (k, v) in map {
                    if let Some(k) = k.as_str() {
                        check_node(item, v, &format!("{at}.{k}"), report);
                    }
                }
            }
            Value::Null => {}
            _ => {
                report.error("wrong-type", at, format!("expected a mapping, found {}", kind_of(value)));
            }
        },
        Node::Network => check_network(value, at, report),
    }
}

fn check_scalar(ty: Ty, value: &Value, at: &str, report: &mut Report) {
    let wrong = |report: &mut Report, expected: &str| {
        report.error("wrong-type", at, format!("expected {expected}, found {}", kind_of(value)));
    };
    match (ty, value) {
        (_, Value::Null) | (Ty::Any, _) => {}
        (Ty::Str, Value::String(_)) | (Ty::Int, Value::Number(_)) | (Ty::Bool, Value::Bool(_)) => {}
        (Ty::Size, Value::Number(_) | Value::String(_)) => {}
        (Ty::Str, _) => wrong(report, "text"),
        (Ty::Int, _) => wrong(report, "a number"),
        (Ty::Bool, _) => wrong(report, "true or false"),
        (Ty::Size, _) => wrong(report, "a size such as 4096 or 4GiB"),
        (Ty::Enum(allowed), Value::String(s)) => {
            if !allowed.contains(&s.as_str()) {
                let d = report.error("bad-value", at, format!("`{s}` is not valid here; use one of: {}", allowed.join(", ")));
                if let Some(c) = closest(s, allowed.iter().copied()) {
                    d.hint(format!("did you mean `{c}`?"));
                }
            }
        }
        (Ty::Enum(allowed), _) => wrong(report, &format!("one of: {}", allowed.join(", "))),
        (Ty::Words(words, _), Value::String(s)) if words.contains(&s.as_str()) => {}
        (Ty::Words(words, aliases), Value::String(_) | Value::Bool(_)) => {
            let (text, boolean) = match value {
                Value::Bool(b) => (b.to_string(), true),
                _ => (value.as_str().unwrap_or_default().to_owned(), false),
            };
            let alias = aliases
                .iter()
                .find(|(old, _)| *old == text && matches!(*old, "true" | "false") == boolean);
            match alias {
                Some((old, new)) => {
                    report
                        .warning("deprecated-spelling", at, format!("`{old}` is now written `{new}`"))
                        .hint("`cdsbx fmt --write` rewrites the file");
                }
                None => {
                    let d = report.error(
                        "bad-value",
                        at,
                        format!("`{text}` is not valid here; use one of: {}", words.join(", ")),
                    );
                    if let Some(c) = closest(&text, words.iter().copied()) {
                        d.hint(format!("did you mean `{c}`?"));
                    }
                }
            }
        }
        (Ty::Words(words, _), _) => wrong(report, &format!("one of: {}", words.join(", "))),
    }
}

/// Keys that still load but have a newer spelling, per kind: `(key, what to write instead)`.
const RENAMED: &[(Kind, &str, &str)] = &[(
    Kind::Sandbox,
    "lifecycle",
    "`lifecycle` is now written `idle: {pause: 15m, stop: 2h}`",
)];

/// The keys and shapes of a `network:` block, before it is made canonical.
pub fn check_network(value: &Value, at: &str, report: &mut Report) {
    if value.is_null() {
        report
            .error("network-empty", at, "an empty network block")
            .hint("write `mode: none` for no network, so that nothing is inherited by accident");
        return;
    }
    check_map(NETWORK, value, at, report);
}

/// Everything the spec says about a `network:` block: its shape, then what making it canonical finds, each error once.
///
/// This is the first half of `cdsbx validate` and what the visual editor shows beside the form.
pub fn network_report(block: &Value, at: &str) -> Report {
    use crate::diag::Severity;
    let mut report = Report::default();
    check_network(block, at, &mut report);
    let mut canonical = block.clone();
    report.extend(crate::network::canonicalize(&mut canonical, at));
    let mut seen = Vec::new();
    report.items.retain(|d| {
        let key = (d.severity == Severity::Error, d.path.clone());
        let fresh = d.severity != Severity::Error || !seen.contains(&key);
        seen.push(key);
        fresh
    });
    report
}

/// Check a whole `kind: Sandbox` or `kind: Profile` document.
pub fn check(kind: Kind, doc: &Value) -> Report {
    let mut report = Report::default();
    check_map(fields(kind), doc, "", &mut report);
    for (_, key, instead) in RENAMED.iter().filter(|(k, _, _)| *k == kind) {
        if doc.get(key).is_some() {
            report.warning("deprecated-key", key, *instead).hint("`cdsbx fmt --write` rewrites the file");
        }
    }
    report
}

fn json_node(node: &Node) -> Json {
    match node {
        Node::Scalar(Ty::Str) => json!({"type": "string"}),
        Node::Scalar(Ty::Int) => json!({"type": "integer"}),
        Node::Scalar(Ty::Bool) => json!({"type": "boolean"}),
        Node::Scalar(Ty::Size) => json!({"type": ["integer", "string"]}),
        Node::Scalar(Ty::Any) => json!({}),
        Node::Scalar(Ty::Enum(values)) => json!({"enum": values}),
        Node::Scalar(Ty::Words(words, aliases)) => {
            let mut values: Vec<Json> = words.iter().map(|w| Json::from(*w)).collect();
            values.extend(aliases.iter().map(|(old, _)| match *old {
                "true" => Json::Bool(true),
                "false" => Json::Bool(false),
                other => Json::from(other),
            }));
            json!({"enum": values})
        }
        Node::Map(fields) => json_object(fields),
        Node::List(item) => json!({"type": "array", "items": json_node(item)}),
        Node::Many(item) => {
            json!({"anyOf": [json_node(item), {"type": "array", "items": json_node(item)}]})
        }
        Node::Dict(item) => json!({"type": "object", "additionalProperties": json_node(item)}),
        Node::Network => json!({"$ref": "#/$defs/network"}),
    }
}

fn json_object(fields: &[Field]) -> Json {
    let mut properties = serde_json::Map::new();
    for f in fields {
        let mut schema = json_node(&f.node);
        if let Some(object) = schema.as_object_mut() {
            object.insert("description".into(), f.doc.into());
        }
        properties.insert(f.name.into(), schema);
    }
    let required: Vec<&str> = fields.iter().filter(|f| f.required).map(|f| f.name).collect();
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": properties,
        "required": required,
    })
}

/// A JSON Schema for editors (`# yaml-language-server: $schema=...`) and for agents that write these files.
pub fn json_schema(kind: Kind) -> Json {
    let mut schema = json_object(fields(kind));
    let object = schema.as_object_mut().expect("object");
    object.insert("$schema".into(), "https://json-schema.org/draft/2020-12/schema".into());
    object.insert("$id".into(), schema_url(&kind.name().to_ascii_lowercase()).into());
    object.insert("title".into(), format!("cdsbx {}", kind.name()).into());
    object.insert("$defs".into(), json!({"network": json_object(NETWORK)}));
    for (_, key, _) in RENAMED.iter().filter(|(k, _, _)| *k == kind) {
        schema["properties"][*key]["deprecated"] = true.into();
    }
    schema
}

/// A JSON Schema for a bare `network:` block, the content of a policy file.
pub fn json_network_schema() -> Json {
    let mut schema = json_object(NETWORK);
    let object = schema.as_object_mut().expect("object");
    object.insert("$schema".into(), "https://json-schema.org/draft/2020-12/schema".into());
    object.insert("$id".into(), schema_url("network").into());
    object.insert("title".into(), "cdsbx network".into());
    schema
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_text(kind: Kind, text: &str) -> Report {
        check(kind, &serde_yaml::from_str(text).unwrap())
    }

    #[test]
    fn a_good_sandbox_has_no_findings() {
        let report = check_text(
            Kind::Sandbox,
            "version: 1\nkind: Sandbox\nname: demo\nprofile: dev\nresources: {cpus: 2, memory: 4GiB}\nnetwork:\n  mode: rules\n  rules:\n    - allow: https://api.github.com\nidle: {pause: 30m}\n",
        );
        assert!(report.items.is_empty(), "{report:?}");
    }

    #[test]
    fn older_spellings_load_with_a_warning_and_typos_do_not() {
        let report = check_text(
            Kind::Sandbox,
            "version: 1\nkind: Sandbox\nname: x\nprofile: dev\nworkspace: {source: ., mode: rw}\nmounts: [{source: d, target: /mnt/d, mode: ro}]\nnetwork: {mode: rules, dns: true}\nlifecycle: {stopAfter: 2h}\n",
        );
        let found: Vec<_> = report.items.iter().map(|d| (d.severity, d.code, d.path.as_str())).collect();
        use crate::diag::Severity::Warning;
        assert_eq!(
            found,
            [
                (Warning, "deprecated-spelling", "workspace.mode"),
                (Warning, "deprecated-spelling", "mounts[0].mode"),
                (Warning, "deprecated-spelling", "network.dns"),
                (Warning, "deprecated-key", "lifecycle"),
            ]
        );
        assert!(report.items[2].message.contains("`true` is now written `open`"), "{report:?}");
        let typo = check_text(Kind::Sandbox, "version: 1\nkind: Sandbox\nname: x\nprofile: dev\nworkspace: {source: ., mode: read-onyl}\nnetwork: {mode: rules, dns: 'true'}\n");
        let found: Vec<_> = typo.items.iter().map(|d| (d.code, d.path.as_str(), d.hint.as_deref())).collect();
        assert_eq!(
            found,
            [
                ("bad-value", "workspace.mode", Some("did you mean `read-only`?")),
                ("bad-value", "network.dns", None),
            ]
        );
    }

    #[test]
    fn mounts_need_a_target() {
        let report = check_text(Kind::Sandbox, "version: 1\nkind: Sandbox\nname: x\nprofile: dev\nmounts: [{source: d, mode: read-only}]\n");
        assert_eq!(report.items[0].code, "missing-key");
        assert_eq!(report.items[0].path, "mounts[0]");
    }

    #[test]
    fn an_mcp_server_can_set_its_working_directory() {
        let report = check_text(Kind::Profile, "version: 1\nkind: Profile\nname: x\nextends: dev\nmcpServers: {repo: {command: x, cwd: /work}}\n");
        assert!(report.items.is_empty(), "{report:?}");
    }

    #[test]
    fn unknown_keys_come_with_a_suggestion_and_a_path() {
        let report = check_text(
            Kind::Sandbox,
            "version: 1\nkind: Sandbox\nname: x\nprofile: dev\nresource: {cpus: 2}\nnetwork:\n  mode: rules\n  domain: a.org\n  rules:\n    - allow: https://a.org\n      method: GET\n",
        );
        let paths: Vec<_> = report.items.iter().map(|d| (d.path.as_str(), d.hint.as_deref())).collect();
        assert!(paths.contains(&("resource", Some("did you mean `resources`?"))), "{paths:?}");
        assert!(paths.contains(&("network.domain", Some("did you mean `domains`?"))), "{paths:?}");
        assert!(paths.contains(&("network.rules[0].method", Some("did you mean `methods`?"))), "{paths:?}");
    }

    #[test]
    fn missing_keys_wrong_types_and_bad_values_are_found_together() {
        let report = check_text(
            Kind::Sandbox,
            "version: 1\nkind: Sandbox\nresources: {cpus: many}\nlifecycle: {idle: {action: sleep}}\nnetwork: {mode: rules, rules: nope}\n",
        );
        let codes: Vec<_> = report.items.iter().map(|d| (d.code, d.path.as_str())).collect();
        assert!(codes.contains(&("missing-key", "")), "{codes:?}");
        assert!(codes.contains(&("wrong-type", "resources.cpus")), "{codes:?}");
        assert!(codes.contains(&("bad-value", "lifecycle.idle.action")), "{codes:?}");
        assert!(codes.contains(&("wrong-type", "network.rules")), "{codes:?}");
        assert!(report.items.len() >= 5, "{report:?}");
    }

    #[test]
    fn an_empty_network_block_is_refused() {
        let report = check_text(Kind::Profile, "version: 1\nkind: Profile\nname: p\nnetwork:\n");
        assert!(report.items.iter().any(|d| d.code == "network-empty"));
    }

    #[test]
    fn the_json_schema_lists_every_key() {
        let schema = json_schema(Kind::Sandbox);
        assert_eq!(schema["properties"]["network"]["$ref"], "#/$defs/network");
        assert!(schema["$defs"]["network"]["properties"]["rules"]["items"]["properties"]["allow"]["description"]
            .as_str()
            .is_some_and(|d| d.contains("https://")));
        assert_eq!(schema["required"], json!(["version", "kind", "name", "profile"]));
        assert_eq!(schema["$id"], schema_url("sandbox"));
        assert_eq!(schema["properties"]["lifecycle"]["deprecated"], true);
        assert_eq!(schema["$defs"]["network"]["properties"]["dns"]["enum"], json!(["off", "policy", "open", false, true]));
    }

    /// The schemas that editors download are the ones `cdsbx schema` prints. To refresh them after changing a table:
    /// `cdsbx schema sandbox > docs/schemas/sandbox.schema.json`, and the same for `profile` and `network`.
    #[test]
    fn the_published_schemas_are_current() {
        for (file, published, current) in [
            ("sandbox", include_str!("../../../docs/schemas/sandbox.schema.json"), json_schema(Kind::Sandbox)),
            ("profile", include_str!("../../../docs/schemas/profile.schema.json"), json_schema(Kind::Profile)),
            ("network", include_str!("../../../docs/schemas/network.schema.json"), json_network_schema()),
        ] {
            let published: Json = serde_json::from_str(published).unwrap();
            assert!(published == current, "docs/schemas/{file}.schema.json is stale; regenerate it with `cdsbx schema {file}`");
        }
    }
}
