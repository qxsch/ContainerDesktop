//! Network policies with rules (`mode: rules`, and the retired brokered and firewall modes) as the visual editor sees them.
//! Like the rest of the recipe, writing starts from the parsed mapping and replaces only the
//! keys modelled here, so sets, inspection details and unknown keys stay as written.
//!
//! Rules mode is read through [`cdsbx_spec::network::canonicalize`], the function that the engine runs too, so the
//! one-line `allow:` and `deny:` rules, scalars and `any` mean here exactly what they mean to the engine. A rule that
//! was written that way is written that way again.

use super::{domain, env_value, list, pairs, put, seq, some_text, text};
use cdsbx_spec::diag::Severity;
use cdsbx_spec::network as spec;
use cdsbx_spec::target::{self, ANY};
use serde_yaml::{Mapping, Value};
use std::net::{Ipv4Addr, Ipv6Addr};

pub const MAX_RULES: usize = 256;
pub const MAX_ITEMS: usize = 256;
pub const LIMITS: [&str; 3] = ["requestsPerMinute", "bytesPerSecond", "uploadBytes"];
const RULE_KEYS: [&str; 16] = [
    "name",
    "action",
    "protocol",
    "domains",
    "destinations",
    "except",
    "ports",
    "methods",
    "paths",
    "private",
    "expires",
    "limits",
    "host",
    "peers",
    "inspect",
    "inject",
];
const INSPECTION_KEYS: [&str; 3] = ["headers", "git", "content"];
const TEST_KEYS: [&str; 3] = ["request", "method", "expect"];
const RESERVED: [&str; 22] = [
    "0.0.0.0/8",
    "10.0.0.0/24",
    "100.100.100.200/32",
    "127.0.0.0/8",
    "168.63.129.16/32",
    "169.254.0.0/16",
    "192.0.0.0/24",
    "192.88.99.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::/96",
    "::1/128",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2001::/32",
    "2002::/16",
    "fd00:ec2::254/128",
    "fe80::/10",
    "fec0::/10",
    "ff00::/8",
];
const PRIVATE: [&str; 10] = [
    "10.0.0.0/8",
    "100.64.0.0/10",
    "172.16.0.0/12",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "2001:db8::/32",
    "fc00::/7",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// `mode: rules`, also written `advanced` or `hybrid`.
    Hybrid,
    /// Retired: loads, and migrates to rules.
    Brokered,
    /// Retired: loads, and migrates to rules.
    Firewall,
}

impl Mode {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            n if spec::is_rules(n) => Some(Mode::Hybrid),
            "brokered" => Some(Mode::Brokered),
            "firewall" => Some(Mode::Firewall),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Mode::Hybrid => "rules",
            Mode::Brokered => "brokered",
            Mode::Firewall => "firewall",
        }
    }

    fn managed(self) -> &'static [&'static str] {
        match self {
            Mode::Hybrid => &[
                "mode",
                "default",
                "domains",
                "enforce",
                "dns",
                "transparent",
                "upstream",
                "auth",
                "enterpriseRoots",
                "auditLog",
                "rules",
                "tests",
            ],
            Mode::Brokered => &["mode", "default", "domains", "rules"],
            Mode::Firewall => &["mode", "default", "dns", "rules"],
        }
    }
}

/// Where a rule is enforced: the domain broker, or the native IP firewall.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Broker,
    Native,
}

/// What a new rule is meant to become before it has domains, peers or destinations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hint {
    Broker,
    Peers,
    Native,
}

/// What a hybrid broker rule connects to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Domains,
    Host,
    Peers,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetKind {
    Domains,
    Destinations,
    Ports,
}

impl SetKind {
    pub fn label(self) -> &'static str {
        match self {
            SetKind::Domains => "domain",
            SetKind::Destinations => "destination",
            SetKind::Ports => "port",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Public,
    Private,
    Reserved,
    /// Public and protected addresses together, such as 0.0.0.0/0.
    Mixed,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Issue {
    /// The rule (its index in the YAML list); `None` for the policy as a whole.
    pub rule: Option<usize>,
    /// The call (its index among the calls) that the issue is about.
    pub call: Option<usize>,
    /// The address of that call (its index among the addresses) that the issue is about; `None` for the call as a whole.
    pub row: Option<usize>,
    pub text: String,
    pub warning: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Rule {
    pub name: String,
    pub deny: bool,
    /// Empty omits the key: `any` for the firewall, required for broker grants.
    pub protocol: String,
    pub domains: Vec<String>,
    pub destinations: Vec<String>,
    pub except: Vec<String>,
    pub ports: Vec<String>,
    pub methods: Vec<String>,
    pub paths: Vec<String>,
    pub peers: Vec<String>,
    pub private: bool,
    pub expires: String,
    pub limits: [Option<u64>; 3],
    pub host: bool,
    pub inspect: bool,
    /// The credential that the host adds to the requests that the rule lets through: `inject: {credential: github}`.
    /// Needs `inspect`.
    pub inject: String,
    /// Not written: the kind a template chose while the lists are still empty.
    pub hint: Option<Hint>,
    /// Written as one line, `allow: https://api.github.com`, whenever the rule can say it that way.
    pub short: bool,
    original: Mapping,
}

/// One address of a call: some methods on an exact host, at a path.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Address {
    /// One or more of the methods, joined by `|`: `GET|POST`.
    pub method: String,
    /// `https://host/path`. The path may use `*` for one segment and `**` for the rest.
    pub url: String,
}

/// Requests that the sandbox may make with a credential it never sees: `call: POST https://api.example.org/v1/**`, or a
/// list of such addresses on one host.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Call {
    /// The addresses, all on one host.
    pub addresses: Vec<Address>,
    /// The sandbox gets the address of the call as `CDSBX_NAME_BASE`.
    pub name: String,
    /// The credential that the host adds to the request. Empty sends the request as it is.
    pub credential: String,
    /// The query parameters that the sandbox may add.
    pub query: Vec<String>,
    /// Plain headers that the host adds, as name and value.
    pub send: Vec<(String, String)>,
    original: Mapping,
}

/// The methods a call can name, in the order that the engine writes them.
pub const CALL_METHODS: [&str; 5] = cdsbx_spec::scope::METHODS;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Probe {
    pub request: String,
    pub method: String,
    pub deny: bool,
    original: Mapping,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Policy {
    /// Empty, `deny` or `allow`.
    pub default: String,
    /// Empty, `enforce` or `audit`.
    pub enforce: String,
    /// Hybrid DNS: empty, `off`, `policy` or `open`.
    pub dns: String,
    /// Firewall DNS: `dns: open` opens the Windows resolver.
    pub firewall_dns: bool,
    pub transparent: bool,
    /// Empty or `direct`, `system`, or `pac:https://…`.
    pub upstream: String,
    pub auth: String,
    pub enterprise_roots: bool,
    pub audit_log: bool,
    pub rules: Vec<Rule>,
    /// Rules mode only: requests that the sandbox may make with a credential it never sees.
    pub calls: Vec<Call>,
    pub tests: Vec<Probe>,
    /// Read-only: the names in `sets`, usable as `$name`.
    pub sets: Vec<(String, Option<SetKind>)>,
    raw: Mapping,
}

fn flag(value: Option<&Value>, path: &str) -> Result<bool, String> {
    match value {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(on)) => Ok(*on),
        Some(_) => Err(format!("{path} must be true or false")),
    }
}

/// The firewall's DNS: `open` opens the Windows resolver and `off` leaves it closed; `true` and `false` are the
/// older spellings.
fn firewall_dns(value: Option<&Value>, path: &str) -> Result<bool, String> {
    match value {
        None | Some(Value::Null) | Some(Value::Bool(false)) => Ok(false),
        Some(Value::Bool(true)) => Ok(true),
        Some(Value::String(word)) if word == "open" => Ok(true),
        Some(Value::String(word)) if word == "off" => Ok(false),
        Some(_) => Err(format!("{path} must be off or open")),
    }
}

fn verdict(value: Option<&Value>, path: &str) -> Result<bool, String> {
    match value.and_then(Value::as_str) {
        Some("allow") => Ok(false),
        Some("deny") => Ok(true),
        _ => Err(format!("{path} must be allow or deny")),
    }
}

fn ports_value(ports: &[String]) -> Option<Value> {
    let items: Vec<Value> = ports
        .iter()
        .map(|p| p.trim())
        .filter(|p| !p.is_empty())
        .map(|p| p.parse::<u16>().map_or_else(|_| Value::from(p), Value::from))
        .collect();
    (!items.is_empty()).then_some(Value::Sequence(items))
}

fn extras(map: &Mapping, known: &[&str]) -> Vec<String> {
    map.keys()
        .map(|k| k.as_str().map_or_else(|| format!("{k:?}"), String::from))
        .filter(|k| !known.contains(&k.as_str()))
        .collect()
}

/// The credential of `inject: {credential: github}`; empty when the rule names none. The engine accepts nothing else
/// under `inject`, so nothing else is lost.
fn injected(map: &Mapping) -> String {
    let credential = map.get("inject").and_then(Value::as_mapping).and_then(|inject| inject.get("credential"));
    credential.and_then(Value::as_str).unwrap_or_default().to_owned()
}

fn few(items: &[String]) -> String {
    match items.len() {
        0..=3 => items.join(", "),
        n => format!("{} and {} more", items[..2].join(", "), n - 2),
    }
}

impl Rule {
    pub fn new(deny: bool, protocol: &str, hint: Hint) -> Self {
        Rule { deny, protocol: protocol.into(), hint: Some(hint), short: true, ..Rule::default() }
    }

    fn parse(value: &Value, at: &str) -> Result<Self, String> {
        let Value::Mapping(map) = value else { return Err(format!("{at} must be a mapping")) };
        let path = |key: &str| format!("{at}.{key}");
        let mut limits = [None; 3];
        match map.get("limits") {
            None | Some(Value::Null) => {}
            Some(Value::Mapping(given)) => {
                if !extras(given, &LIMITS).is_empty() {
                    return Err(format!("{at}.limits has unknown keys"));
                }
                for (slot, key) in limits.iter_mut().zip(LIMITS) {
                    *slot = match given.get(key) {
                        None | Some(Value::Null) => None,
                        Some(v) => Some(v.as_u64().ok_or_else(|| format!("{at}.limits.{key} must be a whole number"))?),
                    };
                }
            }
            Some(_) => return Err(format!("{at}.limits must be a mapping")),
        }
        Ok(Rule {
            name: text(map.get("name"), &path("name"))?,
            deny: verdict(map.get("action"), &path("action"))?,
            protocol: text(map.get("protocol"), &path("protocol"))?,
            domains: list(map.get("domains"), &path("domains"))?,
            destinations: list(map.get("destinations"), &path("destinations"))?,
            except: list(map.get("except"), &path("except"))?,
            ports: list(map.get("ports"), &path("ports"))?,
            methods: list(map.get("methods"), &path("methods"))?,
            paths: list(map.get("paths"), &path("paths"))?,
            peers: list(map.get("peers"), &path("peers"))?,
            private: flag(map.get("private"), &path("private"))?,
            expires: text(map.get("expires"), &path("expires"))?,
            limits,
            host: flag(map.get("host"), &path("host"))?,
            inspect: flag(map.get("inspect"), &path("inspect"))?,
            inject: injected(map),
            hint: None,
            short: false,
            original: map.clone(),
        })
    }

    /// The rule in the long form, which says everything.
    fn long(&self) -> Mapping {
        let mut map = self.original.clone();
        put(&mut map, "name", some_text(&self.name));
        put(&mut map, "action", Some(if self.deny { "deny" } else { "allow" }.into()));
        put(&mut map, "protocol", some_text(&self.protocol));
        put(&mut map, "domains", seq(&self.domains));
        put(&mut map, "destinations", seq(&self.destinations));
        put(&mut map, "except", seq(&self.except));
        put(&mut map, "ports", ports_value(&self.ports));
        put(&mut map, "methods", seq(&self.methods));
        put(&mut map, "paths", seq(&self.paths));
        put(&mut map, "private", self.private.then_some(Value::Bool(true)));
        put(&mut map, "expires", some_text(&self.expires));
        let mut limits = Mapping::new();
        for (value, key) in self.limits.iter().zip(LIMITS) {
            if let Some(value) = value {
                limits.insert(key.into(), (*value).into());
            }
        }
        put(&mut map, "limits", (!limits.is_empty()).then_some(Value::Mapping(limits)));
        put(&mut map, "host", self.host.then_some(Value::Bool(true)));
        put(&mut map, "peers", seq(&self.peers));
        put(&mut map, "inspect", self.inspect.then_some(Value::Bool(true)));
        let credential = some_text(&self.inject).map(|name| {
            let mut inject = Mapping::new();
            inject.insert("credential".into(), name);
            Value::Mapping(inject)
        });
        put(&mut map, "inject", credential);
        map
    }

    /// The rule as written: one line when it was written that way and still can be, else the long form.
    fn to_value(&self, mode: Mode) -> Value {
        let long = self.long();
        if self.short && mode == Mode::Hybrid {
            if let Some(short) = target::shorten(&long) {
                return Value::Mapping(short);
            }
        }
        Value::Mapping(long)
    }

    /// The target line of the rule in YAML, e.g. `allow: https://api.github.com`, when it has one.
    pub fn line(&self) -> Option<String> {
        let short = target::shorten(&self.long())?;
        let (key, value) = short.iter().find(|(k, _)| matches!(k.as_str(), Some("allow" | "deny")))?;
        let one = |v: &Value| serde_yaml::to_string(v).map(|s| s.trim().to_owned()).unwrap_or_default();
        let value = match value {
            Value::Sequence(items) => format!("[{}]", items.iter().map(one).collect::<Vec<_>>().join(", ")),
            other => one(other),
        };
        Some(format!("{}: {value}", key.as_str()?))
    }

    /// What is wrong with the name of the credential that the rule adds; nothing when there is none.
    pub fn inject_name(&self) -> Result<(), String> {
        match self.inject.trim() {
            "" => Ok(()),
            name => cdsbx_spec::credential::check_name(name),
        }
    }

    /// Keys kept as written, such as inspection's `headers`.
    pub fn extras(&self) -> Vec<String> {
        extras(&self.original, &RULE_KEYS)
    }

    fn inspection_extras(&self) -> bool {
        !self.inject.trim().is_empty()
            || self.original.keys().any(|k| k.as_str().is_some_and(|k| INSPECTION_KEYS.contains(&k)))
    }

    /// Like the backend: in hybrid, a rule with domains, `host` or `peers` goes to the broker.
    pub fn kind(&self, mode: Mode) -> Kind {
        match mode {
            Mode::Firewall => Kind::Native,
            Mode::Brokered => Kind::Broker,
            Mode::Hybrid if !self.domains.is_empty() || self.host || !self.peers.is_empty() => Kind::Broker,
            Mode::Hybrid if !self.destinations.is_empty() || !self.except.is_empty() => Kind::Native,
            Mode::Hybrid => match self.hint {
                Some(Hint::Broker | Hint::Peers) => Kind::Broker,
                Some(Hint::Native) => Kind::Native,
                None if matches!(self.protocol.as_str(), "https" | "http") => Kind::Broker,
                None => Kind::Native,
            },
        }
    }

    /// Whether the lists decide the kind, so it can no longer be switched.
    pub fn fixed(&self, mode: Mode) -> bool {
        mode != Mode::Hybrid
            || self.host
            || [&self.domains, &self.peers, &self.destinations, &self.except].iter().any(|l| !l.is_empty())
    }

    pub fn target(&self) -> Target {
        if self.host {
            Target::Host
        } else if !self.peers.is_empty() || (self.domains.is_empty() && self.hint == Some(Hint::Peers)) {
            Target::Peers
        } else {
            Target::Domains
        }
    }

    /// Keeps the protocol valid for the kind after an edit, e.g. a UDP rule that gained a domain.
    pub fn settle(&mut self, mode: Mode) {
        match self.kind(mode) {
            Kind::Broker => {
                if !matches!(self.protocol.as_str(), "https" | "http" | "tcp") && !(self.deny && self.protocol.is_empty()) {
                    self.protocol = "https".into();
                }
                if self.host || !self.peers.is_empty() {
                    self.protocol = "tcp".into();
                }
            }
            Kind::Native => {
                if matches!(self.protocol.as_str(), "https" | "http") {
                    self.protocol = "tcp".into();
                } else if !matches!(self.protocol.as_str(), "" | "any" | "tcp" | "udp" | "icmp") {
                    self.protocol.clear();
                }
            }
        }
    }

    /// The label of the protocol, e.g. `HTTPS` or `any`.
    pub fn protocol_label(&self) -> String {
        match self.protocol.as_str() {
            "" | "any" => "any".into(),
            p => p.to_ascii_uppercase(),
        }
    }

    /// One line in plain language, e.g. "Allow HTTPS to github.com via broker".
    pub fn summary(&self, mode: Mode) -> String {
        let kind = self.kind(mode);
        let what = match self.protocol_label().as_str() {
            "any" => "all traffic".to_owned(),
            label => label.to_owned(),
        };
        let mut line = format!("{} {what}", if self.deny { "Deny" } else { "Allow" });
        let to = match (kind, self.target()) {
            (Kind::Broker, Target::Host) => format!("the {} host", crate::platform::host()),
            (Kind::Broker, Target::Peers) if self.peers.len() == 1 => format!("sandbox {}", self.peers[0]),
            (Kind::Broker, Target::Peers) if !self.peers.is_empty() => format!("sandboxes {}", few(&self.peers)),
            (Kind::Broker, Target::Domains) if !self.domains.is_empty() => few(&self.domains),
            (Kind::Native, _) if self.any_address() => "any address".into(),
            (Kind::Native, _) if !self.destinations.is_empty() => few(&self.destinations),
            _ => "…".into(),
        };
        line += &format!(" to {to}");
        if !self.ports.is_empty() {
            let one = self.ports.len() == 1 && !self.ports[0].contains('-') && !self.ports[0].starts_with('$');
            line += &format!(" on {} {}", if one { "port" } else { "ports" }, few(&self.ports));
        }
        if !self.methods.is_empty() {
            line += &format!(" for {}", few(&self.methods));
        }
        if !self.paths.is_empty() {
            line += &format!(" at {}", few(&self.paths));
        }
        if kind == Kind::Native && !self.except.is_empty() {
            line += &format!(" except {}", few(&self.except));
        }
        line += if kind == Kind::Broker { " via broker" } else { " natively" };
        if !self.expires.trim().is_empty() {
            line += &format!(" until {}", self.expires.trim());
        }
        if !self.inject.trim().is_empty() {
            line += &format!(", adding the credential {}", self.inject.trim());
        }
        line
    }

    /// An allowed private network without `private: true`, which the backend rejects.
    pub fn needs_private(&self) -> bool {
        !self.deny && !self.private && self.destinations.iter().any(|d| class(d) == Some(Class::Private))
    }

    /// Whether the destinations are exactly what `any` stands for: every address.
    pub fn any_address(&self) -> bool {
        self.destinations.iter().map(String::as_str).eq(ANY)
    }

    fn plain_https(&self) -> bool {
        !self.deny
            && self.protocol == "https"
            && !self.domains.is_empty()
            && [&self.destinations, &self.except, &self.ports, &self.methods, &self.paths, &self.peers]
                .iter()
                .all(|l| l.is_empty())
            && !self.private
            && !self.host
            && !self.inspect
            && self.inject.trim().is_empty()
            && self.expires.trim().is_empty()
            && self.limits == [None; 3]
            && self.extras().is_empty()
    }

    fn plain_deny(&self) -> bool {
        self.deny
            && self.protocol.is_empty()
            && !self.domains.is_empty()
            && [&self.destinations, &self.except, &self.ports, &self.methods, &self.paths, &self.peers]
                .iter()
                .all(|l| l.is_empty())
            && !self.private
            && !self.host
            && !self.inspect
            && self.inject.trim().is_empty()
            && self.expires.trim().is_empty()
            && self.limits == [None; 3]
            && self.extras().is_empty()
    }

    fn issues(&self, i: usize, mode: Mode, policy: &Policy, out: &mut Vec<Issue>) {
        let at = format!("network.rules[{i}]");
        let hybrid = mode == Mode::Hybrid;
        let mut found: Vec<(bool, String)> = Vec::new();
        let mut error = |text: String| found.push((false, text));
        let name = self.name.trim();
        if !name.is_empty()
            && !(name.len() <= 64 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_. ".contains(&b)))
        {
            error(format!("{at}.name must be 1-64 letters, digits, spaces, '.', '-' or '_'"));
        }
        type Parse = fn(&str) -> Result<String, String>;
        let lists: [(&str, &Vec<String>, Parse, Option<SetKind>); 7] = [
            ("domains", &self.domains, rule_domain, Some(SetKind::Domains)),
            ("destinations", &self.destinations, destination, Some(SetKind::Destinations)),
            ("except", &self.except, destination, Some(SetKind::Destinations)),
            ("ports", &self.ports, port, Some(SetKind::Ports)),
            ("methods", &self.methods, method, None),
            ("paths", &self.paths, path, None),
            ("peers", &self.peers, peer, None),
        ];
        for (field, items, parse, want) in lists {
            if items.len() > MAX_ITEMS {
                error(format!("{at}.{field} has more than {MAX_ITEMS} entries"));
            }
            for item in items {
                let problem = match (want, set_name(item)) {
                    (Some(want), Some(_)) => policy.ref_problem(item, want, hybrid),
                    _ => parse(item).err(),
                };
                if let Some(problem) = problem {
                    error(format!("{at}.{field}: {problem}"));
                    break;
                }
            }
        }
        let literal = |d: &&String| set_name(d).is_none();
        if let Err(problem) = self.inject_name() {
            error(format!("{at}.inject.credential: {problem}"));
        }
        let limited = self.limits.iter().any(Option::is_some);
        let extended = limited || self.host || !self.peers.is_empty() || self.inspect || self.inspection_extras();
        if !hybrid && (extended || !self.expires.trim().is_empty()) {
            error(format!("{at}: extended rule options need mode: hybrid"));
        }
        match self.kind(mode) {
            Kind::Broker => {
                if !self.except.is_empty() {
                    error(format!("{at}.except applies to direct IP rules"));
                }
                match self.protocol.as_str() {
                    "" | "https" | "http" | "tcp" => {}
                    p @ ("udp" | "icmp" | "any") => {
                        error(format!("{at}.protocol {p} needs a direct IP rule; the broker relays https, http and tcp"))
                    }
                    p => error(format!("{at}.protocol {p} must be https, http or tcp")),
                }
                let local = self.host || !self.peers.is_empty();
                if local && !self.domains.is_empty() {
                    error(format!("{at}: host/peers provide their own DNS aliases"));
                }
                if self.host && !self.peers.is_empty() {
                    error(format!("{at}: use host or peers, not both"));
                }
                if !local && self.domains.is_empty() {
                    error(format!("{at}.domains needs at least one DNS name"));
                }
                if !self.deny && self.protocol.is_empty() {
                    error(format!("{at}.protocol is required for allow rules: https, http or tcp"));
                }
                if !self.deny && self.protocol == "tcp" && self.ports.is_empty() {
                    error(format!("{at}.ports is required for tcp rules; raw TCP is never opened on every port"));
                }
                if (!self.methods.is_empty() || !self.paths.is_empty())
                    && !(self.protocol == "http" || (self.protocol == "https" && self.inspect))
                {
                    error(format!("{at}: methods and paths need protocol: http, or https with inspect: true"));
                }
                if self.deny && (!self.destinations.is_empty() || self.private) {
                    error(format!("{at}: deny rules match DNS names; destinations and private apply to allow rules"));
                }
                if local
                    && (self.deny
                        || self.protocol != "tcp"
                        || self.private
                        || !self.destinations.is_empty()
                        || self.ports.iter().any(|p| p.contains('-')))
                {
                    error(format!("{at}: host/peers require an allowed TCP rule with single ports"));
                }
                if self.inspection_extras() && !self.inspect {
                    error(format!("{at}: headers, git, inject and content require inspect: true"));
                }
                for d in self.destinations.iter().filter(literal) {
                    let problem = match (d.contains(':'), class(d)) {
                        (true, _) => "the broker connects over IPv4 only".to_owned(),
                        (_, Some(Class::Reserved)) => format!("{d} is reserved and can never be granted"),
                        (_, Some(Class::Private)) if !self.private => {
                            format!("{d} is a private network; set private: true to grant it explicitly")
                        }
                        (_, Some(Class::Public)) if self.private => {
                            format!("{d} is public; private: true grants private networks only")
                        }
                        (_, Some(Class::Mixed)) => format!("{d} mixes public and protected addresses; list them separately"),
                        _ => continue,
                    };
                    error(format!("{at}.destinations: {problem}"));
                    break;
                }
            }
            Kind::Native => {
                if hybrid && extended {
                    error(format!("{at}: host, peers, inspection and limits need a broker rule"));
                }
                if !self.domains.is_empty() {
                    error(format!("{at}.domains needs a broker; the native firewall matches IP addresses only"));
                }
                if !self.methods.is_empty() || !self.paths.is_empty() {
                    error(format!("{at}: methods and paths need a broker rule with protocol: http"));
                }
                match self.protocol.as_str() {
                    "" | "any" | "tcp" | "udp" | "icmp" => {}
                    p @ ("https" | "http") => {
                        error(format!("{at}.protocol {p} needs a broker rule; use protocol: tcp with the port instead"))
                    }
                    p => error(format!("{at}.protocol {p} must be tcp, udp, icmp or any")),
                }
                if !self.ports.is_empty() && self.protocol == "icmp" {
                    error(format!("{at}.ports cannot be used with icmp"));
                }
                if hybrid && self.destinations.is_empty() {
                    error(format!("{at}: IP rules need destinations; list addresses or networks, or write `any`"));
                }
                let scope: Vec<Cidr> = self.destinations.iter().filter(literal).filter_map(|d| Cidr::parse(d).ok()).collect();
                if !scope.is_empty() && scope.len() == self.destinations.len() {
                    for e in self.except.iter().filter(literal).filter_map(|e| Cidr::parse(e).ok()) {
                        if !scope.iter().any(|d| d.contains(e) && d.len < e.len) {
                            error(format!("{at}.except: {e} must lie inside one of the rule's destinations"));
                            break;
                        }
                    }
                }
                if self.deny && self.private {
                    error(format!("{at}.private applies to allow rules only"));
                }
                if !self.deny {
                    for d in self.destinations.iter().filter(literal) {
                        let problem = match class(d) {
                            Some(Class::Reserved) => format!("{d} is reserved and can never be granted"),
                            Some(Class::Private) if !self.private => {
                                format!("{d} is a private network; set private: true to grant it explicitly")
                            }
                            Some(Class::Public | Class::Mixed) if self.private => {
                                format!("{d} is not entirely private; private: true grants private networks only")
                            }
                            _ => continue,
                        };
                        error(format!("{at}.destinations: {problem}"));
                        break;
                    }
                }
            }
        }
        if self.private && self.destinations.is_empty() {
            error(format!("{at}.private needs destinations that list the private networks to grant"));
        }
        let expires = self.expires.trim();
        if hybrid && !expires.is_empty() {
            if self.deny {
                error(format!("{at}.expires applies only to grants"));
            } else if !expiry(expires) {
                error(format!("{at}.expires needs YYYY-MM-DD (UTC) or RFC3339"));
            }
        }
        if limited && (self.deny || self.limits.contains(&Some(0))) {
            error(format!("{at}.limits require a grant and positive limits"));
        }
        if !self.deny && self.kind(mode) == Kind::Native {
            if self.any_address() && matches!(self.protocol.as_str(), "" | "any" | "tcp") && self.ports.is_empty() {
                found.push((true, "Opens every address and port directly, with no name checks; reserved ranges stay blocked and deny rules still win".into()));
            } else if let Some(d) = self.bypass() {
                found.push((true, format!("Direct TCP to {d} skips the broker's name checks; prefer an HTTPS rule with domains")));
            }
            if hybrid && !expires.is_empty() {
                found.push((true, format!("The sandbox stops at {expires}: native grants cannot expire while it runs")));
            }
        }
        // What the credential that the rule adds does not allow: the host refuses these requests, and so does a start.
        let credential = self.inject.trim();
        if let Some(allowed) = crate::credentials::scopes_of(credential) {
            for want in crate::credentials::wants_of_rule(self) {
                if let Some(text) = crate::credentials::refusal(credential, &allowed, &want) {
                    found.push((false, text));
                }
            }
        }
        out.extend(found.into_iter().map(|(warning, text)| Issue { rule: Some(i), call: None, row: None, text, warning }));
    }

    /// A broad public destination that this native grant opens on web ports.
    fn bypass(&self) -> Option<&str> {
        let web = self.ports.is_empty() || self.ports.iter().any(|p| covers(p, 443) || covers(p, 80));
        if !web || !matches!(self.protocol.as_str(), "" | "any" | "tcp") {
            return None;
        }
        self.destinations.iter().map(String::as_str).find(|d| {
            Cidr::parse(d).is_ok_and(|n| n.len <= if n.v6 { 48 } else { 16 })
                && matches!(class(d), Some(Class::Public | Class::Mixed))
        })
    }
}

fn covers(ports: &str, port: u32) -> bool {
    let number = |s: &str| s.trim().parse::<u32>().ok();
    match ports.split_once('-') {
        Some((a, b)) => number(a).zip(number(b)).is_some_and(|(a, b)| (a..=b).contains(&port)),
        None => number(ports) == Some(port),
    }
}

impl Address {
    /// A row with a method already chosen, for a new address.
    pub fn new() -> Self {
        Address { method: "POST".into(), url: "https://".into() }
    }

    /// Begins from one scope of a credential: the methods that it names, or `GET` when it allows every method, so that
    /// a call starts with reading and the other methods are added on purpose.
    pub fn from_scope(methods: &str, address: &str) -> Self {
        Address { method: if methods.is_empty() { "GET" } else { methods }.to_owned(), url: address.to_owned() }
    }

    fn parse(request: &str) -> Self {
        let request = request.trim();
        let (method, url) = request.split_once(char::is_whitespace).map_or(("", request), |(m, u)| (m.trim(), u.trim()));
        Address { method: method.into(), url: url.into() }
    }

    /// The address as it is written in YAML: `GET|POST https://host/path`.
    pub fn text(&self) -> String {
        let method = self.method.trim().to_ascii_uppercase();
        if method.is_empty() {
            self.url.trim().to_owned()
        } else {
            format!("{method} {}", self.url.trim())
        }
    }

    /// Takes what was typed into the address field. Methods typed in front of it, as in YAML, are picked.
    pub fn type_url(&mut self, typed: &str) {
        let typed = typed.trim();
        if let Some((first, rest)) = typed.split_once(char::is_whitespace) {
            if let Some(named) = Some(first).filter(|f| !f.contains("://")).and_then(|f| cdsbx_spec::scope::parse_methods(f).ok()) {
                let mut all = self.methods();
                let added: Vec<&'static str> = CALL_METHODS.into_iter().filter(|m| named.iter().any(|n| n == m) && !all.contains(m)).collect();
                all.extend(added);
                all.sort_by_key(|m| CALL_METHODS.iter().position(|known| known == m));
                self.method = all.join("|");
                self.url = rest.trim().to_owned();
                return;
            }
        }
        self.url = typed.to_owned();
    }

    /// No host has been written yet.
    pub fn blank(&self) -> bool {
        self.host().is_empty()
    }

    /// The known methods that the address names, in the order of [`CALL_METHODS`].
    pub fn methods(&self) -> Vec<&'static str> {
        CALL_METHODS.into_iter().filter(|m| self.method.split('|').any(|named| named.trim().eq_ignore_ascii_case(m))).collect()
    }

    /// Names a method that the address does not name yet, or drops one that it does.
    pub fn toggle_method(&mut self, method: &str) {
        let mut named = self.methods();
        match named.iter().position(|m| *m == method) {
            Some(at) => {
                named.remove(at);
            }
            None => named.extend(CALL_METHODS.iter().copied().filter(|m| *m == method)),
        }
        named.sort_by_key(|m| CALL_METHODS.iter().position(|known| known == m));
        self.method = named.join("|");
    }

    /// The host of the address, without a port or path.
    pub fn host(&self) -> &str {
        let url = self.url.trim();
        let rest = url.strip_prefix("https://").unwrap_or(url);
        rest.split(['/', '?', '#']).next().unwrap_or_default()
    }

    /// The path of the address; `/` when it has none.
    pub fn path(&self) -> &str {
        let url = self.url.trim();
        let rest = url.strip_prefix("https://").unwrap_or(url);
        rest.find('/').map_or("/", |at| &rest[at..])
    }
}

impl Call {
    /// A call with one address that has a method already chosen, for a new card.
    pub fn new() -> Self {
        Call { addresses: vec![Address::new()], ..Call::default() }
    }

    /// Nothing has been written into the card since it was added.
    pub fn untouched(&self) -> bool {
        *self == Call::new()
    }

    /// No address has a host yet.
    pub fn blank(&self) -> bool {
        self.addresses.iter().all(Address::blank)
    }

    /// The host that the addresses share: the first one that has been written.
    pub fn host(&self) -> &str {
        self.addresses.iter().map(Address::host).find(|host| !host.is_empty()).unwrap_or_default()
    }

    /// Another address, on the host that the call has, because all of its addresses share one.
    pub fn add_address(&mut self) {
        if self.addresses.len() >= spec::MAX_ADDRESSES {
            return;
        }
        let mut row = Address::new();
        if !self.host().is_empty() {
            row.url = format!("https://{}/", self.host());
        }
        self.addresses.push(row);
    }

    /// The name that the sandbox's variable gets after a credential: `model-api` is `MODEL_API`, so the sandbox gets
    /// `CDSBX_MODEL_API_BASE`. `None` when that would not be a name.
    pub fn name_after(credential: &str) -> Option<String> {
        let name: String = credential.trim().chars().map(|c| if c == '-' { '_' } else { c.to_ascii_uppercase() }).collect();
        let valid = (1..=48).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
        valid.then_some(name)
    }

    /// Takes a credential, or none with an empty name. A call that has no name yet is named after it, because the
    /// sandbox needs one.
    pub fn use_credential(&mut self, credential: &str) {
        self.credential = credential.trim().to_owned();
        if self.name.trim().is_empty() {
            if let Some(name) = Call::name_after(credential) {
                self.name = name;
            }
        }
    }

    fn parse(rule: &Mapping, at: &str) -> Result<Self, String> {
        // One address is text; several are a list of text.
        let here = format!("{at}.call");
        let addresses = match rule.get("call") {
            Some(Value::Sequence(items)) => items
                .iter()
                .enumerate()
                .map(|(i, item)| text(Some(item), &format!("{here}[{i}]")).map(|request| Address::parse(&request)))
                .collect::<Result<_, _>>()?,
            other => vec![Address::parse(&text(other, &here)?)],
        };
        // One parameter may be written without the list.
        let query = match rule.get("query") {
            Some(Value::String(word)) => vec![word.clone()],
            other => list(other, &format!("{at}.query"))?,
        };
        Ok(Call {
            addresses,
            name: text(rule.get("as"), &format!("{at}.as"))?,
            credential: text(rule.get("credential"), &format!("{at}.credential"))?,
            query,
            send: pairs(rule.get("send"), &format!("{at}.send"))?,
            original: rule.clone(),
        })
    }

    fn to_mapping(&self) -> Mapping {
        let mut map = self.original.clone();
        // A call that was written as a list stays a list; a new one becomes a list when it names several addresses.
        let listed = self.addresses.len() != 1 || matches!(self.original.get("call"), Some(Value::Sequence(_)));
        let request = if listed {
            Value::Sequence(self.addresses.iter().map(|a| a.text().into()).collect())
        } else {
            self.addresses[0].text().into()
        };
        put(&mut map, "call", Some(request));
        put(&mut map, "as", some_text(&self.name));
        put(&mut map, "credential", some_text(&self.credential));
        put(&mut map, "query", seq(&self.query));
        put(&mut map, "send", env_value(&self.send));
        map
    }

    /// The call as the engine reads it, or what the engine says is wrong with it, and which address it is about.
    fn parsed(&self) -> Result<spec::Call, (Option<usize>, String)> {
        spec::parse_call(&self.to_mapping(), "call").map_err(|d| {
            // A single address is not a list: the engine points at the call, and the only row is the one meant.
            let row = index_after(&d.path, "call.call[").or_else(|| (d.path == "call.call" && self.addresses.len() == 1).then_some(0));
            let text = match d.hint {
                Some(hint) => format!("{} ({hint})", d.message),
                None => d.message,
            };
            (row, text)
        })
    }

    /// The base address that the sandbox gets, e.g. `CDSBX_MODEL_BASE`.
    pub fn variable(&self) -> String {
        format!("CDSBX_{}_BASE", self.name.trim())
    }

    /// The exact address that the sandbox also gets when [`Call::exact`] says so, e.g. `CDSBX_MODEL_URL`.
    pub fn url_variable(&self) -> String {
        format!("CDSBX_{}_URL", self.name.trim())
    }

    /// Whether the sandbox also gets `CDSBX_NAME_URL`: the calls of this name name one address between them, and its
    /// path is exact.
    pub fn exact(&self, calls: &[Call]) -> bool {
        let mut addresses = calls.iter().filter(|c| c.name.trim() == self.name.trim()).flat_map(|c| c.addresses.iter());
        match (addresses.next(), addresses.next()) {
            (Some(only), None) => cdsbx_spec::pathpat::Pattern::parse(only.path()).is_ok_and(|p| p.is_literal()),
            _ => false,
        }
    }

    /// One line in plain language, e.g. "The sandbox may POST https://api.example.org/v1/run through CDSBX_MODEL_BASE".
    pub fn summary(&self) -> String {
        let requests: Vec<String> = self
            .addresses
            .iter()
            .map(|a| {
                let methods = a.methods();
                let method = if methods.is_empty() { "…".to_owned() } else { methods.join(" or ") };
                format!("{method} {}", if a.url.trim().is_empty() { "…" } else { a.url.trim() })
            })
            .collect();
        let requests = match requests.as_slice() {
            [] => "…".to_owned(),
            [only] => only.clone(),
            [all @ .., last] => format!("{} and {last}", all.join(", ")),
        };
        let name = if self.name.trim().is_empty() { "…".to_owned() } else { self.variable() };
        let credential = self.credential.trim();
        if credential.is_empty() {
            format!("The sandbox may {requests} through {name}")
        } else {
            format!("The sandbox may {requests} through {name}; the host adds the credential {credential}")
        }
    }

    /// The call as the rule it is in YAML: one line for one address, a list for several.
    pub fn line(&self) -> String {
        let quoted = |request: String| serde_yaml::to_string(&request).map(|s| s.trim().to_owned()).unwrap_or(request);
        match self.addresses.as_slice() {
            [only] => format!("call: {}", quoted(only.text())),
            all => std::iter::once("call:".to_owned()).chain(all.iter().map(|a| format!("  - {}", quoted(a.text())))).collect::<Vec<_>>().join("\n"),
        }
    }

    /// What is wrong with the call `j`: what the engine says of it, a name that a call to another host or with another
    /// credential already has, and what its credential does not allow. `firsts` are the calls before it, as read.
    fn issues(&self, j: usize, firsts: &mut Vec<spec::Call>, out: &mut Vec<Issue>) {
        let mut found = |row: Option<usize>, text: String| out.push(Issue { rule: None, call: Some(j), row, text, warning: false });
        // The engine can only say that it cannot read such a row; the card can say what to do.
        if let Some(k) = self.addresses.iter().position(|a| !a.blank() && a.method.trim().is_empty()) {
            return found(Some(k), "choose the methods of this address".into());
        }
        let parsed = match self.parsed() {
            Ok(parsed) => parsed,
            Err((row, text)) => return found(row, text),
        };
        match firsts.iter().find(|first| first.name == parsed.name) {
            Some(first) => {
                if let Some(text) = spec::call_conflict(first, &parsed) {
                    found(None, format!("{text} ({})", spec::CALL_CONFLICT_HINT));
                }
            }
            None => firsts.push(parsed.clone()),
        }
        let credential = self.credential.trim();
        if let Some(allowed) = crate::credentials::scopes_of(credential) {
            for (k, address) in parsed.addresses.iter().enumerate() {
                if let Some(text) = crate::credentials::refusal(credential, &allowed, &address.scope()) {
                    found(Some(k), text);
                }
            }
        }
    }
}

impl Probe {
    fn parse(value: &Value, at: &str) -> Result<Self, String> {
        let Value::Mapping(map) = value else { return Err(format!("{at} must be a mapping")) };
        Ok(Probe {
            request: text(map.get("request"), &format!("{at}.request"))?,
            method: text(map.get("method"), &format!("{at}.method"))?,
            deny: verdict(map.get("expect"), &format!("{at}.expect"))?,
            original: map.clone(),
        })
    }

    fn to_value(&self) -> Option<Value> {
        let request = some_text(&self.request)?;
        let mut map = self.original.clone();
        put(&mut map, "request", Some(request));
        put(&mut map, "method", some_text(&self.method));
        put(&mut map, "expect", Some(if self.deny { "deny" } else { "allow" }.into()));
        Some(Value::Mapping(map))
    }
}

impl Policy {
    /// A new policy that denies what the rules do not grant.
    pub fn deny_by_default() -> Self {
        Policy { default: "deny".into(), ..Policy::default() }
    }

    /// Reads a network mapping; fails when a modelled key has a shape the editor cannot keep.
    /// Rules mode is read in its canonical form, so shorthand rules and scalars parse like their long forms.
    pub fn parse(mode: Mode, map: &Mapping) -> Result<(Self, Vec<String>), String> {
        let (canonical, short, calls) =
            if mode == Mode::Hybrid { Policy::canonical(map)? } else { (map.clone(), Vec::new(), Vec::new()) };
        let map = &canonical;
        let mut p = Policy { default: text(map.get("default"), "network.default")?, raw: map.clone(), calls, ..Policy::default() };
        let domains = if mode == Mode::Firewall { Vec::new() } else { list(map.get("domains"), "network.domains")? };
        match mode {
            Mode::Hybrid => {
                p.enforce = text(map.get("enforce"), "network.enforce")?;
                p.dns = text(map.get("dns"), "network.dns")?;
                p.transparent = flag(map.get("transparent"), "network.transparent")?;
                p.upstream = text(map.get("upstream"), "network.upstream")?;
                p.auth = text(map.get("auth"), "network.auth")?;
                p.enterprise_roots = flag(map.get("enterpriseRoots"), "network.enterpriseRoots")?;
                p.audit_log = flag(map.get("auditLog"), "network.auditLog")?;
                p.tests = match map.get("tests") {
                    None | Some(Value::Null) => Vec::new(),
                    Some(Value::Sequence(items)) => items
                        .iter()
                        .enumerate()
                        .map(|(i, t)| Probe::parse(t, &format!("network.tests[{i}]")))
                        .collect::<Result<_, _>>()?,
                    Some(_) => return Err("network.tests must be a list".into()),
                };
                for (name, set) in map.get("sets").and_then(Value::as_mapping).into_iter().flatten() {
                    let kind = [("domains", SetKind::Domains), ("destinations", SetKind::Destinations), ("ports", SetKind::Ports)]
                        .into_iter()
                        .find(|(key, _)| set.get(key).is_some())
                        .map(|(_, kind)| kind);
                    p.sets.push((name.as_str().unwrap_or("?").into(), kind));
                }
            }
            Mode::Firewall => p.firewall_dns = firewall_dns(map.get("dns"), "network.dns")?,
            Mode::Brokered => {}
        }
        p.rules = match map.get("rules") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Sequence(items)) => items
                .iter()
                .enumerate()
                .map(|(i, r)| Rule::parse(r, &format!("network.rules[{i}]")))
                .collect::<Result<_, _>>()?,
            Some(_) => return Err("network.rules must be a list".into()),
        };
        for (rule, short) in p.rules.iter_mut().zip(short) {
            rule.short = short;
        }
        Ok((p, domains))
    }

    /// A rules-mode block in the form the engine reads, which of its rules were written as one line, and its calls.
    fn canonical(map: &Mapping) -> Result<(Mapping, Vec<bool>, Vec<Call>), String> {
        let mut plain = map.clone();
        let (mut short, mut calls) = (Vec::new(), Vec::new());
        if let Some(Value::Sequence(items)) = map.get("rules") {
            let mut kept = Vec::new();
            for (i, item) in items.iter().enumerate() {
                match item.as_mapping() {
                    Some(rule) if rule.contains_key("call") => calls.push(Call::parse(rule, &format!("network.rules[{i}]"))?),
                    Some(rule) => {
                        short.push(spec::rule_has_shorthand(rule));
                        kept.push(item.clone());
                    }
                    None => kept.push(item.clone()),
                }
            }
            plain.insert("rules".into(), Value::Sequence(kept));
        }
        let mut value = Value::Mapping(plain);
        let report = spec::canonicalize(&mut value, "network");
        // `default: allow` stays a mapping the form can show, with the same message as every other mistake.
        if let Some(error) = report.items.iter().find(|d| d.severity == Severity::Error && d.code != "default-allow") {
            return Err(error.text());
        }
        match value {
            Value::Mapping(plain) => Ok((plain, short, calls)),
            _ => Err("network must be a mapping".into()),
        }
    }

    pub fn to_value(&self, mode: Mode, domains: &[String]) -> Value {
        let mut map = self.raw.clone();
        put(&mut map, "mode", Some(mode.name().into()));
        // Rules mode denies what no rule allows, so a `default: deny` that nobody wrote is not written.
        let implied = mode == Mode::Hybrid && self.default == "deny" && !self.raw.contains_key("default");
        put(&mut map, "default", if implied { None } else { some_text(&self.default) });
        if mode != Mode::Firewall {
            put(&mut map, "domains", seq(domains));
        }
        match mode {
            Mode::Hybrid => {
                put(&mut map, "enforce", some_text(&self.enforce));
                put(&mut map, "dns", some_text(&self.dns));
                put(&mut map, "transparent", self.transparent.then_some(Value::Bool(true)));
                put(&mut map, "upstream", some_text(&self.upstream));
                put(&mut map, "auth", some_text(&self.auth));
                put(&mut map, "enterpriseRoots", self.enterprise_roots.then_some(Value::Bool(true)));
                put(&mut map, "auditLog", self.audit_log.then_some(Value::Bool(true)));
            }
            Mode::Firewall => put(&mut map, "dns", self.firewall_dns.then(|| "open".into())),
            Mode::Brokered => {}
        }
        let mut rules: Vec<Value> = self.rules.iter().map(|r| r.to_value(mode)).collect();
        if mode == Mode::Hybrid {
            rules.extend(self.calls.iter().map(|c| Value::Mapping(c.to_mapping())));
        }
        put(&mut map, "rules", (!rules.is_empty()).then_some(Value::Sequence(rules)));
        if mode == Mode::Hybrid {
            let tests: Vec<Value> = self.tests.iter().filter_map(Probe::to_value).collect();
            put(&mut map, "tests", (!tests.is_empty()).then_some(Value::Sequence(tests)));
        }
        Value::Mapping(map)
    }

    /// Keys kept as written, e.g. `network.sets` or `network.rules[1].headers`.
    pub fn preserved(&self, mode: Mode) -> Vec<String> {
        let mut found: Vec<String> = extras(&self.raw, mode.managed()).into_iter().map(|k| format!("network.{k}")).collect();
        for (i, rule) in self.rules.iter().enumerate() {
            found.extend(rule.extras().into_iter().map(|k| format!("network.rules[{i}].{k}")));
        }
        for (i, test) in self.tests.iter().enumerate() {
            found.extend(extras(&test.original, &TEST_KEYS).into_iter().map(|k| format!("network.tests[{i}].{k}")));
        }
        found
    }

    fn defaults(&self, mode: Mode) -> bool {
        matches!(self.default.as_str(), "" | "deny")
            && matches!(self.enforce.as_str(), "" | "enforce")
            && matches!(self.dns.as_str(), "" | "off")
            && matches!(self.upstream.as_str(), "" | "direct")
            && self.auth.is_empty()
            && !(self.firewall_dns || self.transparent || self.enterprise_roots || self.audit_log)
            && self.tests.is_empty()
            && self.calls.is_empty()
            && extras(&self.raw, mode.managed()).is_empty()
    }

    /// Nothing that a switch to another network mode would drop.
    pub fn is_blank(&self, mode: Mode) -> bool {
        self.rules.is_empty() && self.defaults(mode)
    }

    /// Whether [`Policy::make_hybrid`] keeps what this policy says.
    pub fn hybrid_keeps(&self, mode: Mode) -> bool {
        mode == Mode::Hybrid || (self.default != "allow" && !self.raw.contains_key("logging"))
    }

    /// Turns a brokered or firewall policy into a hybrid one with the same rules.
    pub fn make_hybrid(&mut self, from: Mode) {
        if from == Mode::Hybrid {
            return;
        }
        self.default = "deny".into();
        self.raw.shift_remove("logging");
        if std::mem::take(&mut self.firewall_dns) {
            self.dns = "open".into();
        }
        let hint = if from == Mode::Firewall { Hint::Native } else { Hint::Broker };
        for rule in &mut self.rules {
            rule.hint = Some(hint);
        }
    }

    /// Whether an allowlist of [`Policy::names`] says exactly what this policy does.
    pub fn is_allowlist(&self, mode: Mode, shorthand: &[String]) -> bool {
        mode != Mode::Firewall
            && self.defaults(mode)
            && self.rules.iter().all(Rule::plain_https)
            && shorthand.iter().chain(self.rules.iter().flat_map(|r| &r.domains)).all(|d| set_name(d).is_none())
    }

    /// Whether a denylist of the deny rules' names says exactly what this policy does.
    pub fn is_denylist(&self, mode: Mode, shorthand: &[String]) -> bool {
        mode != Mode::Firewall
            && shorthand.is_empty()
            && self.default == "allow"
            && matches!(self.enforce.as_str(), "" | "enforce")
            && self.tests.is_empty()
            && self.calls.is_empty()
            && extras(&self.raw, mode.managed()).is_empty()
            && self.rules.iter().all(Rule::plain_deny)
            && self.rules.iter().flat_map(|r| &r.domains).all(|d| set_name(d).is_none())
    }

    /// The literal domain names of the allow (or deny) rules, for an allowlist or denylist.
    pub fn names(&self, shorthand: &[String], deny: bool) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let rules = self.rules.iter().filter(|r| r.deny == deny).flat_map(|r| &r.domains);
        for name in (if deny { &[][..] } else { shorthand }).iter().chain(rules) {
            if set_name(name).is_none() && !out.contains(name) {
                out.push(name.clone());
            }
        }
        out
    }

    fn ref_problem(&self, item: &str, want: SetKind, hybrid: bool) -> Option<String> {
        let name = set_name(item)?;
        if !hybrid {
            return Some(format!("{item}: sets need mode: hybrid"));
        }
        match self.sets.iter().find(|(n, _)| n == name) {
            None => Some(format!("{item} names no set in network.sets")),
            Some((_, Some(kind))) if *kind != want => Some(format!("{item} is a {} set", kind.label())),
            _ => None,
        }
    }

    /// Gives the call `j` the credential `name`, which may be used for `starts` (see [`Call::use_credential`]). A call
    /// with no address yet begins from where the credential may be sent: the scopes on its first host become its
    /// addresses. What was written is left as it is.
    pub fn pick_credential(&mut self, j: usize, name: &str, starts: &[(String, String)]) {
        let Some(call) = self.calls.get_mut(j) else { return };
        call.use_credential(name);
        let rows: Vec<Address> = starts.iter().map(|(methods, address)| Address::from_scope(methods, address)).collect();
        if let (true, Some(host)) = (call.blank(), rows.first().map(|a| a.host().to_owned())) {
            call.addresses = rows.into_iter().filter(|a| a.host() == host).take(spec::MAX_ADDRESSES).collect();
        }
        self.name_apart(j);
    }

    /// Adds one scope of the credential of the call `j`: as its first address while it has none, as another address
    /// when the host is the call's own, and as a call of its own, with the same credential, for another host, because
    /// the addresses of a call share one.
    pub fn add_scope(&mut self, j: usize, methods: &str, address: &str) {
        let row = Address::from_scope(methods, address);
        let Some(call) = self.calls.get_mut(j) else { return };
        let at = if call.blank() {
            call.addresses = vec![row];
            j
        } else if call.host().eq_ignore_ascii_case(row.host()) {
            if call.addresses.len() < spec::MAX_ADDRESSES {
                call.addresses.push(row);
            }
            return;
        } else {
            let mut other = Call::new();
            other.use_credential(&call.credential);
            other.addresses = vec![row];
            self.calls.insert(j + 1, other);
            j + 1
        };
        self.name_apart(at);
    }

    /// A call that is named after its credential, and whose name a call to another host has already, takes the first
    /// label of its own host as well: the second host of `github` becomes `GITHUB_UPLOADS`, because calls that share a
    /// name share a host.
    fn name_apart(&mut self, j: usize) {
        let Some(call) = self.calls.get(j) else { return };
        // Without a host there is no label to take yet.
        if call.host().is_empty() {
            return;
        }
        let taken = |name: &str| {
            self.calls
                .iter()
                .enumerate()
                .any(|(i, c)| i != j && c.name.trim() == name && (c.host() != call.host() || c.credential.trim() != call.credential.trim()))
        };
        let named_after_it = Call::name_after(&call.credential).is_some_and(|name| name == call.name.trim());
        if !(named_after_it && taken(call.name.trim())) {
            return;
        }
        let label = call.host().split('.').next().unwrap_or_default();
        let renamed = Call::name_after(&format!("{}-{label}", call.credential.trim())).filter(|name| !taken(name));
        if let Some(name) = renamed {
            self.calls[j].name = name;
        }
    }

    /// Errors as the backend reports them, then warnings the backend accepts.
    pub fn issues(&self, mode: Mode, domains: &[String]) -> Vec<Issue> {
        let hybrid = mode == Mode::Hybrid;
        let mut out = Vec::new();
        let mut global = |text: String, warning: bool| out.push(Issue { rule: None, call: None, row: None, text, warning });
        if !matches!(self.default.as_str(), "" | "deny" | "allow") {
            global("network.default must be allow or deny".into(), false);
        }
        if hybrid && self.default == "allow" {
            global("network.default: rules mode denies what no rule allows; add an `allow: any` rule instead".into(), false);
        }
        if self.rules.len() > MAX_RULES {
            global(format!("network.rules has more than {MAX_RULES} rules"), false);
        }
        if domains.len() > MAX_ITEMS {
            global(format!("network.domains has more than {MAX_ITEMS} entries"), false);
        }
        if let Some(problem) = domains.iter().find_map(|d| match set_name(d) {
            Some(_) => self.ref_problem(d, SetKind::Domains, hybrid),
            None => domain(d, true).err().map(|e| format!("{d}: {e}")),
        }) {
            global(format!("network.domains: {problem}"), false);
        }
        if hybrid {
            let dns = self.dns.as_str();
            if !matches!(self.enforce.as_str(), "" | "enforce" | "audit") {
                global("network.enforce must be enforce or audit".into(), false);
            }
            if !matches!(dns, "" | "off" | "policy" | "open") {
                global("network.dns must be off, policy or open".into(), false);
            }
            if self.transparent && dns != "policy" {
                global("transparent: true requires dns: policy".into(), false);
            }
            let direct = matches!(self.upstream.as_str(), "" | "direct");
            if !(direct || self.upstream == "system" || pac(&self.upstream)) {
                global("upstream must be direct, system or pac:https://...".into(), false);
            }
            if direct && !self.auth.is_empty() {
                global("direct connections cannot use proxy auth".into(), false);
            } else if !matches!(self.auth.as_str(), "" | "negotiate" | "ntlm") {
                global("proxy auth must be negotiate or ntlm".into(), false);
            }
            if domains.is_empty() && self.calls.is_empty() && self.rules.iter().all(|r| r.deny) {
                global("rules mode needs at least one allow rule or call; use mode: none for no network".into(), false);
            }
            if !self.calls.is_empty() && (!self.rules.is_empty() || !domains.is_empty()) {
                global("network.rules: calls cannot share a policy with allow or deny rules yet; keep the calls in their own sandbox".into(), false);
            }
            for (i, test) in self.tests.iter().enumerate() {
                let request = test.request.trim();
                if !request.is_empty() && !request.contains("://") {
                    global(format!("network.tests[{i}]: use protocol://destination"), false);
                }
                if !test.method.is_empty() && method(&test.method).ok().as_deref() != Some(test.method.as_str()) {
                    global(format!("network.tests[{i}]: use an uppercase HTTP method such as GET"), false);
                }
            }
            let used = |name: &str| {
                let reference = format!("${name}");
                domains
                    .iter()
                    .chain(self.rules.iter().flat_map(|r| r.domains.iter().chain(&r.destinations).chain(&r.except).chain(&r.ports)))
                    .any(|item| item.trim() == reference)
            };
            if let Some((name, _)) = self.sets.iter().find(|(name, _)| !used(name)) {
                global(format!("network.sets.{name} is not used; remove it or reference ${name}"), false);
            }
            if dns == "open" {
                global(format!("dns: open sends queries to {} DNS unfiltered; they can carry data whatever the rules say", crate::platform::host()), true);
            }
            if self.enforce == "audit" {
                global("Audit allows otherwise unmatched public HTTP and HTTPS; review what it learns before enforcing".into(), true);
            }
        }
        for (i, rule) in self.rules.iter().enumerate() {
            rule.issues(i, mode, self, &mut out);
        }
        // Calls with one name are one service: the first of a name decides its host and its credential.
        let mut firsts: Vec<spec::Call> = Vec::new();
        for (j, call) in self.calls.iter().enumerate() {
            call.issues(j, &mut firsts, &mut out);
        }
        out
    }

    /// The rule that a backend error points at: `network.rules[2]…`, or the broker's own index,
    /// which counts the `domains` shorthand first and then only broker rules.
    pub fn rule_at(&self, mode: Mode, shorthand: bool, error: &str) -> Option<usize> {
        if let Some(i) = index_after(error, "network.rules[") {
            return Some(i);
        }
        let i = index_after(error, "network.broker.rules[")?;
        let i = if shorthand { i.checked_sub(1)? } else { i };
        self.rules.iter().enumerate().filter(|(_, r)| r.kind(mode) == Kind::Broker).nth(i).map(|(n, _)| n)
    }
}

/// The test that a backend error points at, e.g. `network.tests[1] expected allow, got deny`.
pub fn test_at(error: &str) -> Option<usize> {
    index_after(error, "network.tests[")
}

fn index_after(text: &str, prefix: &str) -> Option<usize> {
    let rest = &text[text.find(prefix)? + prefix.len()..];
    rest[..rest.find(']')?].parse().ok()
}

fn pac(upstream: &str) -> bool {
    upstream.strip_prefix("pac:https://").is_some_and(|rest| {
        let host = rest.split('/').next().unwrap_or_default();
        !host.is_empty() && !rest.contains(['?', '#', ' '])
    })
}

/// `$name` refers to a whole entry from `network.sets`.
pub fn set_name(text: &str) -> Option<&str> {
    let name = text.trim().strip_prefix('$')?;
    let valid = (1..=64).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
    valid.then_some(name)
}

fn set_or(text: &str, parse: impl FnOnce(&str) -> Result<String, String>) -> Result<String, String> {
    let text = text.trim();
    if set_name(text).is_some() {
        return Ok(text.into());
    }
    parse(text)
}

pub fn rule_domain(text: &str) -> Result<String, String> {
    set_or(text, |t| domain(t, true).map_err(String::from))
}

pub fn destination(text: &str) -> Result<String, String> {
    set_or(text, |t| Cidr::parse(t).map(|_| t.to_owned()))
}

pub fn port(text: &str) -> Result<String, String> {
    set_or(text, |t| {
        let number = |s: &str| {
            (!s.is_empty() && s.len() <= 5 && s.bytes().all(|b| b.is_ascii_digit()))
                .then(|| s.parse::<u32>().ok())
                .flatten()
        };
        let (first, last) = match t.split_once('-') {
            Some((a, b)) => (number(a), number(b)),
            None => (number(t), number(t)),
        };
        match (first, last) {
            (Some(a), Some(b)) if a >= 1 && a <= b && b <= 65535 => Ok(t.into()),
            _ => Err("Use a port like 443 or a range like 8000-8100".into()),
        }
    })
}

pub fn method(text: &str) -> Result<String, String> {
    let m = text.trim().to_ascii_uppercase();
    if !(1..=32).contains(&m.len()) || !m.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err("Use an HTTP method such as GET".into());
    }
    if m == "CONNECT" {
        return Err("CONNECT is a tunnel; use protocol https or tcp".into());
    }
    Ok(m)
}

pub fn path(text: &str) -> Result<String, String> {
    let p = text.trim();
    let base = p.strip_suffix('*').unwrap_or(p);
    if !p.starts_with('/') || p.len() > 1024 {
        return Err("Start the path with /".into());
    }
    if !base.bytes().all(|b| b > 0x20 && b < 0x7f && !b"?#%*\\".contains(&b)) {
        return Err("Use * only at the end, and no ?, #, % or \\".into());
    }
    let segments: Vec<&str> = base[1..].split('/').collect();
    let last = segments.len() - 1;
    if segments.iter().enumerate().any(|(i, s)| matches!(*s, "." | "..") || (s.is_empty() && i < last)) {
        return Err("Remove empty, . or .. segments".into());
    }
    Ok(p.into())
}

pub fn peer(text: &str) -> Result<String, String> {
    let name = text.trim().to_ascii_lowercase();
    let valid = (1..=63).contains(&name.len())
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if valid { Ok(name) } else { Err("Use a sandbox name like webapp".into()) }
}

/// A query parameter that a call lets the sandbox add: a name of letters, digits and `. _ ~ -`.
pub fn query_name(text: &str) -> Result<String, String> {
    let name = text.trim();
    if (1..=64).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b)) {
        Ok(name.to_owned())
    } else {
        Err("Use the name of a parameter: letters, digits and . _ ~ -".into())
    }
}

/// `YYYY-MM-DD` (UTC) or an RFC 3339 timestamp.
pub fn expiry(text: &str) -> bool {
    let b = text.as_bytes();
    let digits = |r: std::ops::Range<usize>| b.get(r).is_some_and(|s| s.iter().all(u8::is_ascii_digit));
    let number = |r: std::ops::Range<usize>| text.get(r).and_then(|s| s.parse::<u32>().ok()).unwrap_or(99);
    let date = b.len() >= 10
        && digits(0..4)
        && b[4] == b'-'
        && digits(5..7)
        && b[7] == b'-'
        && digits(8..10)
        && (1..=12).contains(&number(5..7))
        && (1..=31).contains(&number(8..10));
    if !date || b.len() == 10 {
        return date;
    }
    let time = b.len() >= 20
        && matches!(b[10], b'T' | b't')
        && digits(11..13)
        && b[13] == b':'
        && digits(14..16)
        && b[16] == b':'
        && digits(17..19)
        && number(11..13) < 24
        && number(14..16) < 60
        && number(17..19) < 61;
    if !time {
        return false;
    }
    let mut rest = &text[19..];
    if let Some(fraction) = rest.strip_prefix('.') {
        let end = fraction.find(|c: char| !c.is_ascii_digit()).unwrap_or(fraction.len());
        if end == 0 {
            return false;
        }
        rest = &fraction[end..];
    }
    let z = rest.as_bytes();
    matches!(rest, "Z" | "z")
        || (z.len() == 6 && matches!(z[0], b'+' | b'-') && z[3] == b':' && z[1..3].iter().chain(&z[4..]).all(u8::is_ascii_digit))
}

/// Whether a literal address or network is public, private or reserved, like the backend.
pub fn class(text: &str) -> Option<Class> {
    let net = Cidr::parse(text.trim()).ok()?;
    let nets = |list: &[&str]| list.iter().filter_map(|n| Cidr::parse(n).ok()).collect::<Vec<_>>();
    let (reserved, private) = (nets(&RESERVED), nets(&PRIVATE));
    Some(if reserved.iter().any(|r| r.contains(net)) {
        Class::Reserved
    } else if private.iter().any(|p| p.contains(net)) {
        Class::Private
    } else if reserved.iter().chain(&private).any(|p| net.contains(*p)) {
        Class::Mixed
    } else {
        Class::Public
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cidr {
    v6: bool,
    addr: u128,
    len: u32,
}

impl Cidr {
    fn bits(v6: bool) -> u32 {
        if v6 { 128 } else { 32 }
    }

    fn mask(v6: bool, len: u32) -> u128 {
        let bits = Cidr::bits(v6);
        let full = if bits == 128 { u128::MAX } else { (1u128 << bits) - 1 };
        let host = if bits - len >= 128 { u128::MAX } else { (1u128 << (bits - len)) - 1 };
        full & !host
    }

    /// `ADDRESS` or `ADDRESS/PREFIX` with the host bits clear, like the backend.
    fn parse(text: &str) -> Result<Self, String> {
        if text.contains('%') {
            return Err(format!("{text} must not name an IPv6 scope"));
        }
        let (ip, prefix) = match text.split_once('/') {
            Some((ip, prefix)) => (ip, Some(prefix)),
            None => (text, None),
        };
        let (v6, addr) = if let Ok(v4) = ip.parse::<Ipv4Addr>() {
            (false, u128::from(u32::from(v4)))
        } else if let Ok(v6) = ip.parse::<Ipv6Addr>() {
            (true, u128::from(v6))
        } else {
            return Err(format!("Use an IP address or network like 10.20.0.0/16, not {text}"));
        };
        let len = match prefix {
            None => Cidr::bits(v6),
            Some(p) => p
                .parse::<u32>()
                .ok()
                .filter(|l| *l <= Cidr::bits(v6) && p.bytes().all(|b| b.is_ascii_digit()))
                .ok_or_else(|| format!("{text} has an invalid prefix length"))?,
        };
        let net = Cidr { v6, addr: addr & Cidr::mask(v6, len), len };
        if net.addr != addr {
            return Err(format!("{text} has host bits set; use {net}"));
        }
        Ok(net)
    }

    fn contains(self, other: Cidr) -> bool {
        self.v6 == other.v6 && self.len <= other.len && other.addr & Cidr::mask(self.v6, self.len) == self.addr
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.v6 {
            write!(f, "{}/{}", Ipv6Addr::from(self.addr), self.len)
        } else {
            write!(f, "{}/{}", Ipv4Addr::from(self.addr as u32), self.len)
        }
    }
}

/// Starting points for new rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Template {
    Https,
    Any,
    Tcp,
    Udp,
    DenySubnet,
    DenyDomains,
    Host,
    Peer,
}

impl Template {
    pub fn for_mode(mode: Mode) -> &'static [Template] {
        match mode {
            Mode::Hybrid => &[
                Template::Https,
                Template::Any,
                Template::Tcp,
                Template::Udp,
                Template::DenyDomains,
                Template::DenySubnet,
                Template::Host,
                Template::Peer,
            ],
            Mode::Brokered => &[Template::Https, Template::DenyDomains],
            Mode::Firewall => &[Template::Tcp, Template::Udp, Template::DenySubnet],
        }
    }

    /// Label, icon and tooltip.
    pub fn label(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Template::Https => ("Allow HTTPS domains", "globe", "DNS names that the broker checks"),
            Template::Any => ("Allow any", "network", "Every address and port; reserved ranges stay blocked, private networks need a rule marked private, and deny rules still win"),
            Template::Tcp => ("Allow TCP to IP:port", "database", "A direct connection to addresses and ports"),
            Template::Udp => ("Allow UDP", "activity", "Direct UDP, e.g. NTP on port 123; DNS stays filtered"),
            Template::DenySubnet => ("Deny subnet", "x-circle", "Block addresses; denies win over grants"),
            Template::DenyDomains => ("Deny domains", "x-circle", "Block names; denies win over grants"),
            Template::Host if crate::platform::is_mac() => ("Mac service", "power", "A TCP service on the Mac's loopback"),
            Template::Host => ("Windows host service", "power", "A TCP service on the Windows loopback"),
            Template::Peer => ("Peer sandbox", "layers", "A published port of another sandbox"),
        }
    }

    pub fn rule(self) -> Rule {
        match self {
            Template::Https => Rule::new(false, "https", Hint::Broker),
            Template::Any => Rule { destinations: ANY.map(String::from).to_vec(), ..Rule::new(false, "", Hint::Native) },
            Template::Tcp => Rule::new(false, "tcp", Hint::Native),
            Template::Udp => Rule::new(false, "udp", Hint::Native),
            Template::DenySubnet => Rule::new(true, "", Hint::Native),
            Template::DenyDomains => Rule::new(true, "", Hint::Broker),
            Template::Host => Rule { host: true, ..Rule::new(false, "tcp", Hint::Broker) },
            Template::Peer => Rule::new(false, "tcp", Hint::Peers),
        }
    }
}
