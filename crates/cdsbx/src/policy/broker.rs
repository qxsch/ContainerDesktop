//! Broker rules and decisions. The proxy runtime lives in `gateway.rs`.
use super::{
    check_domain_rule, check_len, check_name, domain, domain_matches, http, hybrid, list,
    net::{self, Class},
    Action, Enforcement, FirewallRule, Inspection, Limits, Policy, Ports, MAX_RULES,
};
use anyhow::{bail, ensure, Context, Result};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Brokered {
    /// `allow` admits HTTPS to port 443 and plain HTTP to port 80 of public DNS names that no
    /// deny rule matches. Raw TCP always needs an explicit allow rule.
    pub default: Action,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<BrokerRule>,
    #[serde(default)]
    pub logging: Logging,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Logging {
    #[serde(default = "enabled")]
    pub allowed: bool,
    #[serde(default = "enabled")]
    pub denied: bool,
}

fn enabled() -> bool {
    true
}

impl Default for Logging {
    fn default() -> Self {
        Self {
            allowed: true,
            denied: true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BrokerProtocol {
    /// CONNECT whose TLS ClientHello must name the requested host (SNI).
    Https,
    /// Plain HTTP through the forward proxy; methods and paths are visible and filterable.
    Http,
    /// CONNECT relayed as an opaque TCP stream, such as SSH. Requires explicit ports.
    Tcp,
}

impl BrokerProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Http => "http",
            Self::Tcp => "tcp",
        }
    }
    fn default_port(self) -> Option<u16> {
        match self {
            Self::Https => Some(443),
            Self::Http => Some(80),
            Self::Tcp => None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub action: Action,
    /// Required for allow rules. A deny rule without one matches every protocol.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<BrokerProtocol>,
    pub domains: Vec<String>,
    /// Empty means 443 for https, 80 for http and every port for a deny rule.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<Ports>,
    /// HTTP methods, such as GET, for plain HTTP or inspected HTTPS.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    /// Exact paths, or prefixes ending in `*`, for plain HTTP or inspected HTTPS.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// IPv4 networks that the name must resolve into. Required with `private`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub destinations: Vec<IpNet>,
    /// Explicitly grants the private networks in `destinations`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inspection: Option<Inspection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<Limits>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub host: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<String>,
}

pub(crate) fn check_method(method: &str) -> Result<()> {
    ensure!(
        (1..=32).contains(&method.len()) && method.bytes().all(|b| b.is_ascii_uppercase()),
        "invalid HTTP method {method:?}; use uppercase names such as GET"
    );
    ensure!(
        method != "CONNECT",
        "CONNECT is a tunnel; use protocol https or tcp"
    );
    Ok(())
}

impl BrokerRule {
    pub(super) fn validate(&self, at: &str) -> Result<()> {
        check_name(&self.name, at)?;
        ensure!(
            !self.domains.is_empty(),
            "{at}.domains needs at least one DNS name; IP and CIDR rules need mode: firewall"
        );
        for (items, field) in [
            (self.domains.len(), "domains"),
            (self.ports.len(), "ports"),
            (self.methods.len(), "methods"),
            (self.paths.len(), "paths"),
            (self.destinations.len(), "destinations"),
        ] {
            check_len(items, &format!("{at}.{field}"))?;
        }
        for d in &self.domains {
            check_domain_rule(d).with_context(|| format!("{at}.domains"))?;
        }
        for p in &self.ports {
            p.check().with_context(|| format!("{at}.ports"))?;
        }
        match (self.action, self.protocol) {
            (Action::Allow, None) => {
                bail!("{at}.protocol is required for allow rules: https, http or tcp")
            }
            (Action::Allow, Some(BrokerProtocol::Tcp)) => ensure!(
                !self.ports.is_empty(),
                "{at}.ports is required for tcp rules; raw TCP is never opened on every port"
            ),
            _ => {}
        }
        if !self.methods.is_empty() || !self.paths.is_empty() {
            match self.protocol {
                Some(BrokerProtocol::Http) => {}
                Some(BrokerProtocol::Https) if self.inspection.is_some() => {}
                Some(BrokerProtocol::Https) => bail!(
                    "{at}: HTTPS is encrypted end to end and the broker sees only the TLS server \
                     name, so methods and paths need protocol: http"
                ),
                _ => bail!("{at}: methods and paths need protocol: http"),
            }
        }
        for m in &self.methods {
            check_method(m).with_context(|| format!("{at}.methods"))?;
        }
        for p in &self.paths {
            http::check_pattern(p).with_context(|| format!("{at}.paths"))?;
        }
        if self.action == Action::Deny {
            ensure!(
                self.destinations.is_empty() && !self.private,
                "{at}: deny rules match DNS names; destinations and private apply to allow rules"
            );
        }
        ensure!(
            !self.private || !self.destinations.is_empty(),
            "{at}.private needs destinations that list the private networks to grant"
        );
        for d in &self.destinations {
            ensure!(
                matches!(d, IpNet::V4(_)),
                "{at}.destinations: the broker connects over IPv4 only"
            );
            match net::class_of(d) {
                Some(Class::Reserved) => {
                    bail!("{at}.destinations: {d} is reserved and can never be granted")
                }
                Some(Class::Private) if !self.private => bail!(
                    "{at}.destinations: {d} is a private network; set private: true to grant it \
                     explicitly"
                ),
                Some(Class::Public) if self.private => bail!(
                    "{at}.destinations: {d} is public; private: true grants private networks only"
                ),
                None => bail!(
                    "{at}.destinations: {d} mixes public and protected addresses; list them \
                     separately"
                ),
                _ => {}
            }
        }
        Ok(())
    }

    fn port_matches(&self, port: u16) -> bool {
        if self.ports.is_empty() {
            match self.protocol.and_then(BrokerProtocol::default_port) {
                Some(default) => port == default,
                None => self.action == Action::Deny,
            }
        } else {
            self.ports.iter().any(|p| p.contains(port))
        }
    }

    pub(super) fn name_matches(&self, host: &str) -> bool {
        self.domains.iter().any(|d| domain_matches(d, host))
    }

    pub(super) fn overlaps_ports(&self, other: &Self) -> bool {
        if self.ports.is_empty() {
            return other.port_matches(443);
        }
        if other.ports.is_empty() {
            return self.port_matches(443);
        }
        self.ports.iter().any(|a| {
            other
                .ports
                .iter()
                .any(|b| a.first <= b.last && b.first <= a.last)
        })
    }

    fn describe(&self, label: &str) -> String {
        let mut text = format!(
            "Broker: {} {} {}",
            self.action.as_str(),
            self.protocol.map_or("any protocol", BrokerProtocol::as_str),
            list(&self.domains)
        );
        if !self.ports.is_empty() {
            text += &format!(" ports {}", list(&self.ports));
        } else if let Some(port) = self.protocol.and_then(BrokerProtocol::default_port) {
            text += &format!(" port {port}");
        }
        if !self.methods.is_empty() {
            text += &format!(" methods {}", list(&self.methods));
        }
        if !self.paths.is_empty() {
            text += &format!(" paths {}", list(&self.paths));
        }
        if !self.destinations.is_empty() {
            text += &format!(" via {}", list(&self.destinations));
        }
        if self.private {
            text += " (private grant)";
        }
        if self.host || !self.peers.is_empty() {
            text += " (explicit local access)";
        }
        if let Some(end) = &self.expires {
            text += &format!(" expires {end}");
        }
        if self.inspection.is_some() {
            text += " (TLS inspection)";
        }
        if let Some(limits) = &self.limits {
            text += &format!(" limits: {limits:?}");
        }
        format!("{text} [{label}]")
    }
}

impl Brokered {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.rules.len() <= MAX_RULES,
            "network.rules has more than {MAX_RULES} rules"
        );
        for (i, rule) in self.rules.iter().enumerate() {
            ensure!(
                rule.inspection.is_none()
                    && rule.limits.is_none()
                    && rule.expires.is_none()
                    && !rule.host
                    && rule.peers.is_empty(),
                "extended rules require hybrid mode"
            );
            rule.validate(&format!("network.rules[{i}]"))?;
        }
        ensure!(
            self.default == Action::Allow || self.rules.iter().any(|r| r.action == Action::Allow),
            "brokered networking with default: deny needs at least one allow rule; use mode: none \
             for no network"
        );
        Ok(())
    }

    pub(super) fn describe(&self, lines: &mut Vec<String>) {
        for (i, rule) in self.rules.iter().enumerate() {
            lines.push(rule.describe(&label(rule, i)));
        }
        lines.push(match self.default {
            Action::Deny => "Broker: deny everything else".into(),
            Action::Allow => {
                "Broker: allow other public HTTPS 443 and HTTP 80; raw TCP needs a rule".into()
            }
        });
        lines.push(format!(
            "Broker log: allowed {}, denied {}",
            if self.logging.allowed { "on" } else { "off" },
            if self.logging.denied { "on" } else { "off" }
        ));
    }
}

fn label(rule: &BrokerRule, index: usize) -> String {
    rule.name
        .clone()
        .unwrap_or_else(|| format!("rules[{index}]"))
}

/// What the broker was asked to do, at name level.
#[derive(Clone, Debug)]
pub(crate) struct Request {
    pub kind: Kind,
    pub host: String,
    pub port: u16,
}

#[derive(Clone, Debug)]
pub(crate) enum Kind {
    Connect,
    /// `path` is `None` when it is not canonical; path rules then deny and never allow.
    Http {
        method: String,
        path: Option<String>,
    },
}

impl Request {
    pub fn connect(host: &str, port: u16) -> Self {
        Self {
            kind: Kind::Connect,
            host: host.to_ascii_lowercase(),
            port,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Verdict {
    pub allow: bool,
    pub protocol: BrokerProtocol,
    pub rule: String,
    pub reason: &'static str,
    pub index: Option<usize>,
    pub would_deny: bool,
    port: u16,
}

const LEGACY_DEFAULTS: &[(BrokerProtocol, u16)] = &[(BrokerProtocol::Https, 443)];
const BROKERED_DEFAULTS: &[(BrokerProtocol, u16)] =
    &[(BrokerProtocol::Https, 443), (BrokerProtocol::Http, 80)];

/// A validated broker policy, ready for decisions.
#[derive(Clone, Debug)]
pub(crate) struct Rules {
    default: Action,
    default_ports: &'static [(BrokerProtocol, u16)],
    rules: Vec<BrokerRule>,
    pub logging: Logging,
    pub hybrid: bool,
    audit: bool,
    ip_denies: Vec<FirewallRule>,
}

impl Rules {
    /// `None` for policies the broker cannot enforce. `Policy::None` denies everything, so a
    /// running broker can be locked down live.
    pub fn compile(policy: &Policy) -> Option<Self> {
        let base = |default, default_ports, rules| Self {
            default,
            default_ports,
            rules,
            logging: Logging::default(),
            hybrid: false,
            audit: false,
            ip_denies: Vec::new(),
        };
        Some(match policy {
            Policy::None => base(Action::Deny, &[], Vec::new()),
            Policy::Allowlist(domains) => base(
                Action::Deny,
                LEGACY_DEFAULTS,
                vec![BrokerRule {
                    name: Some("allowlist".into()),
                    action: Action::Allow,
                    protocol: Some(BrokerProtocol::Https),
                    domains: domains.clone(),
                    ports: vec![Ports::one(443)],
                    ..Default::default()
                }],
            ),
            Policy::Denylist(domains) => base(
                Action::Allow,
                LEGACY_DEFAULTS,
                vec![BrokerRule {
                    name: Some("denylist".into()),
                    action: Action::Deny,
                    domains: domains.clone(),
                    ..Default::default()
                }],
            ),
            Policy::Brokered(b) => Self {
                default: b.default,
                default_ports: BROKERED_DEFAULTS,
                rules: b.rules.clone(),
                logging: b.logging,
                hybrid: false,
                audit: false,
                ip_denies: Vec::new(),
            },
            Policy::Hybrid(h) => Self {
                default: Action::Deny,
                default_ports: BROKERED_DEFAULTS,
                rules: h.broker.rules.clone(),
                logging: h.broker.logging,
                hybrid: true,
                audit: h.enforce == Enforcement::Audit,
                ip_denies: h
                    .firewall
                    .rules
                    .iter()
                    .filter(|r| r.action == Action::Deny)
                    .cloned()
                    .collect(),
            },
            Policy::Firewall(_) | Policy::Services(_) => return None,
        })
    }

    fn verdict(&self, allow: bool, protocol: BrokerProtocol, index: Option<usize>) -> Verdict {
        Verdict {
            allow,
            protocol,
            rule: index.map_or_else(|| "default".into(), |i| label(&self.rules[i], i)),
            reason: match (allow, index) {
                (true, _) => "allowed",
                (false, Some(_)) => "denied by rule",
                (false, None) => "no rule allows this destination",
            },
            index,
            would_deny: false,
            port: 0,
        }
    }

    /// Deny rules first, then allow rules, then the default. Raw TCP is never a default.
    pub fn decide(&self, req: &Request) -> Verdict {
        let mut v = self.decide_name(req);
        v.port = req.port;
        if self.hybrid {
            let local = self.rule(&v).is_some_and(|r| hybrid::local_target(r, req));
            if hybrid::blocked_name(&req.host)
                || matches!(req.port, 53 | 853)
                || (req.host.ends_with(".cdsbx.internal") && !local)
            {
                v.allow = false;
                v.reason = "protected resolver, port or internal alias";
            } else if self.audit
                && !v.allow
                && v.index.is_none()
                && domain(&req.host)
                && BROKERED_DEFAULTS.contains(&(v.protocol, req.port))
            {
                v.allow = true;
                v.would_deny = true;
                v.reason = "audit: no allow rule";
            }
        }
        v
    }

    pub fn rule(&self, v: &Verdict) -> Option<&BrokerRule> {
        v.index.map(|i| &self.rules[i])
    }

    pub fn dns_request(&self, host: &str) -> Option<(Request, Verdict)> {
        // Try the start of each allowed interval and the first port after a
        // denial. Do not scan 65,535 ports or an unbounded method/path product.
        let mut remaining = 1024usize;
        let mut boundaries = vec![54, 854];
        for deny in self
            .rules
            .iter()
            .filter(|r| r.action == Action::Deny && r.name_matches(host))
        {
            boundaries.extend(deny.ports.iter().filter_map(|p| p.last.checked_add(1)));
            if let Some(port) = deny.protocol.and_then(BrokerProtocol::default_port) {
                boundaries.push(port + 1);
            }
        }
        boundaries.sort_unstable();
        boundaries.dedup();
        for r in &self.rules {
            if r.action != Action::Allow || !r.name_matches(host) {
                continue;
            }
            let protocol = r.protocol?;
            let ports = r
                .ports
                .iter()
                .flat_map(|p| {
                    let start = boundaries.partition_point(|&v| v <= p.first);
                    std::iter::once(p.first).chain(
                        boundaries[start..]
                            .iter()
                            .copied()
                            .take_while(|&v| v <= p.last),
                    )
                })
                .chain(protocol.default_port().filter(|_| r.ports.is_empty()));
            for port in ports {
                let mut request = Request::connect(host, port);
                let http = protocol == BrokerProtocol::Http;
                let methods = if http { r.methods.len().max(1) } else { 1 };
                let paths = if http { r.paths.len().max(1) } else { 1 };
                for m in 0..methods {
                    for p in 0..paths {
                        remaining = remaining.checked_sub(1)?;
                        if http {
                            request.kind = Kind::Http {
                                method: r.methods.get(m).cloned().unwrap_or_else(|| "GET".into()),
                                path: Some(
                                    r.paths
                                        .get(p)
                                        .map_or("/", |s| s.trim_end_matches('*'))
                                        .into(),
                                ),
                            };
                        }
                        let verdict = self.decide(&request);
                        if verdict.allow && !verdict.would_deny {
                            return Some((request, verdict));
                        }
                    }
                }
            }
        }
        None
    }

    fn decide_name(&self, req: &Request) -> Verdict {
        let fallback = match &req.kind {
            Kind::Http { .. } => BrokerProtocol::Http,
            Kind::Connect if req.port == 443 => BrokerProtocol::Https,
            Kind::Connect => BrokerProtocol::Tcp,
        };
        if !domain(&req.host) {
            let mut v = self.verdict(false, fallback, None);
            v.reason = "destination is not a DNS name";
            return v;
        }
        let rules = || self.rules.iter().enumerate();
        for (i, rule) in rules().filter(|(_, r)| r.action == Action::Deny) {
            let protocol = match rule.protocol {
                None | Some(BrokerProtocol::Tcp) => true,
                Some(BrokerProtocol::Https) => matches!(req.kind, Kind::Connect),
                Some(BrokerProtocol::Http) => matches!(req.kind, Kind::Http { .. }),
            };
            if protocol
                && rule.name_matches(&req.host)
                && rule.port_matches(req.port)
                && http_matches(rule, &req.kind, true)
            {
                return self.verdict(false, fallback, Some(i));
            }
        }
        let allowed = |protocol: BrokerProtocol| {
            rules().find(|(_, r)| {
                r.action == Action::Allow
                    && r.protocol == Some(protocol)
                    && r.name_matches(&req.host)
                    && r.port_matches(req.port)
                    && http_matches(r, &req.kind, false)
            })
        };
        let candidates: &[BrokerProtocol] = match req.kind {
            Kind::Connect => &[BrokerProtocol::Https, BrokerProtocol::Tcp],
            Kind::Http { .. } => &[BrokerProtocol::Http],
        };
        for &protocol in candidates {
            if let Some((i, _)) = allowed(protocol) {
                if !hybrid::active(self.rules[i].expires.as_deref()) {
                    let mut v = self.verdict(false, protocol, Some(i));
                    v.reason = "grant expired";
                    return v;
                }
                return self.verdict(true, protocol, Some(i));
            }
        }
        for &protocol in candidates {
            if self.default == Action::Allow && self.default_ports.contains(&(protocol, req.port)) {
                return self.verdict(true, protocol, None);
            }
        }
        self.verdict(false, fallback, None)
    }

    pub fn denied_tcp(&self, ip: IpAddr, port: u16) -> bool {
        self.ip_denies
            .iter()
            .any(|r| hybrid::denies_tcp(r, ip, port))
    }

    /// Address vetting after the broker resolves a name itself.
    pub fn admits(&self, verdict: &Verdict, ip: IpAddr) -> Result<(), &'static str> {
        if !verdict.allow {
            return Err("name not allowed");
        }
        if self.hybrid && (hybrid::blocked_ip(ip) || self.denied_tcp(ip, verdict.port)) {
            return Err("address denied by hybrid policy");
        }
        let rule = verdict.index.map(|i| &self.rules[i]);
        let listed = |r: &BrokerRule| r.destinations.iter().any(|d| d.contains(&ip));
        match net::classify(ip) {
            Class::Reserved => Err("reserved address"),
            Class::Private => match rule {
                Some(r) if r.private && listed(r) => Ok(()),
                _ => Err("private address without an explicit grant"),
            },
            Class::Public => match rule {
                Some(r) if !r.destinations.is_empty() && !listed(r) => {
                    Err("address outside the rule's destinations")
                }
                _ => Ok(()),
            },
        }
    }
}

fn http_matches(rule: &BrokerRule, kind: &Kind, deny: bool) -> bool {
    let Kind::Http { method, path } = kind else {
        return true;
    };
    if !rule.methods.is_empty() && !rule.methods.iter().any(|m| m == method) {
        return false;
    }
    if rule.paths.is_empty() {
        return true;
    }
    match path {
        // An ambiguous path cannot prove that a deny rule misses it, nor that an allow rule hits.
        None => deny,
        Some(path) if deny => http::deny_variants(path).iter().any(|p| {
            rule.paths
                .iter()
                .any(|pat| http::pattern_matches(pat, p, true))
        }),
        Some(path) => rule
            .paths
            .iter()
            .any(|pat| http::pattern_matches(pat, path, false)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(action: Action, protocol: Option<BrokerProtocol>, domains: &[&str]) -> BrokerRule {
        BrokerRule {
            action,
            protocol,
            domains: domains.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    fn http(host: &str, port: u16, method: &str, path: Option<&str>) -> Request {
        Request {
            kind: Kind::Http {
                method: method.into(),
                path: path.map(Into::into),
            },
            host: host.into(),
            port,
        }
    }

    fn brokered(default: Action, rules: Vec<BrokerRule>) -> Rules {
        let policy = Policy::Brokered(Brokered {
            default,
            rules,
            logging: Logging::default(),
        });
        policy.validate().unwrap();
        Rules::compile(&policy).unwrap()
    }

    #[test]
    fn policy_dns_can_use_a_later_allowed_port_method_and_path() {
        let policy = Policy::from_yaml(serde_yaml::from_str(r#"
mode: hybrid
dns: policy
rules:
  - {action: allow, protocol: http, domains: [repo.example], ports: ["8000-8010"], methods: [POST, GET], paths: [/bad, /ok]}
  - {action: deny, domains: [repo.example], ports: ["8000-8009"]}
  - {action: deny, protocol: http, domains: [repo.example], ports: [8010], methods: [POST]}
  - {action: deny, protocol: http, domains: [repo.example], ports: [8010], paths: [/bad]}
"#).unwrap()).unwrap();
        let rules = Rules::compile(&policy).unwrap();
        let (request, _) = rules.dns_request("repo.example").unwrap();
        assert_eq!(request.port, 8010);
        assert!(
            matches!(request.kind, Kind::Http { method, path: Some(path) } if method == "GET" && path == "/ok")
        );
        assert!(rules.dns_request("other.example").is_none());
    }

    #[test]
    fn deny_rules_win_and_raw_tcp_needs_explicit_ports() {
        let mut git = rule(Action::Allow, Some(BrokerProtocol::Tcp), &["github.com"]);
        git.ports = vec![Ports::one(22)];
        let rules = brokered(
            Action::Allow,
            vec![
                rule(Action::Deny, None, &["*.bad.org"]),
                git,
                rule(
                    Action::Allow,
                    Some(BrokerProtocol::Https),
                    &["*.github.com"],
                ),
            ],
        );
        let v = rules.decide(&Request::connect("github.com", 22));
        assert!(v.allow && v.protocol == BrokerProtocol::Tcp);
        assert!(!rules.decide(&Request::connect("github.com", 2222)).allow);
        assert!(!rules.decide(&Request::connect("x.bad.org", 443)).allow);
        let v = rules.decide(&Request::connect("api.github.com", 443));
        assert!(v.allow && v.protocol == BrokerProtocol::Https && v.rule == "rules[2]");
        let v = rules.decide(&Request::connect("example.org", 443));
        assert!(v.allow && v.rule == "default" && v.protocol == BrokerProtocol::Https);
        assert!(!rules.decide(&Request::connect("example.org", 8443)).allow);
        assert!(
            rules
                .decide(&http("example.org", 80, "GET", Some("/")))
                .allow
        );
        assert!(!rules.decide(&http("x.bad.org", 80, "GET", Some("/"))).allow);
    }

    #[test]
    fn http_methods_and_paths_filter_plain_http_only() {
        let mut api = rule(
            Action::Allow,
            Some(BrokerProtocol::Http),
            &["api.example.org"],
        );
        api.methods = vec!["GET".into()];
        api.paths = vec!["/v1/**".into(), "/health".into()];
        let mut admin = rule(
            Action::Deny,
            Some(BrokerProtocol::Http),
            &["api.example.org"],
        );
        admin.paths = vec!["/v1/admin/**".into()];
        let rules = brokered(Action::Deny, vec![admin, api]);
        let req = |m, p| http("api.example.org", 80, m, p);
        assert!(rules.decide(&req("GET", Some("/v1/models"))).allow);
        assert!(rules.decide(&req("GET", Some("/v1"))).allow);
        assert!(rules.decide(&req("GET", Some("/health"))).allow);
        assert!(!rules.decide(&req("GET", Some("/health/x"))).allow);
        assert!(!rules.decide(&req("POST", Some("/v1/models"))).allow);
        assert!(!rules.decide(&req("GET", Some("/v1/Admin/users"))).allow);
        assert!(!rules.decide(&req("GET", Some("/v1/admin;x=1"))).allow);
        assert!(!rules.decide(&req("GET", Some("/v1/admin"))).allow);
        assert!(!rules.decide(&req("GET", Some("/v1/%61dmin/users"))).allow);
        // A wildcard covers whole segments only: a neighbour of `admin` is not `admin`.
        assert!(rules.decide(&req("GET", Some("/v1/administrator"))).allow);
        assert!(!rules.decide(&req("GET", None)).allow);
        assert!(
            !rules
                .decide(&Request::connect("api.example.org", 443))
                .allow
        );

        let mut https = rule(Action::Allow, Some(BrokerProtocol::Https), &["a.org"]);
        https.paths = vec!["/x".into()];
        let err = Policy::Brokered(Brokered {
            default: Action::Deny,
            rules: vec![https],
            logging: Logging::default(),
        })
        .validate()
        .unwrap_err();
        assert!(err.to_string().contains("encrypted"), "{err}");
    }

    #[test]
    fn addresses_are_vetted_against_classes_and_grants() {
        let mut corp = rule(
            Action::Allow,
            Some(BrokerProtocol::Https),
            &["git.corp.example"],
        );
        corp.private = true;
        corp.destinations = vec!["10.20.0.0/16".parse().unwrap()];
        let mut pinned = rule(
            Action::Allow,
            Some(BrokerProtocol::Https),
            &["pinned.example"],
        );
        pinned.destinations = vec!["140.82.112.0/20".parse().unwrap()];
        let rules = brokered(Action::Allow, vec![corp, pinned]);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let corp = rules.decide(&Request::connect("git.corp.example", 443));
        assert!(rules.admits(&corp, ip("10.20.1.2")).is_ok());
        assert!(rules.admits(&corp, ip("10.30.1.2")).is_err());
        assert!(rules.admits(&corp, ip("10.0.0.1")).is_err());
        assert!(rules.admits(&corp, ip("1.1.1.1")).is_err());
        let open = rules.decide(&Request::connect("example.org", 443));
        assert!(rules.admits(&open, ip("1.1.1.1")).is_ok());
        for bad in [
            "192.168.1.1",
            "127.0.0.1",
            "169.254.169.254",
            "168.63.129.16",
        ] {
            assert!(rules.admits(&open, ip(bad)).is_err(), "{bad}");
        }
        let pinned = rules.decide(&Request::connect("pinned.example", 443));
        assert!(rules.admits(&pinned, ip("140.82.113.4")).is_ok());
        assert!(rules.admits(&pinned, ip("1.1.1.1")).is_err());
    }

    #[test]
    fn unsafe_rules_are_refused() {
        let check = |r: BrokerRule| {
            Policy::Brokered(Brokered {
                default: Action::Allow,
                rules: vec![r],
                logging: Logging::default(),
            })
            .validate()
        };
        assert!(check(rule(Action::Allow, None, &["a.org"])).is_err());
        assert!(check(rule(Action::Allow, Some(BrokerProtocol::Tcp), &["a.org"])).is_err());
        assert!(check(rule(Action::Allow, Some(BrokerProtocol::Https), &[])).is_err());
        assert!(check(rule(Action::Allow, Some(BrokerProtocol::Https), &["*"])).is_err());
        let mut private = rule(Action::Allow, Some(BrokerProtocol::Https), &["a.org"]);
        private.destinations = vec!["10.0.0.0/8".parse().unwrap()];
        assert!(check(private.clone())
            .unwrap_err()
            .to_string()
            .contains("private: true"));
        private.destinations = vec!["169.254.0.0/16".parse().unwrap()];
        private.private = true;
        assert!(check(private).unwrap_err().to_string().contains("reserved"));
        let mut method = rule(Action::Allow, Some(BrokerProtocol::Http), &["a.org"]);
        method.methods = vec!["get".into()];
        assert!(check(method).is_err());
        let empty = Policy::Brokered(Brokered {
            default: Action::Deny,
            rules: vec![rule(Action::Deny, None, &["a.org"])],
            logging: Logging::default(),
        });
        assert!(empty.validate().is_err());
    }

    #[test]
    fn none_compiles_to_deny_all_for_live_lockdown() {
        let rules = Rules::compile(&Policy::None).unwrap();
        assert!(!rules.decide(&Request::connect("example.org", 443)).allow);
        assert!(
            !rules
                .decide(&http("example.org", 80, "GET", Some("/")))
                .allow
        );
    }
}
