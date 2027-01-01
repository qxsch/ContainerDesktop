//! Network policies: no network, the legacy domain lists, the application-aware Windows broker and
//! the native OpenVMM firewall. See docs/cdsbx-firewall.md.
//!
//! Hybrid uses native default-deny with a single outbound TCP exception for the broker on the
//! guest gateway. NVX's separate proxy-only posture cannot carry native egress rules.
mod broker;
mod firewall;
mod gateway;
mod http;
mod hybrid;
mod inspect;
mod log;
mod managed;
mod net;
mod sets;
mod simulate;
mod upstream;
mod yaml;

use anyhow::{ensure, Result};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use std::{fmt, str::FromStr};

pub use broker::{BrokerProtocol, BrokerRule, Brokered, Logging};
pub use firewall::{Firewall, FirewallRule, IpProtocol, NativeRules};
pub use gateway::LiveApply;
pub(crate) use gateway::{Attachment, Gateway};
pub use hybrid::{Enforcement, Hybrid, HybridDns, Limits};
pub use inspect::Inspection;
pub use log::{EventAction, NetworkEvent};
#[cfg(test)]
pub(crate) use log::reason_is_safe;
pub use sets::refresh as refresh_feeds;
pub use simulate::Decision;
pub(crate) use yaml::{HybridOptions, Spec};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Policy {
    #[default]
    None,
    /// HTTPS to port 443 of these DNS names only, through the broker.
    Allowlist(Vec<String>),
    /// HTTPS to port 443 of public DNS names except these, through the broker.
    Denylist(Vec<String>),
    /// Domain, protocol, port, method and path rules enforced by the Windows broker.
    Brokered(Brokered),
    /// IP, CIDR, protocol and port rules enforced natively by OpenVMM.
    Firewall(Firewall),
    /// Brokered names alongside independent native destination grants.
    Hybrid(Hybrid),
    /// Exact HTTPS operations performed by the host on the guest's behalf; no tunnel at all.
    Services(crate::services::Services),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    #[default]
    Deny,
    Allow,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

/// One TCP or UDP port, or an inclusive range. Serialized as `443` or `"8000-8100"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ports {
    pub first: u16,
    pub last: u16,
}

impl Ports {
    pub const fn one(port: u16) -> Self {
        Self {
            first: port,
            last: port,
        }
    }
    pub fn contains(&self, port: u16) -> bool {
        (self.first..=self.last).contains(&port)
    }
    fn check(&self) -> Result<()> {
        ensure!(
            self.first >= 1 && self.first <= self.last,
            "port range {self} must lie between 1 and 65535 and not end below its start"
        );
        Ok(())
    }
}

impl fmt::Display for Ports {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.first == self.last {
            write!(f, "{}", self.first)
        } else {
            write!(f, "{}-{}", self.first, self.last)
        }
    }
}

impl FromStr for Ports {
    type Err = anyhow::Error;
    fn from_str(text: &str) -> Result<Self> {
        let number = |s: &str| -> Result<u16> {
            ensure!(
                !s.is_empty() && s.len() <= 5 && s.bytes().all(|b| b.is_ascii_digit()),
                "invalid port {text:?}; use 443 or \"8000-8100\""
            );
            Ok(s.parse()?)
        };
        let ports = match text.split_once('-') {
            Some((first, last)) => Self {
                first: number(first)?,
                last: number(last)?,
            },
            None => Self::one(number(text)?),
        };
        ports.check()?;
        Ok(ports)
    }
}

impl Serialize for Ports {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.first == self.last {
            serializer.serialize_u16(self.first)
        } else {
            serializer.collect_str(self)
        }
    }
}

impl<'de> Deserialize<'de> for Ports {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl de::Visitor<'_> for Visitor {
            type Value = Ports;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a port such as 443 or a range such as \"8000-8100\"")
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Ports, E> {
                let port = u16::try_from(v)
                    .ok()
                    .filter(|&p| p >= 1)
                    .ok_or_else(|| E::custom(format!("port {v} must be between 1 and 65535")))?;
                Ok(Ports::one(port))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Ports, E> {
                u64::try_from(v)
                    .map_err(|_| E::custom(format!("port {v} must be between 1 and 65535")))
                    .and_then(|v| self.visit_u64(v))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Ports, E> {
                v.parse().map_err(|e: anyhow::Error| E::custom(e))
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}

pub(crate) fn domain(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name
            .rsplit('.')
            .next()
            .is_some_and(|t| t.bytes().all(|b| b.is_ascii_alphabetic()))
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn check_domain_rule(rule: &str) -> Result<()> {
    ensure!(
        domain(rule.strip_prefix("*.").unwrap_or(rule)),
        "invalid DNS rule {rule:?}; use example.org or *.example.org"
    );
    Ok(())
}

/// `*.example.org` matches subdomains, not the apex. Matching is ASCII case-insensitive.
pub(crate) fn domain_matches(rule: &str, host: &str) -> bool {
    match rule.strip_prefix('*') {
        Some(suffix) => {
            host.len() > suffix.len()
                && host
                    .get(host.len() - suffix.len()..)
                    .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
        }
        None => host.eq_ignore_ascii_case(rule),
    }
}

pub(crate) fn check_name(name: &Option<String>, at: &str) -> Result<()> {
    if let Some(name) = name {
        ensure!(
            (1..=64).contains(&name.len())
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_. ".contains(&b)),
            "{at}.name must be 1-64 letters, digits, spaces, '.', '-' or '_'"
        );
    }
    Ok(())
}

pub(crate) const MAX_RULES: usize = 256;
pub(crate) const MAX_ITEMS: usize = 256;

pub(crate) fn check_len(len: usize, at: &str) -> Result<()> {
    ensure!(len <= MAX_ITEMS, "{at} has more than {MAX_ITEMS} entries");
    Ok(())
}

fn list(items: &[impl fmt::Display]) -> String {
    items
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Whether `ip` is an ordinary public address, outside every private and reserved range.
pub(crate) fn public(ip: std::net::Ipv4Addr) -> bool {
    matches!(net::classify(ip.into()), net::Class::Public)
}

impl Policy {
    /// Reads the `network:` block of a profile or sandbox file:
    /// `{mode: none|allowlist|denylist|brokered|firewall|hybrid|services, default: deny|allow, domains: [...],
    /// dns: bool, rules: [...], logging: {allowed, denied}}`. Unknown keys and combinations that
    /// the chosen backend cannot enforce are refused, never ignored.
    pub fn from_yaml(value: serde_yaml::Value) -> Result<Self> {
        let mut policy = yaml::parse(value)?;
        managed::merge(&mut policy)?;
        policy.validate()?;
        policy.check_tests()?;
        Ok(policy)
    }

    pub fn restrict(&self, mut replacement: Self) -> Result<Self> {
        managed::restrict(self, &mut replacement)?;
        replacement.validate_effective()?;
        replacement.check_tests()?;
        Ok(replacement)
    }

    pub(crate) fn validate_effective(&self) -> Result<()> {
        self.validate()?;
        managed::check(self)
    }

    pub(crate) fn check_build(&self) -> Result<()> {
        ensure!(
            !matches!(self, Self::Services(_)),
            "a builder cannot request runtime service credentials"
        );
        if let Self::Hybrid(h) = self {
            ensure!(!h.audit_log, "auditLog requires a named sandbox");
            ensure!(
                !h.broker.rules.iter().any(|r| r.host
                    || !r.peers.is_empty()
                    || r.inspection.as_ref().is_some_and(|i| i.inject.is_some())),
                "a builder cannot request host, peer or runtime credential access"
            );
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::None => Ok(()),
            Self::Allowlist(rules) | Self::Denylist(rules) => {
                ensure!(
                    !rules.is_empty(),
                    "supply at least one --domain for this network policy"
                );
                check_len(rules.len(), "domains")?;
                rules.iter().try_for_each(|r| check_domain_rule(r))
            }
            Self::Brokered(b) => b.validate(),
            Self::Firewall(f) => f.validate(),
            Self::Hybrid(h) => h.validate(),
            Self::Services(s) => s.validate(),
        }
    }

    /// Whether the guest gets a network adapter at all.
    pub fn online(&self) -> bool {
        !matches!(self, Self::None)
    }

    pub fn mode(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Allowlist(_) => "allowlist",
            Self::Denylist(_) => "denylist",
            Self::Brokered(_) => "brokered",
            Self::Firewall(_) => "firewall",
            Self::Hybrid(_) => "hybrid",
            Self::Services(_) => "services",
        }
    }

    /// Whether at least part of this policy uses the Windows broker.
    pub fn uses_broker(&self) -> bool {
        matches!(
            self,
            Self::Allowlist(_) | Self::Denylist(_) | Self::Brokered(_) | Self::Hybrid(_)
        )
    }

    fn live_broker(&self) -> bool {
        self.uses_broker() && !matches!(self, Self::Hybrid(_))
    }

    /// Whether HTTPS CONNECT to port 443 of `host` passes the name-level rules. Use this to check
    /// that a profile's required endpoints remain reachable. Address vetting still happens when a
    /// connection resolves, so `true` is necessary, not sufficient. Always `false` for `none`,
    /// `firewall`, which cannot express DNS names, and `services`, which has no tunnel.
    pub fn allows_https(&self, host: &str) -> bool {
        broker::Rules::compile(self).is_some_and(|rules| {
            let v = rules.decide(&broker::Request::connect(host, 443));
            v.allow && !v.would_deny && v.protocol == BrokerProtocol::Https
        })
    }

    /// The legacy name check, kept for existing callers: identical to [`Self::allows_https`].
    pub fn permits(&self, host: &str) -> bool {
        self.allows_https(host)
    }

    /// Hybrid previews reserve a representative ephemeral port; launch uses the bound port.
    pub fn native_rules(&self) -> Result<Option<NativeRules>> {
        match self {
            Self::Firewall(f) => f.native_rules().map(Some),
            Self::Hybrid(h) => h.native_rules().map(Some),
            _ => Ok(None),
        }
    }

    /// Human-readable lines for approval prompts and `network inspect`.
    pub fn describe(&self) -> Vec<String> {
        let mut lines = Vec::new();
        match self {
            Self::None => lines.push("No network adapter".into()),
            Self::Allowlist(d) => {
                lines.push(format!("Broker: allow HTTPS 443 to {}", list(d)));
                lines.push("Broker: deny everything else".into());
            }
            Self::Denylist(d) => {
                lines.push(format!("Broker: deny {}", list(d)));
                lines.push("Broker: allow HTTPS 443 to other public DNS names".into());
            }
            Self::Brokered(b) => b.describe(&mut lines),
            Self::Firewall(f) => f.describe(&mut lines),
            Self::Hybrid(h) => h.describe(&mut lines),
            Self::Services(s) => s.describe(&mut lines),
        }
        if matches!(
            self,
            Self::Firewall(Firewall { dns: true, .. })
                | Self::Hybrid(Hybrid {
                    dns: HybridDns::Open,
                    ..
                })
        ) {
            lines.push(
                "WARNING: DNS queries use Windows DNS without filtering and can carry data out; \
                 omit dns unless this is an accepted risk"
                    .into(),
            );
        }
        if self.online() && !matches!(self, Self::Hybrid(_)) {
            lines.push(
                "Always denied: Windows loopback, inbound connections, link-local, metadata and \
                 other reserved ranges; private networks need a rule marked private"
                    .into(),
            );
        }
        lines
    }
}

impl fmt::Display for Policy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.mode())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_label_bounded_and_case_insensitive() {
        let p = Policy::Allowlist(vec!["*.Example.org".into(), "github.com".into()]);
        assert!(p.permits("api.example.org") && p.permits("GitHub.com"));
        for host in [
            "example.org",
            "notexample.org",
            "example.org.other.net",
            "github.com.",
            "github.com@other.net",
            "127.0.0.1",
            "[::1]",
        ] {
            assert!(!p.permits(host), "{host}");
        }
        let p = Policy::Denylist(vec!["*.example.org".into()]);
        assert!(!p.permits("bad.Example.org"));
        assert!(p.permits("other.org"));
        assert!(!p.permits("0x7f000001"));
        assert!(!Policy::None.allows_https("example.org"));
    }

    #[test]
    fn invalid_legacy_rules_are_refused() {
        assert!(Policy::Denylist(Vec::new()).validate().is_err());
    }

    #[test]
    fn dns_warning_is_in_policy_description_only_when_enabled() {
        let firewall = |dns| {
            Policy::Firewall(Firewall {
                default: Action::Deny,
                dns,
                rules: Vec::new(),
            })
        };
        assert!(firewall(true)
            .describe()
            .iter()
            .any(|line| line.starts_with("WARNING: DNS queries")));
        assert!(!firewall(false)
            .describe()
            .iter()
            .any(|line| line.starts_with("WARNING: DNS queries")));
        for rule in [
            "*",
            "*.org",
            "127.0.0.1",
            "localhost",
            "a.*.org",
            "example.org:443",
            "example.org.",
            "https://example.org",
        ] {
            assert!(
                Policy::Allowlist(vec![rule.into()]).validate().is_err(),
                "{rule}"
            );
        }
    }

    #[test]
    fn legacy_json_is_unchanged() {
        let p = Policy::Allowlist(vec!["example.org".into()]);
        assert_eq!(
            serde_json::to_string(&p).unwrap(),
            r#"{"allowlist":["example.org"]}"#
        );
        assert_eq!(serde_json::to_string(&Policy::None).unwrap(), r#""none""#);
        let back: Policy = serde_json::from_str(r#"{"denylist":["a.org"]}"#).unwrap();
        assert_eq!(back, Policy::Denylist(vec!["a.org".into()]));
    }

    #[test]
    fn ports_round_trip() {
        let p: Vec<Ports> = serde_json::from_str(r#"[443, "8000-8100", "22"]"#).unwrap();
        assert_eq!(
            p,
            [
                Ports::one(443),
                Ports {
                    first: 8000,
                    last: 8100
                },
                Ports::one(22)
            ]
        );
        assert_eq!(
            serde_json::to_string(&p).unwrap(),
            r#"[443,"8000-8100",22]"#
        );
        for bad in ["0", "70000", r#""90-80""#, r#""-5""#, r#""a""#, "-1"] {
            assert!(serde_json::from_str::<Ports>(bad).is_err(), "{bad}");
        }
    }
}
