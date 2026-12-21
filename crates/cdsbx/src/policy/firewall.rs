//! The native firewall: rules that OpenVMM enforces on every packet the guest sends.
use super::{
    check_len, check_name, list,
    net::{self, Class, GATEWAY, PRIVATE_NETS, RESERVED_NETS},
    Action, Ports, MAX_RULES,
};
use anyhow::{anyhow, bail, ensure, Result};
use ipnet::IpNet;
use nvx::host::{
    config::DEFAULT_GUEST_NETWORK,
    network::{self, Access, Destination, EgressRule, NetworkPolicy, PortSelector, Protocol},
};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Firewall {
    pub default: Action,
    /// Lets the guest query OpenVMM's DNS service at the sandbox gateway, which resolves through
    /// Windows. Names are not filtered; only the connections that follow are.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dns: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<FirewallRule>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IpProtocol {
    Tcp,
    Udp,
    Icmp,
    /// Every protocol, or TCP and UDP when ports are given.
    #[default]
    Any,
}

impl IpProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Icmp => "icmp",
            Self::Any => "any",
        }
    }
    fn native(self) -> Protocol {
        match self {
            Self::Tcp => Protocol::Tcp,
            Self::Udp => Protocol::Udp,
            Self::Icmp => Protocol::Icmp,
            Self::Any => Protocol::Any,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub action: Action,
    #[serde(default)]
    pub protocol: IpProtocol,
    /// Empty means every IPv4 and IPv6 address.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub destinations: Vec<IpNet>,
    /// Networks inside `destinations` that the rule does not match.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub except: Vec<IpNet>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<Ports>,
    /// Explicitly grants the private networks in `destinations`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private: bool,
}

/// The OpenVMM `--network-egress-allow` and `--network-egress-deny` values, deny first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeRules {
    pub allow: Vec<String>,
    pub deny: Vec<String>,
}

fn everywhere() -> Vec<IpNet> {
    vec![
        "0.0.0.0/0".parse().expect("network"),
        "::/0".parse().expect("network"),
    ]
}

impl FirewallRule {
    fn validate(&self, at: &str, default: Action) -> Result<()> {
        check_name(&self.name, at)?;
        check_len(self.destinations.len(), &format!("{at}.destinations"))?;
        check_len(self.except.len(), &format!("{at}.except"))?;
        check_len(self.ports.len(), &format!("{at}.ports"))?;
        for p in &self.ports {
            p.check()?;
        }
        ensure!(
            self.ports.is_empty() || self.protocol != IpProtocol::Icmp,
            "{at}.ports cannot be used with icmp"
        );
        let scope = if self.destinations.is_empty() {
            everywhere()
        } else {
            self.destinations.clone()
        };
        for e in &self.except {
            ensure!(
                scope.iter().any(|d| d.contains(e) && d != e),
                "{at}.except: {e} must lie inside one of the rule's destinations"
            );
        }
        if self.action == Action::Deny {
            ensure!(!self.private, "{at}.private applies to allow rules only");
            return Ok(());
        }
        if self.private {
            ensure!(
                !self.destinations.is_empty(),
                "{at}.private needs destinations that list the private networks to grant"
            );
            ensure!(
                default == Action::Deny
                    || (self.protocol == IpProtocol::Any && self.ports.is_empty()),
                "{at}: with default: allow, a private grant opens every port of its \
                 destinations; remove protocol and ports, or use default: deny"
            );
        }
        for d in &self.destinations {
            match (net::class_of(d), self.private) {
                (Some(Class::Reserved), _) => {
                    bail!("{at}.destinations: {d} is reserved and can never be granted")
                }
                (Some(Class::Private), false) => bail!(
                    "{at}.destinations: {d} is a private network; set private: true to grant it \
                     explicitly"
                ),
                (Some(Class::Public), true) | (None, true) => bail!(
                    "{at}.destinations: {d} is not entirely private; private: true grants \
                     private networks only"
                ),
                _ => {}
            }
        }
        Ok(())
    }

    fn native(&self, holes: &[IpNet]) -> EgressRule {
        let destinations = if self.destinations.is_empty() {
            everywhere()
        } else {
            self.destinations.clone()
        };
        let to = destinations
            .iter()
            .map(|d| Destination {
                cidr: d.to_string(),
                except: self
                    .except
                    .iter()
                    .chain(holes)
                    .filter(|e| d.contains(*e) && *e != d)
                    .map(ToString::to_string)
                    .collect(),
            })
            .collect();
        let protocol = self.protocol.native();
        let ports = match (self.protocol, self.ports.is_empty()) {
            (IpProtocol::Any, true) => Vec::new(),
            (_, true) => vec![PortSelector {
                protocol,
                port: None,
                end_port: None,
            }],
            (_, false) => self
                .ports
                .iter()
                .map(|p| PortSelector {
                    protocol,
                    port: Some(p.first),
                    end_port: (p.last != p.first).then_some(p.last),
                })
                .collect(),
        };
        EgressRule { to, ports }
    }

    fn describe(&self, index: usize) -> String {
        let mut text = format!(
            "Firewall: {} {} {}",
            self.action.as_str(),
            self.protocol.as_str(),
            if self.destinations.is_empty() {
                "all addresses".into()
            } else {
                list(&self.destinations)
            }
        );
        if !self.except.is_empty() {
            text += &format!(" except {}", list(&self.except));
        }
        if !self.ports.is_empty() {
            text += &format!(" ports {}", list(&self.ports));
        }
        if self.private {
            text += " (private grant)";
        }
        let label = self
            .name
            .clone()
            .unwrap_or_else(|| format!("rules[{index}]"));
        format!("{text} [{label}]")
    }
}

impl Firewall {
    pub fn validate(&self) -> Result<()> {
        self.compile().map(drop)
    }

    fn check(&self) -> Result<()> {
        ensure!(
            self.rules.len() <= MAX_RULES,
            "network.rules has more than {MAX_RULES} rules"
        );
        for (i, rule) in self.rules.iter().enumerate() {
            rule.validate(&format!("network.rules[{i}]"), self.default)?;
        }
        ensure!(
            self.default == Action::Allow
                || self.dns
                || self.rules.iter().any(|r| r.action == Action::Allow),
            "a firewall with default: deny needs an allow rule or dns: true; use mode: none for \
             no network"
        );
        Ok(())
    }

    /// Reserved ranges are always denied. Private ranges are denied except for the destinations of
    /// private grants, and other allow rules exclude those holes, so only the grant opens them.
    /// OpenVMM applies every deny rule before any allow rule.
    pub(crate) fn compile(&self) -> Result<NetworkPolicy> {
        self.check()?;
        let gateway = IpNet::from(IpAddr::V4(GATEWAY));
        let grants: Vec<IpNet> = self
            .rules
            .iter()
            .filter(|r| r.action == Action::Allow && r.private)
            .flat_map(|r| r.destinations.iter().copied())
            .collect();
        let mut policy = NetworkPolicy::new(match self.default {
            Action::Allow => Access::Allow,
            Action::Deny => Access::Deny,
        });
        for reserved in RESERVED_NETS.iter() {
            let mut to = Destination::new(reserved.to_string());
            if self.dns && reserved.contains(&gateway) {
                to.except.push(gateway.to_string());
            }
            policy = policy.with_deny(EgressRule {
                to: vec![to],
                ports: Vec::new(),
            });
        }
        for private in PRIVATE_NETS.iter() {
            let holes: Vec<&IpNet> = grants.iter().filter(|g| private.contains(*g)).collect();
            if holes.contains(&private) {
                continue;
            }
            let mut except: Vec<String> = holes.iter().map(ToString::to_string).collect();
            if self.dns && private.contains(&gateway) {
                except.push(gateway.to_string());
            }
            policy = policy.with_deny(EgressRule {
                to: vec![Destination {
                    cidr: private.to_string(),
                    except,
                }],
                ports: Vec::new(),
            });
        }
        if self.dns {
            policy = policy.with_deny(
                EgressRule::to(gateway.to_string())
                    .on_port_range(Protocol::Any, 1, 52)
                    .on_port_range(Protocol::Any, 54, 65535)
                    .on_protocol(Protocol::Icmp),
            );
        }
        for rule in &self.rules {
            policy = match (rule.action, rule.private) {
                (Action::Deny, _) => policy.with_deny(rule.native(&[])),
                (Action::Allow, true) => policy.with_allow(rule.native(&[])),
                (Action::Allow, false) => policy.with_allow(rule.native(&grants)),
            };
        }
        if self.dns {
            policy =
                policy.with_allow(EgressRule::to(gateway.to_string()).on_port(Protocol::Any, 53));
        }
        // Lower exactly as the launch will, so that budget and syntax errors surface now.
        network::openvmm_arguments(Some(&policy), DEFAULT_GUEST_NETWORK)
            .map_err(|e| anyhow!("firewall rules cannot be enforced: {e}"))?;
        Ok(policy)
    }

    pub fn native_rules(&self) -> Result<NativeRules> {
        let native = self
            .compile()?
            .native_egress_rules()
            .map_err(|e| anyhow!("{e}"))?;
        Ok(NativeRules {
            allow: native.allow,
            deny: native.deny,
        })
    }

    pub(super) fn describe(&self, lines: &mut Vec<String>) {
        for (i, rule) in self.rules.iter().enumerate() {
            lines.push(rule.describe(i));
        }
        if self.dns {
            lines.push(
                "Firewall: DNS through the sandbox gateway; names resolve through Windows and are \
                 not filtered"
                    .into(),
            );
        }
        lines.push(format!(
            "Firewall: {} everything else",
            self.default.as_str()
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(action: Action, protocol: IpProtocol, to: &[&str], ports: &[Ports]) -> FirewallRule {
        FirewallRule {
            action,
            protocol,
            destinations: to.iter().map(|s| s.parse().unwrap()).collect(),
            ports: ports.to_vec(),
            ..Default::default()
        }
    }

    fn native(f: &Firewall) -> NativeRules {
        f.native_rules().unwrap()
    }

    /// Whether a native rule list matches a packet; NVX merges and splits networks, so tests
    /// check coverage rather than literal strings.
    fn covers(rules: &[String], ip: &str, proto: &str, port: Option<u16>) -> bool {
        let ip: IpAddr = ip.parse().unwrap();
        rules.iter().any(|rule| {
            let slash = rule.find('/').unwrap();
            let end = rule[slash..].find(':').map_or(rule.len(), |i| slash + i);
            let net: IpNet = rule[..end].parse().unwrap();
            if !net.contains(&ip) {
                return false;
            }
            let mut rest = rule[end..].trim_start_matches(':').splitn(2, ':');
            match (rest.next().filter(|p| !p.is_empty()), rest.next()) {
                (None, _) => true,
                (Some(p), None) => p == proto,
                (Some(p), Some(range)) => {
                    let (first, last) = range.split_once('-').unwrap_or((range, range));
                    let (first, last): (u16, u16) = (first.parse().unwrap(), last.parse().unwrap());
                    p == proto && port.is_some_and(|port| (first..=last).contains(&port))
                }
            }
        })
    }

    fn reaches(n: &NativeRules, default: Action, ip: &str, proto: &str, port: Option<u16>) -> bool {
        !covers(&n.deny, ip, proto, port)
            && (default == Action::Allow || covers(&n.allow, ip, proto, port))
    }

    #[test]
    fn reserved_and_private_ranges_are_denied_first() {
        let f = Firewall {
            default: Action::Allow,
            dns: false,
            rules: Vec::new(),
        };
        let n = native(&f);
        for ip in [
            "10.0.0.1",
            "10.9.8.7",
            "127.0.0.1",
            "169.254.169.254",
            "168.63.129.16",
            "172.20.0.1",
            "192.168.1.1",
            "100.100.100.200",
            "224.0.0.251",
            "::1",
            "fd00::1",
            "fe80::1",
            "fec0::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(
                covers(&n.deny, ip, "udp", Some(53)),
                "{ip} not in {:?}",
                n.deny
            );
            assert!(covers(&n.deny, ip, "icmp", None), "{ip}");
        }
        for ip in ["1.1.1.1", "140.82.112.3", "2606:4700::1111"] {
            assert!(
                reaches(&n, f.default, ip, "tcp", Some(443)),
                "{ip} in {:?}",
                n.deny
            );
        }
        assert!(n.allow.is_empty());
        let args = network::openvmm_arguments(Some(&f.compile().unwrap()), "10.0.0.2/24").unwrap();
        let joined = args.join(" ");
        assert!(joined.contains("--network-ingress deny"), "{joined}");
        assert!(joined.contains("--host-loopback deny"), "{joined}");
        assert!(!joined.contains("--network-proxy"), "{joined}");
    }

    #[test]
    fn private_grants_are_explicit_and_exclusive() {
        let mut db = rule(
            Action::Allow,
            IpProtocol::Tcp,
            &["10.20.30.15/32"],
            &[Ports::one(5432)],
        );
        db.private = true;
        let web = rule(Action::Allow, IpProtocol::Tcp, &[], &[Ports::one(443)]);
        let f = Firewall {
            default: Action::Deny,
            dns: false,
            rules: vec![db, web],
        };
        let n = native(&f);
        assert!(
            n.allow.contains(&"10.20.30.15/32:tcp:5432".to_owned()),
            "{:?}",
            n.allow
        );
        assert!(reaches(&n, f.default, "10.20.30.15", "tcp", Some(5432)));
        // The broad rule reaches the public internet on 443 but not the grant or its neighbours.
        assert!(reaches(&n, f.default, "140.82.112.3", "tcp", Some(443)));
        assert!(!reaches(&n, f.default, "10.20.30.15", "tcp", Some(443)));
        assert!(!reaches(&n, f.default, "10.20.30.16", "tcp", Some(5432)));
        assert!(!reaches(&n, f.default, "10.0.0.1", "tcp", Some(5432)));
        assert!(!reaches(&n, f.default, "140.82.112.3", "udp", Some(443)));

        let unmarked = Firewall {
            default: Action::Deny,
            dns: false,
            rules: vec![rule(
                Action::Allow,
                IpProtocol::Any,
                &["192.168.1.0/24"],
                &[],
            )],
        };
        assert!(unmarked
            .validate()
            .unwrap_err()
            .to_string()
            .contains("private: true"));
        let mut reserved = rule(Action::Allow, IpProtocol::Any, &["169.254.169.254/32"], &[]);
        reserved.private = true;
        let f = Firewall {
            default: Action::Deny,
            dns: false,
            rules: vec![reserved],
        };
        assert!(f.validate().unwrap_err().to_string().contains("reserved"));
        let mut gateway = rule(Action::Allow, IpProtocol::Any, &["10.0.0.0/24"], &[]);
        gateway.private = true;
        assert!(Firewall {
            default: Action::Deny,
            dns: false,
            rules: vec![gateway],
        }
        .validate()
        .is_err());
        let mut ported = rule(
            Action::Allow,
            IpProtocol::Tcp,
            &["10.1.0.0/16"],
            &[Ports::one(22)],
        );
        ported.private = true;
        assert!(Firewall {
            default: Action::Allow,
            dns: false,
            rules: vec![ported],
        }
        .validate()
        .is_err());
    }

    #[test]
    fn dns_opens_only_port_53_of_the_gateway() {
        for default in [Action::Deny, Action::Allow] {
            let f = Firewall {
                default,
                dns: true,
                rules: Vec::new(),
            };
            let n = native(&f);
            assert!(reaches(&n, default, "10.0.0.1", "udp", Some(53)), "{n:?}");
            assert!(reaches(&n, default, "10.0.0.1", "tcp", Some(53)), "{n:?}");
            for port in [1, 22, 52, 54, 80, 443, 65535] {
                assert!(
                    !reaches(&n, default, "10.0.0.1", "tcp", Some(port)),
                    "{port}"
                );
                assert!(
                    !reaches(&n, default, "10.0.0.1", "udp", Some(port)),
                    "{port}"
                );
            }
            assert!(!reaches(&n, default, "10.0.0.1", "icmp", None));
            for ip in [
                "10.0.0.0",
                "10.0.0.2",
                "10.0.0.255",
                "10.1.0.1",
                "127.0.0.53",
            ] {
                assert!(!reaches(&n, default, ip, "udp", Some(53)), "{ip}: {n:?}");
            }
        }
    }

    #[test]
    fn ports_protocols_and_excepts_lower_natively() {
        let mut deny = rule(Action::Deny, IpProtocol::Udp, &["8.8.0.0/16"], &[]);
        deny.except = vec!["8.8.8.0/24".parse().unwrap()];
        let f = Firewall {
            default: Action::Deny,
            dns: false,
            rules: vec![
                rule(
                    Action::Allow,
                    IpProtocol::Udp,
                    &["203.0.114.0/24"],
                    &[Ports {
                        first: 3478,
                        last: 3480,
                    }],
                ),
                rule(Action::Allow, IpProtocol::Icmp, &["1.1.1.1/32"], &[]),
                deny,
            ],
        };
        let n = native(&f);
        assert!(
            n.allow.contains(&"203.0.114.0/24:udp:3478-3480".to_owned()),
            "{:?}",
            n.allow
        );
        assert!(n.allow.contains(&"1.1.1.1/32:icmp".to_owned()));
        assert!(
            n.deny.contains(&"8.8.0.0/21:udp".to_owned()),
            "{:?}",
            n.deny
        );
        assert!(!n.deny.iter().any(|d| d.starts_with("8.8.8.0/24")));

        let bad = |r: FirewallRule| {
            Firewall {
                default: Action::Allow,
                dns: false,
                rules: vec![r],
            }
            .validate()
            .is_err()
        };
        assert!(bad(rule(
            Action::Allow,
            IpProtocol::Icmp,
            &["1.1.1.1/32"],
            &[Ports::one(1)]
        )));
        let mut outside = rule(Action::Deny, IpProtocol::Any, &["8.8.0.0/16"], &[]);
        outside.except = vec!["9.9.9.0/24".parse().unwrap()];
        assert!(bad(outside));
        assert!(Firewall {
            default: Action::Deny,
            dns: false,
            rules: vec![rule(Action::Deny, IpProtocol::Any, &["1.1.1.1/32"], &[])],
        }
        .validate()
        .is_err());
    }
}
