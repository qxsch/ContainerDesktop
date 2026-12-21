//! The `network:` block of profile and sandbox YAML.
use super::{
    broker::{BrokerProtocol, BrokerRule, Brokered, Logging},
    firewall::{Firewall, FirewallRule, IpProtocol},
    net::parse_net,
    Action, Policy, Ports,
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use ipnet::IpNet;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Mode {
    None,
    Allowlist,
    Denylist,
    Brokered,
    Firewall,
    Services,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    mode: Mode,
    default: Option<Action>,
    domains: Option<Vec<String>>,
    dns: Option<bool>,
    rules: Option<Vec<RuleSpec>>,
    logging: Option<Logging>,
    services: Option<Vec<crate::services::Service>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleSpec {
    name: Option<String>,
    action: Action,
    protocol: Option<String>,
    domains: Option<Vec<String>>,
    destinations: Option<Vec<String>>,
    except: Option<Vec<String>>,
    ports: Option<Vec<Ports>>,
    methods: Option<Vec<String>>,
    paths: Option<Vec<String>>,
    private: Option<bool>,
}

fn absent<T>(value: &Option<T>, field: &str, why: &str) -> Result<()> {
    ensure!(value.is_none(), "network.{field} {why}");
    Ok(())
}

fn nets(values: Option<Vec<String>>, at: &str) -> Result<Vec<IpNet>> {
    values
        .unwrap_or_default()
        .iter()
        .map(|v| parse_net(v).with_context(|| at.to_owned()))
        .collect()
}

fn domains(values: Option<Vec<String>>, mode: &str) -> Result<Vec<String>> {
    let domains = values.with_context(|| format!("mode: {mode} needs network.domains"))?;
    ensure!(
        !domains.is_empty(),
        "network.domains needs at least one DNS name"
    );
    Ok(domains)
}

fn broker_rule(spec: RuleSpec, at: &str) -> Result<BrokerRule> {
    ensure!(
        spec.except.is_none(),
        "{at}.except applies to mode: firewall"
    );
    let protocol = match spec.protocol.as_deref() {
        None => None,
        Some("https") => Some(BrokerProtocol::Https),
        Some("http") => Some(BrokerProtocol::Http),
        Some("tcp") => Some(BrokerProtocol::Tcp),
        Some(p @ ("udp" | "icmp" | "any")) => {
            bail!("{at}.protocol {p} needs mode: firewall; the broker relays https, http and tcp")
        }
        Some(p) => bail!("{at}.protocol {p:?} must be https, http or tcp"),
    };
    Ok(BrokerRule {
        name: spec.name,
        action: spec.action,
        protocol,
        domains: spec.domains.unwrap_or_default(),
        ports: spec.ports.unwrap_or_default(),
        methods: spec
            .methods
            .unwrap_or_default()
            .iter()
            .map(|m| m.to_ascii_uppercase())
            .collect(),
        paths: spec.paths.unwrap_or_default(),
        destinations: nets(spec.destinations, &format!("{at}.destinations"))?,
        private: spec.private.unwrap_or(false),
    })
}

fn firewall_rule(spec: RuleSpec, at: &str) -> Result<FirewallRule> {
    ensure!(
        spec.domains.is_none(),
        "{at}.domains needs mode: brokered; the native firewall matches IP addresses only"
    );
    ensure!(
        spec.methods.is_none() && spec.paths.is_none(),
        "{at}: methods and paths need mode: brokered with protocol: http"
    );
    let protocol = match spec.protocol.as_deref() {
        None | Some("any") => IpProtocol::Any,
        Some("tcp") => IpProtocol::Tcp,
        Some("udp") => IpProtocol::Udp,
        Some("icmp") => IpProtocol::Icmp,
        Some(p @ ("https" | "http")) => bail!(
            "{at}.protocol {p} needs mode: brokered; the native firewall sees addresses and \
             ports, so use protocol: tcp with the port instead"
        ),
        Some(p) => bail!("{at}.protocol {p:?} must be tcp, udp, icmp or any"),
    };
    Ok(FirewallRule {
        name: spec.name,
        action: spec.action,
        protocol,
        destinations: nets(spec.destinations, &format!("{at}.destinations"))?,
        except: nets(spec.except, &format!("{at}.except"))?,
        ports: spec.ports.unwrap_or_default(),
        private: spec.private.unwrap_or(false),
    })
}

pub(super) fn parse(value: serde_yaml::Value) -> Result<Policy> {
    if value
        .as_mapping()
        .is_some_and(|m| m.contains_key("presets"))
    {
        bail!("network.presets is not supported; list each required endpoint as a rule");
    }
    let spec: Spec = serde_yaml::from_value(value).map_err(|e| anyhow!("network: {e}"))?;
    ensure!(
        spec.services.is_none() || matches!(spec.mode, Mode::Services),
        "network.services needs mode: services"
    );
    match spec.mode {
        Mode::Services => {
            for (present, field) in [
                (spec.default.is_some(), "default"),
                (spec.domains.is_some(), "domains"),
                (spec.dns.is_some(), "dns"),
                (spec.rules.is_some(), "rules"),
                (spec.logging.is_some(), "logging"),
            ] {
                ensure!(
                    !present,
                    "network.{field} does not apply to mode: services; everything else is denied"
                );
            }
            Ok(Policy::Services(crate::services::Services::new(
                spec.services
                    .context("mode: services needs network.services")?,
            )))
        }
        Mode::None => {
            for (present, field) in [
                (spec.domains.is_some(), "domains"),
                (spec.dns.is_some(), "dns"),
                (spec.rules.is_some(), "rules"),
                (spec.logging.is_some(), "logging"),
            ] {
                ensure!(!present, "network.{field} does not apply to mode: none");
            }
            ensure!(
                spec.default != Some(Action::Allow),
                "mode: none has no network; default: allow does not apply"
            );
            Ok(Policy::None)
        }
        Mode::Allowlist | Mode::Denylist => {
            let (name, expected) = match spec.mode {
                Mode::Allowlist => ("allowlist", Action::Deny),
                _ => ("denylist", Action::Allow),
            };
            let why = "needs mode: brokered";
            absent(&spec.rules, "rules", why)?;
            absent(&spec.dns, "dns", "needs mode: firewall")?;
            absent(&spec.logging, "logging", why)?;
            ensure!(
                spec.default.is_none_or(|d| d == expected),
                "mode: {name} implies default: {}",
                expected.as_str()
            );
            let domains = domains(spec.domains, name)?;
            Ok(match spec.mode {
                Mode::Allowlist => Policy::Allowlist(domains),
                _ => Policy::Denylist(domains),
            })
        }
        Mode::Brokered => {
            absent(
                &spec.dns,
                "dns",
                "needs mode: firewall; the broker resolves names itself",
            )?;
            let mut rules = Vec::new();
            if let Some(domains) = spec.domains {
                ensure!(
                    !domains.is_empty(),
                    "network.domains needs at least one DNS name"
                );
                rules.push(BrokerRule {
                    name: Some("domains".into()),
                    action: Action::Allow,
                    protocol: Some(BrokerProtocol::Https),
                    domains,
                    ..Default::default()
                });
            }
            for (i, rule) in spec.rules.unwrap_or_default().into_iter().enumerate() {
                rules.push(broker_rule(rule, &format!("network.rules[{i}]"))?);
            }
            Ok(Policy::Brokered(Brokered {
                default: spec.default.unwrap_or_default(),
                rules,
                logging: spec.logging.unwrap_or_default(),
            }))
        }
        Mode::Firewall => {
            ensure!(
                spec.domains.is_none(),
                "network.domains needs mode: brokered; the native firewall matches IP addresses only"
            );
            absent(
                &spec.logging,
                "logging",
                "needs mode: brokered; OpenVMM does not report individual connections",
            )?;
            let rules = spec
                .rules
                .unwrap_or_default()
                .into_iter()
                .enumerate()
                .map(|(i, rule)| firewall_rule(rule, &format!("network.rules[{i}]")))
                .collect::<Result<_>>()?;
            Ok(Policy::Firewall(Firewall {
                default: spec.default.unwrap_or_default(),
                dns: spec.dns.unwrap_or(false),
                rules,
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn yaml(text: &str) -> Result<Policy> {
        Policy::from_yaml(serde_yaml::from_str(text).unwrap())
    }

    fn refused(text: &str, needle: &str) {
        let err = format!("{:#}", yaml(text).unwrap_err());
        assert!(err.contains(needle), "{needle:?} not in {err:?}");
    }

    #[test]
    fn brokered_profile_with_required_endpoints() {
        let policy = yaml(
            r#"
mode: brokered
default: deny
domains: [api.example.com]
rules:
  - name: github
    action: allow
    protocol: https
    domains: [github.com, "*.github.com"]
  - name: git-ssh
    action: allow
    protocol: tcp
    domains: [github.com]
    ports: [22]
  - name: mirror
    action: allow
    protocol: http
    domains: [mirror.example.org]
    methods: [get, HEAD]
    paths: ["/alpine/*"]
  - name: corp-git
    action: allow
    protocol: https
    domains: [git.corp.example]
    destinations: [10.20.0.0/16]
    private: true
  - action: deny
    domains: ["*.bad.example"]
logging:
  allowed: false
"#,
        )
        .unwrap();
        assert!(policy.allows_https("api.example.com"));
        assert!(policy.allows_https("api.github.com"));
        assert!(!policy.allows_https("x.bad.example"));
        assert!(!policy.allows_https("example.net"));
        let Policy::Brokered(b) = &policy else {
            panic!("{policy:?}")
        };
        assert_eq!(b.rules.len(), 6);
        assert_eq!(b.rules[3].methods, ["GET", "HEAD"]);
        assert!(!b.logging.allowed && b.logging.denied);
        let json = serde_json::to_string(&policy).unwrap();
        assert_eq!(serde_json::from_str::<Policy>(&json).unwrap(), policy);
        assert!(policy.describe().iter().any(|l| l.contains("[git-ssh]")));
    }

    #[test]
    fn firewall_profile() {
        let policy = yaml(
            r#"
mode: firewall
default: deny
dns: true
rules:
  - name: development-postgres
    action: allow
    protocol: tcp
    destinations: [10.20.30.15/32]
    ports: [5432]
    private: true
  - name: web
    action: allow
    protocol: tcp
    ports: [80, 443, "8000-8100"]
  - name: time
    action: allow
    protocol: udp
    destinations: [162.159.200.1]
    ports: [123]
  - action: deny
    destinations: [1.2.3.0/24]
    except: [1.2.3.4]
"#,
        )
        .unwrap();
        assert!(!policy.allows_https("example.org"));
        let native = policy.native_rules().unwrap().unwrap();
        assert!(native.allow.contains(&"10.20.30.15/32:tcp:5432".to_owned()));
        assert!(native
            .allow
            .contains(&"162.159.200.1/32:udp:123".to_owned()));
        assert_eq!(policy.mode(), "firewall");
    }

    #[test]
    fn legacy_modes_and_none() {
        assert_eq!(
            yaml("mode: allowlist\ndomains: [a.org]").unwrap(),
            Policy::Allowlist(vec!["a.org".into()])
        );
        assert_eq!(
            yaml("mode: denylist\ndefault: allow\ndomains: [a.org]").unwrap(),
            Policy::Denylist(vec!["a.org".into()])
        );
        assert_eq!(yaml("mode: none").unwrap(), Policy::None);
        assert_eq!(yaml("mode: none\ndefault: deny").unwrap(), Policy::None);
    }

    #[test]
    fn unknown_keys_and_unsupported_combinations_are_refused() {
        refused("mode: brokered\npresets: [github]", "presets");
        refused(
            "mode: brokered\ndefault: deny\nfoo: 1",
            "unknown field `foo`",
        );
        refused("mode: maybe", "unknown variant");
        refused("default: deny", "missing field `mode`");
        refused("mode: none\ndomains: [a.org]", "does not apply");
        refused("mode: none\ndefault: allow", "default: allow");
        refused(
            "mode: allowlist\ndefault: allow\ndomains: [a.org]",
            "implies default: deny",
        );
        refused("mode: allowlist\ndomains: []", "at least one");
        refused("mode: allowlist", "needs network.domains");
        refused(
            "mode: allowlist\ndomains: [a.org]\nrules: []",
            "mode: brokered",
        );
        refused(
            "mode: brokered\ndns: true\ndomains: [a.org]",
            "mode: firewall",
        );
        refused("mode: firewall\ndomains: [a.org]", "IP addresses only");
        refused(
            "mode: firewall\ndns: true\nlogging: {denied: true}",
            "OpenVMM",
        );
        refused(
            "mode: brokered\nrules: [{action: allow, protocol: udp, domains: [a.org], ports: [53]}]",
            "needs mode: firewall",
        );
        refused(
            "mode: brokered\nrules: [{action: allow, protocol: https, domains: [a.org], paths: [/x]}]",
            "encrypted",
        );
        refused(
            "mode: brokered\nrules: [{action: allow, protocol: https, domains: [a.org], colour: red}]",
            "unknown field `colour`",
        );
        refused(
            "mode: brokered\nrules: [{protocol: https, domains: [a.org]}]",
            "missing field `action`",
        );
        refused(
            "mode: firewall\nrules: [{action: allow, protocol: https, ports: [443]}]",
            "needs mode: brokered",
        );
        refused(
            "mode: firewall\nrules: [{action: allow, destinations: [10.0.0.5/8]}]",
            "host bits",
        );
        refused(
            "mode: firewall\nrules: [{action: allow, destinations: [192.168.1.0/24]}]",
            "private: true",
        );
        refused(
            "mode: firewall\nrules: [{action: allow, private: yes, destinations: [192.168.1.0/24]}]",
            "invalid type",
        );
        refused(
            "mode: firewall\nrules: [{action: allow, protocol: tcp, ports: [0]}]",
            "between 1 and 65535",
        );
        refused("mode: firewall", "needs an allow rule");
        refused(
            "mode: brokered\nrules: [{action: allow, protocol: tcp, domains: [a.org], except: [1.1.1.1]}]",
            "mode: firewall",
        );
    }
}
