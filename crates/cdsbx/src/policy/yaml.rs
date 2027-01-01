//! The `network:` block of profile and sandbox YAML.
use super::{
    broker::{BrokerProtocol, BrokerRule, Brokered, Logging},
    firewall::{Firewall, FirewallRule, IpProtocol},
    hybrid::local_domains,
    net::parse_net,
    simulate::PolicyTest,
    Action, Enforcement, Hybrid, HybridDns, Limits, Policy, Ports,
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
    Hybrid,
    Firewall,
    Services,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Spec {
    mode: Mode,
    default: Option<Action>,
    domains: Option<Vec<String>>,
    dns: Option<bool>,
    rules: Option<Vec<RuleSpec>>,
    logging: Option<Logging>,
    services: Option<Vec<crate::services::Service>>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct HybridOptions {
    dns: Option<HybridDns>,
    transparent: Option<bool>,
    enforce: Option<Enforcement>,
    upstream: Option<String>,
    auth: Option<String>,
    enterprise_roots: Option<bool>,
    audit_log: Option<bool>,
    quic: Option<String>,
    tests: Option<Vec<PolicyTest>>,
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
    expires: Option<String>,
    limits: Option<Limits>,
    host: Option<bool>,
    peers: Option<Vec<String>>,
    inspect: Option<bool>,
    headers: Option<serde_yaml::Value>,
    git: Option<serde_yaml::Value>,
    inject: Option<serde_yaml::Value>,
    content: Option<serde_yaml::Value>,
}

impl RuleSpec {
    fn broker_options(&self) -> bool {
        self.limits.is_some()
            || self.host.is_some()
            || self.peers.is_some()
            || self.inspect.is_some()
            || self.headers.is_some()
            || self.git.is_some()
            || self.inject.is_some()
            || self.content.is_some()
    }
    fn legacy(&self, at: &str) -> Result<()> {
        ensure!(
            !self.broker_options() && self.expires.is_none(),
            "{at}: extended rule options need mode: hybrid"
        );
        Ok(())
    }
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

fn broker_rule(mut spec: RuleSpec, at: &str) -> Result<BrokerRule> {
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
    let host = spec.host.unwrap_or(false);
    let peers = spec.peers.unwrap_or_default();
    if host || !peers.is_empty() {
        ensure!(
            spec.domains.is_none(),
            "{at}: host/peers provide their own DNS aliases"
        );
        spec.domains = Some(local_domains(host, &peers)?);
    }
    let mut inspection = serde_yaml::Mapping::new();
    for (key, value) in [
        ("headers", spec.headers),
        ("git", spec.git),
        ("inject", spec.inject),
        ("content", spec.content),
    ] {
        if let Some(value) = value {
            inspection.insert(key.into(), value);
        }
    }
    let inspection = if spec.inspect == Some(true) {
        Some(serde_yaml::from_value(inspection.into()).with_context(|| format!("{at}.inspect"))?)
    } else {
        ensure!(
            inspection.is_empty(),
            "{at}: headers, git, inject and content require inspect: true"
        );
        None
    };
    Ok(BrokerRule {
        host,
        peers,
        inspection,
        expires: spec.expires,
        limits: spec.limits,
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
        !spec.broker_options(),
        "{at}: host, peers, inspection and limits need a brokered rule"
    );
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
        expires: spec.expires,
        name: spec.name,
        action: spec.action,
        protocol,
        destinations: nets(spec.destinations, &format!("{at}.destinations"))?,
        except: nets(spec.except, &format!("{at}.except"))?,
        ports: spec.ports.unwrap_or_default(),
        private: spec.private.unwrap_or(false),
    })
}

pub(super) fn parse(mut value: serde_yaml::Value) -> Result<Policy> {
    if value
        .as_mapping()
        .is_some_and(|m| m.contains_key("presets"))
    {
        bail!("network.presets is not supported; list each required endpoint as a rule");
    }
    // Shorthand, scalar lists, `any`, `call` and the mode names become the one form that is parsed below.
    let report = cdsbx_spec::network::canonicalize(&mut value, "network");
    if let Some(error) = report.first_error() {
        bail!("{}", error.text());
    }
    let mut options = HybridOptions::default();
    if value.get("mode").and_then(|v| v.as_str()) == Some("hybrid") {
        super::sets::expand(&mut value)?;
        let map = value
            .as_mapping_mut()
            .context("network must be a mapping")?;
        let mut extra = serde_yaml::Mapping::new();
        for key in [
            "dns",
            "transparent",
            "enforce",
            "upstream",
            "auth",
            "enterpriseRoots",
            "auditLog",
            "quic",
            "tests",
        ] {
            if let Some(v) = map.remove(key) {
                extra.insert(key.into(), v);
            }
        }
        options = serde_yaml::from_value(extra.into()).context("hybrid network options")?;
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
        Mode::Brokered | Mode::Hybrid => {
            let hybrid = matches!(spec.mode, Mode::Hybrid);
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
            let mut direct = Vec::new();
            for (i, mut rule) in spec.rules.unwrap_or_default().into_iter().enumerate() {
                let at = format!("network.rules[{i}]");
                if !hybrid {
                    rule.legacy(&at)?;
                } else if rule.name.is_none() {
                    rule.name = Some(format!("rule {i}"));
                }
                if hybrid && rule.domains.is_none() && rule.host.is_none() && rule.peers.is_none() {
                    direct.push(firewall_rule(rule, &at)?);
                } else {
                    rules.push(broker_rule(rule, &at)?);
                }
            }
            let broker = Brokered {
                default: spec.default.unwrap_or_default(),
                rules,
                logging: spec.logging.unwrap_or_default(),
            };
            if !hybrid {
                return Ok(Policy::Brokered(broker));
            }
            ensure!(
                options.quic.as_deref().is_none_or(|q| q == "block"),
                "hybrid requires quic: block"
            );
            let transparent = options.transparent.unwrap_or(false);
            let dns = options.dns.unwrap_or(if transparent {
                HybridDns::Policy
            } else {
                HybridDns::Off
            });
            Ok(Policy::Hybrid(Hybrid {
                firewall: Firewall {
                    default: broker.default,
                    dns: dns == HybridDns::Open,
                    rules: direct,
                },
                broker,
                dns,
                transparent,
                enforce: options.enforce.unwrap_or_default(),
                upstream: options.upstream.unwrap_or_else(|| "direct".into()),
                auth: options.auth,
                managed_hash: None,
                enterprise_roots: options.enterprise_roots.unwrap_or(false),
                audit_log: options.audit_log.unwrap_or(false),
                tests: options.tests.unwrap_or_default(),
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
                .map(|(i, rule)| {
                    let at = format!("network.rules[{i}]");
                    rule.legacy(&at)?;
                    firewall_rule(rule, &at)
                })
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
    fn hybrid_checks_cross_path_denials_and_assertions() -> Result<()> {
        let text = r#"
mode: hybrid
rules:
  - {action: allow, protocol: https, domains: [git.example.org], destinations: [93.184.216.0/24]}
  - {action: deny, protocol: tcp, destinations: [93.184.216.10], ports: [443]}
  - {action: allow, protocol: tcp, destinations: [93.184.216.12], ports: [22], expires: 2000-01-01}
tests:
  - {request: 'https://git.example.org/', resolved: [93.184.216.11], expect: allow}
  - {request: 'https://git.example.org/', resolved: [93.184.216.11, 93.184.216.10], expect: deny}
  - {request: 'https://git.example.org/', resolved: [93.184.216.11, 127.0.0.1], expect: deny}
  - {request: 'https://git.example.org/', resolved: [93.184.217.1], expect: deny}
  - {request: 'tcp://93.184.216.11:443', expect: deny}
  - {request: 'tcp://93.184.216.12:22', expect: deny}
"#;
        let policy = yaml(text)?;
        assert!(!policy
            .native_rules()?
            .unwrap()
            .allow
            .iter()
            .any(|v| v.contains("93.184.216.")));
        refused(&text.replace("expect: deny", "expect: allow"), "tests[1]");
        Ok(())
    }

    #[test]
    fn hybrid_rejects_unsafe_combinations_and_inspection_overlap() {
        for extra in [
            "default: allow",
            "transparent: true\ndns: off",
            "quic: allow",
            "rules: [{action: deny, domains: [a.example], expires: 2030-01-01}]",
            "rules: [{action: allow, protocol: udp, domains: [ntp.example], ports: [123]}]",
            "rules: [{action: allow, protocol: tcp, destinations: [10.20.40.15], ports: [5432]}]",
            "rules: [{action: allow, protocol: https, domains: [api.example.org], inspect: true}]",
            "rules: [{action: allow, protocol: tcp, host: true, peers: [dev], ports: [8080]}]",
        ] {
            assert!(
                yaml(&format!(
                    "mode: hybrid\ndomains: ['*.example.org']\n{extra}"
                ))
                .is_err(),
                "{extra}"
            );
        }
        assert!(yaml("mode: brokered\nrules: [{action: allow, protocol: udp, destinations: [10.20.40.20], ports: [123], private: true}]").is_err());
        // `dns: true` and `false` are the older spellings of `open` and `off`.
        for (old, new) in [("true", "open"), ("false", "off")] {
            let text = |dns: &str| format!("mode: rules\ndomains: ['*.example.org']\ndns: {dns}");
            assert_eq!(yaml(&text(old)).unwrap(), yaml(&text(new)).unwrap());
        }
    }

    #[test]
    fn audit_is_limited_and_temporary_grants_are_bounded() -> Result<()> {
        let p = yaml("mode: hybrid\nenforce: audit\ndomains: [git.example.org]\nrules: [{action: deny, domains: [no.example.org]}]")?;
        assert!(!p.allows_https("new.example.org"));
        let decision = p.simulate("https://new.example.org/", None, &[])?;
        assert!(decision.action == Action::Allow && decision.reason.contains("audit"));
        for request in [
            "https://no.example.org",
            "https://dns.google",
            "tcp://new.example.org:22",
            "udp://93.184.216.11:443",
        ] {
            assert_eq!(p.simulate(request, None, &[])?.action, Action::Deny);
        }
        assert_eq!(
            p.simulate("https://new.example.org", None, &["10.0.0.7".parse()?])?
                .action,
            Action::Deny
        );
        assert!(p
            .temporary_https("new.example.org", 1800)?
            .allows_https("new.example.org"));
        assert!(p.temporary_https("new.example.org", 86401).is_err());
        assert!(p.temporary_https("no.example.org", 1800).is_err());
        assert!(p
            .temporary_https_until("new.example.org", "2000-01-01T00:00:00Z")
            .is_err());
        Ok(())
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

    #[test]
    fn rules_mode_reads_like_the_long_form_and_hashes_the_same() -> Result<()> {
        let short = yaml(
            r#"
mode: rules
domains: api.example.org
rules:
  - allow: [https://git.example.org, https://*.example.net]
  - allow: http://mirror.example.org
    methods: get
    paths: /alpine/*
  - allow: tcp://93.184.216.12:22
  - deny: tcp://93.184.216.10:443
  - allow: tcp://host.cdsbx.internal:8080
"#,
        )?;
        let long = yaml(
            r#"
mode: hybrid
domains: [api.example.org]
rules:
  - {name: rule 0, action: allow, protocol: https, domains: [git.example.org, '*.example.net']}
  - {name: rule 1, action: allow, protocol: http, domains: [mirror.example.org], methods: [get], paths: ['/alpine/*']}
  - {name: rule 2, action: allow, protocol: tcp, destinations: [93.184.216.12], ports: [22]}
  - {name: rule 3, action: deny, protocol: tcp, destinations: [93.184.216.10], ports: [443]}
  - {name: rule 4, action: allow, protocol: tcp, host: true, ports: [8080]}
"#,
        )?;
        assert_eq!(short, long);
        assert_eq!(crate::plan_id(&short)?, crate::plan_id(&long)?);
        assert!(matches!(short, Policy::Hybrid(_)));
        for name in ["rules", "advanced", "hybrid"] {
            assert!(matches!(
                yaml(&format!("mode: {name}\ndomains: a.example.org"))?,
                Policy::Hybrid(_)
            ));
        }
        Ok(())
    }

    #[test]
    fn any_still_stops_at_private_and_reserved_ranges() -> Result<()> {
        let p = yaml("mode: rules\nrules:\n  - deny: tcp://93.184.216.10:25\n  - allow: any")?;
        let native = p.native_rules()?.unwrap();
        assert!(native.allow.iter().any(|a| a.contains("0.0.0.0/0")), "{native:?}");
        for (request, expect) in [
            ("tcp://93.184.216.34:443", Action::Allow),
            ("tcp://93.184.216.10:25", Action::Deny),
            ("tcp://10.1.2.3:443", Action::Deny),
            ("tcp://169.254.169.254:80", Action::Deny),
        ] {
            assert_eq!(p.simulate(request, None, &[])?.action, expect, "{request}");
        }
        Ok(())
    }

    #[test]
    fn rules_mode_mistakes_name_the_rule() {
        refused("mode: rules\ndefault: allow\ndomains: [a.org]", "allow: any");
        refused("mode: rules\nrules: [{allow: a.org}]", "network.rules[0].allow: expected a URL");
        refused(
            "mode: rules\nrules: [{allow: https://a.org}, {allow: tcp://b.org}, {deny: x}]",
            "network.rules[2].deny",
        );
        refused("mode: rulez", "did you mean `rules`");
    }

    #[test]
    fn calls_are_the_services_of_a_rules_policy() -> Result<()> {
        let p = yaml(
            "mode: rules\nrules:\n  - call: POST https://api.example.org/v1/run\n    as: MODEL\n    credential: dev\n  - call: GET|POST https://api.example.org/v1/jobs/*/**\n    as: MODEL\n    credential: dev",
        )?;
        let Policy::Services(s) = &p else {
            panic!("{p:?}")
        };
        assert_eq!(s.services.len(), 1);
        let model = &s.services[0];
        assert_eq!(model.name, "MODEL");
        assert_eq!(model.domain, "api.example.org");
        assert_eq!(model.credential.as_deref(), Some("dev"));
        assert_eq!(model.operations[0].methods, ["POST"]);
        assert_eq!(model.operations[0].path, "/v1/run");
        assert_eq!(model.operations[1].methods, ["GET", "POST"]);
        assert_eq!(model.operations[1].path, "/v1/jobs/*/**");
        refused(
            "mode: rules\ndomains: [a.org]\nrules: [{call: GET https://a.org/x, as: A}]",
            "cannot share a policy",
        );
        refused(
            "mode: rules\nrules: [{call: GET https://a.org/x, as: A, bearer: dev}]",
            "bearer",
        );
        Ok(())
    }
}
