//! Offline policy decisions. No DNS or other network I/O during approval.
use super::{
    broker::{Kind, Request, Rules},
    http, hybrid, net, Action, BrokerProtocol, BrokerRule, IpProtocol, Policy, MAX_RULES,
};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PolicyTest {
    request: String,
    expect: Action,
    method: Option<String>,
    #[serde(default)]
    resolved: Vec<IpAddr>,
}

#[derive(Debug, Serialize)]
pub struct Decision {
    pub action: Action,
    pub rule: String,
    pub reason: String,
}

impl Decision {
    fn deny(reason: &str) -> Self {
        Self {
            action: Action::Deny,
            rule: "guard".into(),
            reason: reason.into(),
        }
    }
}

impl Policy {
    pub(super) fn check_tests(&self) -> Result<()> {
        if let Policy::Hybrid(h) = self {
            ensure!(h.tests.len() <= MAX_RULES, "too many network.tests");
            for (i, test) in h.tests.iter().enumerate() {
                let result = self
                    .decide_request(&test.request, test.method.as_deref(), &test.resolved)
                    .with_context(|| format!("network.tests[{i}]"))?;
                ensure!(
                    result.action == test.expect,
                    "network.tests[{i}] expected {}, got {} [{}]: {}",
                    test.expect.as_str(),
                    result.action.as_str(),
                    result.rule,
                    result.reason
                );
            }
        }
        Ok(())
    }

    /// Simulate a URL with optional supplied DNS answers. This is not a connectivity probe.
    pub fn simulate(
        &self,
        url: &str,
        method: Option<&str>,
        resolved: &[IpAddr],
    ) -> Result<Decision> {
        self.validate_effective()?;
        self.decide_request(url, method, resolved)
    }

    fn decide_request(
        &self,
        url: &str,
        method: Option<&str>,
        resolved: &[IpAddr],
    ) -> Result<Decision> {
        ensure!(
            !url.contains('#'),
            "fragments are not sent over the network"
        );
        let (scheme, rest) = url
            .split_once("://")
            .context("use protocol://destination")?;
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let authority = &rest[..end];
        let path = if end == rest.len() { "/" } else { &rest[end..] };
        let method = method.unwrap_or("GET");
        super::broker::check_method(method)?;
        if matches!(scheme, "tcp" | "udp" | "icmp") {
            ensure!(end == rest.len(), "IP rules have no paths");
            if scheme == "icmp" {
                return self.packet(
                    authority.trim_matches(['[', ']']).parse()?,
                    IpProtocol::Icmp,
                    None,
                );
            }
            if let Ok(addr) = authority.parse::<SocketAddr>() {
                ensure!(addr.port() != 0, "port zero is invalid");
                return self.packet(
                    addr.ip(),
                    if scheme == "tcp" {
                        IpProtocol::Tcp
                    } else {
                        IpProtocol::Udp
                    },
                    Some(addr.port()),
                );
            }
        }
        let default = match scheme {
            "https" => Some(443),
            "http" => Some(80),
            "tcp" => None,
            "udp" => bail!("UDP requires a literal address and port"),
            _ => bail!("use https, http, tcp, udp or icmp"),
        };
        let (host, port) = http::authority(authority, default)?;
        let Some(rules) = Rules::compile(self) else {
            return Ok(Decision::deny("no domain broker"));
        };
        let mut request = Request::connect(&host, port);
        if scheme == "http" {
            request.kind = Kind::Http {
                method: method.into(),
                path: http::canonical_path(path),
            };
        }
        let v = rules.decide(&request);
        let mut decision = Decision {
            action: if v.allow { Action::Allow } else { Action::Deny },
            rule: v.rule.clone(),
            reason: v.reason.into(),
        };
        if v.allow {
            if scheme == "tcp" && v.protocol != BrokerProtocol::Tcp {
                return Ok(Decision::deny("raw TCP not granted; TLS required"));
            }
            if rules
                .rule(&v)
                .is_some_and(|r| hybrid::local_target(r, &request))
            {
                ensure!(
                    resolved.is_empty(),
                    "internal aliases do not use external DNS answers"
                );
                if rules.denied_tcp(std::net::Ipv4Addr::LOCALHOST.into(), port) {
                    return Ok(Decision::deny("local target denied"));
                }
            }
            if let Some(rule) = rules.rule(&v).filter(|r| r.inspection.is_some()) {
                if let Err(e) = super::inspect::simulate(rule, method, path) {
                    return Ok(Decision::deny(&e.to_string()));
                }
            }
            for &ip in resolved {
                if !ip.is_ipv4() {
                    return Ok(Decision::deny("broker requires IPv4"));
                }
                if let Err(reason) = rules.admits(&v, ip) {
                    return Ok(Decision::deny(reason));
                }
            }
            if resolved.is_empty() {
                decision.reason += "; subject to address and runtime checks";
            }
        }
        Ok(decision)
    }

    fn packet(&self, ip: IpAddr, protocol: IpProtocol, port: Option<u16>) -> Result<Decision> {
        let f = match self {
            Policy::Firewall(f) => f,
            Policy::Hybrid(h) => {
                if hybrid::blocked_ip(ip)
                    || (protocol == IpProtocol::Udp && port == Some(443))
                    || port == Some(853)
                    || (port == Some(53) && !(h.firewall.dns && ip == net::GATEWAY))
                {
                    return Ok(Decision::deny("protected hybrid destination"));
                }
                if h.firewall.dns && ip == net::GATEWAY && port == Some(53) {
                    return Ok(Decision {
                        action: Action::Allow,
                        rule: "gateway".into(),
                        reason: "open DNS infrastructure".into(),
                    });
                }
                &h.firewall
            }
            _ => return Ok(Decision::deny("no direct IP access")),
        };
        let private = net::classify(ip) == net::Class::Private;
        let dns = f.dns && ip == net::GATEWAY && port == Some(53);
        if !dns && net::classify(ip) == net::Class::Reserved {
            return Ok(Decision::deny("reserved destination"));
        }
        for action in [Action::Deny, Action::Allow] {
            for (i, rule) in f.rules.iter().enumerate() {
                if rule.action == action
                    && rule.matches(ip, protocol, port)
                    && hybrid::active(rule.expires.as_deref())
                    && (action == Action::Deny || !private || rule.private)
                {
                    return Ok(Decision {
                        action,
                        rule: rule.name.clone().unwrap_or_else(|| format!("rules[{i}]")),
                        reason: "matched IP rule".into(),
                    });
                }
            }
        }
        if private && !dns {
            return Ok(Decision::deny("private network requires an explicit grant"));
        }
        Ok(Decision {
            action: if dns { Action::Allow } else { f.default },
            rule: "default".into(),
            reason: "native default".into(),
        })
    }

    /// Construct the exact temporary policy for approval; never mutates a running sandbox.
    pub fn temporary_https(&self, domain: &str, seconds: u64) -> Result<Self> {
        ensure!(
            super::domain(domain) && (1..=86400).contains(&seconds),
            "use one exact DNS name and a lifetime of 1s..24h"
        );
        let expires = OffsetDateTime::now_utc() + time::Duration::seconds(seconds as i64);
        self.temporary_https_until(domain, &expires.format(&Rfc3339)?)
    }

    pub fn temporary_https_until(&self, domain: &str, until: &str) -> Result<Self> {
        let expires = OffsetDateTime::parse(until, &Rfc3339)?;
        let now = OffsetDateTime::now_utc();
        ensure!(
            super::domain(domain) && expires > now && expires <= now + time::Duration::hours(24),
            "use one exact DNS name and a future RFC3339 expiration within 24 hours"
        );
        let mut updated = self.clone();
        let Self::Hybrid(h) = &mut updated else {
            bail!("temporary grants require hybrid mode")
        };
        ensure!(
            !self.allows_https(domain),
            "HTTPS already granted for this host"
        );
        h.broker.rules.retain(|r| {
            !(r.name.as_deref() == Some("temporary HTTPS")
                && r.action == Action::Allow
                && !hybrid::active(r.expires.as_deref())
                && r.domains == [domain.to_ascii_lowercase()])
        });
        h.broker.rules.push(BrokerRule {
            action: Action::Allow,
            name: Some("temporary HTTPS".into()),
            protocol: Some(BrokerProtocol::Https),
            domains: vec![domain.to_ascii_lowercase()],
            expires: Some(expires.format(&Rfc3339)?),
            ..Default::default()
        });
        updated.validate_effective()?;
        updated.check_tests()?;
        ensure!(
            updated.allows_https(domain),
            "grant conflicts with a higher-priority policy"
        );
        Ok(updated)
    }
}
