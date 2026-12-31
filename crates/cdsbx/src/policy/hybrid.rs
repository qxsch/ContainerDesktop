use super::{
    broker::Request, firewall::FirewallRule, net::GATEWAY, simulate::PolicyTest, upstream, Action,
    BrokerProtocol, BrokerRule, Brokered, Firewall, NativeRules, MAX_RULES,
};
use anyhow::{ensure, Context, Result};
use nvx::host::network::{EgressRule, NetworkPolicy, Protocol};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HybridDns {
    #[default]
    Off,
    Policy,
    Open,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Enforcement {
    #[default]
    Enforce,
    Audit,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Limits {
    pub requests_per_minute: Option<u64>,
    pub bytes_per_second: Option<u64>,
    pub upload_bytes: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hybrid {
    pub broker: Brokered,
    pub firewall: Firewall,
    pub dns: HybridDns,
    pub transparent: bool,
    pub enforce: Enforcement,
    pub upstream: String,
    pub auth: Option<String>,
    pub enterprise_roots: bool,
    pub audit_log: bool,
    pub managed_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) tests: Vec<PolicyTest>,
}

pub(super) const PREVIEW_PORT: u16 = 49152;
const RESOLVERS: &[&str] = &[
    "dns.google",
    "dns.google.com",
    "cloudflare-dns.com",
    "one.one.one.one",
    "dns.quad9.net",
    "doh.opendns.com",
    "doh.familyshield.opendns.com",
    "dns.nextdns.io",
    "dns.adguard.com",
    "dns.adguard-dns.com",
    "doh.cleanbrowsing.org",
];
const RESOLVER_IPS: &[&str] = &[
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    "2620:fe::fe",
    "2620:fe::9",
];

pub(super) fn blocked_name(host: &str) -> bool {
    RESOLVERS
        .iter()
        .any(|name| host == *name || host.strip_suffix(name).is_some_and(|p| p.ends_with('.')))
}

pub(super) fn blocked_ip(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if matches!(v4.octets(), [198, 18 | 19, _, _]))
        || RESOLVER_IPS.iter().any(|s| s.parse::<IpAddr>() == Ok(ip))
}

pub(crate) fn expiry(value: &str) -> Result<OffsetDateTime> {
    let text = if value.len() == 10 {
        format!("{value}T00:00:00Z")
    } else {
        value.to_owned()
    };
    OffsetDateTime::parse(&text, &Rfc3339).context("expires needs YYYY-MM-DD (UTC) or RFC3339")
}

pub(super) fn active(expires: Option<&str>) -> bool {
    expires.is_none_or(|s| expiry(s).is_ok_and(|end| end > OffsetDateTime::now_utc()))
}

pub(super) fn check_expiry(value: Option<&str>, action: Action) -> Result<()> {
    if let Some(value) = value {
        ensure!(action == Action::Allow, "expires applies only to grants");
        expiry(value)?;
    }
    Ok(())
}

impl Hybrid {
    pub(super) fn validate(&self) -> Result<()> {
        ensure!(
            self.broker.default == Action::Deny && self.firewall.default == Action::Deny,
            "hybrid requires default: deny; use explicit grants"
        );
        ensure!(
            self.firewall.dns == (self.dns == HybridDns::Open),
            "inconsistent hybrid DNS policy"
        );
        ensure!(
            !self.transparent || self.dns == HybridDns::Policy,
            "transparent: true requires dns: policy"
        );
        ensure!(
            self.firewall.rules.len() + self.broker.rules.len() <= MAX_RULES,
            "network.rules has more than {MAX_RULES} rules across both paths"
        );
        ensure!(
            self.firewall
                .rules
                .iter()
                .any(|r| r.action == Action::Allow)
                || self.broker.rules.iter().any(|r| r.action == Action::Allow),
            "hybrid needs at least one allow rule; use mode: none for no network"
        );
        upstream::validate(&self.upstream, self.auth.as_deref())?;
        for (i, r) in self.broker.rules.iter().enumerate() {
            r.validate(&format!("network.broker.rules[{i}]"))?;
            check_expiry(r.expires.as_deref(), r.action)?;
            if let Some(limits) = &r.limits {
                let values = [
                    limits.requests_per_minute,
                    limits.bytes_per_second,
                    limits.upload_bytes,
                ];
                ensure!(
                    r.action == Action::Allow
                        && values.iter().any(Option::is_some)
                        && !values.contains(&Some(0)),
                    "limits require a grant and positive limits"
                );
            }
            if r.host || !r.peers.is_empty() {
                ensure!(
                    r.host == r.peers.is_empty()
                        && r.action == Action::Allow
                        && r.protocol == Some(BrokerProtocol::Tcp)
                        && !r.private
                        && r.destinations.is_empty()
                        && r.ports.iter().all(|p| p.first == p.last),
                    "host/peers require an explicit TCP port list, not destinations or ranges"
                );
                let expected = local_domains(r.host, &r.peers)?;
                ensure!(r.domains == expected, "invalid host or peer aliases");
            }
            if r.inspection.is_some() {
                super::inspect::validate(r)?;
                for (j, other) in self.broker.rules.iter().enumerate() {
                    if j != i
                        && other.action == Action::Allow
                        && other.protocol != Some(BrokerProtocol::Http)
                        && r.domains.iter().any(|d| other.name_matches(d))
                    {
                        ensure!(
                            !r.overlaps_ports(other),
                            "inspected grant {i} overlaps tunnel grant {j}"
                        );
                    }
                }
            }
        }
        for rule in &self.firewall.rules {
            check_expiry(rule.expires.as_deref(), rule.action)?;
            ensure!(
                !rule.destinations.is_empty(),
                "hybrid IP rules require explicit destinations"
            );
        }
        self.compile(PREVIEW_PORT)?;
        Ok(())
    }

    pub(super) fn compile(&self, port: u16) -> Result<(NetworkPolicy, Option<OffsetDateTime>)> {
        ensure!(port > 1024, "hybrid broker needs an ephemeral TCP port");
        let (mut policy, deadline) = self.firewall.compile_with_broker(Some(port))?;
        for net in ["0.0.0.0/0", "::/0"] {
            policy = policy.with_deny(
                EgressRule::to(net)
                    .on_port(Protocol::Udp, 443)
                    .on_port(Protocol::Any, 853),
            );
            let mut dns = EgressRule::to(net).on_port(Protocol::Any, 53);
            if self.dns == HybridDns::Open && net == "0.0.0.0/0" {
                dns.to[0].except.push(format!("{GATEWAY}/32"));
            }
            policy = policy.with_deny(dns);
        }
        for ip in RESOLVER_IPS {
            policy = policy.with_deny(EgressRule::to(
                ipnet::IpNet::from(ip.parse::<IpAddr>()?).to_string(),
            ));
        }
        policy = policy.with_deny(EgressRule::to("198.18.0.0/15"));
        nvx::host::network::openvmm_arguments(
            Some(&policy),
            nvx::host::config::DEFAULT_GUEST_NETWORK,
        )
        .context("hybrid rules cannot be enforced")?;
        Ok((policy, deadline))
    }

    pub(super) fn native_rules(&self) -> Result<NativeRules> {
        let n = self.compile(PREVIEW_PORT)?.0.native_egress_rules()?;
        Ok(NativeRules {
            allow: n.allow,
            deny: n.deny,
        })
    }

    pub(super) fn describe(&self, lines: &mut Vec<String>) {
        lines.push(format!("Rules: nothing else allowed; DNS {:?}, transparent {}, upstream {}, enterprise roots {}, SIEM audit {}", self.dns, self.transparent, self.upstream, self.enterprise_roots, self.audit_log));
        if self.broker.rules.iter().any(|r| r.inspection.is_some()) {
            lines.push("WARNING: inspected HTTPS terminates on this Windows host; the broker sees plaintext and the guest receives temporary public trust roots.".into());
        }
        if self
            .broker
            .rules
            .iter()
            .any(|r| r.host || !r.peers.is_empty())
        {
            lines.push("WARNING: explicit host or peer access lets guest code use the listed local services.".into());
        }
        if let Some(hash) = &self.managed_hash {
            lines.push(format!("Organization policy SHA256: {hash}"));
        }
        if self.enforce == Enforcement::Audit {
            lines.push("WARNING: audit permits otherwise unmatched public HTTP/80 and HTTPS/443 via the broker, and logs would-deny events".into());
        }
        lines.push("IP denies also apply to broker resolutions. No direct DNS except explicit open gateway DNS; QUIC/443, DoT/853 and known resolvers blocked. Native flows are not individually logged.".into());
        self.broker.describe(lines);
        self.firewall.describe(lines);
        if let Ok(n) = self.native_rules() {
            lines.push(format!("Native budget remaining: {} allow, {} deny (preview gateway TCP port {PREVIEW_PORT} is assigned at launch)",
                nvx::host::network::MAX_RULES - n.allow.len(), nvx::host::network::MAX_RULES - n.deny.len()));
        }
    }
}

pub(super) fn local_domains(host: bool, peers: &[String]) -> Result<Vec<String>> {
    if host {
        return Ok(vec!["host.cdsbx.internal".into()]);
    }
    peers
        .iter()
        .map(|p| {
            crate::store::valid(p)?;
            ensure!(
                p == &p.to_ascii_lowercase(),
                "peer names must be lowercase DNS labels"
            );
            Ok(format!("{p}.peer.cdsbx.internal"))
        })
        .collect()
}

pub(super) fn local_target(rule: &BrokerRule, request: &Request) -> bool {
    (rule.host || !rule.peers.is_empty()) && rule.domains.contains(&request.host)
}

pub(super) fn denies_tcp(rule: &FirewallRule, ip: IpAddr, port: u16) -> bool {
    rule.action == Action::Deny && rule.matches(ip, super::IpProtocol::Tcp, Some(port))
}
