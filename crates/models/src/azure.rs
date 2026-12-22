//! Azure site-to-site VPN for Docker networks: Azure sign-in through the Az PowerShell module,
//! VPN gateway and WireGuard relay discovery, enrollment and local gateway state.

use serde::{Deserialize, Serialize};

/// An Az PowerShell context (`Get-AzContext -ListAvailable`): an account signed in to a tenant,
/// with a default subscription.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct AzContext {
    pub name: String,
    pub account: String,
    pub tenant: String,
    pub subscription_id: String,
    pub subscription_name: String,
    /// The context PowerShell uses by default.
    pub default: bool,
}

/// Why no Azure account can be used.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum AzProblem {
    /// Neither PowerShell 7 (`pwsh`) nor Windows PowerShell could be started.
    NoPowerShell,
    /// PowerShell runs, but the Az module (Az.Accounts) is not installed.
    NoAzModule,
    /// Az is installed, but no account is signed in.
    NoContexts,
    /// PowerShell failed; the text says why.
    Failed(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct AzContexts {
    pub contexts: Vec<AzContext>,
    pub problem: Option<AzProblem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct AzSubscription {
    pub id: String,
    pub name: String,
    pub state: String,
}

/// A virtual network gateway that a Docker network can connect to.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct AzHub {
    pub gateway_id: String,
    #[serde(default)]
    pub vnet_id: String,
    #[serde(default)]
    pub relay: Option<WireGuardRelay>,
    pub name: String,
    pub resource_group: String,
    pub location: String,
    pub sku: String,
    pub vpn_type: String,
    pub provisioning_state: String,
    pub public_ip: String,
    pub vnet_name: String,
    /// The hub network's own address space.
    pub vnet_prefixes: Vec<String>,
    /// Address spaces of peered networks that may use the gateway (gateway transit).
    pub peered_prefixes: Vec<String>,
    /// Why the hub cannot be used yet (still provisioning, not a route-based VPN gateway, ...).
    pub unusable: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct WireGuardRelay {
    pub vm_id: String,
    pub public_key: String,
    pub dns: String,
    pub pool: String,
    pub self_enroll: bool,
    pub enrollment_host: String,
}

/// Sent only to the enrollment command, never included in the saved hub or status.
#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct WireGuardEnrollment {
    pub vm_id: String,
    pub public_ip: String,
    pub public_key: String,
    pub username: String,
    pub password: Option<String>,
}

/// Connects one Docker network to a virtual network gateway. When this machine is already
/// connected to that gateway the network joins the existing connection, whose remote prefixes
/// and public address are then replaced by the ones given here.
#[derive(Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct S2sRequest {
    #[serde(default)]
    pub wireguard: Option<WireGuardEnrollment>,
    pub network: String,
    pub context: String,
    pub subscription_id: String,
    pub subscription_name: String,
    pub gateway_id: String,
    /// Azure address prefixes routed through the tunnel.
    pub remote_prefixes: Vec<String>,
    /// Upstreams for this bridge's DNS listener, e.g. an Azure DNS Private Resolver inbound IP.
    pub dns_servers: Vec<String>,
    /// This machine's public IP address, as Azure sees it.
    pub public_ip: String,
}

/// Changes the settings of a connected network. Remote prefixes and the public address belong
/// to the connection, so they change for every network on the same gateway.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct S2sUpdate {
    pub network: String,
    pub remote_prefixes: Vec<String>,
    pub dns_servers: Vec<String>,
    pub public_ip: String,
}

/// Public addresses seen by a few "what is my IP" services. Corporate networks often send
/// traffic out through a pool of addresses, so they do not always agree.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct S2sPublicIp {
    /// The address most services saw.
    pub address: String,
    /// Every distinct address seen.
    pub seen: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum TunnelState {
    /// The tunnel container is missing or stopped.
    #[default]
    Down,
    Connecting,
    Up,
}

/// What keeps a tunnel that is not up from coming up, as far as the tunnel can tell.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum Trouble {
    #[default]
    None,
    /// Azure does not answer. It only answers connections from the address in the local network
    /// gateway, and behind a pool of public addresses a new connection may leave from another
    /// one, so the tunnel starts over with a new connection (see `S2sHub::retry`).
    NoAnswer,
    /// Azure did not answer after the last retry either.
    GaveUp,
    /// Azure answers, but does not accept the tunnel (the key or the address ranges differ).
    Stuck,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct S2sNetwork {
    #[serde(default)]
    pub network_id: String,
    #[serde(default)]
    pub gateway: String,
    pub name: String,
    pub subnet: String,
    pub dns_servers: Vec<String>,
    /// The Docker network no longer exists, or now has another subnet.
    #[serde(default)]
    pub missing: bool,
}

/// One gateway this machine is connected to: a local network gateway and a connection in Azure,
/// and an IKEv2 connection in the local tunnel.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct S2sHub {
    #[serde(default)]
    pub vnet_id: String,
    #[serde(default)]
    pub relay: Option<WireGuardRelay>,
    #[serde(default)]
    pub container: String,
    #[serde(default)]
    pub dns_ready: bool,
    pub gateway_id: String,
    pub hub_name: String,
    pub vnet_name: String,
    pub resource_group: String,
    pub location: String,
    pub gateway_ip: String,
    pub context: String,
    pub subscription_id: String,
    pub subscription_name: String,
    pub public_ip: String,
    pub local_gateway_name: String,
    pub connection_name: String,
    pub networks: Vec<S2sNetwork>,
    pub remote_prefixes: Vec<String>,
    #[serde(default)]
    pub state: TunnelState,
    /// Seconds the IPsec tunnel has been up.
    #[serde(default)]
    pub established: Option<u64>,
    #[serde(default)]
    pub bytes_in: u64,
    #[serde(default)]
    pub bytes_out: u64,
    /// What keeps the tunnel from coming up.
    #[serde(default)]
    pub trouble: Trouble,
    /// How often the tunnel started over with a new connection because Azure did not answer.
    #[serde(default)]
    pub retry: u32,
    /// How often it starts over before it gives up. Zero while the tunnel does not say.
    #[serde(default)]
    pub retries: u32,
}

impl S2sHub {
    pub fn transport(&self) -> &'static str {
        if self.relay.is_some() { "WireGuard" } else { "VPN Gateway" }
    }

    /// The address ranges sent through the tunnel: the remote prefixes plus DNS servers outside them.
    pub fn traffic_selectors(&self) -> Vec<String> {
        let mut out = self.remote_prefixes.clone();
        for n in &self.networks {
            for dns in &n.dns_servers {
                let host = format!("{}/32", dns.trim());
                let covered = Ipv4Net::parse(&host).is_ok_and(|h| out.iter().any(|p| Ipv4Net::parse(p).is_ok_and(|p| p.overlaps(&h))));
                if !covered && Ipv4Net::parse(&host).is_ok() {
                    out.push(host);
                }
            }
        }
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct S2sStatus {
    pub hubs: Vec<S2sHub>,
    /// The tunnel container exists and runs.
    pub running: bool,
    /// What a connect, change or disconnect is doing right now.
    pub progress: Option<String>,
    /// Why the last connect, change or disconnect failed.
    pub error: Option<String>,
}

impl S2sStatus {
    pub fn hub_of(&self, network: &str) -> Option<&S2sHub> {
        self.hubs.iter().find(|h| h.networks.iter().any(|n| n.name == network))
    }

    pub fn network(&self, network: &str) -> Option<&S2sNetwork> {
        self.hubs.iter().flat_map(|h| h.networks.iter()).find(|n| n.name == network)
    }
}

/// Whether a Docker network can be connected to Azure: a user-defined bridge network that may
/// reach the outside world and has an IPv4 subnet.
pub fn s2s_applicable(network: &crate::NetworkSummary) -> Result<(), &'static str> {
    if network.builtin {
        return Err("built-in networks cannot be connected");
    }
    if network.driver != "bridge" {
        return Err("only bridge networks can be connected");
    }
    if network.internal {
        return Err("internal networks have no route out");
    }
    if Ipv4Net::parse(&network.subnet).is_err() {
        return Err("the network needs an IPv4 subnet");
    }
    Ok(())
}

/// Checks the settings of a connection before anything changes: prefixes and DNS servers must
/// parse, and the Docker subnets must not overlap the remote prefixes or another connection.
pub fn s2s_validate(
    subnets: &[String],
    remote_prefixes: &[String],
    dns_servers: &[String],
    public_ip: &str,
    other_hubs: &[&S2sHub],
) -> Result<(), String> {
    if remote_prefixes.is_empty() {
        return Err("Add at least one Azure address prefix to route through the tunnel.".to_string());
    }
    for p in remote_prefixes {
        Ipv4Net::parse(p)?;
    }
    for d in dns_servers {
        let net = Ipv4Net::parse(d).map_err(|_| format!("{d} is not an IPv4 address"))?;
        if net.len != 32 {
            return Err(format!("{d} is not an IPv4 address"));
        }
    }
    let ip = Ipv4Net::parse(public_ip).map_err(|_| "Enter this machine's public IPv4 address.".to_string())?;
    if ip.len != 32 {
        return Err("Enter this machine's public IPv4 address.".to_string());
    }
    if let Some((local, remote)) = overlapping(subnets, remote_prefixes).into_iter().next() {
        return Err(format!("The Docker subnet {local} overlaps the Azure range {remote}; use a network with another subnet."));
    }
    for hub in other_hubs {
        if let Some((mine, theirs)) = overlapping(remote_prefixes, &hub.remote_prefixes).into_iter().next() {
            return Err(format!("{mine} overlaps {theirs}, which is already routed to {}.", hub.hub_name));
        }
    }
    Ok(())
}

/// An IPv4 prefix such as `10.100.0.0/22`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Net {
    pub addr: u32,
    pub len: u8,
}

impl Ipv4Net {
    /// Parses `a.b.c.d/n` (or a bare address as /32). Host bits must be zero.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let (ip, len) = match text.split_once('/') {
            Some((ip, len)) => (ip, len.parse::<u8>().map_err(|_| format!("{text} has an invalid prefix length"))?),
            None => (text, 32),
        };
        if len > 32 {
            return Err(format!("{text} has an invalid prefix length"));
        }
        let octets: Vec<&str> = ip.split('.').collect();
        if octets.len() != 4 {
            return Err(format!("{text} is not an IPv4 prefix"));
        }
        let mut addr = 0u32;
        for o in octets {
            let v: u8 = o.parse().map_err(|_| format!("{text} is not an IPv4 prefix"))?;
            addr = addr << 8 | v as u32;
        }
        let net = Ipv4Net { addr, len };
        if addr & !net.mask() != 0 {
            return Err(format!("{text} has host bits set; did you mean {}?", Ipv4Net { addr: addr & net.mask(), len }));
        }
        Ok(net)
    }

    fn mask(&self) -> u32 {
        if self.len == 0 { 0 } else { u32::MAX << (32 - self.len) }
    }

    pub fn overlaps(&self, other: &Ipv4Net) -> bool {
        let len = self.len.min(other.len);
        let mask = Ipv4Net { addr: 0, len }.mask();
        self.addr & mask == other.addr & mask
    }
}

impl std::fmt::Display for Ipv4Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let a = self.addr;
        write!(f, "{}.{}.{}.{}/{}", a >> 24, (a >> 16) & 255, (a >> 8) & 255, a & 255, self.len)
    }
}

/// Pairs of prefixes from `a` and `b` that overlap, as text. Unparsable entries are skipped.
pub fn overlapping(a: &[String], b: &[String]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for x in a {
        let Ok(nx) = Ipv4Net::parse(x) else { continue };
        for y in b {
            if Ipv4Net::parse(y).is_ok_and(|ny| nx.overlaps(&ny)) {
                out.push((x.clone(), y.clone()));
            }
        }
    }
    out
}

/// The last segment of an Azure resource ID, or the ID itself.
pub fn resource_name(id: &str) -> &str {
    id.rsplit('/').next().unwrap_or(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_overlaps_prefixes() {
        let hub = Ipv4Net::parse("10.100.0.0/22").unwrap();
        assert_eq!(hub.to_string(), "10.100.0.0/22");
        assert!(hub.overlaps(&Ipv4Net::parse("10.100.3.0/24").unwrap()));
        assert!(hub.overlaps(&Ipv4Net::parse("10.0.0.0/8").unwrap()));
        assert!(!hub.overlaps(&Ipv4Net::parse("10.100.4.0/24").unwrap()));
        assert_eq!(Ipv4Net::parse("10.1.2.3").unwrap().len, 32);
        assert!(Ipv4Net::parse("10.100.0.1/22").unwrap_err().contains("10.100.0.0/22"));
        assert!(Ipv4Net::parse("10.100.0/22").is_err());
        assert!(Ipv4Net::parse("10.100.0.0/33").is_err());
        let pairs = overlapping(&["172.20.0.0/16".into(), "bad".into()], &["172.20.5.0/24".into(), "10.0.0.0/8".into()]);
        assert_eq!(pairs, vec![("172.20.0.0/16".to_string(), "172.20.5.0/24".to_string())]);
    }

    fn hub(prefixes: &[&str], dns: &[&str]) -> S2sHub {
        S2sHub {
            hub_name: "vgw-hub".into(),
            remote_prefixes: prefixes.iter().map(|s| s.to_string()).collect(),
            networks: vec![S2sNetwork { name: "app".into(), subnet: "172.29.10.0/24".into(), dns_servers: dns.iter().map(|s| s.to_string()).collect(), ..Default::default() }],
            ..Default::default()
        }
    }

    #[test]
    fn dns_servers_outside_the_prefixes_join_the_tunnel() {
        let h = hub(&["10.100.0.0/22"], &["10.100.2.4", "10.200.0.4"]);
        assert_eq!(h.traffic_selectors(), vec!["10.100.0.0/22".to_string(), "10.200.0.4/32".to_string()]);
    }

    #[test]
    fn validates_connection_settings() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let ok = s2s_validate(&s(&["172.29.10.0/24"]), &s(&["10.100.0.0/22"]), &s(&["10.100.2.4"]), "203.0.113.70", &[]);
        assert_eq!(ok, Ok(()));
        let overlap = s2s_validate(&s(&["10.100.1.0/24"]), &s(&["10.100.0.0/22"]), &[], "203.0.113.70", &[]).unwrap_err();
        assert!(overlap.contains("10.100.1.0/24"), "{overlap}");
        assert!(s2s_validate(&s(&["172.29.10.0/24"]), &s(&["10.100.0.0/22"]), &s(&["10.100.2.0/24"]), "203.0.113.70", &[]).is_err());
        assert!(s2s_validate(&s(&["172.29.10.0/24"]), &s(&["10.100.0.0/22"]), &[], "", &[]).is_err());
        assert!(s2s_validate(&s(&["172.29.10.0/24"]), &[], &[], "203.0.113.70", &[]).is_err());
        let other = hub(&["10.100.0.0/16"], &[]);
        let clash = s2s_validate(&s(&["172.29.11.0/24"]), &s(&["10.100.4.0/24"]), &[], "203.0.113.70", &[&other]).unwrap_err();
        assert!(clash.contains("vgw-hub"), "{clash}");
    }
}
