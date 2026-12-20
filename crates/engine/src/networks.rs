//! Network management: create, inspect, connect containers, disconnect, prune.

use crate::client::Engine;
use anyhow::{anyhow, Result};
use bollard::models as bm;
use bollard::query_parameters as qp;
use cd_models as m;
use std::collections::{BTreeMap, HashMap};

pub(crate) fn opt(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() { None } else { Some(t.to_string()) }
}

fn sorted(map: Option<HashMap<String, String>>) -> BTreeMap<String, String> {
    map.unwrap_or_default().into_iter().collect()
}

impl Engine {
    pub async fn network_create(&self, req: &m::NetworkCreate) -> Result<String> {
        let name = req.name.trim();
        if name.is_empty() {
            return Err(anyhow!("a network needs a name"));
        }
        let pool = bm::IpamConfig {
            subnet: opt(&req.subnet),
            gateway: opt(&req.gateway),
            ip_range: opt(&req.ip_range),
            auxiliary_addresses: None,
        };
        if pool.subnet.is_none() && (pool.gateway.is_some() || pool.ip_range.is_some()) {
            return Err(anyhow!("a gateway or IP range needs a subnet"));
        }
        let ipam = if pool.subnet.is_some() {
            Some(bm::Ipam { driver: None, config: Some(vec![pool]), options: None })
        } else {
            None
        };
        let body = bm::NetworkCreateRequest {
            name: name.to_string(),
            driver: opt(&req.driver),
            internal: Some(req.internal),
            attachable: Some(req.attachable),
            enable_ipv6: Some(req.ipv6),
            ipam,
            options: if req.options.is_empty() { None } else { Some(req.options.clone().into_iter().collect()) },
            labels: if req.labels.is_empty() { None } else { Some(req.labels.clone().into_iter().collect()) },
            ..Default::default()
        };
        let created = self.docker().create_network(body).await.map_err(|e| anyhow!("{e}"))?;
        Ok(created.id)
    }

    pub async fn network_inspect(&self, id: &str) -> Result<m::NetworkDetail> {
        let options = qp::InspectNetworkOptionsBuilder::default().verbose(true).build();
        let n = self.docker().inspect_network(id, Some(options)).await.map_err(|e| anyhow!("{e}"))?;
        let network_id = n.id.clone().unwrap_or_default();
        let summary = self
            .networks()
            .await?
            .into_iter()
            .find(|s| s.id == network_id)
            .unwrap_or_else(|| m::NetworkSummary { id: network_id.clone(), name: n.name.clone().unwrap_or_default(), ..Default::default() });

        let ipam = n.ipam.unwrap_or_default();
        let pools = ipam
            .config
            .unwrap_or_default()
            .into_iter()
            .map(|c| m::IpamPool {
                subnet: c.subnet.unwrap_or_default(),
                gateway: c.gateway.unwrap_or_default(),
                ip_range: c.ip_range.unwrap_or_default(),
            })
            .collect();
        let mut endpoints: Vec<m::NetworkEndpoint> = n
            .containers
            .unwrap_or_default()
            .into_iter()
            .map(|(container_id, c)| m::NetworkEndpoint {
                container_id,
                container_name: c.name.unwrap_or_default(),
                ipv4: c.ipv4_address.unwrap_or_default(),
                ipv6: c.ipv6_address.unwrap_or_default(),
                mac: c.mac_address.unwrap_or_default(),
            })
            .collect();
        endpoints.sort_by(|a, b| a.container_name.cmp(&b.container_name));

        Ok(m::NetworkDetail {
            summary,
            attachable: n.attachable.unwrap_or_default(),
            ipv6: n.enable_ipv6.unwrap_or_default(),
            ingress: n.ingress.unwrap_or_default(),
            ipam_driver: ipam.driver.unwrap_or_default(),
            pools,
            options: sorted(n.options),
            labels: sorted(n.labels),
            endpoints,
        })
    }

    pub async fn network_connect(&self, network: &str, container: &str, aliases: Vec<String>, ipv4: &str) -> Result<()> {
        let aliases: Vec<String> = aliases.into_iter().map(|a| a.trim().to_string()).filter(|a| !a.is_empty()).collect();
        let endpoint = bm::EndpointSettings {
            aliases: if aliases.is_empty() { None } else { Some(aliases) },
            ipam_config: opt(ipv4).map(|ip| bm::EndpointIpamConfig { ipv4_address: Some(ip), ..Default::default() }),
            ..Default::default()
        };
        let body = bm::NetworkConnectRequest { container: Some(container.to_string()), endpoint_config: Some(endpoint) };
        self.docker().connect_network(network, body).await.map_err(|e| anyhow!("{e}"))
    }

    pub async fn network_disconnect(&self, network: &str, container: &str, force: bool) -> Result<()> {
        let body = bm::NetworkDisconnectRequest { container: Some(container.to_string()), force: Some(force) };
        self.docker().disconnect_network(network, body).await.map_err(|e| anyhow!("{e}"))
    }

    /// Removes every user-defined network no container uses.
    pub async fn prune_networks(&self) -> Result<m::PruneResult> {
        let r = self.docker().prune_networks(None::<qp::PruneNetworksOptions>).await.map_err(|e| anyhow!("{e}"))?;
        Ok(m::PruneResult { reclaimed: 0, deleted: r.networks_deleted.map(|v| v.len() as u32).unwrap_or_default() })
    }
}
