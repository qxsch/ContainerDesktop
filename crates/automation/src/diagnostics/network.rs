use super::*;
use cd_models::PortMapping;
use std::{collections::BTreeMap, net::IpAddr, path::PathBuf};

/// Keep only published addresses, never names or IDs of foreign containers.
/// Track the owner for shared containers so an existing publication doesn't
/// conflict with its own configured binding.
#[derive(Default)]
pub(super) struct Publications(BTreeMap<u16, Vec<(Option<String>, PortMapping)>>);

impl Publications {
    pub(super) fn record(&mut self, c: &ContainerSummary, shared: bool) {
        for p in &c.ports {
            if let Some(port) = p.public_port {
                self.0
                    .entry(port)
                    .or_default()
                    .push((shared.then(|| c.id.clone()), p.clone()));
            }
        }
    }

    fn reserve(&mut self, id: &str, p: PortMapping) -> bool {
        let entries = self.0.entry(p.public_port.unwrap_or_default()).or_default();
        let occupied = entries
            .iter()
            .any(|(owner, other)| owner.as_deref() != Some(id) && conflict(&p, other));
        entries.push((None, p));
        occupied
    }
}

fn conflict(a: &PortMapping, b: &PortMapping) -> bool {
    if a.public_port.unwrap_or(0) == 0 || a.public_port != b.public_port || a.proto != b.proto {
        return false;
    }
    if a.ip.is_empty() || b.ip.is_empty() || a.ip == b.ip {
        return true;
    }
    match (a.ip.parse::<IpAddr>(), b.ip.parse::<IpAddr>()) {
        (Ok(x), Ok(y)) => x.is_ipv4() == y.is_ipv4() && (x.is_unspecified() || y.is_unspecified()),
        _ => false,
    }
}

fn architecture(value: &str) -> &str {
    match value {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "armv7l" | "armv6l" => "arm",
        "i386" | "i686" => "386",
        s => s,
    }
}

fn bind_source(source: &str) -> PathBuf {
    #[cfg(windows)]
    if let Some((drive, path)) = source.strip_prefix("/mnt/").and_then(|s| s.split_once('/')) {
        if drive.len() == 1 && drive.as_bytes()[0].is_ascii_alphabetic() {
            return PathBuf::from(format!(
                r"{}:\{}",
                drive.to_ascii_uppercase(),
                path.replace('/', r"\")
            ));
        }
    }
    PathBuf::from(source)
}

pub(super) async fn preflight(
    engine: &Engine,
    share: &Share,
    containers: &[ContainerSummary],
    mut published: Publications,
) -> Result<Value> {
    let info = engine.info().await.context("Engine platform unavailable")?;
    let mut platforms = BTreeMap::new();
    let mut requested = 0;
    let mut findings = Vec::new();
    let mut checked = 0;
    let mut skipped = 0;
    let local =
        share.endpoint.starts_with("unix:///") || share.endpoint.starts_with("npipe:////./pipe/");
    let root = if local {
        records::git_root(share)
    } else {
        None
    };
    for c in containers {
        let d = engine
            .inspect_configured(&c.id)
            .await
            .context("Configured bindings unavailable")?;
        ensure!(d.id == c.id, "Container changed during preflight");
        ensure!(
            d.ports.len() <= 256 && d.mounts.len() <= 256,
            "Too many project bindings to inspect"
        );
        for p in d
            .ports
            .into_iter()
            .filter(|p| p.public_port.unwrap_or(0) != 0)
        {
            requested += 1;
            let binding = format!("{}/{}", p.public_port.unwrap_or(0), p.proto);
            if published.reserve(&c.id, p) {
                findings.push(finding(
                    c,
                    "PORT_CONFLICT",
                    "error",
                    format!("Host port {binding} is already published or requested twice"),
                    "Choose a different host port or remove the duplicate mapping.",
                ));
            }
        }
        for mount in d.mounts.iter().filter(|m| m.kind == "bind") {
            match root.and_then(|root| records::exists_under(root, &bind_source(&mount.source))) {
                Some(exists) => {
                    checked += 1;
                    if !exists {
                        findings.push(finding(
                            c,
                            "MISSING_BIND_SOURCE",
                            "error",
                            "A bind source within the shared Git root is missing.",
                            "Check the bind source in the local Compose configuration.",
                        ));
                    }
                }
                None => skipped += 1,
            }
        }
        if !platforms.contains_key(&c.image_id) {
            let platform = if !images::digest(&c.image_id) {
                None
            } else {
                engine
                    .inspect_image(&c.image_id)
                    .await
                    .ok()
                    .filter(|i| {
                        i.id == c.image_id && identifier(&i.architecture) && identifier(&i.os)
                    })
                    .map(|i| (i.os, i.architecture))
            };
            platforms.insert(&c.image_id, platform);
        }
        match &platforms[&c.image_id] {
            Some((os, arch)) if !info.arch.is_empty() && !info.os.is_empty() => {
                if os != &info.os || architecture(arch) != architecture(&info.arch) {
                    findings.push(finding(
                        c,
                        "PLATFORM_MISMATCH",
                        "warning",
                        format!(
                            "Image {os}/{arch} differs from engine {}/{}",
                            info.os, info.arch
                        ),
                        "Select a native image platform or check emulation support.",
                    ));
                }
            }
            _ => findings.push(finding(
                c,
                "PLATFORM_UNAVAILABLE",
                "warning",
                "Image or engine platform unavailable.",
                "Check that the project image is still available locally.",
            )),
        }
    }
    let total = findings.len();
    findings.truncate(200);
    Ok(
        json!({"project":share.project,"findings":findings,"totalFindings":total,"truncated":total>200,
        "status":if total>0 {"review"} else if skipped>0 {"partial"} else {"no_findings"},
        "bindSourcesChecked":checked,"bindSourcesSkipped":skipped,"requestedPorts":requested,
        "scope":"Existing containers and engine publications only; no host port probes. Bind sources outside a verified local Git root are skipped."}),
    )
}

fn network_findings(
    c: &ContainerSummary,
    d: &ContainerDetail,
    all: &[(String, ContainerDetail)],
) -> Vec<Value> {
    let mut out = Vec::new();
    if !c.is_running() {
        out.push(finding(
            c,
            "NOT_RUNNING",
            "warning",
            "Service instance is not running.",
            "Check service startup and health before testing connectivity.",
        ));
        return out;
    }
    if d.networks.iter().all(|n| n.network == "none") {
        out.push(finding(
            c,
            "NO_NETWORK",
            "warning",
            "No network attachment.",
            "Check whether the service is meant to be isolated.",
        ));
    }
    for dep in dependencies(d) {
        let mut running = false;
        let reachable = all.iter().any(|(name, peer)| {
            if name != dep || peer.state != "running" {
                return false;
            }
            running = true;
            d.networks.iter().any(|n| {
                n.network != "none" && peer.networks.iter().any(|p| p.network == n.network)
            })
        });
        if !running {
            out.push(finding(
                c,
                "DEPENDENCY_UNAVAILABLE",
                "error",
                format!("No running instance of {dep}."),
                "Check the dependency's startup and readiness.",
            ));
        } else if !reachable {
            out.push(finding(
                c,
                "NO_SHARED_NETWORK",
                "warning",
                format!("No network shared with {dep}."),
                "Check whether both services should join the same Compose network.",
            ));
        }
    }
    for p in &d.ports {
        if let Some(host) = p.public_port {
            if p.ip.is_empty() || p.ip.parse::<IpAddr>().is_ok_and(|ip| ip.is_unspecified()) {
                out.push(finding(
                    c,
                    "WILDCARD_PUBLICATION",
                    "warning",
                    format!(
                        "Host port {host}/{} published on a wildcard address.",
                        p.proto
                    ),
                    "Bind to a loopback address if only local clients need this service.",
                ));
            }
        }
    }
    out
}

pub(super) async fn report(
    engine: &Engine,
    project: &str,
    containers: &[ContainerSummary],
    topology: bool,
) -> Result<Value> {
    let mut all = Vec::new();
    for c in containers {
        let d = engine
            .inspect(&c.id)
            .await
            .context("Project network attachments unavailable")?;
        ensure!(d.id == c.id, "Container changed during network inspection");
        ensure!(
            d.ports.len() <= 256 && d.networks.len() <= 100,
            "Too many network bindings to inspect"
        );
        all.push((service(c).to_owned(), d));
    }
    if !topology {
        let mut findings: Vec<_> = containers
            .iter()
            .zip(&all)
            .flat_map(|(c, (_, d))| network_findings(c, d, &all))
            .collect();
        findings.sort_by_key(|v| v["severity"] != "error");
        let total = findings.len();
        findings.truncate(200);
        return Ok(json!({"project":project,"passive":true,"findings":findings,
            "totalFindings":total,"truncated":total>200}));
    }
    let mut networks = BTreeMap::<&str, BTreeSet<&str>>::new();
    let mut services = Vec::new();
    for (c, (name, d)) in containers.iter().zip(&all) {
        let attached: Vec<_> = d
            .networks
            .iter()
            .filter(|n| identifier(&n.network))
            .map(|n| {
                networks.entry(&n.network).or_default().insert(name);
                json!({"network":n.network,"ip":n.ip})
            })
            .collect();
        let published: Vec<_> = d.ports.iter().filter(|p| p.public_port.is_some()).collect();
        services.push(json!({"service":name,"container":c.name,"state":c.state,
            "networks":attached,"publishedPorts":published,"dependencies":dependencies(d)}));
    }
    let networks: Vec<_> = networks
        .into_iter()
        .map(|(network, services)| json!({"network":network,"services":services}))
        .collect();
    Ok(json!({"project":project,"services":services,"networks":networks}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cd_models::NetworkAttachment;

    #[test]
    fn publication_conflicts_respect_address_protocol_and_ephemeral_ports() {
        let tcp = PortMapping {
            ip: "127.0.0.1".into(),
            proto: "tcp".into(),
            public_port: Some(8000),
            ..Default::default()
        };
        let mut other = tcp.clone();
        let mut published = Publications::default();
        published.record(
            &ContainerSummary {
                id: "a".into(),
                ports: vec![tcp.clone()],
                ..Default::default()
            },
            true,
        );
        assert!(!published.reserve("a", tcp.clone()));
        assert!(published.reserve("b", tcp.clone()));
        other.ip = "0.0.0.0".into();
        assert!(conflict(&tcp, &other));
        other.ip = "127.0.0.2".into();
        assert!(!conflict(&tcp, &other));
        other.ip.clear();
        other.proto = "udp".into();
        assert!(!conflict(&tcp, &other));
        other.public_port = Some(0);
        assert!(!conflict(&other, &other));
    }

    #[test]
    fn passive_check_accepts_any_running_replica_on_a_common_network() {
        let c = ContainerSummary {
            state: "running".into(),
            ..Default::default()
        };
        let mut d = ContainerDetail {
            state: "running".into(),
            networks: vec![NetworkAttachment {
                network: "app".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        d.labels.insert(
            "com.docker.compose.depends_on".into(),
            "db:service_started".into(),
        );
        let mut peer = d.clone();
        peer.networks[0].network = "isolated".into();
        let mut peers = vec![("db".into(), peer)];
        assert_eq!(
            network_findings(&c, &d, &peers)[0]["code"],
            "NO_SHARED_NETWORK"
        );
        peers.push(("db".into(), d.clone()));
        assert!(network_findings(&c, &d, &peers).is_empty());
    }
}
