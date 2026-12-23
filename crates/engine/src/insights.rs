use crate::client::Engine;
use anyhow::{anyhow, Result};
use cd_models::{
    DiagnosticStep, GraphEdge, GraphNode, HelmRelease, HelmReleaseRevision, HelmToolStatus,
    NetworkDiagnostic, ResourceGraph,
};
use serde_json::Value;
use std::process::Stdio;
use std::time::Instant;

impl Engine {
    pub async fn network_topology(&self) -> Result<ResourceGraph> {
        let networks = self.networks().await?;
        let containers = self.containers().await?;
        let mut graph = ResourceGraph::default();

        for network in networks {
            let network_node = format!("network:{}", network.id);
            graph.nodes.push(GraphNode {
                id: network_node.clone(),
                kind: "network".into(),
                title: network.name.clone(),
                detail: format!("{} · {}", network.driver, network.subnet),
                state: if network.internal {
                    "internal"
                } else {
                    "ready"
                }
                .into(),
            });
            let detail = self.network_inspect(&network.id).await?;
            for endpoint in detail.endpoints {
                let container_id = endpoint.container_id;
                let container = containers.iter().find(|c| c.id == container_id);
                let container_node = format!("container:{container_id}");
                if !graph.nodes.iter().any(|node| node.id == container_node) {
                    graph.nodes.push(GraphNode {
                        id: container_node.clone(),
                        kind: "container".into(),
                        title: container
                            .map(|c| c.name.clone())
                            .unwrap_or(endpoint.container_name),
                        detail: container.map(|c| c.image.clone()).unwrap_or_default(),
                        state: container
                            .map(|c| c.state.clone())
                            .unwrap_or_else(|| "unknown".into()),
                    });
                }
                graph.edges.push(GraphEdge {
                    source: container_node,
                    target: network_node.clone(),
                    label: endpoint.ipv4,
                    kind: "attachment".into(),
                });
            }
        }

        for container in containers.iter().filter(|c| c.is_running()) {
            for port in &container.ports {
                let Some(host_port) = port.public_port else {
                    continue;
                };
                let port_id = format!("port:{}:{}:{}", container.id, host_port, port.private_port);
                graph.nodes.push(GraphNode {
                    id: port_id.clone(),
                    kind: "port".into(),
                    title: format!("{}:{}", port.ip, host_port),
                    detail: format!("{}/{}", port.private_port, port.proto),
                    state: "published".into(),
                });
                graph.edges.push(GraphEdge {
                    source: port_id,
                    target: format!("container:{}", container.id),
                    label: "publishes".into(),
                    kind: "port".into(),
                });
            }
        }
        graph.nodes.sort_by(|a, b| a.id.cmp(&b.id));
        graph
            .edges
            .sort_by(|a, b| (&a.source, &a.target).cmp(&(&b.source, &b.target)));
        Ok(graph)
    }

    pub async fn network_diagnose(
        &self,
        source_id: &str,
        destination: &str,
        port: u16,
        probe_http: bool,
    ) -> Result<NetworkDiagnostic> {
        if destination.trim().is_empty() || destination.len() > 253 {
            return Err(anyhow!(
                "Enter a valid destination host name or IP address."
            ));
        }
        if port == 0 {
            return Err(anyhow!("Enter a valid destination port."));
        }
        let started = Instant::now();
        let dns = self
            .exec_capture(
                source_id,
                &[
                    "sh",
                    "-c",
                    "getent hosts \"$1\" 2>/dev/null || nslookup \"$1\" 2>&1",
                    "cd-netdiag",
                    destination,
                ],
                None,
            )
            .await;
        let mut steps = Vec::with_capacity(4);
        match dns {
            Ok(result) if result.code == 0 => steps.push(DiagnosticStep {
                name: "DNS".into(),
                status: "passed".into(),
                duration_ms: started.elapsed().as_millis() as u64,
                summary: format!("{destination} resolved from the source container."),
                detail: result.stdout_text().trim().chars().take(4096).collect(),
            }),
            Ok(result) => steps.push(DiagnosticStep {
                name: "DNS".into(),
                status: "failed".into(),
                duration_ms: started.elapsed().as_millis() as u64,
                summary: format!("{destination} did not resolve from the source container."),
                detail: result.stderr_text().chars().chain(result.stdout_text().chars()).take(4096).collect(),
            }),
            Err(error) => steps.push(DiagnosticStep {
                name: "DNS".into(),
                status: "unavailable".into(),
                duration_ms: started.elapsed().as_millis() as u64,
                summary: "The source image needs sh and getent or nslookup for an in-container DNS probe.".into(),
                detail: error.to_string(),
            }),
        }

        let started = Instant::now();
        let port_arg = port.to_string();
        let tcp = self
            .exec_capture(
                source_id,
                &[
                    "sh",
                    "-c",
                    "if command -v nc >/dev/null 2>&1; then nc -z -w 3 \"$1\" \"$2\"; elif command -v busybox >/dev/null 2>&1; then busybox nc -z -w 3 \"$1\" \"$2\"; else echo 'nc is not installed in the source image' >&2; exit 127; fi",
                    "cd-netdiag",
                    destination,
                    &port_arg,
                ],
                None,
            )
            .await;
        let tcp_passed = matches!(&tcp, Ok(result) if result.code == 0);
        let tcp_unavailable = match &tcp {
            Ok(result) => result.code == 127,
            Err(_) => false,
        };
        let tcp_detail = tcp
            .as_ref()
            .map(|r| {
                r.stderr_text()
                    .chars()
                    .chain(r.stdout_text().chars())
                    .take(4096)
                    .collect::<String>()
            })
            .unwrap_or_else(|e| e.to_string());
        steps.push(DiagnosticStep {
            name: "TCP".into(),
            status: if tcp_passed {
                "passed"
            } else if tcp_unavailable {
                "unavailable"
            } else {
                "failed"
            }
            .into(),
            duration_ms: started.elapsed().as_millis() as u64,
            summary: if tcp_passed {
                format!("{destination}:{port} accepted a TCP connection.")
            } else if tcp_unavailable {
                "The source image has no supported TCP probe command.".into()
            } else {
                format!("{destination}:{port} did not accept a TCP connection.")
            },
            detail: tcp_detail,
        });

        let started = Instant::now();
        let route = self
            .exec_capture(
                source_id,
                &[
                    "sh",
                    "-c",
                    "if command -v traceroute >/dev/null 2>&1; then traceroute -n -m 8 -w 1 \"$1\"; elif command -v tracepath >/dev/null 2>&1; then tracepath -n -m 8 \"$1\"; elif command -v busybox >/dev/null 2>&1; then busybox traceroute -n -m 8 -w 1 \"$1\"; else echo 'traceroute, tracepath or busybox is not installed in the source image' >&2; exit 127; fi",
                    "cd-netdiag",
                    destination,
                ],
                None,
            )
            .await;
        let route_status = match &route {
            Ok(result) if result.code == 0 => "passed",
            Ok(result) if result.code == 127 => "unavailable",
            _ => "failed",
        };
        let route_detail = route
            .as_ref()
            .map(|result| {
                result
                    .stderr_text()
                    .chars()
                    .chain(result.stdout_text().chars())
                    .take(4096)
                    .collect::<String>()
            })
            .unwrap_or_else(|error| error.to_string());
        steps.push(DiagnosticStep {
            name: "Routing".into(),
            status: route_status.into(),
            duration_ms: started.elapsed().as_millis() as u64,
            summary: match route_status {
                "passed" => "Routing trace completed (up to 8 hops).".into(),
                "unavailable" => "The source image has no supported traceroute command.".into(),
                _ => "The routing trace did not complete.".into(),
            },
            detail: route_detail,
        });

        if probe_http {
            let started = Instant::now();
            let url = format!("http://{destination}:{port}/");
            let http = self
                .exec_capture(
                    source_id,
                    &[
                        "sh",
                        "-c",
                        "if command -v wget >/dev/null 2>&1; then wget -T 4 -S -O /dev/null \"$1\" 2>&1; elif command -v curl >/dev/null 2>&1; then curl --max-time 4 -sS -o /dev/null -w 'HTTP %{http_code}' \"$1\"; else echo 'wget or curl is not installed in the source image' >&2; exit 127; fi",
                        "cd-netdiag",
                        &url,
                    ],
                    None,
                )
                .await;
            let passed = matches!(&http, Ok(result) if result.code == 0);
            let unavailable = matches!(&http, Ok(result) if result.code == 127);
            let detail = http
                .as_ref()
                .map(|r| {
                    r.stderr_text()
                        .chars()
                        .chain(r.stdout_text().chars())
                        .take(4096)
                        .collect::<String>()
                })
                .unwrap_or_else(|e| e.to_string());
            steps.push(DiagnosticStep {
                name: "HTTP".into(),
                status: if passed {
                    "passed"
                } else if unavailable {
                    "unavailable"
                } else {
                    "failed"
                }
                .into(),
                duration_ms: started.elapsed().as_millis() as u64,
                summary: if passed {
                    "The HTTP endpoint responded.".into()
                } else if unavailable {
                    "The source image has no supported HTTP probe command.".into()
                } else {
                    "The HTTP request did not complete successfully.".into()
                },
                detail,
            });
        }

        let summary = steps
            .iter()
            .find(|step| step.status == "failed")
            .map(|step| step.summary.clone())
            .unwrap_or_else(|| {
                if steps.iter().all(|step| step.status == "passed") {
                    "All requested network checks passed.".into()
                } else {
                    "Some network checks were unavailable in the source image.".into()
                }
            });
        Ok(NetworkDiagnostic {
            source: source_id.into(),
            destination: destination.into(),
            steps,
            summary,
        })
    }

    pub async fn kube_graph(&self) -> Result<ResourceGraph> {
        let mut graph = ResourceGraph::default();
        let mut documents = Vec::new();
        for resources in [
            "namespaces,services,pods,persistentvolumeclaims",
            "deployments,replicasets,statefulsets,daemonsets",
            "ingresses",
            "endpointslices",
        ] {
            match self
                .kubectl(&["get", resources, "-A", "-o", "json"], None)
                .await
            {
                Ok(output) => {
                    let value: Value = serde_json::from_str(&output)?;
                    documents.extend(value["items"].as_array().into_iter().flatten().cloned());
                }
                Err(error) => graph
                    .warnings
                    .push(format!("Could not read {resources}: {error}")),
            }
        }
        if documents.is_empty() && !graph.warnings.is_empty() {
            return Err(anyhow!(graph.warnings.join("\n")));
        }

        let mut identities = std::collections::HashMap::new();
        let mut by_service = std::collections::HashMap::new();
        let mut pod_claims = Vec::new();
        let mut service_backends = Vec::new();
        let mut endpoint_backends = Vec::new();
        let mut ingress_backends = Vec::new();
        let mut owners = Vec::new();
        let mut helm_resources = Vec::new();
        let mut namespace_resources = Vec::new();

        for item in &documents {
            let kind = item["kind"]
                .as_str()
                .unwrap_or_default()
                .to_ascii_lowercase();
            let metadata = &item["metadata"];
            let name = metadata["name"].as_str().unwrap_or_default();
            let namespace = if kind == "namespace" {
                ""
            } else {
                metadata["namespace"].as_str().unwrap_or("default")
            };
            if name.is_empty() {
                continue;
            }
            let id = if kind == "namespace" {
                format!("namespace:{name}")
            } else {
                format!("{kind}:{namespace}/{name}")
            };
            let status = match kind.as_str() {
                "pod" => item["status"]["phase"].as_str().unwrap_or("Unknown"),
                "deployment" => {
                    let ready = item["status"]["readyReplicas"].as_u64().unwrap_or(0);
                    let desired = item["spec"]["replicas"].as_u64().unwrap_or(1);
                    if ready >= desired {
                        "Ready"
                    } else {
                        "Degraded"
                    }
                }
                _ => "ready",
            };
            let detail = match kind.as_str() {
                "pod" => format!(
                    "{} · {}",
                    status,
                    item["status"]["podIP"].as_str().unwrap_or("no IP")
                ),
                "deployment" => format!(
                    "{}/{} ready",
                    item["status"]["readyReplicas"].as_u64().unwrap_or(0),
                    item["spec"]["replicas"].as_u64().unwrap_or(1)
                ),
                "service" => format!(
                    "{} · {}",
                    item["spec"]["type"].as_str().unwrap_or("ClusterIP"),
                    item["spec"]["clusterIP"].as_str().unwrap_or("")
                ),
                "ingress" => "Ingress".into(),
                _ => kind.clone(),
            };
            graph.nodes.push(GraphNode {
                id: id.clone(),
                kind: match kind.as_str() {
                    "namespace" => "namespace",
                    "pod" => "pod",
                    "service" => "service",
                    "ingress" => "ingress",
                    "persistentvolumeclaim" => "storage",
                    _ => "workload",
                }
                .into(),
                title: if kind == "namespace" {
                    name.to_string()
                } else {
                    format!("{namespace}/{name}")
                },
                detail,
                state: status.to_string(),
            });
            if kind != "namespace" {
                namespace_resources.push((namespace.to_string(), id.clone()));
            }
            identities.insert(
                (namespace.to_string(), kind.clone(), name.to_string()),
                id.clone(),
            );
            if kind == "service" {
                by_service.insert((namespace.to_string(), name.to_string()), id.clone());
                if let Some(selector) = item["spec"]["selector"].as_object() {
                    service_backends.push((namespace.to_string(), id.clone(), selector.clone()));
                }
            }
            if kind == "endpointslice" {
                if let Some(service) = metadata["labels"]["kubernetes.io/service-name"].as_str() {
                    for endpoint in item["endpoints"].as_array().into_iter().flatten() {
                        for target in endpoint["targetRef"].as_object().into_iter() {
                            if target.get("kind").and_then(Value::as_str) == Some("Pod") {
                                if let Some(pod) = target.get("name").and_then(Value::as_str) {
                                    endpoint_backends.push((
                                        namespace.to_string(),
                                        service.to_string(),
                                        pod.to_string(),
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            if kind == "ingress" {
                for path in item["spec"]["rules"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .flat_map(|rule| rule["http"]["paths"].as_array().into_iter().flatten())
                {
                    if let Some(service) = path["backend"]["service"]["name"].as_str() {
                        ingress_backends.push((
                            namespace.to_string(),
                            id.clone(),
                            service.to_string(),
                        ));
                    }
                }
            }
            if kind == "pod" {
                for volume in item["spec"]["volumes"].as_array().into_iter().flatten() {
                    if let Some(claim) = volume["persistentVolumeClaim"]["claimName"].as_str() {
                        pod_claims.push((namespace.to_string(), id.clone(), claim.to_string()));
                    }
                }
            }
            for owner in metadata["ownerReferences"].as_array().into_iter().flatten() {
                if let (Some(owner_kind), Some(owner_name)) =
                    (owner["kind"].as_str(), owner["name"].as_str())
                {
                    owners.push((
                        namespace.to_string(),
                        id.clone(),
                        owner_kind.to_ascii_lowercase(),
                        owner_name.to_string(),
                    ));
                }
            }
            if metadata["labels"]["app.kubernetes.io/managed-by"].as_str() == Some("Helm") {
                if let Some(release) = metadata["labels"]["meta.helm.sh/release-name"].as_str() {
                    let release_ns = metadata["labels"]["meta.helm.sh/release-namespace"]
                        .as_str()
                        .unwrap_or(namespace);
                    helm_resources.push((release_ns.to_string(), release.to_string(), id));
                }
            }
        }

        for (namespace, resource) in namespace_resources {
            let source = format!("namespace:{namespace}");
            if graph.nodes.iter().any(|node| node.id == source) {
                graph.edges.push(GraphEdge {
                    source,
                    target: resource,
                    label: "contains".into(),
                    kind: "namespace".into(),
                });
            }
        }

        for (namespace, child, owner_kind, owner_name) in owners {
            let owner = identities.get(&(namespace, owner_kind, owner_name));
            if let Some(owner) = owner {
                graph.edges.push(GraphEdge {
                    source: owner.clone(),
                    target: child,
                    label: "owns".into(),
                    kind: "ownership".into(),
                });
            }
        }
        for (namespace, service, selector) in service_backends {
            for pod in documents.iter().filter(|item| {
                item["kind"].as_str() == Some("Pod")
                    && item["metadata"]["namespace"].as_str() == Some(&namespace)
                    && selector
                        .iter()
                        .all(|(key, value)| item["metadata"]["labels"][key] == *value)
            }) {
                if let Some(name) = pod["metadata"]["name"].as_str() {
                    graph.edges.push(GraphEdge {
                        source: service.clone(),
                        target: format!("pod:{namespace}/{name}"),
                        label: "routes to".into(),
                        kind: "service".into(),
                    });
                }
            }
        }
        for (namespace, service, pod) in endpoint_backends {
            let source = format!("service:{namespace}/{service}");
            let target = format!("pod:{namespace}/{pod}");
            if graph.nodes.iter().any(|node| node.id == source)
                && graph.nodes.iter().any(|node| node.id == target)
            {
                graph.edges.push(GraphEdge {
                    source,
                    target,
                    label: "endpoint".into(),
                    kind: "service".into(),
                });
            }
        }
        for (namespace, ingress, service) in ingress_backends {
            if by_service.contains_key(&(namespace.clone(), service.clone())) {
                graph.edges.push(GraphEdge {
                    source: ingress,
                    target: format!("service:{namespace}/{service}"),
                    label: "routes to".into(),
                    kind: "route".into(),
                });
            }
        }
        for (namespace, pod, claim) in pod_claims {
            let target = format!("persistentvolumeclaim:{namespace}/{claim}");
            if identities.contains_key(&(namespace, "persistentvolumeclaim".into(), claim)) {
                graph.edges.push(GraphEdge {
                    source: pod,
                    target,
                    label: "mounts".into(),
                    kind: "storage".into(),
                });
            }
        }
        for (namespace, release, resource) in helm_resources {
            let id = format!("helm:{namespace}/{release}");
            if !graph.nodes.iter().any(|node| node.id == id) {
                graph.nodes.push(GraphNode {
                    id: id.clone(),
                    kind: "helm_release".into(),
                    title: format!("{namespace}/{release}"),
                    detail: "Helm-managed release".into(),
                    state: "deployed".into(),
                });
            }
            graph.edges.push(GraphEdge {
                source: id.clone(),
                target: resource,
                label: "manages".into(),
                kind: "helm".into(),
            });
            let namespace_id = format!("namespace:{namespace}");
            if graph.nodes.iter().any(|node| node.id == namespace_id) {
                graph.edges.push(GraphEdge {
                    source: namespace_id,
                    target: id,
                    label: "contains".into(),
                    kind: "namespace".into(),
                });
            }
        }
        graph.nodes.sort_by(|a, b| a.id.cmp(&b.id));
        graph
            .edges
            .sort_by(|a, b| (&a.source, &a.target).cmp(&(&b.source, &b.target)));
        graph
            .edges
            .dedup_by(|a, b| a.source == b.source && a.target == b.target && a.kind == b.kind);
        Ok(graph)
    }
}

fn helm_command() -> tokio::process::Command {
    let mut command = tokio::process::Command::new("helm");
    command
        .env("KUBECONFIG", crate::kube::own_kubeconfig_path())
        .stdin(Stdio::null())
        .kill_on_drop(true);
    command
}

pub async fn helm_status() -> HelmToolStatus {
    match helm_command().args(["version", "--short"]).output().await {
        Ok(output) if output.status.success() => HelmToolStatus {
            installed: true,
            version: String::from_utf8_lossy(&output.stdout).trim().to_string(),
            error: String::new(),
        },
        Ok(output) => HelmToolStatus {
            installed: true,
            version: String::new(),
            error: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        },
        Err(error) => HelmToolStatus {
            installed: false,
            version: String::new(),
            error: error.to_string(),
        },
    }
}

pub async fn helm_list(namespace: Option<&str>) -> Result<Vec<HelmRelease>> {
    let mut command = helm_command();
    command.arg("list");
    if let Some(namespace) = namespace.filter(|value| !value.is_empty()) {
        command.args(["--namespace", namespace]);
    } else {
        command.arg("--all-namespaces");
    }
    command.args(["--output", "json", "--max", "1000"]);
    let output = command.output().await?;
    if !output.status.success() {
        return Err(anyhow!(
            "{}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

pub async fn helm_history(name: &str, namespace: &str) -> Result<Vec<HelmReleaseRevision>> {
    if name.is_empty() || namespace.is_empty() {
        return Err(anyhow!("a release and namespace are required"));
    }
    let output = helm_command()
        .args([
            "history",
            name,
            "--namespace",
            namespace,
            "--output",
            "json",
            "--max",
            "1000",
        ])
        .output()
        .await?;
    if !output.status.success() {
        return Err(anyhow!(
            "{}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}
