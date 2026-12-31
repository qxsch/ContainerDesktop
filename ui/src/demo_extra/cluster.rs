//! In-memory Kubernetes resources, port forwards and Helm revisions for the browser demo.
use super::*;
use serde::Deserialize;
use serde_json::json;

pub(super) struct DemoCluster {
    pub forwards: Vec<ForwardStatus>,
    objects: Vec<Value>,
    repos: Vec<HelmRepo>,
    history: BTreeMap<(String, String), Vec<HelmReleaseRevision>>,
}

fn revision(revision: u32, chart: String, description: &str) -> HelmReleaseRevision {
    HelmReleaseRevision {
        revision,
        chart,
        description: description.into(),
        app_version: "2.4.1".into(),
        status: "deployed".into(),
        updated: "just now".into(),
    }
}

impl Default for DemoCluster {
    fn default() -> Self {
        let mut old = revision(1, "hello-1.1.0".into(), "Install complete");
        old.status = "superseded".into();
        old.updated = "1 hour ago".into();
        let mut latest = revision(2, "hello-1.2.0".into(), "Upgrade complete");
        latest.updated = "5 minutes ago".into();
        Self {
            forwards: vec![],
            objects: vec![
                json!({"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"hello","namespace":"default","resourceVersion":"1","uid":"demo-cm"},"data":{"message":"Hello from k3s"}}),
                json!({"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"widgets.example.org","resourceVersion":"1","uid":"demo-crd"},
                    "spec":{"group":"example.org","scope":"Namespaced","names":{"plural":"widgets","kind":"Widget"},"versions":[{"name":"v1","served":true,"storage":true}]}}),
                json!({"apiVersion":"example.org/v1","kind":"Widget","metadata":{"name":"sample","namespace":"default","resourceVersion":"1","uid":"demo-widget"},"spec":{"color":"blue"}}),
                json!({"apiVersion":"v1","kind":"Secret","metadata":{"name":"demo-key","namespace":"default"}}),
            ],
            repos: vec![HelmRepo { name: "demo".into(), url: "https://example.org/charts".into() }],
            history: BTreeMap::from([(("default".into(), "hello".into()), vec![old, latest])]),
        }
    }
}

fn kinds() -> Vec<KubeResource> {
    [
        ("configmaps", "v1", "ConfigMap", true),
        ("customresourcedefinitions.apiextensions.k8s.io", "apiextensions.k8s.io/v1", "CustomResourceDefinition", false),
        ("deployments.apps", "apps/v1", "Deployment", true),
        ("nodes", "v1", "Node", false),
        ("pods", "v1", "Pod", true),
        ("secrets", "v1", "Secret", true),
        ("services", "v1", "Service", true),
        ("widgets.example.org", "example.org/v1", "Widget", true),
    ]
    .into_iter()
    .map(|(resource, api_version, kind, namespaced)| KubeResource {
        resource: resource.into(),
        api_version: api_version.into(),
        kind: kind.into(),
        namespaced,
    })
    .collect()
}

pub(super) fn graph() -> ResourceGraph {
    let overview = kube_overview();
    let mut graph = ResourceGraph::default();
    let mut node = |id: String, kind: &str, title: String, detail: String| {
        graph.nodes.push(GraphNode { id, kind: kind.into(), title, detail, state: "ready".into() });
    };
    let mut edge = |source: String, target: String, label: &str, kind: &str| {
        graph.edges.push(GraphEdge { source, target, label: label.into(), kind: kind.into() });
    };
    for ns in overview.namespaces {
        node(format!("namespace:{ns}"), "namespace", ns, "Namespace".into());
    }
    for svc in overview.services {
        let id = format!("service:{}/{}", svc.namespace, svc.name);
        node(id.clone(), "service", svc.name.clone(), svc.kind);
        edge(format!("namespace:{}", svc.namespace), id.clone(), "contains", "namespace");
        if overview.deployments.iter().any(|d| d.name == svc.name && d.namespace == svc.namespace) {
            edge(id, format!("deployment:{}/{}", svc.namespace, svc.name), "selects", "selector");
        }
    }
    for d in overview.deployments {
        let id = format!("deployment:{}/{}", d.namespace, d.name);
        node(id.clone(), "workload", d.name.clone(), format!("{} replicas", d.desired));
        edge(format!("namespace:{}", d.namespace), id.clone(), "contains", "namespace");
        for p in overview.pods.iter().filter(|p| p.namespace == d.namespace && p.containers.first() == Some(&d.name)) {
            let pod = format!("pod:{}/{}", p.namespace, p.name);
            node(pod.clone(), "pod", p.name.clone(), p.phase.clone());
            edge(id.clone(), pod, "owns", "ownership");
        }
    }
    graph
}

fn objects() -> Vec<Value> {
    let overview = kube_overview();
    let mut objects = x(|e| e.cluster.objects.clone());
    let mut add = |kind: &str, ns: String, name: String, spec: Value| {
        let mut meta = json!({"name": name, "resourceVersion":"1", "uid":format!("demo-{kind}-{ns}-{name}")});
        if !ns.is_empty() {
            meta["namespace"] = json!(ns);
        }
        let version = if kind == "Deployment" { "apps/v1" } else { "v1" };
        if let Some(obj) = objects
            .iter_mut()
            .find(|o| o["kind"] == kind && o["metadata"]["name"] == name && o["metadata"]["namespace"] == meta["namespace"])
        {
            if kind == "Deployment" {
                obj["spec"]["replicas"] = spec["replicas"].clone();
            }
            return;
        }
        objects.push(json!({"apiVersion":version, "kind":kind, "metadata":meta, "spec":spec}));
    };
    for p in overview.pods {
        let image = overview
            .deployments
            .iter()
            .find(|d| d.namespace == p.namespace && p.containers.first() == Some(&d.name))
            .and_then(|d| d.images.first().cloned())
            .unwrap_or_else(|| "registry.k8s.io/pause:3.10".to_owned());
        add("Pod", p.namespace, p.name, json!({"nodeName":p.node, "containers":[{"name":p.containers.first(), "image":image}]}));
    }
    for d in overview.deployments {
        let labels = json!({"app": d.name});
        add(
            "Deployment",
            d.namespace,
            d.name,
            json!({
                "replicas":d.desired,
                "selector":{"matchLabels":labels},
                "template":{"metadata":{"labels":labels}, "spec":{"containers":[{"name":"web","image":d.images.first()}]}}
            }),
        );
    }
    for s in overview.services {
        add(
            "Service",
            s.namespace,
            s.name,
            json!({"type":s.kind, "clusterIP":s.cluster_ip, "ports":[{"port":s.ports.split([':', '/']).next().and_then(|p| p.parse::<u16>().ok())}]}),
        );
    }
    for n in overview.nodes {
        add("Node", String::new(), n.name, json!({}));
    }
    objects
}

fn identity(doc: &Value) -> Result<KubeObject, String> {
    let kind = kinds()
        .into_iter()
        .find(|k| k.kind == doc["kind"] && k.api_version == doc["apiVersion"])
        .ok_or("The demo supports the types shown in Resources.")?;
    let meta = &doc["metadata"];
    let name = arg_str(meta, "name");
    if name.is_empty() {
        return Err("metadata.name is required.".into());
    }
    let namespace = if kind.namespaced { meta["namespace"].as_str().unwrap_or("default").to_string() } else { String::new() };
    Ok(KubeObject { resource: kind.resource, name, namespace })
}

fn input<T: serde::de::DeserializeOwned>(v: &Value) -> Result<T, String> {
    serde_json::from_value(v.clone()).map_err(|e| e.to_string())
}

fn apply(args: &Value) -> Result<String, String> {
    let target: Option<KubeObject> = input(&args["target"])?;
    let preview: bool = input(&args["preview"])?;
    let yaml = arg_str(args, "yaml");
    let docs = serde_yaml::Deserializer::from_str(&yaml)
        .map(|d| Value::deserialize(d).map_err(|_| "Invalid YAML."))
        .collect::<Result<Vec<_>, _>>()?;
    if docs.is_empty() || (target.is_some() && docs.len() != 1) {
        return Err("Check the number of YAML documents.".into());
    }
    let live = objects();
    let mut changes = Vec::new();
    let mut messages = Vec::new();
    for mut doc in docs {
        let id = identity(&doc)?;
        let old = live.iter().find(|d| identity(d).as_ref() == Ok(&id));
        if let Some(target) = &target {
            if target != &id
                || old.is_none_or(|o| ["uid", "resourceVersion"].iter().any(|k| o["metadata"][k] != doc["metadata"][k]))
            {
                return Err("Object or revision changed. Reopen the resource.".into());
            }
        }
        let rev = old.and_then(|o| o["metadata"]["resourceVersion"].as_str()).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        if !id.namespace.is_empty() {
            doc["metadata"]["namespace"] = json!(id.namespace);
        }
        doc["metadata"]["resourceVersion"] = json!((rev + 1).to_string());
        doc["metadata"]["uid"] = json!(format!("demo-{}-{}-{}", id.resource, id.namespace, id.name));
        if id.resource == "secrets" {
            doc = json!({"apiVersion":"v1","kind":"Secret","metadata":{"name":id.name,"namespace":id.namespace}});
        }
        if id.resource == "deployments.apps" && doc["spec"]["replicas"].as_u64().unwrap_or(1) > 100 {
            return Err("The demo is limited to 100 replicas.".into());
        }
        messages.push(format!(
            "{}/{} {}{}",
            id.resource,
            id.name,
            if old.is_some() { "configured" } else { "created" },
            if preview { " (demo dry run)" } else { "" }
        ));
        changes.push((id, doc));
    }
    if !preview {
        x(|e| {
            for (id, doc) in changes {
                e.cluster.objects.retain(|o| identity(o).as_ref() != Ok(&id));
                let created = now_s();
                match id.resource.as_str() {
                    "deployments.apps" => {
                        e.deps.retain(|d| d.ns != id.namespace || d.name != id.name);
                        e.deps.push(Dep {
                            ns: id.namespace,
                            name: id.name,
                            replicas: doc["spec"]["replicas"].as_u64().unwrap_or(1) as u32,
                            image: arg_str(&doc["spec"]["template"]["spec"]["containers"][0], "image"),
                            created,
                            salt: created as u64 % 997,
                        });
                    }
                    "services" => {
                        let first = &doc["spec"]["ports"][0];
                        let port = first["port"].as_u64().unwrap_or(80);
                        let node_port = first["nodePort"].as_u64().and_then(|n| u16::try_from(n).ok());
                        e.svcs.retain(|s| s.ns != id.namespace || s.name != id.name);
                        e.svcs.push(Svc {
                            ns: id.namespace,
                            name: id.name,
                            kind: doc["spec"]["type"].as_str().unwrap_or("ClusterIP").into(),
                            ip: doc["spec"]["clusterIP"].as_str().unwrap_or("10.43.1.22").into(),
                            created,
                            ports: node_port.map(|np| format!("{port}:{np}/TCP")).unwrap_or_else(|| format!("{port}/TCP")),
                            node_ports: node_port.into_iter().collect(),
                        });
                    }
                    _ => {}
                }
                e.cluster.objects.push(doc);
            }
        });
    }
    ok(messages.join("\n"))
}

impl DemoCluster {
    fn helm(&mut self, cmd: &str, args: &Value) -> Result<String, String> {
        let ns = arg_str(args, "namespace");
        let key = (ns.clone(), arg_str(args, "name"));
        match cmd {
            "helm_repos" => ok(&self.repos),
            "helm_repo_change" => {
                match input(&args["change"])? {
                    HelmRepoChange::Add { name, url } => {
                        if self.repos.iter().any(|r| r.name == name) {
                            return Err("Repository already exists.".into());
                        }
                        if name.is_empty() || !url.starts_with("https://") || url.contains(['?', '@', '#']) {
                            return Err("Enter a name and public HTTPS URL.".into());
                        }
                        self.repos.push(HelmRepo { name, url });
                    }
                    HelmRepoChange::Remove { name } => self.repos.retain(|r| r.name != name),
                    HelmRepoChange::Update => {}
                }
                ok(())
            }
            "helm_search" => {
                let term = arg_str(args, "query").to_lowercase();
                let mut charts = vec![];
                for repo in &self.repos {
                    for (name, version, description) in
                        [("hello", "1.3.0", "Example web application"), ("cache", "2.0.1", "In-memory key-value store")]
                    {
                        let name = format!("{}/{name}", repo.name);
                        if name.contains(&term) || description.to_lowercase().contains(&term) {
                            charts.push(HelmChart {
                                name,
                                version: version.into(),
                                app_version: "2.4.1".into(),
                                description: description.into(),
                            });
                        }
                    }
                }
                ok(charts)
            }
            "helm_list" => ok(self
                .history
                .iter()
                .filter(|((n, _), _)| ns.is_empty() || *n == ns)
                .filter_map(|((ns, name), rows)| {
                    rows.last().map(|r| HelmRelease {
                        name: name.clone(),
                        namespace: ns.clone(),
                        revision: r.revision,
                        updated: r.updated.clone(),
                        chart: r.chart.clone(),
                        status: r.status.clone(),
                        app_version: r.app_version.clone(),
                    })
                })
                .collect::<Vec<_>>()),
            "helm_history" => ok(self.history.get(&key).ok_or("No such release.")?),
            "helm_change" => {
                let change: HelmChange = input(&args["change"])?;
                let install = matches!(change, HelmChange::Install { .. });
                if install == self.history.contains_key(&key) {
                    return Err("Check the release name and namespace.".into());
                }
                if matches!(change, HelmChange::Uninstall) {
                    self.history.remove(&key);
                    return ok(());
                }
                let (chart, reason) = match change {
                    HelmChange::Install { chart, version, values } | HelmChange::Upgrade { chart, version, values } => {
                        if !values.trim().is_empty() && !serde_yaml::from_str::<Value>(&values).is_ok_and(|v| v.is_object()) {
                            return Err("Values must be a YAML mapping.".into());
                        }
                        (
                            format!("{}-{version}", chart.rsplit('/').next().unwrap_or_default()),
                            if install { "Install complete" } else { "Upgrade complete" },
                        )
                    }
                    HelmChange::Rollback { revision } => (
                        self.history[&key].iter().find(|r| r.revision == revision).ok_or("Unknown revision.")?.chart.clone(),
                        "Rollback complete",
                    ),
                    HelmChange::Uninstall => unreachable!(),
                };
                let rows = self.history.entry(key).or_default();
                if let Some(last) = rows.last_mut() {
                    last.status = "superseded".into();
                }
                rows.push(revision(rows.len() as u32 + 1, chart, reason));
                ok(())
            }
            _ => Err(format!("Unknown Helm command: {cmd}")),
        }
    }
}

pub(super) fn handle(cmd: &str, args: &Value) -> Result<String, String> {
    match cmd {
        "kube_discover" => ok(kinds()),
        "kube_browse" => {
            let kind = arg_str(args, "resource");
            let ns = arg_str(args, "namespace");
            ok(objects()
                .iter()
                .filter_map(|doc| identity(doc).ok())
                .filter(|o| o.resource == kind && (o.namespace.is_empty() || ns.is_empty() || ns == o.namespace))
                .map(|target| KubeRow { target, created: iso_ago(45) })
                .collect::<Vec<_>>())
        }
        "kube_inspect" => {
            let target: KubeObject = input(&args["target"])?;
            if target.resource == "secrets" {
                return Err("Secrets are metadata only.".into());
            }
            let doc = objects().into_iter().find(|o| identity(o).as_ref() == Ok(&target)).ok_or("Resource not found.")?;
            match input(&args["view"])? {
                KubeView::Describe => ok(format!(
                    "Name:       {}\nNamespace:  {}\nKind:       {}\nAPI:        {}\nUID:        {}",
                    target.name, target.namespace, doc["kind"], doc["apiVersion"], doc["metadata"]["uid"]
                )),
                KubeView::Events => ok(format!(
                    "LAST SEEN   TYPE     REASON    OBJECT\n45s         Normal   Created   {}/{}",
                    target.resource, target.name
                )),
                KubeView::Yaml => ok(serde_yaml::to_string(&doc).map_err(|e| e.to_string())?),
            }
        }
        "kube_apply" => apply(args),
        "kube_metrics" => ok(kube_overview()
            .pods
            .into_iter()
            .enumerate()
            .map(|(i, p)| KubeUsage {
                namespace: p.namespace,
                pod: p.name,
                cpu: format!("{}m", 5 + i * 2),
                memory: format!("{}Mi", 13 + i * 8),
            })
            .collect::<Vec<_>>()),
        "kube_forward_list" => x(|e| ok(&e.cluster.forwards)),
        "kube_forward_start" => x(|e| {
            let request: KubeForward = input(&args["request"])?;
            if e.cluster.forwards.iter().any(|r| r.request.local == request.local) {
                return Err("Port already forwarded.".into());
            }
            e.cluster.forwards.push(ForwardStatus { request, error: None });
            ok(())
        }),
        "kube_forward_stop" => x(|e| {
            let local: u16 = input(&args["local"])?;
            e.cluster.forwards.retain(|r| r.request.local != local);
            ok(())
        }),
        _ => x(|e| e.cluster.helm(cmd, args)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helm_demo_rolls_back_without_erasing_history_then_uninstalls() {
        let mut cluster = DemoCluster::default();
        let mut request = json!({"name":"hello","namespace":"default","change":{"action":"rollback","revision":1}});
        cluster.helm("helm_change", &request).unwrap();
        let rows: Vec<HelmReleaseRevision> = serde_json::from_str(&cluster.helm("helm_history", &request).unwrap()).unwrap();
        assert_eq!(rows[2].chart, rows[0].chart);
        assert_eq!(rows[1].status, "superseded");
        request["change"] = json!({"action":"uninstall"});
        cluster.helm("helm_change", &request).unwrap();
        assert_eq!(cluster.helm("helm_list", &request).unwrap(), "[]");
    }
}
