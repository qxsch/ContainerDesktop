//! Diagnostic for networks, Rancher Desktop control, WSL resources and the Kubernetes lifecycle.
//! Run with `cargo run -p cd-engine --example sysprobe -- <running-container> [--kube]`.

use cd_engine::{contexts, kube, rancher, wsl, Engine};
use cd_models::NetworkCreate;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let container = args.iter().find(|a| !a.starts_with("--")).cloned().unwrap_or_default();
    let with_kube = args.iter().any(|a| a == "--kube");

    let engine = Engine::connect(&contexts::current_context(), &contexts::default_endpoint()).await.expect("engine");
    println!("engine: {} {}", engine.context, engine.endpoint);

    println!("\n== networks ==");
    let req = NetworkCreate {
        name: "cd-probe-net".into(),
        driver: "bridge".into(),
        subnet: "172.29.77.0/24".into(),
        gateway: "172.29.77.1".into(),
        attachable: true,
        labels: [("probe".to_string(), "1".to_string())].into_iter().collect(),
        ..Default::default()
    };
    let id = engine.network_create(&req).await.expect("create");
    println!("created {id}");
    if !container.is_empty() {
        engine.network_connect("cd-probe-net", &container, vec!["probe-alias".into()], "172.29.77.50").await.expect("connect");
    }
    let detail = engine.network_inspect("cd-probe-net").await.expect("inspect");
    println!("pools={:?} attachable={} labels={:?}", detail.pools, detail.attachable, detail.labels);
    for e in &detail.endpoints {
        println!("  endpoint {} {} {} {}", e.container_name, e.ipv4, e.mac, e.container_id.chars().take(12).collect::<String>());
    }
    println!("summary containers={}", detail.summary.containers);
    if !container.is_empty() {
        engine.network_disconnect("cd-probe-net", &container, false).await.expect("disconnect");
        let after = engine.network_inspect("cd-probe-net").await.expect("inspect");
        println!("after disconnect endpoints={}", after.endpoints.len());
    }
    match engine.network_create(&NetworkCreate { name: "cd-probe-net".into(), ..Default::default() }).await {
        Ok(_) => println!("UNEXPECTED duplicate create succeeded"),
        Err(e) => println!("duplicate create refused: {e}"),
    }
    engine.remove_network("cd-probe-net").await.expect("remove");
    let pruned = engine.prune_networks().await.expect("prune");
    println!("pruned {} unused networks", pruned.deleted);

    println!("\n== rancher desktop ==");
    let status = rancher::status(true).await;
    println!("{status:#?}");

    println!("\n== wsl ==");
    let res = wsl::resources().await;
    println!("{res:#?}");

    if with_kube {
        println!("\n== kubernetes ==");
        let t = std::time::Instant::now();
        println!("status before: {:?}", engine.kube_status().await.state);
        engine
            .kube_enable("", || {})
            .await
            .expect("enable");
        println!("enabled after {:?}", t.elapsed());
        let status = engine.kube_status().await;
        println!("state={:?} ready={} version={} kubeconfig={}", status.state, status.node_ready, status.version, status.kubeconfig_written);
        let kc = std::fs::read_to_string(kube::own_kubeconfig_path()).unwrap_or_default();
        println!("kubeconfig server line: {}", kc.lines().find(|l| l.contains("server:")).unwrap_or("?").trim());

        let yaml = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: probe-web\n  namespace: default\nspec:\n  replicas: 2\n  selector:\n    matchLabels:\n      app: probe-web\n  template:\n    metadata:\n      labels:\n        app: probe-web\n    spec:\n      containers:\n      - name: web\n        image: nginx:alpine\n        imagePullPolicy: Never\n---\napiVersion: v1\nkind: Service\nmetadata:\n  name: probe-web\n  namespace: default\nspec:\n  type: NodePort\n  selector:\n    app: probe-web\n  ports:\n  - port: 80\n    nodePort: 30001\n";
        println!("apply: {}", engine.kube_apply(yaml).await.expect("apply").trim().replace('\n', " | "));
        println!("load image: {}", engine.kube_load_image("nginx:alpine").await.map(|s| s.lines().last().unwrap_or("").to_string()).unwrap_or_else(|e| format!("ERR {e}")));
        for _ in 0..30 {
            let o = engine.kube_overview().await.expect("overview");
            let ready = o.deployments.iter().find(|d| d.name == "probe-web").map(|d| d.ready).unwrap_or(0);
            if ready >= 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
        let o = engine.kube_overview().await.expect("overview");
        println!("nodes={} namespaces={:?} pods={} deployments={} services={}", o.nodes.len(), o.namespaces, o.pods.len(), o.deployments.len(), o.services.len());
        for d in o.deployments.iter().filter(|d| d.name == "probe-web") {
            println!("  deployment {} {}/{} images={:?}", d.name, d.ready, d.desired, d.images);
        }
        for p in o.pods.iter().filter(|p| p.name.starts_with("probe-web")) {
            println!("  pod {} {} {}", p.name, p.ready, p.phase);
        }
        for s in o.services.iter().filter(|s| s.name == "probe-web") {
            println!("  service {} {} {}", s.name, s.kind, s.ports);
        }
        if let Some(p) = o.pods.iter().find(|p| p.name.starts_with("probe-web")) {
            let logs = engine.kube_pod_logs(&p.namespace, &p.name, 5).await.unwrap_or_default();
            println!("  logs: {} bytes", logs.len());
        }
        engine.kube_scale("default", "probe-web", 1).await.expect("scale");
        engine.kube_restart_deployment("default", "probe-web").await.expect("restart");
        println!("scaled and restarted");

        engine.kube_merge_kubeconfig(true, false).expect("merge");
        println!("merged into default kubeconfig: {}", engine.kube_status().await.kubeconfig_merged);
        engine.kube_stop().await.expect("stop");
        println!("stopped: {:?}", engine.kube_status().await.state);
        engine.kube_start(|| {}).await.expect("start");
        println!("started again: {:?}", engine.kube_status().await.state);

        engine.kube_disable(false).await.expect("disable");
        let after = engine.kube_status().await;
        println!("after full remove: state={:?} volume={} kubeconfig_written={} merged={}", after.state, after.data_volume, after.kubeconfig_written, after.kubeconfig_merged);
        println!("total {:?}", t.elapsed());
    }
}
