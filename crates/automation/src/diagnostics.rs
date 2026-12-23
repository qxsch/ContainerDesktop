use anyhow::{bail, ensure, Context, Result};
use cd_engine::{logs, Engine, EngineManager};
use cd_models::{
    mcp::{Call, Share},
    ContainerDetail, ContainerSummary, EngineEvent,
};
use regex::Regex;
use serde_json::{json, Value};
use std::{collections::BTreeSet, sync::LazyLock};

pub(crate) fn redact(input: &str) -> String {
    static SECRET: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
        r#"(?ix)(authorization|cookie|bearer\s|basic\s|password|passwd|secret|token|api[-_]?key|private[-_ ]key|connectionstring|://[^\s/]+@|[?&][^=\s]+=|gh[pousr]_|github_pat_|AKIA[A-Z0-9]{16}|eyJ[\w-]+\.|-----BEGIN)"#
    ).unwrap()
    });
    let mut pem = false;
    input
        .lines()
        .map(|s| {
            pem |= s.contains("-----BEGIN");
            let hide = pem || SECRET.is_match(s);
            pem &= !s.contains("-----END");
            if hide {
                "[redacted]"
            } else {
                s
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub async fn environment(manager: &EngineManager, full: bool) -> Result<Value> {
    let Some(engine) = manager.engine() else {
        return Ok(json!({"connected":false,"sandbox":full}));
    };
    let info = engine.info().await.context("Unable to query engine")?;
    let disk = engine
        .disk_usage()
        .await
        .context("Unable to query storage")?;
    Ok(json!({
        "connected":true, "sandbox":full, "context":info.context, "docker":info.server_version,
        "api":info.api_version, "architecture":info.arch, "os":info.os, "cpus":info.ncpu,
        "memoryBytes":info.mem_total, "storageDriver":info.storage_driver,
        "disk":{"images":disk.images,"volumes":disk.volumes,"buildCache":disk.build_cache,"containers":disk.containers}
    }))
}

fn service(c: &ContainerSummary) -> &str {
    c.compose_service.as_deref().unwrap_or(&c.name)
}

fn dependencies(detail: &ContainerDetail) -> Vec<&str> {
    detail
        .labels
        .get("com.docker.compose.depends_on")
        .into_iter()
        .flat_map(|s| s.split(','))
        .filter_map(|s| s.split(':').next())
        .filter(|s| !s.is_empty())
        .collect()
}

fn unhealthy(c: &ContainerSummary) -> bool {
    c.state != "running" || c.status.contains("(unhealthy)")
}

fn findings(
    c: &ContainerSummary,
    d: &ContainerDetail,
    all: &[ContainerSummary],
    events: &[EngineEvent],
) -> Vec<Value> {
    let mut out = Vec::new();
    let mut add = |code: &str, evidence: String| {
        out.push(json!({
            "service":service(c), "container":c.name, "code":code, "evidence": evidence
        }))
    };
    if unhealthy(c) {
        add("NOT_HEALTHY", c.status.clone());
    }
    if d.restart_count > 0 {
        add("RESTARTS", format!("{} restarts", d.restart_count));
    }
    for dep in dependencies(d) {
        if !all.iter().any(|s| service(s) == dep && !unhealthy(s)) {
            add(
                "DEPENDENCY_UNAVAILABLE",
                format!("No healthy running instance of {dep}"),
            );
        }
    }
    for event in events
        .iter()
        .filter(|e| {
            e.id == c.id
                && matches!(
                    e.action.as_str(),
                    "oom" | "die" | "health_status: unhealthy"
                )
        })
        .take(5)
    {
        add(
            "RECENT_EVENT",
            format!("{} {} {}", event.ts, event.action, event.detail),
        );
    }
    out
}

async fn log_snapshot(
    engine: &Engine,
    containers: &[ContainerSummary],
    name: Option<&str>,
    filter: Option<&str>,
    tail: u32,
) -> Result<Value> {
    ensure!((1..=200).contains(&tail), "tail must be 1..200");
    let mut lines = Vec::new();
    let mut matched = false;
    for c in containers
        .iter()
        .filter(|c| name.is_none_or(|n| service(c) == n))
    {
        matched = true;
        let snapshot = logs::recent(engine, &c.id, tail)
            .await
            .context("Cannot read container logs")?;
        let mut private = false;
        for line in snapshot {
            private |= line.text.contains("-----BEGIN");
            let text = if private {
                "[redacted]".into()
            } else {
                redact(&line.text)
            };
            private &= !line.text.contains("-----END");
            if filter.is_some_and(|q| !text.contains(q)) {
                continue;
            }
            lines.push((
                line.ts,
                service(c),
                c.name.as_str(),
                line.stderr,
                text.chars().take(1024).collect::<String>(),
            ));
        }
    }
    ensure!(matched, "Service not found in this project");
    lines.sort_by(|a, b| a.0.cmp(&b.0));
    let first = lines.len().saturating_sub(tail as usize);
    Ok(
        json!({"untrusted":true,"lines":lines[first..].iter().map(|(time, service, name, stderr, text)|
        json!({"time":time,"service":service,"container":name,"stderr":stderr,"text":text})).collect::<Vec<_>>()}),
    )
}

pub async fn project(
    engine: Engine,
    share: &Share,
    call: Call,
    events: Vec<EngineEvent>,
) -> Result<Value> {
    ensure!(
        !share.endpoint.is_empty() && share.endpoint == engine.endpoint,
        "Project not shared on this engine"
    );
    let containers: Vec<_> = engine
        .containers()
        .await
        .context("Cannot list containers")?
        .into_iter()
        .filter(|c| !c.is_s2s && c.compose_project.as_deref() == Some(&share.project))
        .collect();
    ensure!(
        !containers.is_empty(),
        "Compose project has no containers on this engine"
    );
    ensure!(containers.len() <= 100, "Project exceeds 100 containers");
    match call {
        Call::ProjectLogs {
            service,
            filter,
            tail,
            ..
        } => {
            ensure!(share.logs, "Log access not granted");
            log_snapshot(
                &engine,
                &containers,
                service.as_deref(),
                filter.as_deref(),
                tail.unwrap_or(50),
            )
            .await
        }
        Call::ImageAnalyze { image, .. } => {
            let c = containers
                .iter()
                .find(|c| c.image == image || c.image_id == image)
                .context("Image not in shared project")?;
            ensure!(!c.image_id.is_empty(), "Image ID unavailable");
            let info = engine
                .image_layers(&c.image_id)
                .await
                .context("Cannot read image layers")?;
            let mut layers: Vec<_> = info.layers.iter().map(|l| json!({
                "index":l.index,"digest":l.digest,"bytes":l.size,"files":l.files,"created":l.created
            })).collect();
            layers.sort_by_key(|l| std::cmp::Reverse(l["bytes"].as_u64()));
            Ok(
                json!({"id":info.id,"platform":info.platform,"totalBytes":info.total_size,"largestFirst":layers}),
            )
        }
        Call::ProjectDiagnose { .. } | Call::ProjectInspect { .. } => {
            let mut services = Vec::new();
            let mut issues = Vec::new();
            let mut affected = BTreeSet::new();
            for c in &containers {
                let d = engine
                    .inspect(&c.id)
                    .await
                    .context("Container inspection failed")?;
                let found = findings(c, &d, &containers, &events);
                if !found.is_empty() {
                    affected.insert(service(c));
                }
                issues.extend(found);
                services.push(json!({
                    "name":service(c),"container":c.name,"image":c.image,"imageId":c.image_id,
                    "state":c.state,"status":c.status,"restarts":d.restart_count,"ports":d.ports,
                    "dependencies":dependencies(&d),"networks":d.networks.iter().map(|n| &n.network).collect::<Vec<_>>(),
                    "mounts":d.mounts.iter().map(|m| json!({"kind":m.kind,"destination":m.destination,"writable":m.read_write})).collect::<Vec<_>>()
                }));
            }
            if matches!(call, Call::ProjectInspect { .. }) {
                return Ok(json!({"project":share.project,"services":services}));
            }
            let mut result = json!({"project":share.project,"findings":issues,"affectedServices":affected,
                "status":if issues.is_empty() {"no_findings"} else {"review"}});
            if share.logs {
                match log_snapshot(&engine, &containers, None, None, 40).await {
                    Ok(logs) => result["evidence"] = logs,
                    Err(e) => result["logError"] = json!(e.to_string()),
                }
            }
            Ok(result)
        }
        _ => bail!("Invalid diagnostic operation"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn redacts_entire_sensitive_lines() {
        let secret = "Authorization: Bearer xyz\n{\"api_key\":\"abc\"}\nhttps://db:p@host\nok";
        assert_eq!(redact(secret), "[redacted]\n[redacted]\n[redacted]\nok");
    }

    #[test]
    fn dependency_evidence_accepts_a_healthy_replica() {
        let api = ContainerSummary {
            name: "api".into(),
            state: "running".into(),
            ..Default::default()
        };
        let mut d = ContainerDetail::default();
        d.labels.insert(
            "com.docker.compose.depends_on".into(),
            "db:service_healthy:false".into(),
        );
        let mut db = ContainerSummary {
            name: "db".into(),
            state: "exited".into(),
            ..Default::default()
        };
        assert_eq!(
            findings(&api, &d, &[db.clone()], &[])[0]["code"],
            "DEPENDENCY_UNAVAILABLE"
        );
        db.state = "running".into();
        assert!(findings(&api, &d, &[db], &[]).is_empty());
    }
}
