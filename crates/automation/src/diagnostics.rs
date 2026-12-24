use anyhow::{bail, ensure, Context, Result};
use cd_engine::{logs, Engine, EngineManager};
use cd_models::{
    mcp::{Call, Share},
    ContainerDetail, ContainerSummary, EngineEvent,
};
use regex::Regex;
use serde_json::{json, Value};
use std::{collections::BTreeSet, path::Path, sync::LazyLock};

mod builds;
mod images;
mod network;
mod records;
mod resources;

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

fn log_text(line: &str) -> String {
    static PATH: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)([a-z]:[\\/]|\\\\|(?:^|[\s=:("'`])(?:/|~/|\.\.?/)|file:|-----END)"#)
            .unwrap()
    });
    if PATH.is_match(line) {
        "[redacted]".into()
    } else {
        redact(line).chars().take(1024).collect()
    }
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

fn identifier(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn dependencies(detail: &ContainerDetail) -> Vec<&str> {
    detail
        .labels
        .get("com.docker.compose.depends_on")
        .into_iter()
        .flat_map(|s| s.split(','))
        .filter_map(|s| s.split(':').next())
        .filter(|s| identifier(s))
        .take(100)
        .collect()
}

fn unhealthy(c: &ContainerSummary) -> bool {
    c.state != "running" || c.status.contains("(unhealthy)")
}

fn finding(
    c: &ContainerSummary,
    code: &str,
    severity: &str,
    evidence: impl AsRef<str>,
    remedy: &str,
) -> Value {
    json!({
        "service":service(c), "container":c.name, "code":code, "severity":severity,
        "evidence":evidence.as_ref(), "remedy":remedy
    })
}

fn findings(
    c: &ContainerSummary,
    d: &ContainerDetail,
    all: &[ContainerSummary],
    events: &[EngineEvent],
) -> Vec<Value> {
    let mut out = Vec::new();
    if unhealthy(c) {
        out.push(finding(
            c,
            "NOT_HEALTHY",
            "error",
            &c.status,
            "Check the service exit status, health check and startup dependencies.",
        ));
    }
    if d.restart_count > 0 {
        out.push(finding(
            c,
            "RESTARTS",
            "warning",
            format!("{} restarts", d.restart_count),
            "Compare restart times with resource pressure and application errors.",
        ));
    }
    for dep in dependencies(d) {
        if !all.iter().any(|s| service(s) == dep && !unhealthy(s)) {
            out.push(finding(
                c,
                "DEPENDENCY_UNAVAILABLE",
                "error",
                format!("No healthy running instance of {dep}"),
                "Restore the dependency and verify its readiness before retrying.",
            ));
        }
    }
    for event in events
        .iter()
        .filter(|e| {
            e.kind == "container"
                && e.id == c.id
                && matches!(
                    e.action.as_str(),
                    "oom" | "die" | "health_status: unhealthy"
                )
        })
        .take(5)
    {
        let (severity, remedy) = match event.action.as_str() {
            "oom" => (
                "error",
                "Compare memory usage with the container limit and check for leaks.",
            ),
            "die" => (
                "warning",
                "Check whether the exit was expected and review startup errors.",
            ),
            _ => (
                "warning",
                "Review the health check timeout, retries and dependencies.",
            ),
        };
        let exit = resources::exit_code(event)
            .map(|n| format!(" (exit code {n})"))
            .unwrap_or_default();
        out.push(finding(
            c,
            "RECENT_EVENT",
            severity,
            format!("{} {}{exit}", event.ts, event.action),
            remedy,
        ));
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
                log_text(&line.text)
            };
            private &= !line.text.contains("-----END");
            if filter.is_some_and(|q| !text.contains(q)) {
                continue;
            }
            lines.push((line.ts, service(c), c.name.as_str(), line.stderr, text));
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
    app_dir: &Path,
) -> Result<Value> {
    ensure!(
        !share.endpoint.is_empty() && share.endpoint == engine.endpoint,
        "Project not shared on this engine"
    );
    if let Call::ProjectBuilds { .. } | Call::BuildInspect { .. } = &call {
        return builds::report(app_dir, share, call).await;
    }
    let mut published = network::Publications::default();
    let mut containers = Vec::new();
    for c in engine
        .containers()
        .await
        .context("Cannot list containers")?
    {
        let shared = !c.is_s2s && c.compose_project.as_deref() == Some(&share.project);
        if matches!(call, Call::ProjectPreflight { .. }) && (c.is_running() || c.state == "paused")
        {
            published.record(&c, shared);
        }
        if shared {
            containers.push(c);
        }
    }
    ensure!(
        !containers.is_empty(),
        "Compose project has no containers on this engine"
    );
    ensure!(containers.len() <= 100, "Project exceeds 100 containers");
    ensure!(
        containers
            .iter()
            .all(|c| !c.id.is_empty() && identifier(&c.name) && identifier(service(c))),
        "Invalid project container identity"
    );
    match call {
        Call::ProjectStats { .. } => resources::stats(&engine, &containers, &share.project).await,
        Call::ProjectEvents {
            service,
            limit,
            since,
            ..
        } => resources::events(
            &share.project,
            &containers,
            &events,
            service.as_deref(),
            limit.unwrap_or(50),
            since,
        ),
        Call::ProjectStorage { .. } | Call::StorageReport { .. } => {
            resources::storage(
                &engine,
                &containers,
                &share.project,
                matches!(call, Call::StorageReport { .. }),
            )
            .await
        }
        Call::ProjectPreflight { .. } => {
            network::preflight(&engine, share, &containers, published).await
        }
        Call::ProjectTopology { .. } | Call::ProjectNetworkFindings { .. } => {
            network::report(
                &engine,
                &share.project,
                &containers,
                matches!(call, Call::ProjectTopology { .. }),
            )
            .await
        }
        Call::ImagePackages { .. }
        | Call::ImageSbom { .. }
        | Call::ImageScanReport { .. }
        | Call::ImageCompare { .. }
        | Call::ImageEfficiency { .. }
        | Call::ImageAnalyze { .. } => images::report(&engine, &containers, app_dir, call).await,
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
        Call::ProjectDiagnose { .. } | Call::ProjectInspect { .. } => {
            let inspect = matches!(call, Call::ProjectInspect { .. });
            let mut services = Vec::new();
            let mut issues = Vec::new();
            let mut affected = BTreeSet::new();
            for c in &containers {
                let d = engine
                    .inspect(&c.id)
                    .await
                    .context("Container inspection failed")?;
                ensure!(d.id == c.id, "Container changed during inspection");
                if !inspect {
                    let found = findings(c, &d, &containers, &events);
                    if !found.is_empty() {
                        affected.insert(service(c));
                    }
                    issues.extend(found);
                    continue;
                }
                ensure!(
                    d.ports.len() <= 256 && d.mounts.len() <= 256 && d.networks.len() <= 100,
                    "Too many project bindings to inspect"
                );
                services.push(json!({
                    "name":service(c),"container":c.name,"image":c.image,"imageId":c.image_id,
                    "state":c.state,"status":c.status,"restarts":d.restart_count,"ports":d.ports,
                    "dependencies":dependencies(&d),"networks":d.networks.iter().map(|n| &n.network).collect::<Vec<_>>(),
                    "mounts":d.mounts.iter().map(|m| json!({"kind":m.kind,"destination":m.destination,"writable":m.read_write})).collect::<Vec<_>>()
                }));
            }
            if inspect {
                return Ok(json!({"project":share.project,"services":services}));
            }
            let total = issues.len();
            issues.sort_by_key(|v| v["severity"] != "error");
            issues.truncate(200);
            let mut result = json!({"project":share.project,"findings":issues,"affectedServices":affected,
                "totalFindings":total,"truncated":issues.len() < total,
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
    fn failure_evidence_has_a_remedy_without_raw_event_details() {
        let c = ContainerSummary {
            id: "owned".into(),
            name: "api".into(),
            state: "running".into(),
            ..Default::default()
        };
        let event = EngineEvent {
            id: "owned".into(),
            kind: "container".into(),
            action: "oom".into(),
            detail: "private".into(),
            ..Default::default()
        };
        let issues = findings(&c, &ContainerDetail::default(), &[], &[event]);
        assert_eq!(issues[0]["severity"], "error");
        assert!(issues[0]["evidence"].as_str().unwrap().contains("oom"));
        assert!(issues[0]["remedy"].as_str().unwrap().contains("memory"));
        assert!(!issues[0].to_string().contains("private"));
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
