use super::*;
use cd_engine::stats;
use cd_models::DiskSection;

pub(super) async fn stats(
    engine: &Engine,
    containers: &[ContainerSummary],
    project: &str,
) -> Result<Value> {
    let running: Vec<_> = containers
        .iter()
        .filter(|c| c.is_running())
        .map(|c| c.id.clone())
        .collect();
    ensure!(
        !running.is_empty(),
        "Stats unavailable: no running project containers"
    );
    let samples = stats::sample(engine, running).await;
    ensure!(!samples.is_empty(), "Live project stats unavailable");
    let mut services = Vec::new();
    let mut unavailable = Vec::new();
    for c in containers {
        let Some(s) = samples.get(&c.id) else {
            unavailable.push(json!({"service":service(c),"container":c.name,
                "reason":if c.is_running() {"No sample"} else {"Not running"}}));
            continue;
        };
        services.push(json!({
            "service":service(c),"container":c.name,"cpuPercent":s.cpu_percent,
            "memoryBytes":s.mem_usage,"memoryLimitBytes":s.mem_limit,"pids":s.pids,
            "netRxBytesPerSec":s.net_rx_bps,"netTxBytesPerSec":s.net_tx_bps,
            "blockReadBytesPerSec":s.blk_read_bps,"blockWriteBytesPerSec":s.blk_write_bps
        }));
    }
    Ok(
        json!({"project":project,"tsMs":stats::now_ms(),"services":services,"unavailable":unavailable}),
    )
}

pub(super) fn exit_code(e: &EngineEvent) -> Option<i32> {
    if e.action != "die" {
        return None;
    }
    e.detail.strip_prefix("exit code ")?.parse().ok()
}

pub(super) fn events(
    project: &str,
    containers: &[ContainerSummary],
    events: &[EngineEvent],
    name: Option<&str>,
    limit: u32,
    since: Option<u64>,
) -> Result<Value> {
    ensure!((1..=200).contains(&limit), "limit must be 1..200");
    let selected: Vec<_> = containers
        .iter()
        .filter(|c| name.is_none_or(|n| service(c) == n))
        .collect();
    ensure!(!selected.is_empty(), "Service not found in this project");
    // The broker keeps newest first. Never forward actor attributes or names:
    // they may refer to other objects, or predate a rename.
    let mut rows = events
        .iter()
        .filter(|e| {
            e.kind == "container" && u64::try_from(e.ts).is_ok_and(|ts| ts >= since.unwrap_or(0))
        })
        .filter_map(|e| {
            let c = selected.iter().find(|c| c.id == e.id)?;
            Some(json!({"time":e.ts,"service":service(c),"container":c.name,
                "action":e.action,"exitCode":exit_code(e)}))
        });
    let visible: Vec<_> = rows.by_ref().take(limit as usize).collect();
    Ok(
        json!({"project":project,"events":visible,"truncated":rows.next().is_some(),"order":"newest_first"}),
    )
}

fn add(section: &mut DiskSection, size: Option<u64>, active: bool, unused: bool) {
    section.count += 1;
    section.active += u32::from(active);
    section.size = section.size.saturating_add(size.unwrap_or(0));
    if unused {
        section.reclaimable = section.reclaimable.saturating_add(size.unwrap_or(0));
    }
}

pub(super) async fn storage(
    engine: &Engine,
    containers: &[ContainerSummary],
    project: &str,
    detailed: bool,
) -> Result<Value> {
    // system/df has no project filter. Aggregate only immutable project IDs
    // and explicitly Compose-labelled volumes. Never return engine rollups,
    // global build cache, shared layer references, mountpoints or image tags.
    let df = engine
        .docker()
        .df(None)
        .await
        .context("Project storage data unavailable")?;
    let (mut writable, mut images, mut volumes) = (
        DiskSection::default(),
        DiskSection::default(),
        DiskSection::default(),
    );
    let mut items = Vec::new();
    let mut mounts = Vec::new();
    let mut unknown_sizes = 0;
    for row in df.containers.into_iter().flatten() {
        let Some(c) = containers.iter().find(|c| Some(&c.id) == row.id.as_ref()) else {
            continue;
        };
        let bytes = row.size_rw.and_then(|s| s.try_into().ok());
        let stopped = row
            .state
            .is_some_and(|s| matches!(s.to_string().as_str(), "created" | "exited" | "dead"));
        unknown_sizes += usize::from(bytes.is_none());
        add(&mut writable, bytes, !stopped, stopped);
        if let Some(list) = row.mounts {
            let mut kinds = std::collections::BTreeMap::<String, usize>::new();
            for mount in &list {
                if let Some(kind) = &mount.typ {
                    *kinds.entry(kind.to_string()).or_default() += 1;
                }
            }
            mounts.push(
                json!({"service":service(c),"container":c.name,"kinds":kinds,
                "count":list.len(),"writable":list.iter().filter(|m| m.rw == Some(true)).count()}),
            );
        }
        if detailed {
            items.push(
                json!({"kind":"writableLayer","service":service(c),"container":c.name,
                "bytes":bytes,"reclaimable":stopped}),
            );
        }
    }
    for i in df.images.into_iter().flatten() {
        if !images::digest(&i.id) || !containers.iter().any(|c| c.image_id == i.id) {
            continue;
        }
        let bytes = i.size.try_into().ok();
        unknown_sizes += usize::from(bytes.is_none());
        add(&mut images, bytes, true, false);
        if detailed {
            items.push(json!({"kind":"image","id":i.id,"bytes":bytes,"reclaimable":false}));
        }
    }
    for v in df.volumes.into_iter().flatten() {
        if v.labels
            .get("com.docker.compose.project")
            .map(String::as_str)
            != Some(project)
        {
            continue;
        }
        let bytes = v.usage_data.as_ref().and_then(|u| u.size.try_into().ok());
        let refs = v.usage_data.map(|u| u.ref_count);
        unknown_sizes += usize::from(bytes.is_none());
        add(
            &mut volumes,
            bytes,
            refs.is_some_and(|n| n > 0),
            refs == Some(0),
        );
        if detailed && items.len() < 300 {
            items.push(
                json!({"kind":"volume","name":identifier(&v.name).then_some(&v.name),
                "bytes":bytes,"reclaimable":refs == Some(0)}),
            );
        }
    }
    ensure!(
        writable.count + images.count + volumes.count > 0,
        "Project storage data unavailable"
    );
    let mut report = json!({
        "project":project,"containers":writable,"images":images,"volumes":volumes,"mounts":mounts,
        "unknownSizes":unknown_sizes,"reclaimableBytes":writable.reclaimable.saturating_add(volumes.reclaimable),
        "basis":"Known bytes only. Stopped writable layers and unreferenced Compose volumes are estimates, not safe deletion advice. Image sizes may overlap; global build cache excluded."
    });
    if detailed {
        report["truncated"] =
            json!(items.len() < (writable.count + images.count + volumes.count) as usize);
        report["items"] = Value::Array(items);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_events_scope_before_limiting_and_omit_raw_details() {
        let c = ContainerSummary {
            id: "owned".into(),
            name: "api".into(),
            ..Default::default()
        };
        let event = EngineEvent {
            kind: "container".into(),
            action: "die".into(),
            ts: 20,
            id: "owned".into(),
            name: "private".into(),
            detail: "exit code 17".into(),
        };
        let buffer = [
            EngineEvent {
                id: "private".into(),
                ..event.clone()
            },
            EngineEvent {
                kind: "image".into(),
                ..event.clone()
            },
            event.clone(),
            EngineEvent {
                ts: 19,
                detail: "private".into(),
                ..event
            },
        ];
        let result = events("p", &[c], &buffer, Some("api"), 1, Some(20)).unwrap();
        assert_eq!(result["events"][0]["exitCode"], 17);
        assert_eq!(result["truncated"], false);
        assert!(!result.to_string().contains("private"));
    }
}
