use super::*;
use cd_models::{build_progress, BuildRecord, StepState};

fn in_scope(build: &BuildRecord, root: &Path, endpoint: &str) -> bool {
    let spec = &build.spec;
    !endpoint.is_empty()
        && build.endpoint == endpoint
        && identifier(&build.id)
        && matches!(
            build.status.as_str(),
            "running" | "succeeded" | "failed" | "cancelled"
        )
        && records::exists_under(root, Path::new(&spec.context)) == Some(true)
        && records::exists_under(root, &cd_engine::compose::dockerfile_path(spec)) == Some(true)
}

fn summary(r: &BuildRecord) -> Value {
    json!({"id":r.id,"status":r.status,"started":r.started,"durationMs":r.duration_ms,
        "steps":r.steps,"cached":r.cached})
}

fn output(record: &BuildRecord, line: &str) -> String {
    if record
        .spec
        .build_args
        .iter()
        .any(|arg| !arg.value.is_empty() && line.contains(&arg.value))
        || line.contains('=')
        || line.contains("--build-arg")
    {
        "[redacted]".into()
    } else {
        log_text(line)
    }
}

fn inspect(r: &BuildRecord, logs: bool) -> Value {
    let mut result = summary(r);
    let mut progress = build_progress(&r.log);
    // Preserve failures even if an unusually long build hits the response cap.
    progress.steps.sort_by_key(|s| s.state != StepState::Failed);
    let mut truncated = progress.steps.len() > 200;
    let mut steps = Vec::new();
    let mut failed = Vec::new();
    let mut lines_left = 80;
    for step in progress.steps.iter().take(200) {
        let state = match step.state {
            StepState::Failed => {
                failed.push(step.id);
                "failed"
            }
            StepState::Done => "done",
            StepState::Cached => "cached",
            StepState::Running => "incomplete",
        };
        // Step names contain commands and interpolated arguments. Keep only
        // the numeric BuildKit ID, timing and status even with log access.
        let mut entry = json!({"id":step.id,"state":state,"seconds":step.seconds});
        if logs && !step.output.is_empty() {
            truncated |= step.output.len() > lines_left.min(10);
            let text = redact(&step.output.join("\n"));
            let mut lines: Vec<_> = text
                .lines()
                .rev()
                .take(lines_left.min(10))
                .map(|line| output(r, line))
                .collect();
            lines_left -= lines.len();
            lines.reverse();
            entry["output"] = json!(lines);
        }
        steps.push(entry);
    }
    result["stepDetails"] = Value::Array(steps);
    result["failedSteps"] = json!(failed);
    result["truncated"] = json!(truncated);
    result["logsIncluded"] = json!(logs);
    if logs {
        result["untrusted"] = json!(true);
        result["error"] = json!(output(r, &r.error));
    }
    result
}

pub(super) async fn report(dir: &Path, share: &Share, call: Call) -> Result<Value> {
    let (dir, share) = (dir.to_owned(), share.clone());
    tokio::task::spawn_blocking(move || {
        let root =
            records::git_root(&share).context("Build history requires a shared local Git root")?;
        let records: Vec<BuildRecord> = records::read(&dir, &["builds", "history.json"])
            .context("Desktop build history unavailable")?;
        let mut scoped = records
            .iter()
            .filter(|r| in_scope(r, root, &share.endpoint));
        if let Call::BuildInspect { build, .. } = call {
            let r = scoped
                .find(|r| r.id == build)
                .context("Build unavailable for this project and engine")?;
            ensure!(
                r.log.len() <= 2000,
                "Build log exceeds the desktop history limit"
            );
            return Ok(inspect(r, share.logs));
        }
        let builds: Vec<_> = scoped.take(50).map(summary).collect();
        ensure!(
            !builds.is_empty(),
            "No build history available for this Git root and engine"
        );
        Ok(json!({"project":share.project,"builds":builds}))
    })
    .await
    .context("Unable to read build history")?
}

#[cfg(test)]
mod tests {
    use super::*;
    use cd_models::{BuildSpec, KeyValue};

    #[test]
    fn history_requires_a_matching_endpoint_and_confined_context_and_dockerfile() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .canonicalize()
            .unwrap();
        let mut record = BuildRecord {
            id: "build-123-1".into(),
            status: "failed".into(),
            spec: BuildSpec {
                context: root.to_string_lossy().into_owned(),
                dockerfile: "Cargo.toml".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(!in_scope(&record, &root, "local"));
        record.endpoint = "local".into();
        assert!(in_scope(&record, &root, "local"));
        assert!(!in_scope(&record, &root, "other"));
        record.spec.dockerfile = "../Cargo.toml".into();
        assert!(!in_scope(&record, &root, "local"));
        record.spec.dockerfile = "Cargo.toml".into();
        record.spec.context = root.join("..").to_string_lossy().into_owned();
        assert!(!in_scope(&record, &root, "local"));
    }

    #[test]
    fn build_output_requires_logs_and_never_includes_commands_or_build_arguments() {
        let r = BuildRecord {
            spec: BuildSpec {
                build_args: vec![KeyValue {
                    key: "CUSTOM".into(),
                    value: "opaque".into(),
                }],
                ..Default::default()
            },
            log: [
                "#1 [1/2] RUN private",
                "#1 DONE 1.2s",
                "#2 [2/2] RUN private",
                "#2 0.2 opaque",
                "#2 0.4 /Users/private",
                "#2 ERROR: compiler failed",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
            error: "password=hidden".into(),
            ..Default::default()
        };
        let plain = inspect(&r, false);
        assert_eq!(plain["failedSteps"], json!([2]));
        assert_eq!(plain["stepDetails"][1]["seconds"], 1.2);
        assert!(!plain.to_string().contains("compiler failed"));
        let text = inspect(&r, true).to_string();
        assert!(text.contains("compiler failed"));
        for secret in ["private", "opaque", "hidden"] {
            assert!(!text.contains(secret));
        }
    }
}
