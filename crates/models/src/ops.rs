//! Compose projects, image builds and the CLI operations that run them, with parsers for the plain progress output of
//! `docker compose` and `docker buildx build`.

use crate::PortMapping;
use serde::{Deserialize, Serialize};

/// A Compose project, as the labels of its containers describe it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ComposeProject {
    pub name: String,
    pub working_dir: String,
    pub config_files: Vec<String>,
    #[serde(default)]
    pub env_files: Vec<String>,
    /// Every compose file is on this machine, so the project can be updated, pulled and rebuilt from it.
    pub files_available: bool,
    pub services: Vec<String>,
    /// The project has no containers: it was taken down, and is remembered because its compose files are still here.
    #[serde(default)]
    pub down: bool,
}

/// Lists the projects that have containers, then the remembered ones that are down. A project is remembered while its
/// compose files are on this machine (`exists` checks a path), so an application stays listed after `down` and can be
/// brought up again. Returns the list and whether `known` changed.
pub fn remember_projects(mut live: Vec<ComposeProject>, known: &mut Vec<ComposeProject>, exists: impl Fn(&str) -> bool) -> (Vec<ComposeProject>, bool) {
    let before = known.clone();
    for p in live.iter().filter(|p| p.files_available) {
        let entry = ComposeProject { files_available: true, down: false, ..p.clone() };
        match known.iter_mut().find(|k| k.name == p.name) {
            Some(k) => *k = entry,
            None => known.push(entry),
        }
    }
    known.retain(|k| live.iter().any(|p| p.name == k.name) || (!k.config_files.is_empty() && k.config_files.iter().all(|f| exists(f))));
    known.sort_by(|a, b| a.name.cmp(&b.name));
    let down: Vec<ComposeProject> =
        known.iter().filter(|k| !live.iter().any(|p| p.name == k.name)).map(|k| ComposeProject { down: true, files_available: true, ..k.clone() }).collect();
    live.extend(down);
    live.sort_by(|a, b| a.name.cmp(&b.name));
    let changed = *known != before;
    (live, changed)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ComposeFile {
    pub path: String,
    pub content: String,
}

/// What to deploy: a compose file on disk, or YAML written in the app (saved under the app's data folder).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ComposeDeploy {
    pub project: String,
    #[serde(default)]
    pub file: String,
    #[serde(default)]
    pub yaml: String,
    #[serde(default)]
    pub env_file: String,
    /// `missing`, `always` or `never`.
    #[serde(default)]
    pub pull: String,
    #[serde(default)]
    pub build: bool,
    #[serde(default)]
    pub remove_orphans: bool,
    #[serde(default)]
    pub wait: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ComposePreviewService {
    pub name: String,
    pub image: String,
    pub build: bool,
    pub ports: Vec<String>,
    pub depends_on: Vec<String>,
    pub replicas: u32,
}

/// `docker compose config` of a file before it is deployed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ComposePreview {
    pub project: String,
    pub services: Vec<ComposePreviewService>,
    pub networks: Vec<String>,
    pub volumes: Vec<String>,
    /// The resolved configuration, as `docker compose config` prints it.
    pub normalized: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct KeyValue {
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct BuildSpec {
    pub context: String,
    /// Relative to the context unless absolute; empty means `Dockerfile`.
    #[serde(default)]
    pub dockerfile: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub build_args: Vec<KeyValue>,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub platforms: Vec<String>,
    #[serde(default)]
    pub no_cache: bool,
    #[serde(default)]
    pub pull: bool,
    #[serde(default)]
    pub builder: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct BuildRecord {
    pub id: String,
    /// Older records have no verifiable engine scope and are not shared via MCP.
    #[serde(default)]
    pub endpoint: String,
    /// Unix seconds.
    pub started: i64,
    pub duration_ms: u64,
    pub spec: BuildSpec,
    /// `running`, `succeeded`, `failed` or `cancelled`.
    pub status: String,
    pub steps: u32,
    pub cached: u32,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub digest: String,
    /// The plain progress output, the last lines when it was very long.
    #[serde(default)]
    pub log: Vec<String>,
}

/// What a Dockerfile offers to a build: its named stages and build arguments.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct DockerfileInfo {
    pub path: String,
    pub exists: bool,
    pub stages: Vec<String>,
    pub args: Vec<KeyValue>,
}

/// Sent on `events::OPERATION` while a Compose or build command runs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct OperationOutput {
    pub op_id: String,
    pub lines: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub done: Option<OperationResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct OperationResult {
    pub success: bool,
    pub cancelled: bool,
    pub error: String,
    pub duration_ms: u64,
}

pub fn parse_ports(ports: &[PortMapping]) -> Vec<String> {
    ports.iter().filter_map(|p| p.public_port.map(|h| format!("{h}:{}", p.private_port))).collect()
}

// ---------- Compose progress ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceState {
    Working,
    Done,
    Failed,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ComposeResource {
    /// `Network`, `Volume`, `Container`, `Image` or `Service`.
    pub kind: String,
    pub name: String,
    /// The last word Compose printed for it: `Creating`, `Started`, `Pulled`…
    pub status: String,
    pub state: ResourceState,
}

const COMPOSE_KINDS: [&str; 6] = ["Network", "Volume", "Container", "Image", "Service", "Secret"];

/// The resources a `docker compose --ansi never --progress plain` run touched, in the order they appeared, each with
/// its latest status.
pub fn compose_progress(lines: &[String]) -> Vec<ComposeResource> {
    let mut out: Vec<ComposeResource> = Vec::new();
    for line in lines {
        let Some((kind, name, status)) = compose_line(line) else { continue };
        let state = resource_state(&status);
        match out.iter_mut().find(|r| r.kind == kind && r.name == name) {
            Some(r) => {
                r.status = status;
                r.state = state;
            }
            None => out.push(ComposeResource { kind, name, status, state }),
        }
    }
    out
}

fn compose_line(line: &str) -> Option<(String, String, String)> {
    let mut words = line.split_whitespace();
    let first = words.next()?;
    let (kind, name) = if COMPOSE_KINDS.contains(&first) { (first.to_string(), words.next()?.to_string()) } else { ("Service".to_string(), first.to_string()) };
    // Image layers report their own progress (`3f4ca61aafcd Pulling fs layer`); the image's line is enough.
    if kind == "Service" && name.len() == 12 && name.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let status: Vec<&str> = words.collect();
    let word = *status.first()?;
    if resource_state(word) == ResourceState::Working && !WORKING.contains(&word) {
        return None;
    }
    Some((kind, name, status.join(" ")))
}

const WORKING: [&str; 13] =
    ["Creating", "Starting", "Stopping", "Removing", "Pulling", "Building", "Waiting", "Recreate", "Restarting", "Pausing", "Unpausing", "Killing", "Downloading"];
const DONE: [&str; 16] = [
    "Created", "Started", "Stopped", "Removed", "Pulled", "Built", "Healthy", "Running", "Recreated", "Restarted", "Paused", "Unpaused", "Killed", "Skipped",
    "Exited", "Found",
];

fn resource_state(status: &str) -> ResourceState {
    let word = status.split_whitespace().next().unwrap_or_default();
    if word == "Error" || word == "Unhealthy" || status.contains("error") {
        ResourceState::Failed
    } else if DONE.contains(&word) {
        ResourceState::Done
    } else {
        ResourceState::Working
    }
}

// ---------- Build progress ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepState {
    Running,
    Done,
    Cached,
    Failed,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BuildStep {
    pub id: u32,
    pub name: String,
    pub state: StepState,
    pub seconds: Option<f64>,
    pub output: Vec<String>,
}

impl BuildStep {
    /// Dockerfile instructions carry their position, `[3/7] RUN npm ci`; internal steps do not.
    pub fn internal(&self) -> bool {
        !self.name.starts_with('[') || self.name.starts_with("[internal]")
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct BuildProgress {
    pub steps: Vec<BuildStep>,
    /// `failed to solve: …` and the like.
    pub error: String,
}

impl BuildProgress {
    pub fn cached(&self) -> u32 {
        self.steps.iter().filter(|s| s.state == StepState::Cached).count() as u32
    }

    pub fn instructions(&self) -> u32 {
        self.steps.iter().filter(|s| !s.internal()).count() as u32
    }
}

/// Reads `docker buildx build --progress=plain`: `#5 [2/4] RUN make`, its output lines, then `#5 DONE 3.1s`,
/// `#5 CACHED` or `#5 ERROR: …`.
pub fn build_progress(lines: &[String]) -> BuildProgress {
    let mut progress = BuildProgress::default();
    let mut error_block = false;
    for line in lines {
        let trimmed = line.trim_end();
        if let Some(rest) = trimmed.strip_prefix('#') {
            let Some((id, body)) = rest.split_once(' ') else { continue };
            let Ok(id) = id.parse::<u32>() else { continue };
            if id == 0 {
                continue;
            }
            let index = match progress.steps.iter().position(|s| s.id == id) {
                Some(i) => i,
                None => {
                    progress.steps.push(BuildStep { id, name: body.to_string(), state: StepState::Running, seconds: None, output: Vec::new() });
                    continue;
                }
            };
            let step = &mut progress.steps[index];
            if let Some(time) = body.strip_prefix("DONE ") {
                step.state = StepState::Done;
                step.seconds = time.trim_end_matches('s').parse().ok();
            } else if body == "CACHED" {
                step.state = StepState::Cached;
            } else if let Some(message) = body.strip_prefix("ERROR: ") {
                step.state = StepState::Failed;
                step.output.push(message.to_string());
            } else if body == "CANCELED" {
                step.state = StepState::Failed;
            } else {
                // `#7 0.512 added 120 packages` carries the time since the step started.
                let text = match body.split_once(' ') {
                    Some((t, text)) if t.parse::<f64>().is_ok() => text,
                    _ => body,
                };
                step.output.push(text.to_string());
            }
        } else if let Some(message) = trimmed.strip_prefix("ERROR: ") {
            progress.error = message.to_string();
            error_block = false;
        } else if trimmed == "------" {
            error_block = !error_block;
        } else if !error_block && progress.error.is_empty() && trimmed.starts_with("error: ") {
            progress.error = trimmed["error: ".len()..].to_string();
        }
    }
    progress
}

// ---------- Dockerfile ----------

/// Named stages (`FROM node:22 AS deps`) and build arguments (`ARG NODE_ENV=production`) of a Dockerfile.
pub fn dockerfile_info(text: &str) -> (Vec<String>, Vec<KeyValue>) {
    let mut stages = Vec::new();
    let mut args: Vec<KeyValue> = Vec::new();
    let mut logical = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('#') && logical.is_empty() {
            continue;
        }
        if let Some(head) = line.strip_suffix('\\') {
            logical.push_str(head);
            logical.push(' ');
            continue;
        }
        logical.push_str(line);
        let instruction = std::mem::take(&mut logical);
        let mut words = instruction.split_whitespace();
        let Some(keyword) = words.next() else { continue };
        let rest: Vec<&str> = words.collect();
        if keyword.eq_ignore_ascii_case("FROM") {
            let plain: Vec<&str> = rest.iter().copied().filter(|w| !w.starts_with("--")).collect();
            if let [_, as_kw, name, ..] = plain.as_slice() {
                if as_kw.eq_ignore_ascii_case("AS") && !stages.iter().any(|s| s == name) {
                    stages.push(name.to_string());
                }
            }
        } else if keyword.eq_ignore_ascii_case("ARG") {
            for word in rest {
                let (key, value) = word.split_once('=').unwrap_or((word, ""));
                let value = value.trim_matches('"').trim_matches('\'');
                if !key.is_empty() && !args.iter().any(|a| a.key == key) {
                    args.push(KeyValue { key: key.to_string(), value: value.to_string() });
                }
            }
        }
    }
    (stages, args)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(text: &str) -> Vec<String> {
        text.lines().map(str::to_string).collect()
    }

    #[test]
    fn projects_stay_listed_as_down_while_their_files_exist() {
        let project = |name: &str, file: &str, available: bool| ComposeProject {
            name: name.into(),
            config_files: vec![file.into()],
            files_available: available,
            services: vec!["web".into()],
            ..Default::default()
        };
        let mut known = Vec::new();
        let live = vec![project("shop", "C:/shop/compose.yaml", true), project("remote", "/srv/remote/compose.yaml", false)];
        let (list, changed) = remember_projects(live, &mut known, |_| true);
        assert!(changed && list.iter().all(|p| !p.down));
        assert_eq!(known.iter().map(|k| k.name.as_str()).collect::<Vec<_>>(), ["shop"], "only projects with their files here are remembered");

        let (list, changed) = remember_projects(Vec::new(), &mut known, |_| true);
        assert!(!changed);
        assert_eq!((list[0].name.as_str(), list[0].down, list[0].services.clone()), ("shop", true, vec!["web".to_string()]));

        let (list, changed) = remember_projects(Vec::new(), &mut known, |_| false);
        assert!(changed && list.is_empty() && known.is_empty(), "a project whose files are gone is forgotten");
    }

    #[test]
    fn compose_progress_keeps_the_latest_status_of_each_resource() {
        let out = compose_progress(&lines(
            " web Pulling\n web Pulled\n Network shop_default  Creating\n Network shop_default  Created\n Volume shop_data  Creating\n \
             Volume shop_data  Created\n Container shop-db-1  Creating\n Container shop-db-1  Created\n Container shop-db-1  Starting\n \
             Container shop-db-1  Started\n Container shop-db-1  Waiting\n Container shop-db-1  Healthy\n Container shop-web-1  Starting\n \
             Container shop-web-1  Error response from daemon: port is already allocated\nsome unrelated line",
        ));
        let summary: Vec<(&str, &str, ResourceState)> = out.iter().map(|r| (r.kind.as_str(), r.name.as_str(), r.state)).collect();
        assert_eq!(
            summary,
            [
                ("Service", "web", ResourceState::Done),
                ("Network", "shop_default", ResourceState::Done),
                ("Volume", "shop_data", ResourceState::Done),
                ("Container", "shop-db-1", ResourceState::Done),
                ("Container", "shop-web-1", ResourceState::Failed),
            ]
        );
        assert_eq!(out[3].status, "Healthy");
    }

    #[test]
    fn build_progress_reads_steps_cache_hits_timings_and_errors() {
        let p = build_progress(&lines(
            "#0 building with \"default\" instance using docker driver\n\n#1 [internal] load build definition from Dockerfile\n\
             #1 transferring dockerfile: 312B done\n#1 DONE 0.0s\n\n#5 [1/4] FROM docker.io/library/node:22-alpine@sha256:abc\n#5 CACHED\n\n\
             #7 [3/4] RUN npm ci\n#7 0.512 added 120 packages in 3s\n#7 DONE 3.8s\n\n#8 [4/4] RUN npm run build\n#8 1.204 error TS2304\n\
             #8 ERROR: process \"/bin/sh -c npm run build\" did not complete successfully: exit code: 2\n------\n > [4/4] RUN npm run build:\n\
             ------\nERROR: failed to solve: process \"/bin/sh -c npm run build\" did not complete successfully: exit code: 2",
        ));
        let states: Vec<(u32, StepState)> = p.steps.iter().map(|s| (s.id, s.state)).collect();
        assert_eq!(states, [(1, StepState::Done), (5, StepState::Cached), (7, StepState::Done), (8, StepState::Failed)]);
        assert_eq!(p.steps[2].seconds, Some(3.8));
        assert_eq!(p.steps[2].output, ["added 120 packages in 3s"]);
        assert!(p.steps[0].internal() && !p.steps[1].internal());
        assert_eq!((p.instructions(), p.cached()), (3, 1));
        assert!(p.error.starts_with("failed to solve"));
    }

    #[test]
    fn dockerfile_info_finds_stages_and_arguments() {
        let (stages, args) = dockerfile_info(
            "# syntax=docker/dockerfile:1\nARG NODE_VERSION=22\nFROM --platform=$BUILDPLATFORM node:${NODE_VERSION}-alpine AS deps\n\
             ARG NPM_TOKEN\nRUN npm ci \\\n  --omit=dev\nfrom deps as build\nARG NODE_ENV=\"production\" BUILD_ID\nFROM nginx:1.27\n",
        );
        assert_eq!(stages, ["deps", "build"]);
        let args: Vec<(&str, &str)> = args.iter().map(|a| (a.key.as_str(), a.value.as_str())).collect();
        assert_eq!(args, [("NODE_VERSION", "22"), ("NPM_TOKEN", ""), ("NODE_ENV", "production"), ("BUILD_ID", "")]);
    }
}
