//! Docker Compose projects and image builds. Containers carry their Compose project in labels, so projects are found
//! through the Engine API; changing them, and building images, runs the real CLI, like the builders do.

use crate::builders::docker_cmd;
use crate::client::Engine;
use anyhow::{anyhow, Result};
use bollard::query_parameters as qp;
use cd_models::{BuildSpec, ComposeDeploy, ComposeFile, ComposePreview, ComposePreviewService, ComposeProject, DockerfileInfo};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::process::Command;

const PROJECT: &str = "com.docker.compose.project";
const SERVICE: &str = "com.docker.compose.service";
const WORKING_DIR: &str = "com.docker.compose.project.working_dir";
const CONFIG_FILES: &str = "com.docker.compose.project.config_files";
const ENV_FILE: &str = "com.docker.compose.project.environment_file";
const ONEOFF: &str = "com.docker.compose.oneoff";
const MAX_FILE: u64 = 1024 * 1024;

fn split_list(value: Option<&String>) -> Vec<String> {
    value.map(|v| v.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect()).unwrap_or_default()
}

pub async fn projects(engine: &Engine) -> Result<Vec<ComposeProject>> {
    let mut filters: HashMap<String, Vec<String>> = HashMap::new();
    filters.insert("label".to_string(), vec![PROJECT.to_string()]);
    let opts = qp::ListContainersOptionsBuilder::default().all(true).filters(&filters).build();
    let list = engine.docker().list_containers(Some(opts)).await?;
    let mut by_name: BTreeMap<String, ComposeProject> = BTreeMap::new();
    for c in list {
        let labels = c.labels.unwrap_or_default();
        // `docker compose run` leaves one-off containers that are not part of the application.
        if labels.get(ONEOFF).is_some_and(|v| v.eq_ignore_ascii_case("true")) {
            continue;
        }
        let Some(name) = labels.get(PROJECT) else { continue };
        let project = by_name.entry(name.clone()).or_insert_with(|| ComposeProject { name: name.clone(), ..Default::default() });
        if project.working_dir.is_empty() {
            project.working_dir = labels.get(WORKING_DIR).cloned().unwrap_or_default();
        }
        if project.config_files.is_empty() {
            project.config_files = split_list(labels.get(CONFIG_FILES));
        }
        if project.env_files.is_empty() {
            project.env_files = split_list(labels.get(ENV_FILE));
        }
        if let Some(service) = labels.get(SERVICE) {
            if !project.services.contains(service) {
                project.services.push(service.clone());
            }
        }
    }
    let mut out: Vec<ComposeProject> = by_name.into_values().collect();
    for project in &mut out {
        project.services.sort();
        project.files_available = !project.config_files.is_empty() && project.config_files.iter().all(|f| Path::new(f).is_file());
    }
    Ok(out)
}

pub fn read_files(project: &ComposeProject) -> Vec<ComposeFile> {
    project.config_files.iter().map(|path| ComposeFile { path: path.clone(), content: read_capped(Path::new(path)).unwrap_or_default() }).collect()
}

fn read_capped(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_FILE {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

fn base(context: &str) -> Command {
    let mut cmd = docker_cmd(context);
    cmd.args(["compose", "--ansi", "never", "--progress", "plain"]);
    cmd
}

/// `docker compose` for a running project: by name alone, or from its files when the action needs them.
pub fn project_command(context: &str, project: &ComposeProject, with_files: bool) -> Command {
    let mut cmd = base(context);
    if with_files {
        for file in &project.config_files {
            cmd.arg("-f").arg(file);
        }
        for env in &project.env_files {
            cmd.arg("--env-file").arg(env);
        }
        if !project.working_dir.is_empty() {
            cmd.arg("--project-directory").arg(&project.working_dir);
        }
    }
    cmd.arg("-p").arg(&project.name);
    cmd
}

/// The arguments of a project action, and whether it needs the project's compose files.
pub fn action_args(action: &str, services: &[String], replicas: Option<u32>) -> Result<(Vec<String>, bool)> {
    let (args, files): (&[&str], bool) = match action {
        "start" => (&["start"], false),
        "stop" => (&["stop"], false),
        "restart" => (&["restart"], false),
        "pause" => (&["pause"], false),
        "unpause" => (&["unpause"], false),
        "down" => (&["down", "--remove-orphans"], false),
        "down_volumes" => (&["down", "--remove-orphans", "--volumes"], false),
        "up" => (&["up", "--detach", "--remove-orphans"], true),
        "recreate" => (&["up", "--detach", "--force-recreate"], true),
        "pull" => (&["pull"], true),
        "build" => (&["build"], true),
        "scale" => (&["up", "--detach", "--no-recreate"], true),
        _ => return Err(anyhow!("Unknown Compose action {action}.")),
    };
    let mut out: Vec<String> = args.iter().map(|a| a.to_string()).collect();
    if action == "scale" {
        let service = services.first().ok_or_else(|| anyhow!("Choose the service to scale."))?;
        out.push("--scale".into());
        out.push(format!("{service}={}", replicas.unwrap_or(1)));
    }
    out.extend(services.iter().cloned());
    Ok((out, files))
}

/// Compose's rule for project names, which also keeps them safe as folder names.
pub fn valid_project_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

fn file_command(context: &str, file: &str, spec: &ComposeDeploy) -> Command {
    let mut cmd = base(context);
    cmd.arg("-f").arg(file);
    if !spec.env_file.trim().is_empty() {
        cmd.arg("--env-file").arg(spec.env_file.trim());
    }
    if !spec.project.is_empty() {
        cmd.arg("-p").arg(&spec.project);
    }
    cmd
}

/// `docker compose up` for a file, with the options of the deploy dialog.
pub fn deploy_command(context: &str, file: &str, spec: &ComposeDeploy) -> Command {
    let mut cmd = file_command(context, file, spec);
    cmd.args(["up", "--detach"]);
    if matches!(spec.pull.as_str(), "always" | "missing" | "never") {
        cmd.args(["--pull", &spec.pull]);
    }
    if spec.build {
        cmd.arg("--build");
    }
    if spec.remove_orphans {
        cmd.arg("--remove-orphans");
    }
    if spec.wait {
        cmd.arg("--wait");
    }
    cmd
}

async fn output(mut cmd: Command) -> Result<Vec<u8>> {
    use std::process::Stdio;
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let out = tokio::time::timeout(Duration::from_secs(60), cmd.output())
        .await
        .map_err(|_| anyhow!("docker compose did not answer within a minute."))?
        .map_err(|e| if e.kind() == std::io::ErrorKind::NotFound { anyhow!("The Docker CLI was not found.") } else { anyhow!("{e}") })?;
    if !out.status.success() {
        let text = String::from_utf8_lossy(&out.stderr);
        let text = text.trim();
        return Err(anyhow!("{}", if text.is_empty() { "docker compose config failed." } else { text }.chars().take(4000).collect::<String>()));
    }
    Ok(out.stdout)
}

/// Validates a compose file and resolves it the way `up` would, without changing anything.
pub async fn preview(context: &str, file: &str, spec: &ComposeDeploy) -> Result<ComposePreview> {
    let mut json_cmd = file_command(context, file, spec);
    json_cmd.args(["config", "--format", "json"]);
    let json: Value = serde_json::from_slice(&output(json_cmd).await?)?;
    let mut yaml_cmd = file_command(context, file, spec);
    yaml_cmd.arg("config");
    let normalized = String::from_utf8_lossy(&output(yaml_cmd).await?).to_string();
    Ok(preview_from_json(&json, normalized))
}

pub fn preview_from_json(json: &Value, normalized: String) -> ComposePreview {
    let keys = |v: &Value| v.as_object().map(|m| m.keys().cloned().collect::<Vec<_>>()).unwrap_or_default();
    let services = json["services"]
        .as_object()
        .map(|services| {
            services
                .iter()
                .map(|(name, s)| ComposePreviewService {
                    name: name.clone(),
                    image: s["image"].as_str().unwrap_or_default().to_string(),
                    build: !s["build"].is_null(),
                    ports: s["ports"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|p| match (p["published"].as_str().map(str::to_string).or_else(|| p["published"].as_u64().map(|n| n.to_string())), p["target"].as_u64()) {
                            (Some(published), Some(target)) => format!("{published}:{target}"),
                            (None, Some(target)) => target.to_string(),
                            _ => p.as_str().unwrap_or_default().to_string(),
                        })
                        .collect(),
                    depends_on: match &s["depends_on"] {
                        Value::Object(m) => m.keys().cloned().collect(),
                        Value::Array(a) => a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect(),
                        _ => Vec::new(),
                    },
                    replicas: s["deploy"]["replicas"].as_u64().unwrap_or(1) as u32,
                })
                .collect()
        })
        .unwrap_or_default();
    ComposePreview {
        project: json["name"].as_str().unwrap_or_default().to_string(),
        services,
        networks: keys(&json["networks"]),
        volumes: keys(&json["volumes"]),
        normalized,
    }
}

pub fn dockerfile_path(spec: &BuildSpec) -> PathBuf {
    let file = if spec.dockerfile.trim().is_empty() { "Dockerfile" } else { spec.dockerfile.trim() };
    let path = Path::new(file);
    if path.is_absolute() { path.to_path_buf() } else { Path::new(&spec.context).join(path) }
}

pub fn dockerfile_info(spec: &BuildSpec) -> DockerfileInfo {
    let path = dockerfile_path(spec);
    let text = read_capped(&path);
    let (stages, args) = text.as_deref().map(cd_models::dockerfile_info).unwrap_or_default();
    DockerfileInfo { path: path.to_string_lossy().to_string(), exists: text.is_some(), stages, args }
}

/// `docker buildx build` with plain progress, loading a single-platform result into the engine.
pub fn build_command(context: &str, spec: &BuildSpec, metadata: &Path) -> Command {
    let mut cmd = docker_cmd(context);
    cmd.args(["buildx", "build", "--progress=plain"]);
    if !spec.builder.trim().is_empty() {
        cmd.args(["--builder", spec.builder.trim()]);
    }
    cmd.arg("--file").arg(dockerfile_path(spec));
    for tag in spec.tags.iter().map(|t| t.trim()).filter(|t| !t.is_empty()) {
        cmd.args(["--tag", tag]);
    }
    for arg in spec.build_args.iter().filter(|a| !a.key.trim().is_empty()) {
        cmd.arg("--build-arg").arg(format!("{}={}", arg.key.trim(), arg.value));
    }
    if !spec.target.trim().is_empty() {
        cmd.args(["--target", spec.target.trim()]);
    }
    let platforms: Vec<&str> = spec.platforms.iter().map(|p| p.trim()).filter(|p| !p.is_empty()).collect();
    if !platforms.is_empty() {
        cmd.arg("--platform").arg(platforms.join(","));
    }
    if spec.no_cache {
        cmd.arg("--no-cache");
    }
    if spec.pull {
        cmd.arg("--pull");
    }
    // The engine's image store takes one platform; a multi-platform result stays in the build cache.
    if platforms.len() <= 1 {
        cmd.arg("--load");
    }
    cmd.arg("--metadata-file").arg(metadata);
    cmd.arg(&spec.context);
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(cmd: &Command) -> Vec<String> {
        cmd.as_std().get_args().map(|a| a.to_string_lossy().to_string()).collect()
    }

    #[test]
    fn actions_that_change_the_application_need_its_files() {
        assert_eq!(action_args("stop", &[], None).unwrap(), (vec!["stop".to_string()], false));
        assert_eq!(action_args("up", &["web".into()], None).unwrap().1, true);
        let (scale, files) = action_args("scale", &["api".into()], Some(3)).unwrap();
        assert!(files);
        assert_eq!(scale, ["up", "--detach", "--no-recreate", "--scale", "api=3", "api"]);
        assert!(action_args("scale", &[], Some(2)).is_err());
        assert!(action_args("rm -rf", &[], None).is_err());
    }

    #[test]
    fn project_commands_name_the_project_and_its_files() {
        let project = ComposeProject {
            name: "shop".into(),
            working_dir: r"C:\src\shop".into(),
            config_files: vec![r"C:\src\shop\compose.yaml".into()],
            env_files: vec![r"C:\src\shop\.env".into()],
            ..Default::default()
        };
        let by_name = args(&project_command("default", &project, false));
        assert_eq!(by_name, ["compose", "--ansi", "never", "--progress", "plain", "-p", "shop"]);
        let with_files = args(&project_command("default", &project, true));
        assert!(with_files.windows(2).any(|w| w == ["-f", r"C:\src\shop\compose.yaml"]));
        assert!(with_files.windows(2).any(|w| w == ["--project-directory", r"C:\src\shop"]));
        assert!(with_files.windows(2).any(|w| w == ["--env-file", r"C:\src\shop\.env"]));
    }

    #[test]
    fn project_names_follow_compose_rules() {
        assert!(valid_project_name("shop") && valid_project_name("my_app-2"));
        assert!(!valid_project_name("Shop") && !valid_project_name("-x") && !valid_project_name("") && !valid_project_name("../x"));
    }

    #[test]
    fn deploy_and_build_commands_carry_the_chosen_options() {
        let spec = ComposeDeploy { project: "shop".into(), pull: "always".into(), build: true, remove_orphans: true, wait: true, ..Default::default() };
        let deploy = args(&deploy_command("default", "compose.yaml", &spec));
        assert_eq!(&deploy[5..], ["-f", "compose.yaml", "-p", "shop", "up", "--detach", "--pull", "always", "--build", "--remove-orphans", "--wait"]);

        let build = BuildSpec {
            context: "app".into(),
            tags: vec!["shop-web:dev".into(), " ".into()],
            build_args: vec![cd_models::KeyValue { key: "NODE_ENV".into(), value: "production".into() }],
            target: "runtime".into(),
            platforms: vec!["linux/amd64".into(), "linux/arm64".into()],
            no_cache: true,
            ..Default::default()
        };
        let cmd = args(&build_command("default", &build, Path::new("meta.json")));
        assert!(cmd.windows(2).any(|w| w == ["--tag", "shop-web:dev"]));
        assert!(cmd.windows(2).any(|w| w == ["--build-arg", "NODE_ENV=production"]));
        assert!(cmd.windows(2).any(|w| w == ["--platform", "linux/amd64,linux/arm64"]));
        assert!(cmd.contains(&"--no-cache".to_string()) && !cmd.contains(&"--load".to_string()));
        assert_eq!(cmd.last().map(String::as_str), Some("app"));
        assert_eq!(dockerfile_path(&build), Path::new("app").join("Dockerfile"));
    }

    #[test]
    fn previews_list_services_ports_and_dependencies() {
        let json: Value = serde_json::json!({
            "name": "shop",
            "services": {
                "web": {"build": {"context": "."}, "ports": [{"target": 3000, "published": "8080", "protocol": "tcp"}], "depends_on": {"api": {"condition": "service_started"}}},
                "api": {"image": "ghcr.io/acme/shop-api:2.4.1", "deploy": {"replicas": 2}}
            },
            "networks": {"default": {}},
            "volumes": {"data": {}}
        });
        let p = preview_from_json(&json, String::new());
        assert_eq!(p.project, "shop");
        let web = p.services.iter().find(|s| s.name == "web").unwrap();
        assert!(web.build && web.ports == ["8080:3000"] && web.depends_on == ["api"]);
        assert_eq!(p.services.iter().find(|s| s.name == "api").unwrap().replicas, 2);
        assert_eq!((p.networks, p.volumes), (vec!["default".to_string()], vec!["data".to_string()]));
    }
}
