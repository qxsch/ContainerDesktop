//! Demo Compose applications and image builds. Operations print what the real CLI prints with `--progress plain`, a
//! line at a time, and change the demo engine when they finish.

use crate::demo::{self, arg_str, emit, ok, with, DemoEngine};
use crate::demo_create::sleep;
use cd_models::*;
use serde_json::Value;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};

const SHOP: &str = r"C:\Users\demo\src\shop";
const MONITORING: &str = "/home/demo/monitoring";

const SHOP_YAML: &str = r#"name: shop

services:
  web:
    build:
      context: ./web
      target: runtime
    image: ghcr.io/acme/shop-web:2.4.1
    ports:
      - "8080:3000"
    environment:
      API_URL: http://api:8080
    depends_on:
      - api

  api:
    image: ghcr.io/acme/shop-api:2.4.1
    ports:
      - "8081:8080"
    environment:
      DATABASE_URL: postgres://shop:${DB_PASSWORD}@db:5432/shop
      REDIS_URL: redis://redis:6379
    depends_on:
      db:
        condition: service_healthy
      redis:
        condition: service_started

  db:
    image: postgres:17-alpine
    environment:
      POSTGRES_USER: shop
      POSTGRES_PASSWORD: ${DB_PASSWORD}
    volumes:
      - pgdata:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD", "pg_isready", "-U", "shop"]
      interval: 5s

  redis:
    image: redis:7.4-alpine   # cache only, no persistence needed
    volumes:
      - redis:/data

volumes:
  pgdata:
  redis:
"#;

const TODO_YAML: &str = r#"services:
  web:
    build: ./web
    ports:
      - "5173:80"
    depends_on:
      - api
  api:
    image: node:22-alpine
    command: node server.js
    ports:
      - "4000:4000"
    depends_on:
      - db
  db:
    image: postgres:17-alpine
    volumes:
      - data:/var/lib/postgresql/data
volumes:
  data:
"#;

struct Deployed {
    dir: String,
    file: String,
    yaml: String,
}

thread_local! {
    static NEXT: Cell<u64> = const { Cell::new(1) };
    static CANCELLED: RefCell<HashSet<String>> = RefCell::new(HashSet::new());
    static DEPLOYED: RefCell<HashMap<String, Deployed>> = RefCell::new(HashMap::new());
    static HISTORY: RefCell<Option<Vec<BuildRecord>>> = const { RefCell::new(None) };
    static KNOWN: RefCell<Vec<ComposeProject>> = const { RefCell::new(Vec::new()) };
}

fn now_secs() -> i64 {
    (js_sys::Date::now() / 1000.0) as i64
}

fn next_id(prefix: &str) -> String {
    let n = NEXT.with(|c| {
        let n = c.get();
        c.set(n + 1);
        n
    });
    format!("{prefix}-demo-{n}")
}

fn hex(n: usize) -> String {
    (0..n).map(|_| char::from_digit((demo::rnd() * 16.0) as u32 % 16, 16).unwrap_or('0')).collect()
}

type Script = Vec<(i32, String)>;

/// Plays `script` as operation output, then lets `finish` change the engine and decide how it ended.
fn play(id: String, script: Script, finish: impl FnOnce(DemoEngine, bool, &[String]) -> Result<(), String> + 'static) {
    let engine = DemoEngine::current();
    leptos::task::spawn_local(async move {
        let started = js_sys::Date::now();
        let mut lines = Vec::new();
        let mut cancelled = false;
        for (delay, line) in script {
            sleep(delay).await;
            if CANCELLED.with(|c| c.borrow().contains(&id)) {
                cancelled = true;
                break;
            }
            lines.push(line.clone());
            emit(events::OPERATION, &OperationOutput { op_id: id.clone(), lines: vec![line], done: None });
        }
        let result = finish(engine, cancelled, &lines);
        CANCELLED.with(|c| c.borrow_mut().remove(&id));
        let done = OperationResult {
            success: !cancelled && result.is_ok(),
            cancelled,
            error: result.err().unwrap_or_default(),
            duration_ms: (js_sys::Date::now() - started) as u64,
        };
        emit(events::OPERATION, &OperationOutput { op_id: id, lines: Vec::new(), done: Some(done) });
        emit(events::CHANGED, &());
    });
}

// ---------- Compose projects ----------

fn file_exists(path: &str) -> bool {
    path.starts_with(SHOP) || DEPLOYED.with(|d| d.borrow().values().any(|x| x.file == path))
}

fn projects() -> Vec<ComposeProject> {
    let live = live_projects();
    KNOWN.with(|k| remember_projects(live, &mut k.borrow_mut(), file_exists).0)
}

fn live_projects() -> Vec<ComposeProject> {
    let mut by_name: BTreeMap<String, Vec<String>> = BTreeMap::new();
    with(|d| {
        for c in d.containers.iter().filter(|c| !c.is_s2s) {
            if let (Some(p), Some(s)) = (&c.compose_project, &c.compose_service) {
                let services = by_name.entry(p.clone()).or_default();
                if !services.contains(s) {
                    services.push(s.clone());
                }
            }
        }
    });
    by_name
        .into_iter()
        .map(|(name, mut services)| {
            services.sort();
            let deployed = DEPLOYED.with(|d| d.borrow().get(&name).map(|d| (d.dir.clone(), d.file.clone())));
            let (working_dir, file, available, env) = match (name.as_str(), deployed) {
                (_, Some((dir, file))) => (dir, file, true, Vec::new()),
                ("shop", None) => (SHOP.to_string(), format!(r"{SHOP}\compose.yaml"), true, vec![format!(r"{SHOP}\.env")]),
                _ => (format!("{MONITORING}"), format!("{MONITORING}/compose.yaml"), false, Vec::new()),
            };
            ComposeProject { name, working_dir, config_files: vec![file], env_files: env, files_available: available, services, down: false }
        })
        .collect()
}

fn members(engine: DemoEngine, project: &str, services: &[String]) -> Vec<ContainerSummary> {
    engine.with(|d| {
        d.containers
            .iter()
            .filter(|c| c.compose_project.as_deref() == Some(project))
            .filter(|c| services.is_empty() || c.compose_service.as_ref().is_some_and(|s| services.contains(s)))
            .cloned()
            .collect()
    })
}

fn steps(script: &mut Script, names: &[String], kind: &str, working: &str, done: &str) {
    for n in names {
        script.push((90, format!(" {kind} {n}  {working}")));
    }
    for n in names {
        script.push((260 + (demo::rnd() * 380.0) as i32, format!(" {kind} {n}  {done}")));
    }
}

fn act_all(engine: DemoEngine, ids: &[String], action: ContainerAction) -> Result<(), String> {
    for id in ids {
        demo::action(engine, id, action)?;
    }
    Ok(())
}

fn new_container(project: &str, service: &str, index: usize, image: &str, ports: Vec<PortMapping>) -> ContainerSummary {
    ContainerSummary {
        id: format!("{}{}", hex(12), "0123456789abcdef".repeat(4)).chars().take(64).collect(),
        name: format!("{project}-{service}-{index}"),
        image: image.to_string(),
        image_id: format!("sha256:{}", hex(12)),
        command: "\"docker-entrypoint.sh\"".into(),
        created: now_secs(),
        state: "running".into(),
        status: "Up Less than a second".into(),
        ports,
        compose_project: Some(project.to_string()),
        compose_service: Some(service.to_string()),
        is_devcontainer: false,
        is_s2s: false,
    }
}

fn pull_lines(script: &mut Script, service: &str) {
    script.push((120, format!(" {service} Pulling")));
    let layers: Vec<String> = (0..3).map(|_| hex(12)).collect();
    for l in &layers {
        script.push((80, format!(" {l} Pulling fs layer")));
    }
    for l in &layers {
        script.push((240, format!(" {l} Download complete")));
    }
    script.push((200, format!(" {service} Pulled")));
}

fn compose_action(args: &Value) -> Result<String, String> {
    let project = arg_str(args, "project");
    let action = arg_str(args, "action");
    let services: Vec<String> = args.get("services").and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default();
    let replicas = args.get("replicas").and_then(Value::as_u64).unwrap_or(1) as usize;
    let info = projects().into_iter().find(|p| p.name == project).ok_or_else(|| format!("The Compose project {project} has no containers."))?;
    let needs_files = matches!(action.as_str(), "up" | "recreate" | "pull" | "build" | "scale");
    if needs_files && !info.files_available {
        return Err(format!("This action needs the project's compose file, which is not on this machine ({}).", info.config_files[0]));
    }
    if info.down && !needs_files {
        return Err(format!("{project} is down. Bring it up first."));
    }
    if info.down && action == "up" {
        let file = info.config_files[0].clone();
        let (yaml, dir) = match DEPLOYED.with(|d| d.borrow().get(&project).map(|d| (d.yaml.clone(), d.dir.clone()))) {
            Some(found) => found,
            None => (SHOP_YAML.to_string(), info.working_dir.clone()),
        };
        let spec = ComposeDeploy { project: project.clone(), file: file.clone(), pull: "missing".into(), remove_orphans: true, ..Default::default() };
        return deploy_with(&spec, yaml, file, dir);
    }
    let list = members(DemoEngine::current(), &project, &services);
    let names: Vec<String> = list.iter().map(|c| c.name.clone()).collect();
    let ids: Vec<String> = list.iter().map(|c| c.id.clone()).collect();
    let running: Vec<String> = list.iter().filter(|c| c.is_running()).map(|c| c.name.clone()).collect();
    let mut script: Script = Vec::new();
    let id = next_id("compose");
    match action.as_str() {
        "stop" => steps(&mut script, &running, "Container", "Stopping", "Stopped"),
        "start" => steps(&mut script, &names, "Container", "Starting", "Started"),
        "restart" => steps(&mut script, &names, "Container", "Restarting", "Started"),
        "pause" => steps(&mut script, &running, "Container", "Pausing", "Paused"),
        "unpause" => steps(&mut script, &names, "Container", "Unpausing", "Unpaused"),
        "recreate" => {
            steps(&mut script, &names, "Container", "Recreate", "Recreated");
            steps(&mut script, &names, "Container", "Starting", "Started");
        }
        "up" => {
            for c in &list {
                if c.is_running() {
                    script.push((140, format!(" Container {}  Running", c.name)));
                } else {
                    script.push((120, format!(" Container {}  Starting", c.name)));
                    script.push((420, format!(" Container {}  Started", c.name)));
                }
            }
        }
        "pull" => {
            for s in &info.services {
                pull_lines(&mut script, s);
            }
        }
        "build" => {
            script.push((150, " web Building".into()));
            for line in build_script(&BuildSpec { context: format!(r"{SHOP}\web"), tags: vec!["ghcr.io/acme/shop-web:2.4.1".into()], ..Default::default() }, true, false) {
                script.push((line.0 / 3, line.1));
            }
            script.push((200, " web Built".into()));
        }
        "down" | "down_volumes" => {
            steps(&mut script, &running, "Container", "Stopping", "Stopped");
            steps(&mut script, &names, "Container", "Removing", "Removed");
            let net = format!("{project}_default");
            script.push((120, format!(" Network {net}  Removing")));
            script.push((300, format!(" Network {net}  Removed")));
            if action == "down_volumes" {
                let vols: Vec<String> = with(|d| d.volumes.iter().filter(|v| v.compose_project.as_deref() == Some(project.as_str())).map(|v| v.name.clone()).collect());
                steps(&mut script, &vols, "Volume", "Removing", "Removed");
            }
        }
        "scale" => {
            let service = services.first().cloned().ok_or("Choose the service to scale.")?;
            let current = list.len();
            if replicas > current {
                let new: Vec<String> = (current + 1..=replicas).map(|i| format!("{project}-{service}-{i}")).collect();
                for c in &list {
                    script.push((120, format!(" Container {}  Running", c.name)));
                }
                steps(&mut script, &new, "Container", "Creating", "Created");
                steps(&mut script, &new, "Container", "Starting", "Started");
            } else {
                let gone: Vec<String> = names.iter().skip(replicas).cloned().collect();
                steps(&mut script, &gone, "Container", "Stopping", "Stopped");
                steps(&mut script, &gone, "Container", "Removing", "Removed");
            }
        }
        other => return Err(format!("Unknown Compose action {other}.")),
    }
    let (p, a, svc) = (project.clone(), action.clone(), services.clone());
    play(id.clone(), script, move |engine, cancelled, _| {
        if cancelled {
            return Ok(());
        }
        match a.as_str() {
            "stop" => act_all(engine, &ids, ContainerAction::Stop)?,
            "start" | "up" | "restart" | "recreate" => act_all(engine, &ids, ContainerAction::Start)?,
            "pause" => act_all(engine, &ids, ContainerAction::Pause)?,
            "unpause" => act_all(engine, &ids, ContainerAction::Unpause)?,
            "down" | "down_volumes" => {
                act_all(engine, &ids, ContainerAction::Remove)?;
                engine.with(|d| {
                    d.networks.retain(|n| n.compose_project.as_deref() != Some(p.as_str()));
                    if a == "down_volumes" {
                        d.volumes.retain(|v| v.compose_project.as_deref() != Some(p.as_str()));
                    }
                });
            }
            "scale" => {
                let service = svc.first().cloned().unwrap_or_default();
                let list = members(engine, &p, &svc);
                if replicas > list.len() {
                    let template = list.first().cloned();
                    engine.with(|d| {
                        for i in list.len() + 1..=replicas {
                            let image = template.as_ref().map(|t| t.image.clone()).unwrap_or_default();
                            d.containers.push(new_container(&p, &service, i, &image, Vec::new()));
                        }
                    });
                } else {
                    let gone: Vec<String> = list.iter().skip(replicas).map(|c| c.id.clone()).collect();
                    act_all(engine, &gone, ContainerAction::Remove)?;
                }
            }
            _ => {}
        }
        Ok(())
    });
    ok(id)
}

// ---------- Deploy ----------

/// Just enough YAML for the demo: the services with their image, build, ports, dependencies and replicas.
fn parse(yaml: &str, project: &str) -> Result<ComposePreview, String> {
    let mut preview = ComposePreview { project: project.to_string(), normalized: format!("name: {project}\n{yaml}"), ..Default::default() };
    let mut section = String::new();
    let mut field = String::new();
    for raw in yaml.lines() {
        let line = raw.split(" #").next().unwrap_or_default().trim_end();
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let text = line.trim();
        if indent == 0 {
            section = text.trim_end_matches(':').to_string();
            if !matches!(section.as_str(), "services" | "volumes" | "networks" | "name" | "configs" | "secrets") && !section.starts_with("name:") && !section.starts_with("x-") {
                return Err(format!("yaml: (root) additional property {section} is not allowed"));
            }
            continue;
        }
        match section.as_str() {
            "services" if indent == 2 => preview.services.push(ComposePreviewService { name: text.trim_end_matches(':').to_string(), replicas: 1, ..Default::default() }),
            "services" => {
                let Some(service) = preview.services.last_mut() else { continue };
                if indent == 4 {
                    let (key, value) = text.split_once(':').map(|(k, v)| (k.trim(), v.trim())).unwrap_or((text, ""));
                    field = key.to_string();
                    match key {
                        "image" => service.image = value.trim_matches('"').to_string(),
                        "build" => service.build = true,
                        "depends_on" if value.starts_with('[') => service.depends_on = value.trim_matches(['[', ']']).split(',').map(|s| s.trim().to_string()).collect(),
                        _ => {}
                    }
                } else if let Some(item) = text.strip_prefix("- ") {
                    match field.as_str() {
                        "ports" => service.ports.push(item.trim_matches('"').to_string()),
                        "depends_on" => service.depends_on.push(item.to_string()),
                        _ => {}
                    }
                } else if indent == 6 && field == "depends_on" {
                    service.depends_on.push(text.trim_end_matches(':').to_string());
                } else if field == "deploy" && text.starts_with("replicas:") {
                    service.replicas = text["replicas:".len()..].trim().parse().unwrap_or(1);
                }
            }
            "volumes" if indent == 2 => preview.volumes.push(text.trim_end_matches(':').to_string()),
            "networks" if indent == 2 => preview.networks.push(text.trim_end_matches(':').to_string()),
            _ => {}
        }
    }
    if preview.services.is_empty() {
        return Err("no service selected".into());
    }
    if let Some(s) = preview.services.iter().find(|s| s.image.is_empty() && !s.build) {
        return Err(format!("service \"{}\" has neither an image nor a build context specified: invalid compose project", s.name));
    }
    if !preview.networks.iter().any(|n| n == "default") {
        preview.networks.insert(0, "default".into());
    }
    Ok(preview)
}

fn folder_project(file: &str) -> String {
    crate::pages::compose::default_project_name(file)
}

fn resolve(spec: &ComposeDeploy) -> Result<(String, String, String), String> {
    if !spec.yaml.trim().is_empty() {
        if spec.project.is_empty() {
            return Err("Name the project for the written compose file.".into());
        }
        let dir = format!(r"C:\Users\demo\AppData\Local\ContainerDesktop\compose\{}", spec.project);
        return Ok((spec.yaml.clone(), format!(r"{dir}\compose.yaml"), dir));
    }
    let file = spec.file.trim();
    if file.is_empty() {
        return Err("Choose a compose file or write one.".into());
    }
    if !(file.ends_with(".yaml") || file.ends_with(".yml")) {
        return Err(format!("{file} does not exist."));
    }
    let dir = file.rsplit_once(['\\', '/']).map(|(d, _)| d.to_string()).unwrap_or_default();
    let yaml = if file.starts_with(SHOP) { SHOP_YAML } else { TODO_YAML };
    Ok((yaml.to_string(), file.to_string(), dir))
}

fn preview(args: &Value) -> Result<String, String> {
    let spec: ComposeDeploy = serde_json::from_value(args.get("spec").cloned().unwrap_or(Value::Null)).map_err(|e| e.to_string())?;
    let (yaml, file, _) = resolve(&spec)?;
    let project = if spec.project.is_empty() { folder_project(&file) } else { spec.project.clone() };
    ok(parse(&yaml, &project)?)
}

fn deploy(args: &Value) -> Result<String, String> {
    let spec: ComposeDeploy = serde_json::from_value(args.get("spec").cloned().unwrap_or(Value::Null)).map_err(|e| e.to_string())?;
    let (yaml, file, dir) = resolve(&spec)?;
    deploy_with(&spec, yaml, file, dir)
}

fn deploy_with(spec: &ComposeDeploy, yaml: String, file: String, dir: String) -> Result<String, String> {
    let project = if spec.project.is_empty() { folder_project(&file) } else { spec.project.clone() };
    let plan = parse(&yaml, &project)?;
    let existing = members(DemoEngine::current(), &project, &[]);
    let mut script: Script = Vec::new();
    for s in plan.services.iter().filter(|s| !s.build && (spec.pull == "always" || !existing.iter().any(|c| c.compose_service.as_deref() == Some(s.name.as_str())))) {
        pull_lines(&mut script, &s.name);
    }
    if spec.build || plan.services.iter().any(|s| s.build && !existing.iter().any(|c| c.compose_service.as_deref() == Some(s.name.as_str()))) {
        for s in plan.services.iter().filter(|s| s.build) {
            script.push((150, format!(" {} Building", s.name)));
            script.push((900, format!(" {} Built", s.name)));
        }
    }
    let net = format!("{project}_default");
    let has_net = with(|d| d.networks.iter().any(|n| n.name == net));
    if !has_net {
        script.push((150, format!(" Network {net}  Creating")));
        script.push((350, format!(" Network {net}  Created")));
    }
    let vols: Vec<String> = plan.volumes.iter().map(|v| format!("{project}_{v}")).filter(|v| !with(|d| d.volumes.iter().any(|x| &x.name == v))).collect();
    steps(&mut script, &vols, "Volume", "Creating", "Created");
    let mut fresh = Vec::new();
    for s in &plan.services {
        let name = format!("{project}-{}-1", s.name);
        match existing.iter().find(|c| c.name == name) {
            Some(c) if c.is_running() => script.push((120, format!(" Container {name}  Running"))),
            Some(_) => {
                script.push((120, format!(" Container {name}  Starting")));
                script.push((380, format!(" Container {name}  Started")));
            }
            None => {
                script.push((140, format!(" Container {name}  Creating")));
                script.push((420, format!(" Container {name}  Created")));
                fresh.push(s.clone());
            }
        }
    }
    for s in &fresh {
        script.push((120, format!(" Container {project}-{}-1  Starting", s.name)));
        script.push((380, format!(" Container {project}-{}-1  Started", s.name)));
    }
    if spec.wait {
        for s in &plan.services {
            script.push((300, format!(" Container {project}-{}-1  Waiting", s.name)));
        }
        for s in &plan.services {
            script.push((500, format!(" Container {project}-{}-1  Healthy", s.name)));
        }
    }
    let id = next_id("deploy");
    let existing_ids: Vec<String> = existing.iter().filter(|c| !c.is_running()).map(|c| c.id.clone()).collect();
    play(id.clone(), script, move |engine, cancelled, _| {
        if cancelled {
            return Ok(());
        }
        act_all(engine, &existing_ids, ContainerAction::Start)?;
        engine.with(|d| {
            for s in &fresh {
                let ports = s
                    .ports
                    .iter()
                    .filter_map(|p| p.split_once(':'))
                    .filter_map(|(h, c)| Some(PortMapping { ip: "0.0.0.0".into(), private_port: c.parse().ok()?, public_port: h.parse().ok(), proto: "tcp".into() }))
                    .collect();
                let image = if s.image.is_empty() { format!("{project}-{}", s.name) } else { s.image.clone() };
                d.containers.push(new_container(&project, &s.name, 1, &image, ports));
            }
            if !d.networks.iter().any(|n| n.name == net) {
                let mut n = d.networks.last().cloned().unwrap_or_default();
                n.id = format!("{}{}", hex(12), "ab12cd34ef56".repeat(4));
                n.name = net.clone();
                n.compose_project = Some(project.clone());
                n.builtin = false;
                n.containers = fresh.len() as u32;
                d.networks.push(n);
            }
            for v in &vols {
                d.volumes.push(VolumeSummary {
                    name: v.clone(),
                    driver: "local".into(),
                    mountpoint: format!("/var/lib/docker/volumes/{v}/_data"),
                    created: "2026-10-05T10:00:00Z".into(),
                    size: Some(0),
                    ref_count: Some(1),
                    compose_project: Some(project.clone()),
                    managed: false,
                });
            }
        });
        if project != "shop" {
            DEPLOYED.with(|d| d.borrow_mut().insert(project.clone(), Deployed { dir, file, yaml }));
        }
        Ok(())
    });
    ok(id)
}

fn files(args: &Value) -> Result<String, String> {
    let project = arg_str(args, "project");
    let info = projects().into_iter().find(|p| p.name == project).ok_or("No such project")?;
    let content = match DEPLOYED.with(|d| d.borrow().get(&project).map(|d| d.yaml.clone())) {
        Some(yaml) => yaml,
        None if project == "shop" => SHOP_YAML.to_string(),
        None => return Err(format!("{} is not on this machine.", info.config_files[0])),
    };
    ok(vec![ComposeFile { path: info.config_files[0].clone(), content }])
}

// ---------- Builds ----------

/// The plain progress of a three-stage Node build, with its cache hits, output and timings.
fn build_script(spec: &BuildSpec, cached: bool, fail: bool) -> Script {
    let tag = spec.tags.first().cloned().unwrap_or_else(|| "sha256:".to_string() + &hex(12));
    let mut s: Script = Vec::new();
    let mut add = |delay: i32, line: &str| s.push((delay, line.to_string()));
    add(150, "#0 building with \"default\" instance using docker driver");
    add(80, "#1 [internal] load build definition from Dockerfile");
    add(60, "#1 transferring dockerfile: 1.21kB done");
    add(40, "#1 DONE 0.0s");
    add(80, "#2 [internal] load metadata for docker.io/library/node:22-alpine");
    add(60, "#2 [internal] load metadata for docker.io/library/nginx:1.27-alpine");
    add(700, "#2 DONE 1.2s");
    add(60, "#3 [internal] load .dockerignore");
    add(40, "#3 transferring context: 112B done");
    add(40, "#3 DONE 0.0s");
    add(80, "#4 [deps 1/4] FROM docker.io/library/node:22-alpine@sha256:9f3ac2e1b7d0");
    if cached && !spec.pull {
        add(60, "#4 CACHED");
    } else {
        add(500, "#4 resolve docker.io/library/node:22-alpine@sha256:9f3ac2e1b7d0 0.1s done");
        add(900, "#4 DONE 2.4s");
    }
    add(80, "#5 [internal] load build context");
    add(300, "#5 transferring context: 2.41MB 0.3s done");
    add(60, "#5 DONE 0.4s");
    add(80, "#6 [deps 2/4] WORKDIR /app");
    if cached { add(40, "#6 CACHED") } else { add(150, "#6 DONE 0.1s") }
    add(80, "#7 [deps 3/4] COPY package.json package-lock.json ./");
    if cached { add(40, "#7 CACHED") } else { add(150, "#7 DONE 0.1s") }
    add(80, "#8 [deps 4/4] RUN npm ci");
    if cached {
        add(40, "#8 CACHED");
    } else {
        add(700, "#8 3.204 npm warn deprecated inflight@1.0.6: This module is not supported, and leaks memory.");
        add(900, "#8 8.877 added 412 packages, and audited 413 packages in 9s");
        add(200, "#8 8.879 found 0 vulnerabilities");
        add(150, "#8 DONE 9.3s");
    }
    add(80, "#9 [build 1/3] COPY . .");
    add(260, "#9 DONE 0.3s");
    add(80, "#10 [build 2/3] RUN npm run build");
    add(300, "#10 0.512 > shop-web@2.4.1 build");
    add(120, "#10 0.513 > tsc --noEmit && vite build");
    if fail {
        add(1400, "#10 4.211 src/cart/Checkout.tsx(42,7): error TS2304: Cannot find name 'formatPrice'.");
        add(120, "#10 ERROR: process \"/bin/sh -c npm run build\" did not complete successfully: exit code: 2");
        add(80, "------");
        add(20, " > [build 2/3] RUN npm run build:");
        add(20, "4.211 src/cart/Checkout.tsx(42,7): error TS2304: Cannot find name 'formatPrice'.");
        add(20, "------");
        add(60, "ERROR: failed to solve: process \"/bin/sh -c npm run build\" did not complete successfully: exit code: 2");
        return s;
    }
    add(900, "#10 2.840 vite v6.0.7 building for production...");
    add(1100, "#10 4.102 ✓ 1324 modules transformed.");
    add(500, "#10 5.877 dist/index.html                   0.46 kB │ gzip:  0.30 kB");
    add(60, "#10 5.878 dist/assets/index-4f2a91c8.css   21.04 kB │ gzip:  4.87 kB");
    add(60, "#10 5.878 dist/assets/index-b71e0d2a.js   182.30 kB │ gzip: 58.12 kB");
    add(80, "#10 5.902 ✓ built in 4.07s");
    add(200, "#10 DONE 6.1s");
    add(80, "#11 [build 3/3] RUN npm prune --omit=dev");
    add(700, "#11 1.302 removed 287 packages in 1s");
    add(120, "#11 DONE 1.4s");
    add(80, "#12 [runtime 1/2] FROM docker.io/library/nginx:1.27-alpine@sha256:4ff102c5d78d");
    add(60, "#12 CACHED");
    add(80, "#13 [runtime 2/2] COPY --from=build /app/dist /usr/share/nginx/html");
    add(260, "#13 DONE 0.2s");
    add(80, "#14 exporting to image");
    add(300, "#14 exporting layers 0.3s done");
    add(120, &format!("#14 writing image sha256:{} done", hex(64)));
    add(60, &format!("#14 naming to docker.io/library/{tag} done"));
    add(60, "#14 DONE 0.5s");
    s
}

fn record(spec: BuildSpec, started: i64, cached: bool, fail: bool) -> BuildRecord {
    let log: Vec<String> = build_script(&spec, cached, fail).into_iter().map(|(_, l)| l).collect();
    let progress = build_progress(&log);
    BuildRecord {
        id: next_id("build"),
        endpoint: "default".into(),
        started,
        duration_ms: if fail { 7_420 } else if cached { 11_860 } else { 38_210 },
        status: if fail { "failed" } else { "succeeded" }.into(),
        steps: progress.instructions(),
        cached: progress.cached(),
        error: progress.error.clone(),
        digest: if fail { String::new() } else { format!("sha256:{}", hex(64)) },
        log,
        spec,
    }
}

fn with_history<R>(f: impl FnOnce(&mut Vec<BuildRecord>) -> R) -> R {
    HISTORY.with(|h| {
        let mut h = h.borrow_mut();
        let list = h.get_or_insert_with(|| {
            let now = now_secs();
            let web = |tags: &[&str], target: &str| BuildSpec {
                context: format!(r"{SHOP}\web"),
                tags: tags.iter().map(|t| t.to_string()).collect(),
                target: target.into(),
                build_args: vec![KeyValue { key: "NODE_ENV".into(), value: "production".into() }],
                ..Default::default()
            };
            vec![
                record(web(&["shop-web:dev"], ""), now - 2 * 3600, true, false),
                record(web(&["shop-web:pr-218"], "runtime"), now - 26 * 3600, false, true),
                record(web(&["ghcr.io/acme/shop-web:2.4.1", "ghcr.io/acme/shop-web:latest"], "runtime"), now - 3 * 86400, false, false),
            ]
        });
        f(list)
    })
}

fn build_start(args: &Value) -> Result<String, String> {
    let spec: BuildSpec = serde_json::from_value(args.get("spec").cloned().unwrap_or(Value::Null)).map_err(|e| e.to_string())?;
    if spec.context.trim().is_empty() {
        return Err("Choose the folder to build.".into());
    }
    let id = next_id("build");
    let started = now_secs();
    // The first build of a tag fills the cache; a tag with "broken" in it shows how failures look.
    let cached = !spec.no_cache && with_history(|h| h.iter().any(|r| r.spec.context == spec.context && r.status == "succeeded"));
    let fail = spec.tags.iter().any(|t| t.contains("broken"));
    let script = build_script(&spec, cached, fail);
    with_history(|h| h.insert(0, BuildRecord { id: id.clone(), started, spec: spec.clone(), status: "running".into(), ..Default::default() }));
    let rid = id.clone();
    let begun = js_sys::Date::now();
    play(id.clone(), script, move |engine, cancelled, lines| {
        let progress = build_progress(lines);
        let status = if cancelled { "cancelled" } else if fail { "failed" } else { "succeeded" };
        let digest = if status == "succeeded" { format!("sha256:{}", hex(64)) } else { String::new() };
        if status == "succeeded" && spec.platforms.len() <= 1 {
            engine.with(|d| {
                for tag in &spec.tags {
                    for image in d.images.iter_mut() {
                        image.repo_tags.retain(|t| t != tag);
                    }
                }
                d.images.retain(|i| !i.repo_tags.is_empty() || i.in_use > 0 || i.dangling);
                d.images.insert(0, ImageSummary { id: digest.clone(), repo_tags: spec.tags.clone(), size: 48_200_000, created: now_secs(), in_use: 0, dangling: spec.tags.is_empty() });
            });
        }
        with_history(|h| {
            if let Some(r) = h.iter_mut().find(|r| r.id == rid) {
                r.status = status.into();
                r.duration_ms = (js_sys::Date::now() - begun) as u64;
                r.steps = progress.instructions();
                r.cached = progress.cached();
                r.error = progress.error.clone();
                r.digest = digest;
                r.log = lines.to_vec();
            }
        });
        if fail { Err(progress.error) } else { Ok(()) }
    });
    ok(id)
}

fn dockerfile_info(args: &Value) -> Result<String, String> {
    let spec: BuildSpec = serde_json::from_value(args.get("spec").cloned().unwrap_or(Value::Null)).map_err(|e| e.to_string())?;
    let file = if spec.dockerfile.trim().is_empty() { "Dockerfile" } else { spec.dockerfile.trim() };
    let path = if file.contains(':') { file.to_string() } else { format!(r"{}\{file}", spec.context.trim_end_matches('\\')) };
    let exists = !spec.context.trim().is_empty() && !file.contains("missing");
    let (stages, args) = if exists {
        cd_models::dockerfile_info("ARG NODE_VERSION=22\nFROM node:${NODE_VERSION}-alpine AS deps\nARG NPM_TOKEN\nFROM deps AS build\nARG NODE_ENV=production\nARG APP_VERSION\nFROM nginx:1.27-alpine AS runtime\n")
    } else {
        (Vec::new(), Vec::new())
    };
    ok(DockerfileInfo { path, exists, stages, args })
}

fn pick_path(args: &Value) -> Result<String, String> {
    let title = arg_str(args, "title").to_lowercase();
    let folder = args.get("folder").and_then(Value::as_bool).unwrap_or(false);
    let path = if folder && title.contains("upload base") {
        if crate::platform::is_mac() { "/Users/demo/Projects/shop/input".into() } else { r"C:\Users\demo\Projects\shop\input".into() }
    } else if folder && (title.contains("download base") || title.contains("save the export")) {
        if crate::platform::is_mac() { "/Users/demo/Downloads/shop".into() } else { r"C:\Users\demo\Downloads\shop".into() }
    } else if folder && title.contains("must be inside") {
        crate::demo_sandboxes::SHARED_DEV_FOLDER.into()
    } else if folder && title.contains("host folder") {
        format!(r"{}\shop-web", crate::demo_sandboxes::SHARED_DEV_FOLDER)
    } else if folder {
        format!(r"{SHOP}\web")
    } else if title.contains("volume archive") {
        if crate::platform::is_mac() { "/Users/demo/Downloads/shop_pgdata.tar.gz".into() } else { r"C:\Users\demo\Downloads\shop_pgdata.tar.gz".into() }
    } else if title.contains("compose") {
        r"C:\Users\demo\src\todo\compose.yaml".to_string()
    } else if title.contains("environment") {
        r"C:\Users\demo\src\todo\.env".to_string()
    } else {
        format!(r"{SHOP}\web\Dockerfile")
    };
    ok(Some(path))
}

pub fn handle(cmd: &str, args: &Value) -> Result<String, String> {
    match cmd {
        "compose_projects" => ok(projects()),
        "compose_files" => files(args),
        "compose_action" => compose_action(args),
        "compose_forget" => {
            let project = arg_str(args, "project");
            KNOWN.with(|k| k.borrow_mut().retain(|p| p.name != project));
            DEPLOYED.with(|d| d.borrow_mut().remove(&project));
            ok(())
        }
        "compose_preview" => preview(args),
        "compose_deploy" => deploy(args),
        "operation_cancel" => {
            CANCELLED.with(|c| c.borrow_mut().insert(arg_str(args, "op_id")));
            ok(())
        }
        "dockerfile_info" => dockerfile_info(args),
        "build_start" => build_start(args),
        "build_history" => ok(with_history(|h| h.clone())),
        "build_history_remove" => {
            let id = args.get("id").and_then(Value::as_str).map(str::to_string);
            with_history(|h| match id {
                Some(id) => h.retain(|r| r.id != id),
                None => h.retain(|r| r.status == "running"),
            });
            ok(())
        }
        "pick_path" => pick_path(args),
        _ => Err(format!("demo: unknown command {cmd}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_demo_compose_files_parse_like_compose_reads_them() {
        let shop = parse(SHOP_YAML, "shop").unwrap();
        let names: Vec<&str> = shop.services.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["web", "api", "db", "redis"]);
        let api = &shop.services[1];
        assert_eq!((api.ports.clone(), api.depends_on.clone()), (vec!["8081:8080".to_string()], vec!["db".to_string(), "redis".to_string()]));
        assert!(shop.services[0].build && shop.volumes == ["pgdata", "redis"]);
        assert!(parse("services:\n  x:\n    ports:\n      - 80:80\n", "p").unwrap_err().contains("neither an image nor a build"));
        assert!(parse("servics:\n  x:\n", "p").is_err());
    }
}
