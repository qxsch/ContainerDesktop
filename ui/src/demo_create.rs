//! Demo backend for creating containers and volumes, including a simulated image pull.

use crate::demo::{arg_str, detail, emit, ok, with, Demo, DemoEngine};
use cd_models::*;
use serde_json::Value;

pub(crate) async fn sleep(ms: i32) {
    let promise = js_sys::Promise::new(&mut |resolve, _| {
        if let Some(window) = web_sys::window() {
            let _ = window.set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, ms);
        }
    });
    let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
}

fn rnd() -> f64 {
    js_sys::Math::random()
}

fn hex(len: usize) -> String {
    (0..len).map(|_| char::from_digit((rnd() * 16.0) as u32 % 16, 16).unwrap_or('0')).collect()
}

fn now() -> i64 {
    (js_sys::Date::now() / 1000.0) as i64
}

fn request<T: serde::de::DeserializeOwned>(args: &Value) -> Result<T, String> {
    serde_json::from_value(args.get("request").cloned().unwrap_or(Value::Null)).map_err(|e| e.to_string())
}

pub fn volumes() -> Result<String, String> {
    ok(with(|d| d.volumes.clone()))
}

pub fn create_volume(args: &Value) -> Result<String, String> {
    let request: VolumeCreate = request(args)?;
    request.validate()?;
    let name = if request.name.trim().is_empty() { hex(64) } else { request.name.trim().to_string() };
    if with(|d| d.volumes.iter().any(|v| v.name == name)) {
        return Err(format!("A volume named {name} already exists. Pick another name."));
    }
    with(|d| {
        d.volumes.push(VolumeSummary {
            name: name.clone(),
            driver: if request.driver.trim().is_empty() { "local".to_string() } else { request.driver.trim().to_string() },
            mountpoint: format!("/var/lib/docker/volumes/{name}/_data"),
            created: js_sys::Date::new_0().to_iso_string().as_string().unwrap_or_default(),
            size: Some(0),
            ref_count: Some(0),
            compose_project: None,
            managed: false,
        });
    });
    emit(events::ENGINE_EVENT, &EngineEvent { ts: now(), kind: "volume".into(), action: "create".into(), id: String::new(), name: name.clone(), detail: String::new() });
    emit(events::CHANGED, &());
    ok(name)
}

/// Plays a pull the way the engine reports it: bytes come in, then the layers are unpacked.
async fn pull(image: &str, request_id: u32) {
    let total = 24_000_000 + (rnd() * 60_000_000.0) as u64;
    let layers = 5 + (rnd() * 4.0) as u32;
    let progress = |status: &str, current: u64, layers_done: u32, done: bool| (request_id, PullProgress { image: image.to_string(), status: status.to_string(), current, total, layers, layers_done, done });
    emit(events::PULL, &progress("Starting", 0, 0, false));
    sleep(250).await;
    let steps = 24u32;
    for step in 1..=steps {
        let share = f64::from(step) / f64::from(steps);
        if share <= 0.7 {
            emit(events::PULL, &progress("Downloading", (total as f64 * share / 0.7) as u64, (f64::from(layers) * share * 0.3) as u32, false));
        } else {
            let unpacked = (share - 0.7) / 0.3;
            emit(events::PULL, &progress(if unpacked < 0.9 { "Extracting" } else { "Finishing" }, total, (f64::from(layers) * (0.3 + 0.7 * unpacked)) as u32, false));
        }
        sleep(130).await;
    }
    emit(events::PULL, &progress("Finishing", total, layers, true));
}

pub(crate) async fn ensure_image(engine: DemoEngine, image: &str, always: bool, args: &Value) -> Result<bool, String> {
    let wanted = canonical_image(image);
    let local = engine.with(|d| d.images.iter().any(|i| i.repo_tags.iter().any(|t| canonical_image(t) == wanted)));
    if local && !always {
        return Ok(false);
    }
    let (repository, tag) = split_image(image);
    crate::demo_image_ops::check_pull(&repository, &tag)?;
    let request_id = serde_json::from_value(args["request_id"].clone()).map_err(|e| e.to_string())?;
    pull(image, request_id).await;
    engine.with(|d| {
        if !d.images.iter().any(|i| i.repo_tags.iter().any(|t| canonical_image(t) == wanted)) {
            let name = if image.contains('@') { image.to_string() } else { format!("{repository}:{tag}") };
            d.images.insert(0, ImageSummary {
                id: format!("sha256:{}", hex(64)), repo_tags: vec![name], size: 20_000_000 + (rnd() * 90_000_000.0) as u64,
                created: now() - 86_400 * 3, ..Default::default()
            });
        }
    });
    if engine == DemoEngine::current() {
        emit(events::CHANGED, &());
    }
    Ok(true)
}

fn template(engine: DemoEngine, id: &str) -> Result<ContainerTemplate, String> {
    let d = detail(engine, id)?;
    if managed_container_name(&d.name) {
        return Err("This infrastructure container is managed by its service.".into());
    }
    let mut config = engine.with(|db| db.configs.get(id).cloned()).unwrap_or_else(|| ContainerCreate {
        gpus: crate::demo_gpu::seeded(&d.name),
        image: d.image, command: d.command, entrypoint: d.entrypoint, user: d.user, working_dir: d.working_dir,
        labels: d.labels, restart: if d.restart_policy == "no" { String::new() } else { d.restart_policy },
        network: d.networks.first().map(|n| n.network.clone()).unwrap_or_default(),
        env: d.env.iter().filter_map(|s| s.split_once('=')).map(|(name, value)| EnvSpec { name: name.into(), value: value.into() }).collect(),
        mounts: d.mounts.into_iter().map(|m| MountSpec {
            kind: if m.kind == "volume" { MountKind::Volume } else { MountKind::Bind },
            source: m.source, target: m.destination, read_only: !m.read_write,
        }).collect(),
        ports: d.ports.into_iter().map(|p| PortSpec { host_ip: p.ip, host_port: p.public_port.unwrap_or_default(), container_port: p.private_port, proto: p.proto }).collect(),
        ..Default::default()
    });
    config.name = d.name;
    config.start = matches!(d.state.as_str(), "running" | "paused" | "restarting");
    config.pull_always = false;
    let recreate_blocker = matches!(d.state.as_str(), "paused" | "restarting").then(|| "Wait for the container to be running or stopped.".into());
    Ok(ContainerTemplate { id: id.into(), config, gpu_locked: false, recreate_blocker })
}

pub fn lifecycle(cmd: &str, args: &Value) -> Result<String, String> {
    let source = template(DemoEngine::current(), &arg_str(args, "id"))?;
    match cmd {
        "container_template" => ok(source),
        "export_container" => ok(format!("Demo only: {}-filesystem.tar would be saved in Downloads.", source.config.name)),
        "commit_container" => {
            let (repo, tag) = commit_target(&arg_str(args, "reference"))?;
            let reference = format!("{repo}:{tag}");
            if with(|d| d.images.iter().any(|i| i.repo_tags.iter().any(|s| canonical_image(s) == canonical_image(&reference)))) {
                return Err("That image tag is already in use. Choose another tag.".into());
            }
            let id = format!("sha256:{}", hex(64));
            with(|d| d.images.insert(0, ImageSummary {
                id: id.clone(), repo_tags: vec![reference], created: now(), size: 24_000_000, ..Default::default()
            }));
            emit(events::CHANGED, &());
            ok(id)
        }
        _ => Err("Unknown container operation".into()),
    }
}

pub fn remove(d: &mut Demo, index: usize) {
    let container = d.containers.remove(index);
    if let Some(config) = d.configs.remove(&container.id) {
        for m in config.mounts.iter().filter(|m| m.kind == MountKind::Volume) {
            if let Some(v) = d.volumes.iter_mut().find(|v| v.name == m.source) {
                v.ref_count = v.ref_count.map(|n| (n - 1).max(0));
            }
        }
    }
    if let Some(image) = d.images.iter_mut().find(|i| i.repo_tags.iter().any(|t| canonical_image(t) == canonical_image(&container.image))) {
        image.in_use = image.in_use.saturating_sub(1);
    }
}

pub fn mappings(request: &ContainerCreate) -> Vec<PortMapping> {
    request.ports.iter().map(|p| PortMapping {
        ip: if p.host_ip.trim().is_empty() { "0.0.0.0".to_string() } else { p.host_ip.trim().to_string() },
        private_port: p.container_port,
        public_port: Some(if p.host_port == 0 { 32768 + (rnd() * 20_000.0) as u16 } else { p.host_port }),
        proto: p.proto().to_string(),
    }).collect()
}

pub async fn create_container(args: &Value, editing: bool) -> Result<String, String> {
    let engine = DemoEngine::current();
    let edit: Option<ContainerEdit> = if editing { Some(request(args)?) } else { None };
    let request: ContainerCreate = if let Some(edit) = &edit {
        let changes = edit.changes()?;
        let id = &edit.source.id;
        if template(engine, id)? != edit.source {
            return Err("Container settings changed. Reopen the editor.".into());
        }
        engine.with(|d| edit.check_conflicts(&d.containers))?;
        if !edit.duplicate && changes.recreate.is_empty() {
            engine.with(|d| {
                if let Some(c) = d.containers.iter_mut().find(|c| c.id == *id) {
                    c.name = edit.config.name.clone();
                    d.configs.insert(id.clone(), edit.config.clone());
                }
            });
            emit(events::CHANGED, &());
            return ok(ContainerCreated { id: id.clone(), name: edit.config.name.clone(), started: edit.config.start, pulled: false });
        }
        edit.config.clone()
    } else { request(args)? };
    request.validate()?;
    crate::demo_gpu::preflight(&request.gpus)?;
    let image = request.image.trim().to_string();
    let wanted = canonical_image(&image);
    let pulled = ensure_image(engine, &image, request.pull_always, args).await?;
    if !pulled {
        sleep(450).await;
    }

    let name = if request.name.trim().is_empty() {
        let (adjective, scientist) = (["quirky", "brave", "eager", "jolly", "nifty", "witty"], ["turing", "curie", "hopper", "lovelace", "noether", "ritchie"]);
        format!("{}_{}", adjective[(rnd() * 6.0) as usize % 6], scientist[(rnd() * 6.0) as usize % 6])
    } else {
        request.name.trim().to_string()
    };
    let replaced = edit.as_ref().filter(|e| !e.duplicate).map(|e| &e.source);
    if let Some(source) = replaced {
        if template(engine, &source.id)? != *source {
            return Err("The original changed during preparation. Reopen the editor.".into());
        }
    }
    let other = |c: &ContainerSummary| replaced.is_none_or(|s| c.id != s.id);
    if let Some(existing) = engine.with(|d| d.containers.iter().find(|c| other(c) && c.name == name).map(|c| c.id.clone())) {
        return Err(format!("Conflict. The container name \"/{name}\" is already in use by container \"{existing}\". You have to remove (or rename) that container to be able to reuse that name."));
    }
    if let Some(edit) = &edit {
        engine.with(|d| edit.check_conflicts(&d.containers))?;
    } else if request.start {
        let taken = engine.with(|d| {
            request.ports.iter().find(|p| p.host_port != 0 && d.containers.iter().any(|c| c.is_running() && c.ports.iter().any(|m| m.public_port == Some(p.host_port) && m.proto == p.proto())))
                .map(|p| (if p.host_ip.trim().is_empty() { "0.0.0.0".to_string() } else { p.host_ip.trim().to_string() }, p.host_port))
        });
        if let Some((ip, port)) = taken {
            return Err(format!("failed to set up container networking: driver failed programming external connectivity on endpoint {name} ({}): Bind for {ip}:{port} failed: port is already allocated", hex(64)));
        }
    }

    let id = hex(64);
    let ports = mappings(&request);
    let command = request.command_args().unwrap_or_default().join(" ");
    let summary = ContainerSummary {
        id: id.clone(),
        name: name.clone(),
        image: image.clone(),
        image_id: format!("sha256:{}", &id[..12]),
        command: format!("\"{}\"", if command.is_empty() { "/docker-entrypoint.sh".to_string() } else { command }),
        created: now(),
        state: if request.start { "running" } else { "created" }.to_string(),
        status: if request.start { "Up Less than a second" } else { "Created" }.to_string(),
        ports: if request.start { ports } else { Vec::new() },
        compose_project: None,
        compose_service: None,
        is_devcontainer: false,
        is_s2s: false,
    };
    engine.with(|d| -> Result<(), String> {
        if let Some(source) = replaced {
            let index = d.containers.iter().position(|c| c.id == source.id).ok_or("No such container")?;
            if source.config.start {
                remove(d, index);
            } else {
                let mut backup = source.config.clone();
                backup.name = format!("{}-backup-{}", backup.name, short_id(&source.id));
                backup.restart.clear();
                if d.containers.iter().any(|c| c.name == backup.name) {
                    return Err("Backup name already in use.".into());
                }
                d.containers[index].name = backup.name.clone();
                d.configs.insert(source.id.clone(), backup);
            }
        }
        for mount in request.mounts.iter().filter(|m| m.kind == MountKind::Volume) {
            if let Some(volume) = d.volumes.iter_mut().find(|v| v.name == mount.source) {
                volume.ref_count = Some(volume.ref_count.unwrap_or(0) + 1);
            }
        }
        if let Some(entry) = d.images.iter_mut().find(|i| i.repo_tags.iter().any(|t| canonical_image(t) == wanted)) {
            entry.in_use += 1;
        }
        d.containers.insert(0, summary);
        d.configs.insert(id.clone(), request.clone());
        Ok(())
    })?;
    if engine == DemoEngine::current() {
        emit(events::ENGINE_EVENT, &EngineEvent { ts: now(), kind: "container".into(), action: "create".into(), id: id.clone(), name: name.clone(), detail: image });
        emit(events::CHANGED, &());
    }
    ok(ContainerCreated { id, name, started: request.start, pulled })
}
