//! Demo backend for creating containers and volumes, including a simulated image pull.

use crate::demo::{emit, ok, with, DemoEngine};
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
        });
    });
    emit(events::ENGINE_EVENT, &EngineEvent { ts: now(), kind: "volume".into(), action: "create".into(), id: String::new(), name: name.clone(), detail: String::new() });
    emit(events::CHANGED, &());
    ok(name)
}

/// Plays a pull the way the engine reports it: bytes come in, then the layers are unpacked.
async fn pull(image: &str) {
    let total = 24_000_000 + (rnd() * 60_000_000.0) as u64;
    let layers = 5 + (rnd() * 4.0) as u32;
    let progress = |status: &str, current: u64, layers_done: u32, done: bool| PullProgress { image: image.to_string(), status: status.to_string(), current, total, layers, layers_done, done };
    emit(events::PULL, &PullProgress { image: image.to_string(), status: "Starting".into(), ..Default::default() });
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

pub async fn create_container(args: &Value) -> Result<String, String> {
    let engine = DemoEngine::current();
    let request: ContainerCreate = request(args)?;
    request.validate()?;
    let image = request.image.trim().to_string();
    let (repository, tag) = split_image(&image);
    let wanted = canonical_image(&image);
    if repository.contains("no-such") || repository.contains("nonexistent") {
        sleep(500).await;
        return Err(format!("pull access denied for {repository}, repository does not exist or may require 'docker login'"));
    }
    let local = engine.with(|d| d.images.iter().any(|i| i.repo_tags.iter().any(|t| canonical_image(t) == wanted)));
    let pulled = request.pull_always || !local;
    if pulled {
        pull(&image).await;
        if !local {
            engine.with(|d| {
                d.images.insert(
                    0,
                    ImageSummary { id: format!("sha256:{}", hex(64)), repo_tags: vec![format!("{repository}:{tag}")], size: 20_000_000 + (rnd() * 90_000_000.0) as u64, created: now() - 86_400 * 3, in_use: 0, dangling: false },
                );
            });
        }
    } else {
        sleep(450).await;
    }

    let name = if request.name.trim().is_empty() {
        let (adjective, scientist) = (["quirky", "brave", "eager", "jolly", "nifty", "witty"], ["turing", "curie", "hopper", "lovelace", "noether", "ritchie"]);
        format!("{}_{}", adjective[(rnd() * 6.0) as usize % 6], scientist[(rnd() * 6.0) as usize % 6])
    } else {
        request.name.trim().to_string()
    };
    if let Some(existing) = engine.with(|d| d.containers.iter().find(|c| c.name == name).map(|c| c.id.clone())) {
        return Err(format!("Conflict. The container name \"/{name}\" is already in use by container \"{existing}\". You have to remove (or rename) that container to be able to reuse that name."));
    }
    if request.start {
        let taken = engine.with(|d| {
            request.ports.iter().find(|p| p.host_port != 0 && d.containers.iter().any(|c| c.is_running() && c.ports.iter().any(|m| m.public_port == Some(p.host_port) && m.proto == p.proto())))
                .map(|p| (if p.host_ip.trim().is_empty() { "0.0.0.0".to_string() } else { p.host_ip.trim().to_string() }, p.host_port))
        });
        if let Some((ip, port)) = taken {
            return Err(format!("failed to set up container networking: driver failed programming external connectivity on endpoint {name} ({}): Bind for {ip}:{port} failed: port is already allocated", hex(64)));
        }
    }

    let id = hex(64);
    let ports: Vec<PortMapping> = request
        .ports
        .iter()
        .map(|p| PortMapping {
            ip: if p.host_ip.trim().is_empty() { "0.0.0.0".to_string() } else { p.host_ip.trim().to_string() },
            private_port: p.container_port,
            public_port: Some(if p.host_port == 0 { 32768 + (rnd() * 20_000.0) as u16 } else { p.host_port }),
            proto: p.proto().to_string(),
        })
        .collect();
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
    engine.with(|d| {
        for mount in request.mounts.iter().filter(|m| m.kind == MountKind::Volume) {
            if let Some(volume) = d.volumes.iter_mut().find(|v| v.name == mount.source) {
                volume.ref_count = Some(volume.ref_count.unwrap_or(0) + 1);
            }
        }
        if let Some(entry) = d.images.iter_mut().find(|i| i.repo_tags.iter().any(|t| canonical_image(t) == wanted)) {
            entry.in_use += 1;
        }
        d.containers.insert(0, summary);
    });
    if engine == DemoEngine::current() {
        emit(events::ENGINE_EVENT, &EngineEvent { ts: now(), kind: "container".into(), action: "create".into(), id: id.clone(), name: name.clone(), detail: image });
        emit(events::CHANGED, &());
    }
    ok(ContainerCreated { id, name, started: request.start, pulled })
}
