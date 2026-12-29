use super::*;

fn command_line(args: Option<&Vec<String>>) -> String {
    args.into_iter()
        .flatten()
        .map(|arg| {
            if !arg.is_empty() && !arg.contains(['\'', '"', '\\']) && !arg.contains(char::is_whitespace) {
                arg.clone()
            } else {
                format!("'{}'", arg.replace('\'', "'\\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub(super) fn check_managed<'a>(name: &str, mut labels: impl Iterator<Item = &'a String>) -> Result<()> {
    let managed = labels.any(|k| {
        matches!(k.as_str(), crate::fs::HELPER_LABEL | m::DEBUG_LABEL | crate::kube::KUBE_LABEL | "dev.containerdesktop.s2s")
            || k.starts_with("com.docker.swarm.")
            || k.starts_with("io.kubernetes.")
            || k.starts_with("com.docker.buildx.")
    });
    ensure!(!managed && !m::managed_container_name(name), "This infrastructure container is managed by its service.");
    Ok(())
}

fn ports(host: &bm::HostConfig) -> Result<Vec<m::PortSpec>> {
    let mut ports = Vec::new();
    for (key, bindings) in host.port_bindings.iter().flatten() {
        let (port, proto) = key.split_once('/').unwrap_or((key, "tcp"));
        for binding in bindings.iter().flatten() {
            let host_port = binding.host_port.as_deref().filter(|p| !p.is_empty()).unwrap_or("0").parse()?;
            ports.push(m::PortSpec {
                container_port: port.parse()?,
                proto: proto.into(),
                host_ip: binding.host_ip.clone().unwrap_or_default(),
                host_port,
            });
        }
    }
    ports.sort_by_key(|p| (p.container_port, p.proto.clone()));
    Ok(ports)
}

fn mounts(r: &bm::ContainerInspectResponse) -> Result<Vec<m::MountSpec>> {
    let mut mounts = Vec::new();
    for point in r.mounts.iter().flatten() {
        let (kind, source) = match point.typ {
            Some(bm::MountPointTypeEnum::BIND) => (m::MountKind::Bind, &point.source),
            // Source is a daemon-internal path. Name identifies even an anonymous volume.
            Some(bm::MountPointTypeEnum::VOLUME) => (m::MountKind::Volume, &point.name),
            _ => bail!("Only folders and volumes can be safely recreated or duplicated."),
        };
        mounts.push(m::MountSpec {
            kind,
            source: source.clone().filter(|s| !s.is_empty()).context("Mount source missing")?,
            target: point.destination.clone().context("Mount destination missing")?,
            read_only: !point.rw.context("Mount access mode missing")?,
        });
    }
    mounts.sort_by(|a, b| a.target.cmp(&b.target));
    Ok(mounts)
}

fn transferable(r: &bm::ContainerInspectResponse, host: &bm::HostConfig, req: &m::ContainerCreate) -> Result<()> {
    ensure!(host.auto_remove.is_some(), "The engine did not report whether the original removes itself on stop.");
    for target in r.config.iter().filter_map(|c| c.volumes.as_ref()).flat_map(|v| v.keys()) {
        ensure!(req.mounts.iter().any(|m| &m.target == target), "Cannot identify the existing volume at {target}.");
    }
    let networks = r.network_settings.as_ref().and_then(|s| s.networks.as_ref());
    ensure!(
        !req.network.starts_with("container:") && networks.is_some_and(|n| n.len() == 1),
        "Recreation requires a single attached network, not a shared network namespace or multiple networks."
    );
    for (name, ep) in networks.into_iter().flatten() {
        let expected = if req.network.is_empty() { "bridge" } else { &req.network };
        ensure!(
            name == expected
                && ep.ipam_config.is_none()
                && ep.aliases.as_ref().is_none_or(Vec::is_empty)
                && ep.links.as_ref().is_none_or(Vec::is_empty)
                && ep.driver_opts.as_ref().is_none_or(HashMap::is_empty)
                && ep.gw_priority.unwrap_or_default() == 0,
            "Custom network endpoints, addresses or aliases cannot be safely copied."
        );
    }
    ensure!(
        host.volumes_from.as_ref().is_none_or(Vec::is_empty) && host.tmpfs.as_ref().is_none_or(HashMap::is_empty),
        "Inherited volumes or temporary filesystems cannot be safely copied."
    );
    ensure!(host.container_id_file.as_deref().unwrap_or_default().is_empty(), "This container uses a container ID file.");
    ensure!(host.links.as_ref().is_none_or(Vec::is_empty), "Linked containers cannot be safely copied.");
    ensure!(host.publish_all_ports != Some(true), "This container automatically publishes all exposed ports.");
    ensure!(
        !req.labels.iter().any(|(k, v)| k.contains(['=', '\n', '\r']) || k.trim() != k || v.contains(['\n', '\r']) || v.trim() != v)
            && !req.env.iter().any(|e| e.name.trim() != e.name || e.value.contains(['\n', '\r']))
            && !req.command.contains(['\n', '\r'])
            && !req.entrypoint.contains(['\n', '\r'])
            && req.user.trim() == req.user
            && req.working_dir.trim() == req.working_dir
            && !req.mounts.iter().any(|p| p.source.trim() != p.source || p.target.trim() != p.target),
        "Some values cannot be represented in the editor without changing them."
    );
    req.validate().map_err(|e| anyhow!(e))?;
    Ok(())
}

pub(super) fn template(r: &bm::ContainerInspectResponse) -> Result<m::ContainerTemplate> {
    let id = r.id.clone().context("Missing container ID")?;
    let name = r.name.as_deref().context("Missing container name")?.trim_start_matches('/').to_string();
    let config = r.config.as_ref().context("Missing container configuration")?;
    let host = r.host_config.as_ref().context("Missing host configuration")?;
    let state = r.state.as_ref().context("Missing container state")?;
    check_managed(&name, config.labels.iter().flat_map(|l| l.keys()))?;
    let restart = host.restart_policy.as_ref().and_then(|p| p.name.as_ref()).map(ToString::to_string).unwrap_or_default();
    let network = host.network_mode.as_deref().unwrap_or_default();
    let gpus = crate::gpu::request_from_container(Some(host), config.env.as_deref().unwrap_or_default());
    let gpu_locked = !crate::gpu::editable(host, &gpus);
    let mut req = m::ContainerCreate {
        name,
        image: config.image.clone().context("Missing image")?,
        command: command_line(config.cmd.as_ref()),
        entrypoint: command_line(config.entrypoint.as_ref()),
        network: if matches!(network, "bridge" | "default") { String::new() } else { network.to_string() },
        restart: if restart == "no" { String::new() } else { restart },
        working_dir: config.working_dir.clone().unwrap_or_default(),
        user: config.user.clone().unwrap_or_default(),
        memory_mb: host.memory.unwrap_or_default().max(0) as u64 >> 20,
        cpus: host.nano_cpus.unwrap_or_default() as f64 / 1e9,
        interactive: config.tty == Some(true) && config.open_stdin == Some(true),
        auto_remove: host.auto_remove.unwrap_or_default(),
        start: state.running == Some(true),
        gpus,
        labels: config.labels.clone().unwrap_or_default().into_iter().collect(),
        ..Default::default()
    };
    let mut inspect = || -> Result<()> {
        req.ports = ports(host)?;
        req.mounts = mounts(r)?;
        for item in config.env.iter().flatten() {
            let (name, value) = item.split_once('=').context("An environment variable has no value.")?;
            req.env.push(m::EnvSpec { name: name.into(), value: value.into() });
        }
        ensure!(
            matches!(
                (&state.status, state.running),
                (Some(bm::ContainerStateStatusEnum::RUNNING), Some(true))
                    | (Some(bm::ContainerStateStatusEnum::CREATED | bm::ContainerStateStatusEnum::EXITED), Some(false))
            ),
            "Wait for the container to be running or stopped before recreating it."
        );
        transferable(r, host, &req)
    };
    let recreate_blocker = inspect().err().map(|e| e.to_string());
    Ok(m::ContainerTemplate { id, config: req, gpu_locked, recreate_blocker })
}

/// Preserve the exact original options of --mount and -v, including subpaths, propagation,
/// relabeling and no-copy. Make implicit volumes explicit so the copy uses the same data.
fn transfer_mounts(host: &mut bm::HostConfig, mut mounts: Vec<bm::Mount>, edit: &m::ContainerEdit) -> Result<()> {
    let specs = &edit.source.config.mounts;
    let mut binds = Vec::new();
    for bind in host.binds.iter().flatten() {
        let spec = specs
            .iter()
            .find(|s| {
                let full = format!("{}:{}", s.source, s.target);
                bind == &full || bind.starts_with(&format!("{full}:")) || (s.kind == m::MountKind::Volume && bind == &s.target)
            })
            .context("Cannot safely transfer an unrecognized -v mount.")?;
        if bind == &spec.target {
            continue;
        }
        if edit.config.mounts.contains(spec) {
            let preserved = match (spec.kind, bind.split(':').nth(2)) {
                (m::MountKind::Volume, None) => format!("{bind}:nocopy"),
                (m::MountKind::Volume, Some(mode)) if !mode.split(',').any(|s| s == "nocopy") => format!("{bind},nocopy"),
                _ => bind.clone(),
            };
            binds.push(preserved);
            mounts.retain(|m| m.target.as_ref() != Some(&spec.target));
        } else {
            ensure!(
                matches!(bind.strip_prefix(&format!("{}:{}", spec.source, spec.target)), Some("" | ":ro" | ":rw")),
                "Cannot edit a -v mount with advanced options."
            );
        }
    }
    for original in host.mounts.iter().flatten() {
        let target = original.target.as_ref().context("Missing mount target")?;
        ensure!(specs.iter().any(|s| &s.target == target), "Cannot resolve mount at {target}.");
        if let Some(mount) = mounts.iter_mut().find(|m| m.target.as_ref() == Some(target) && m.typ == original.typ) {
            mount.bind_options = original.bind_options.clone();
            mount.volume_options = original.volume_options.clone();
            mount.consistency = original.consistency.clone();
        }
    }
    for mount in &mut mounts {
        if mount.typ == Some(bm::MountTypeEnum::VOLUME)
            && specs.iter().any(|s| s.kind == m::MountKind::Volume && Some(&s.source) == mount.source.as_ref())
        {
            // Do not populate an existing, intentionally empty volume from the new image.
            mount.volume_options.get_or_insert_default().no_copy = Some(true);
        }
    }
    host.binds = (!binds.is_empty()).then_some(binds);
    host.mounts = (!mounts.is_empty()).then_some(mounts);
    Ok(())
}

pub(super) fn limits(host: &bm::HostConfig, old: &m::ContainerCreate, new: &m::ContainerCreate) -> Result<bm::ContainerUpdateBody> {
    let mut update = bm::ContainerUpdateBody::default();
    if old.restart != new.restart {
        update.restart_policy = Some(restart_policy(&new.restart));
    }
    if old.cpus != new.cpus {
        let nanos = (new.cpus * 1e9).round() as i64;
        ensure!(new.cpus == 0.0 || nanos > 0, "The CPU limit is too small.");
        update.nano_cpus = Some(nanos);
    }
    if old.memory_mb != new.memory_mb {
        let memory = i64::try_from(new.memory_mb)?.checked_mul(1 << 20).context("Memory limit too large")?;
        let swap = host.memory_swap.unwrap_or_default();
        if swap > 0 && (memory == 0 || swap < memory) {
            ensure!(swap == host.memory.unwrap_or_default().saturating_mul(2), "This change conflicts with a custom swap limit.");
            update.memory_swap = Some(memory.checked_mul(2).context("Memory limit too large")?);
        }
        update.memory = Some(memory);
    }
    Ok(update)
}

pub(super) fn body(r: &bm::ContainerInspectResponse, edit: &m::ContainerEdit) -> Result<bm::ContainerCreateBody> {
    let old = &edit.source.config;
    let new = &edit.config;
    let fields = container_body(new)?;
    let changes = fields.host_config.context("Missing host configuration")?;
    let mut host = r.host_config.clone().context("Missing host configuration")?;
    // Config and the top level of Create use Docker's same wire schema. Start there,
    // not with the dialog's much smaller subset (e.g. health checks and stop signals).
    let mut body: bm::ContainerCreateBody = serde_json::from_value(serde_json::to_value(&r.config)?)?;
    if body.hostname.as_deref() == Some(&m::short_id(&edit.source.id)) {
        body.hostname = None;
    }
    if old.image != new.image || new.pull_always {
        body.image = fields.image;
    }
    if old.command != new.command {
        body.cmd = fields.cmd;
    }
    if old.entrypoint != new.entrypoint {
        body.entrypoint = fields.entrypoint;
    }
    if old.env != new.env {
        body.env = fields.env;
    }
    if old.labels != new.labels {
        body.labels = fields.labels;
    }
    if old.working_dir != new.working_dir {
        body.working_dir = fields.working_dir;
    }
    if old.user != new.user {
        body.user = fields.user;
    }
    if old.interactive != new.interactive {
        body.tty = Some(new.interactive);
        body.open_stdin = Some(new.interactive);
    }
    if old.ports != new.ports {
        host.port_bindings = changes.port_bindings;
        body.exposed_ports.get_or_insert_default().extend(fields.exposed_ports.unwrap_or_default());
    }
    if old.network != new.network {
        host.network_mode = changes.network_mode;
    }
    if old.gpus != new.gpus {
        host.device_requests = changes.device_requests;
    }
    let update = limits(&host, old, new)?;
    host.memory = update.memory.or(host.memory);
    host.memory_swap = update.memory_swap.or(host.memory_swap);
    host.nano_cpus = update.nano_cpus.or(host.nano_cpus);
    host.restart_policy = update.restart_policy.or(host.restart_policy);
    host.auto_remove = Some(new.auto_remove);
    transfer_mounts(&mut host, changes.mounts.unwrap_or_default(), edit)?;
    body.host_config = Some(host);
    Ok(body)
}
