//! Thin, typed wrapper over the Docker Engine API (via bollard) that maps everything
//! into the UI-facing models from `cd-models`.

use anyhow::{anyhow, Result};
use bollard::models as bm;
use bollard::query_parameters as qp;
use bollard::Docker;
use cd_models as m;
use std::collections::{BTreeMap, HashMap};

const COMPOSE_PROJECT: &str = "com.docker.compose.project";
const COMPOSE_SERVICE: &str = "com.docker.compose.service";

#[derive(Clone)]
pub struct Engine {
    docker: Docker,
    pub context: String,
    pub endpoint: String,
}

fn open(endpoint: &str) -> Result<Docker> {
    let timeout = 120;
    let version = bollard::API_DEFAULT_VERSION;

    if endpoint.starts_with("npipe://") {
        #[cfg(windows)]
        return Ok(Docker::connect_with_named_pipe(endpoint, timeout, version)?);
        #[cfg(not(windows))]
        return Err(anyhow!("named pipes are only available on Windows"));
    }
    if let Some(path) = endpoint.strip_prefix("unix://") {
        #[cfg(unix)]
        return Ok(Docker::connect_with_unix(path, timeout, version)?);
        #[cfg(not(unix))]
        {
            let _ = path;
            return Err(anyhow!("unix sockets are not available on this platform"));
        }
    }
    if endpoint.starts_with("tcp://") || endpoint.starts_with("http://") {
        return Ok(Docker::connect_with_http(endpoint, timeout, version)?);
    }
    Err(anyhow!("unsupported Docker endpoint: {endpoint}"))
}

fn text<T: ToString>(value: Option<T>) -> String {
    value.map(|v| v.to_string()).unwrap_or_default()
}

fn clean_name(name: &str) -> String {
    name.trim_start_matches('/').to_string()
}

fn is_not_modified(err: &bollard::errors::Error) -> bool {
    matches!(
        err,
        bollard::errors::Error::DockerResponseServerError { status_code: 304, .. }
    ) || format!("{err:?}").contains("NotModified")
}

fn map_ports(ports: Option<Vec<bm::Port>>) -> Vec<m::PortMapping> {
    let mut out: Vec<m::PortMapping> = Vec::new();
    for p in ports.unwrap_or_default() {
        let mapping = m::PortMapping {
            ip: p.ip.unwrap_or_default(),
            private_port: p.private_port,
            public_port: p.public_port,
            proto: text(p.typ),
        };
        let duplicate = out.iter().any(|o| {
            o.private_port == mapping.private_port
                && o.public_port == mapping.public_port
                && o.proto == mapping.proto
        });
        if !duplicate {
            out.push(mapping);
        }
    }
    out.sort_by_key(|p| (p.private_port, p.public_port));
    out
}

fn map_container(c: bm::ContainerSummary) -> m::ContainerSummary {
    let labels = c.labels.unwrap_or_default();
    let is_devcontainer = labels.contains_key("devcontainer.local_folder")
        || labels.contains_key("devcontainer.config_file")
        || labels.contains_key("devcontainer.metadata");
    m::ContainerSummary {
        id: c.id.unwrap_or_default(),
        name: c
            .names
            .as_ref()
            .and_then(|n| n.first())
            .map(|n| clean_name(n))
            .unwrap_or_default(),
        image: c.image.unwrap_or_default(),
        image_id: c.image_id.unwrap_or_default(),
        command: c.command.unwrap_or_default(),
        created: c.created.unwrap_or_default(),
        state: text(c.state),
        status: c.status.unwrap_or_default(),
        ports: map_ports(c.ports),
        compose_project: labels.get(COMPOSE_PROJECT).cloned(),
        compose_service: labels.get(COMPOSE_SERVICE).cloned(),
        is_devcontainer,
        is_s2s: labels.get("dev.containerdesktop.s2s").is_some_and(|role| role == "gateway" || role == "tunnel"),
    }
}

fn nonneg(v: i64) -> u64 {
    v.max(0) as u64
}

impl Engine {
    pub async fn connect(context: &str, endpoint: &str) -> Result<Self> {
        let docker = open(endpoint)?
            .negotiate_version()
            .await
            .map_err(|e| anyhow!("{e}"))?;
        docker.ping().await.map_err(|e| anyhow!("{e}"))?;
        Ok(Self { docker, context: context.to_string(), endpoint: endpoint.to_string() })
    }

    pub fn docker(&self) -> &Docker {
        &self.docker
    }

    pub async fn ping(&self) -> Result<()> {
        self.docker.ping().await.map(|_| ()).map_err(|e| anyhow!("{e}"))
    }

    pub async fn info(&self) -> Result<m::EngineInfo> {
        let info = self.docker.info().await?;
        let version = self.docker.version().await.ok();
        let containerd_store = info
            .driver_status
            .as_ref()
            .map(|rows| {
                rows.iter().any(|kv| {
                    kv.first().map(String::as_str) == Some("driver-type")
                        && kv.get(1).map(|v| v.contains("containerd")).unwrap_or(false)
                })
            })
            .unwrap_or(false);
        Ok(m::EngineInfo {
            context: self.context.clone(),
            endpoint: self.endpoint.clone(),
            name: info.name.unwrap_or_default(),
            server_version: info.server_version.unwrap_or_default(),
            api_version: version.and_then(|v| v.api_version).unwrap_or_default(),
            os: info.os_type.unwrap_or_default(),
            arch: info.architecture.unwrap_or_default(),
            kernel: info.kernel_version.unwrap_or_default(),
            operating_system: info.operating_system.unwrap_or_default(),
            ncpu: info.ncpu.unwrap_or_default().max(0) as u32,
            mem_total: nonneg(info.mem_total.unwrap_or_default()),
            containers: info.containers.unwrap_or_default().max(0) as u32,
            running: info.containers_running.unwrap_or_default().max(0) as u32,
            paused: info.containers_paused.unwrap_or_default().max(0) as u32,
            stopped: info.containers_stopped.unwrap_or_default().max(0) as u32,
            images: info.images.unwrap_or_default().max(0) as u32,
            storage_driver: info.driver.unwrap_or_default(),
            containerd_store,
        })
    }

    pub async fn containers(&self) -> Result<Vec<m::ContainerSummary>> {
        let opts = qp::ListContainersOptionsBuilder::default().all(true).build();
        let list = self.docker.list_containers(Some(opts)).await?;
        let mut out: Vec<_> = list
            .into_iter()
            // Helper containers of the file browser are an implementation detail.
            .filter(|c| !c.labels.as_ref().map(|l| l.contains_key(crate::fs::HELPER_LABEL)).unwrap_or(false))
            .map(map_container)
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    pub async fn inspect(&self, id: &str) -> Result<m::ContainerDetail> {
        self.inspect_ports(id, false).await
    }

    /// For startup checks use requested host bindings, even on stopped containers
    /// where NetworkSettings.Ports has no active mappings.
    pub async fn inspect_configured(&self, id: &str) -> Result<m::ContainerDetail> {
        self.inspect_ports(id, true).await
    }

    async fn inspect_ports(&self, id: &str, configured: bool) -> Result<m::ContainerDetail> {
        let r = self
            .docker
            .inspect_container(id, None::<qp::InspectContainerOptions>)
            .await?;
        let config = r.config.unwrap_or_default();
        let host = r.host_config.unwrap_or_default();
        let state = r.state.unwrap_or_default();
        let net = r.network_settings.unwrap_or_default();

        let mut ports = Vec::new();
        let bindings = if configured { host.port_bindings } else { net.ports };
        for (key, bindings) in bindings.unwrap_or_default() {
            let (port, proto) = key.split_once('/').unwrap_or((key.as_str(), "tcp"));
            let private_port: u16 = port.parse().unwrap_or_default();
            match bindings {
                Some(list) if !list.is_empty() => {
                    for b in list {
                        ports.push(m::PortMapping {
                            ip: b.host_ip.unwrap_or_default(),
                            private_port,
                            public_port: b.host_port.and_then(|p| p.parse().ok()),
                            proto: proto.to_string(),
                        });
                    }
                }
                _ => ports.push(m::PortMapping {
                    ip: String::new(),
                    private_port,
                    public_port: None,
                    proto: proto.to_string(),
                }),
            }
        }
        ports.sort_by_key(|p| (p.private_port, p.public_port));
        ports.dedup_by(|a, b| {
            a.private_port == b.private_port && a.public_port == b.public_port && a.proto == b.proto
                && (!configured || a.ip == b.ip)
        });

        let mounts = r
            .mounts
            .unwrap_or_default()
            .into_iter()
            .map(|mp| m::MountInfo {
                kind: text(mp.typ),
                source: mp.source.or(mp.name).unwrap_or_default(),
                destination: mp.destination.unwrap_or_default(),
                read_write: mp.rw.unwrap_or(true),
            })
            .collect();

        let mut networks: Vec<m::NetworkAttachment> = net
            .networks
            .unwrap_or_default()
            .into_iter()
            .map(|(network, ep)| m::NetworkAttachment {
                network,
                ip: ep.ip_address.unwrap_or_default(),
                gateway: ep.gateway.unwrap_or_default(),
                mac: ep.mac_address.unwrap_or_default(),
            })
            .collect();
        networks.sort_by(|a, b| a.network.cmp(&b.network));

        let command = {
            let mut parts = vec![r.path.unwrap_or_default()];
            parts.extend(r.args.unwrap_or_default());
            parts.join(" ").trim().to_string()
        };

        Ok(m::ContainerDetail {
            id: r.id.unwrap_or_default(),
            name: clean_name(&r.name.unwrap_or_default()),
            image: config.image.unwrap_or_default(),
            created: r.created.unwrap_or_default(),
            started_at: state.started_at.unwrap_or_default(),
            state: text(state.status),
            restart_count: r.restart_count.unwrap_or_default(),
            restart_policy: host
                .restart_policy
                .and_then(|p| p.name)
                .map(|n| n.to_string())
                .unwrap_or_default(),
            entrypoint: config.entrypoint.unwrap_or_default().join(" "),
            command,
            working_dir: config.working_dir.unwrap_or_default(),
            user: config.user.unwrap_or_default(),
            hostname: config.hostname.unwrap_or_default(),
            env: config.env.unwrap_or_default(),
            ports,
            mounts,
            networks,
            labels: config.labels.unwrap_or_default().into_iter().collect::<BTreeMap<_, _>>(),
            memory_limit: nonneg(host.memory.unwrap_or_default()),
            nano_cpus: host.nano_cpus.unwrap_or_default(),
        })
    }

    pub async fn action(&self, id: &str, action: m::ContainerAction) -> Result<()> {
        use m::ContainerAction as A;
        let result = match action {
            A::Start => self.docker.start_container(id, None::<qp::StartContainerOptions>).await,
            A::Stop => {
                let o = qp::StopContainerOptionsBuilder::default().t(10).build();
                self.docker.stop_container(id, Some(o)).await
            }
            A::Restart => {
                let o = qp::RestartContainerOptionsBuilder::default().t(10).build();
                self.docker.restart_container(id, Some(o)).await
            }
            A::Pause => self.docker.pause_container(id).await,
            A::Unpause => self.docker.unpause_container(id).await,
            A::Kill => self.docker.kill_container(id, None::<qp::KillContainerOptions>).await,
            A::Remove => {
                let o = qp::RemoveContainerOptionsBuilder::default().force(true).build();
                self.docker.remove_container(id, Some(o)).await
            }
        };
        match result {
            Err(e) if is_not_modified(&e) => Ok(()),
            other => other.map_err(|e| anyhow!("{e}")),
        }
    }

    pub async fn images(&self) -> Result<Vec<m::ImageSummary>> {
        let list = self
            .docker
            .list_images(Some(qp::ListImagesOptionsBuilder::default().build()))
            .await?;
        let containers = self.containers().await.unwrap_or_default();
        let mut by_id: HashMap<&str, u32> = HashMap::new();
        let mut by_name: HashMap<&str, u32> = HashMap::new();
        for c in &containers {
            *by_id.entry(c.image_id.as_str()).or_default() += 1;
            *by_name.entry(c.image.as_str()).or_default() += 1;
        }
        let mut out: Vec<m::ImageSummary> = list
            .into_iter()
            .map(|i| {
                let tags: Vec<String> = i.repo_tags.into_iter().filter(|t| t != "<none>:<none>").collect();
                let mut in_use = by_id.get(i.id.as_str()).copied().unwrap_or(0);
                if in_use == 0 {
                    in_use = tags.iter().map(|t| by_name.get(t.as_str()).copied().unwrap_or(0)).sum();
                }
                m::ImageSummary {
                    dangling: tags.is_empty(),
                    id: i.id,
                    repo_tags: tags,
                    size: nonneg(i.size),
                    created: i.created,
                    in_use,
                }
            })
            .collect();
        out.sort_by(|a, b| b.created.cmp(&a.created));
        Ok(out)
    }

    pub async fn inspect_image(&self, id: &str) -> Result<m::ImageDetail> {
        let i = self.docker.inspect_image(id).await.map_err(|e| anyhow!("{e}"))?;
        let config = i.config.unwrap_or_default();
        let sorted = |map: Option<HashMap<String, HashMap<(), ()>>>| {
            let mut keys: Vec<String> = map.unwrap_or_default().into_keys().collect();
            keys.sort();
            keys
        };
        let exposed_ports = sorted(config.exposed_ports);
        let volumes = sorted(config.volumes);
        let healthcheck = config.healthcheck.and_then(|h| h.test).unwrap_or_default();
        Ok(m::ImageDetail {
            id: i.id.unwrap_or_else(|| id.to_string()),
            repo_tags: i.repo_tags.unwrap_or_default().into_iter().filter(|t| t != "<none>:<none>").collect(),
            repo_digests: i.repo_digests.unwrap_or_default().into_iter().filter(|d| !d.starts_with("<none>")).collect(),
            created: i.created.unwrap_or_default(),
            size: nonneg(i.size.unwrap_or_default()),
            os: i.os.unwrap_or_default(),
            architecture: i.architecture.unwrap_or_default(),
            variant: i.variant.unwrap_or_default(),
            author: i.author.unwrap_or_default(),
            entrypoint: config.entrypoint.unwrap_or_default(),
            cmd: config.cmd.unwrap_or_default(),
            working_dir: config.working_dir.unwrap_or_default(),
            user: config.user.unwrap_or_default(),
            env: config.env.unwrap_or_default(),
            exposed_ports,
            volumes,
            labels: config.labels.unwrap_or_default().into_iter().collect::<BTreeMap<_, _>>(),
            healthcheck: if healthcheck.first().map(String::as_str) == Some("NONE") { Vec::new() } else { healthcheck },
            stop_signal: config.stop_signal.unwrap_or_default(),
            layers: i.root_fs.and_then(|r| r.layers).map(|l| l.len() as u32).unwrap_or_default(),
        })
    }

    pub async fn remove_image(&self, id: &str, force: bool) -> Result<()> {
        let o = qp::RemoveImageOptionsBuilder::default().force(force).noprune(true).build();
        self.docker.remove_image(id, Some(o), None).await.map_err(|e| anyhow!("{e}"))?;
        Ok(())
    }

    pub async fn prune_images(&self, all_unused: bool) -> Result<m::PruneResult> {
        let mut filters: HashMap<&str, Vec<&str>> = HashMap::new();
        filters.insert("dangling", vec![if all_unused { "false" } else { "true" }]);
        let o = qp::PruneImagesOptionsBuilder::default().filters(&filters).build();
        let r = self.docker.prune_images(Some(o)).await?;
        Ok(m::PruneResult {
            reclaimed: nonneg(r.space_reclaimed.unwrap_or_default()),
            deleted: r.images_deleted.map(|v| v.len() as u32).unwrap_or_default(),
        })
    }

    pub async fn networks(&self) -> Result<Vec<m::NetworkSummary>> {
        let list = self.docker.list_networks(None::<qp::ListNetworksOptions>).await?;

        // `network ls` omits attached containers, so count them from the running containers.
        let running = self
            .docker
            .list_containers(Some(qp::ListContainersOptionsBuilder::default().all(false).build()))
            .await
            .unwrap_or_default();
        let mut attached: HashMap<String, u32> = HashMap::new();
        for c in &running {
            if let Some(nets) = c.network_settings.as_ref().and_then(|s| s.networks.as_ref()) {
                for name in nets.keys() {
                    *attached.entry(name.clone()).or_default() += 1;
                }
            }
        }

        let mut out: Vec<m::NetworkSummary> = list
            .into_iter()
            .map(|n| {
                let name = n.name.unwrap_or_default();
                let labels = n.labels.unwrap_or_default();
                let ipam = n.ipam.and_then(|i| i.config).and_then(|c| c.into_iter().next());
                let listed = n.containers.map(|c| c.len() as u32).unwrap_or_default();
                m::NetworkSummary {
                    id: n.id.unwrap_or_default(),
                    builtin: matches!(name.as_str(), "bridge" | "host" | "none"),
                    containers: attached.get(&name).copied().unwrap_or_default().max(listed),
                    name,
                    driver: n.driver.unwrap_or_default(),
                    scope: n.scope.unwrap_or_default(),
                    internal: n.internal.unwrap_or_default(),
                    subnet: ipam.as_ref().and_then(|c| c.subnet.clone()).unwrap_or_default(),
                    gateway: ipam.and_then(|c| c.gateway).unwrap_or_default(),
                    created: n.created.unwrap_or_default(),
                    compose_project: labels.get(COMPOSE_PROJECT).cloned(),
                }
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    pub async fn remove_network(&self, id: &str) -> Result<()> {
        self.docker.remove_network(id).await.map_err(|e| anyhow!("{e}"))
    }

    /// Volume names without their sizes, which is quick even when the volumes are big.
    pub async fn volumes(&self) -> Result<Vec<m::VolumeSummary>> {
        let listed = self.docker.list_volumes(None::<qp::ListVolumesOptions>).await?;
        let mut list: Vec<m::VolumeSummary> = listed
            .volumes
            .unwrap_or_default()
            .into_iter()
            .map(|v| m::VolumeSummary {
                compose_project: v.labels.get(COMPOSE_PROJECT).cloned(),
                managed: crate::volumes::is_managed(&v.name, &v.labels),
                name: v.name,
                driver: v.driver,
                mountpoint: v.mountpoint,
                created: v.created_at.unwrap_or_default(),
                size: None,
                ref_count: None,
            })
            .collect();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(list)
    }

    pub async fn remove_volume(&self, name: &str) -> Result<()> {
        let volume = crate::volumes::vol::require(self, name).await?;
        // Refuses while a volume operation holds it, and takes a save point first when the volume's policy asks for it.
        let _guard = crate::volumes::guard_change(self, name, true).await?;
        // The file browser may still hold the volume through its helper container.
        crate::fs::drop_volume_helper(self, name).await?;
        crate::volumes::vol::recheck(self, &volume).await?;
        let o = qp::RemoveVolumeOptionsBuilder::default().force(false).build();
        self.docker.remove_volume(name, Some(o)).await.map_err(|e| anyhow!("{e}"))
    }

    /// With `all`, named volumes are pruned too (the engine default only prunes anonymous ones). Save points are never
    /// pruned: they are unused by design.
    pub async fn prune_volumes(&self, all: bool) -> Result<m::PruneResult> {
        if let Some(svc) = crate::volumes::current()? {
            // The engine's bulk endpoint cannot run our before-delete policy or reserve each volume.
            svc.policies(self).await?;
            let mut result = m::PruneResult { reclaimed: 0, deleted: 0 };
            for v in self.docker.df(None).await?.volumes.unwrap_or_default() {
                if v.driver != "local" || v.labels.contains_key(crate::volumes::SAVEPOINT_FILTER)
                    || (!all && !v.labels.contains_key("com.docker.volume.anonymous"))
                {
                    continue;
                }
                let Some(usage) = v.usage_data.filter(|u| u.ref_count == 0) else { continue };
                self.remove_volume(&v.name).await.map_err(|e| anyhow!("Removed {} volumes. Stopped at {}: {e:#}", result.deleted, v.name))?;
                result.reclaimed += nonneg(usage.size);
                result.deleted += 1;
            }
            return Ok(result);
        }
        let mut filters: HashMap<&str, Vec<&str>> = HashMap::new();
        if all {
            filters.insert("all", vec!["true"]);
        }
        filters.insert("label!", vec![crate::volumes::SAVEPOINT_FILTER]);
        let o = qp::PruneVolumesOptionsBuilder::default().filters(&filters).build();
        let r = self.docker.prune_volumes(Some(o)).await?;
        Ok(m::PruneResult {
            reclaimed: nonneg(r.space_reclaimed.unwrap_or_default()),
            deleted: r.volumes_deleted.map(|v| v.len() as u32).unwrap_or_default(),
        })
    }

    pub async fn prune_build_cache(&self, all: bool) -> Result<m::PruneResult> {
        let o = qp::PruneBuildOptionsBuilder::default().all(all).build();
        let r = self.docker.prune_build(Some(o)).await?;
        Ok(m::PruneResult {
            reclaimed: nonneg(r.space_reclaimed.unwrap_or_default()),
            deleted: r.caches_deleted.map(|v| v.len() as u32).unwrap_or_default(),
        })
    }

    pub async fn disk_usage(&self) -> Result<m::DiskUsage> {
        let df = self.docker.df(None).await?;

        let images = df.images.unwrap_or_default();
        let image_total = df
            .layers_size
            .map(nonneg)
            .unwrap_or_else(|| images.iter().map(|i| nonneg(i.size)).sum());
        let image_section = m::DiskSection {
            count: images.len() as u32,
            active: images.iter().filter(|i| i.containers > 0).count() as u32,
            size: image_total,
            reclaimable: images.iter().filter(|i| i.containers == 0).map(|i| nonneg(i.size)).sum(),
        };

        let containers = df.containers.unwrap_or_default();
        let running = |c: &bm::ContainerSummary| {
            matches!(c.state, Some(bm::ContainerSummaryStateEnum::RUNNING))
        };
        let container_section = m::DiskSection {
            count: containers.len() as u32,
            active: containers.iter().filter(|c| running(c)).count() as u32,
            size: containers.iter().map(|c| nonneg(c.size_rw.unwrap_or_default())).sum(),
            reclaimable: containers
                .iter()
                .filter(|c| !running(c))
                .map(|c| nonneg(c.size_rw.unwrap_or_default()))
                .sum(),
        };

        let mut volume_list: Vec<m::VolumeSummary> = df
            .volumes
            .unwrap_or_default()
            .into_iter()
            .map(|v| {
                let usage = v.usage_data;
                m::VolumeSummary {
                    compose_project: v.labels.get(COMPOSE_PROJECT).cloned(),
                    managed: crate::volumes::is_managed(&v.name, &v.labels),
                    size: usage.as_ref().filter(|u| u.size >= 0).map(|u| u.size as u64),
                    ref_count: usage.map(|u| u.ref_count),
                    name: v.name,
                    driver: v.driver,
                    mountpoint: v.mountpoint,
                    created: v.created_at.unwrap_or_default(),
                }
            })
            .collect();
        volume_list.sort_by(|a, b| a.name.cmp(&b.name));
        let volume_section = m::DiskSection {
            count: volume_list.iter().filter(|v| !v.managed).count() as u32,
            active: volume_list.iter().filter(|v| !v.managed && v.ref_count.unwrap_or(0) > 0).count() as u32,
            // Save points take real space, so they count here, but they are never offered as reclaimable.
            size: volume_list.iter().map(|v| v.size.unwrap_or(0)).sum(),
            reclaimable: volume_list
                .iter()
                .filter(|v| !v.managed && v.ref_count.unwrap_or(0) <= 0)
                .map(|v| v.size.unwrap_or(0))
                .sum(),
        };

        let mut cache_entries: Vec<m::BuildCacheEntry> = df
            .build_cache
            .unwrap_or_default()
            .into_iter()
            .map(|b| m::BuildCacheEntry {
                id: b.id.unwrap_or_default(),
                description: b.description.unwrap_or_default(),
                kind: text(b.typ),
                size: nonneg(b.size.unwrap_or_default()),
                last_used: b.last_used_at,
                in_use: b.in_use.unwrap_or_default(),
                shared: b.shared.unwrap_or_default(),
            })
            .collect();
        cache_entries.sort_by(|a, b| b.size.cmp(&a.size));
        let cache_section = m::DiskSection {
            count: cache_entries.len() as u32,
            active: cache_entries.iter().filter(|e| e.in_use).count() as u32,
            size: cache_entries.iter().map(|e| e.size).sum(),
            reclaimable: cache_entries.iter().filter(|e| !e.in_use).map(|e| e.size).sum(),
        };

        Ok(m::DiskUsage {
            images: image_section,
            containers: container_section,
            volumes: volume_section,
            build_cache: cache_section,
            volume_list,
            build_cache_entries: cache_entries.into_iter().take(60).collect(),
        })
    }
}
