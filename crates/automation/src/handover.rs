//! A generated config is a revocable capability for one persistent guest, not a desktop pairing.
use super::*;
#[cfg(feature = "sandbox")]
mod files;
#[cfg(feature = "sandbox")]
use cd_models::sandbox::{AgentAction, Capability};
use cd_models::sandbox::{AgentClient, AgentGrant};
#[cfg(feature = "sandbox")]
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Serialize, Deserialize)]
struct Folder {
    identity: String,
    #[cfg(feature = "sandbox")]
    #[serde(skip)]
    handle: Arc<std::sync::OnceLock<files::BaseDir>>,
}

// Both editions preserve the settings file; only the full edition can use a handover.
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Access {
    pub name: String,
    pub execution_id: String,
    pub client: AgentClient,
    pub grant: AgentGrant,
    pub expires_at: Option<u64>,
    upload: Option<Folder>,
    download: Option<Folder>,
    #[cfg(feature = "sandbox")]
    #[serde(skip)]
    revoked: Arc<AtomicBool>,
}

#[cfg(feature = "sandbox")]
impl Access {
    pub fn active(&self) -> bool {
        !self.revoked.load(Ordering::Acquire)
            && self.expires_at.is_none_or(|end| now() < end)
            && self.grant.hours.is_some() == self.expires_at.is_some()
            && self.grant.validate().is_ok()
    }

    fn permitted(&self, call: &Call) -> Result<Option<Capability>> {
        use Capability::*;
        let (target, capability) = match call {
            Call::SandboxCapabilities { sandbox } => (sandbox, None),
            Call::SandboxStart { sandbox } => (sandbox, Some(SandboxStart)),
            Call::SandboxStop { sandbox } => (sandbox, Some(SandboxStop)),
            Call::SandboxExec { sandbox, .. } => (sandbox, Some(SandboxExec)),
            Call::SandboxStatus { sandbox } => (sandbox, Some(SandboxStatus)),
            Call::SandboxUpload { sandbox, .. } => (sandbox, Some(SandboxUpload)),
            Call::SandboxDownload { sandbox, .. } => (sandbox, Some(SandboxDownload)),
            Call::SandboxNetworkStatus { sandbox } => (sandbox, Some(SandboxNetworkStatus)),
            Call::SandboxNetworkEvents { sandbox, .. } => (sandbox, Some(SandboxNetworkEvents)),
            Call::SandboxSnapshotCreate { sandbox } => (sandbox, Some(SandboxSnapshotCreate)),
            Call::SandboxSnapshotRestore { sandbox } => (sandbox, Some(SandboxSnapshotRestore)),
            // Guest MCP tools run inside the sandbox, like any exec.
            Call::SandboxGuestTools { sandbox, .. } | Call::SandboxGuestCall { sandbox, .. } => {
                (sandbox, Some(SandboxExec))
            }
            _ => bail!("Not a handover operation"),
        };
        ensure!(self.active(), "Access revoked or expired");
        ensure!(*target == self.name, "Sandbox not granted");
        ensure!(
            capability.is_none_or(|c| self.grant.tools.contains(&c)),
            "Operation not granted"
        );
        Ok(capability)
    }

    fn timeout(&self, seconds: u64) -> u64 {
        self.expires_at
            .map_or(seconds, |end| end.saturating_sub(now()).min(seconds))
    }
}

#[cfg(feature = "sandbox")]
impl State {
    pub(super) fn retire_handovers(&mut self, retained: &BTreeMap<String, Access>) {
        for (key, access) in &self.settings.handovers {
            if !retained.contains_key(key) {
                access.revoked.store(true, Ordering::Release);
                self.reviews
                    .retain(|_, r| r.job.client != "Sandbox agent" || r.job.project != access.name);
            }
        }
        self.notify();
    }
}

#[cfg(feature = "sandbox")]
impl Broker {
    pub(super) fn revoke_instance(&self, name: &str) -> Result<()> {
        self.guest_stop(name);
        let mut s = self.state.lock().unwrap();
        if s.settings.handovers.values().any(|a| a.name == name) {
            let mut settings = s.settings.clone();
            settings.handovers.retain(|_, a| a.name != name);
            self.save(&mut s, settings)?;
            self.changed.send_replace(s.settings.enabled);
        }
        Ok(())
    }

    pub fn sandbox_agent(
        &self,
        action: AgentAction,
        downloads: &Path,
        adapter: &Path,
    ) -> Result<Option<PathBuf>> {
        let (name, execution_id, client, grant) = match action {
            AgentAction::Revoke { name } => {
                self.revoke_instance(&name)?;
                self.state.lock().unwrap().log(
                    LOCAL,
                    &format!("Revoked agent access · {name}"),
                    "ok",
                );
                return Ok(None);
            }
            AgentAction::Export {
                name,
                execution_id,
                client,
                grant,
            } => (name, execution_id, client, grant),
        };
        grant.validate().map_err(anyhow::Error::msg)?;
        let upload = grant
            .tools
            .contains(&Capability::SandboxUpload)
            .then(|| Folder::grant(&grant.upload_base_dir))
            .transpose()?;
        let download = grant
            .tools
            .contains(&Capability::SandboxDownload)
            .then(|| Folder::grant(&grant.download_base_dir))
            .transpose()?;
        let host = self.host()?;
        ensure!(
            host.execution_id(&name)? == execution_id,
            "Sandbox changed; refresh the list"
        );
        ensure!(
            !host.inspect(&name)?.config.tools_inside_off,
            "Tools inside is turned off in this sandbox's profile"
        );
        ensure!(adapter.is_file(), "{ADAPTER} is missing");
        let token = random::<32>()?;
        let config = client.config(
            adapter.to_str().context("Invalid adapter path")?,
            &name,
            &token,
        );
        let mut file = tempfile::Builder::new()
            .prefix(&format!("agent-sandbox-{name}-"))
            .suffix(".json")
            .tempfile_in(downloads)?;
        serde_json::to_writer_pretty(&mut file, &config)?;
        file.as_file().sync_all()?;
        let mut s = self.state.lock().unwrap();
        ensure!(
            s.settings.enabled,
            "Enable MCP under MCP > Connections first"
        );
        ensure!(
            !s.jobs.iter().any(|e| e.job.id == name && e.job.active()),
            "Use a persistent sandbox, not a temporary job VM"
        );
        let mut settings = s.settings.clone();
        settings
            .handovers
            .retain(|_, a| a.active() && a.name != name);
        ensure!(
            settings.handovers.len() < 64,
            "Revoke an existing agent file first"
        );
        settings.handovers.insert(
            hash(token),
            Access {
                name: name.clone(),
                execution_id,
                client,
                expires_at: grant.hours.map(|h| now() + u64::from(h) * 3600),
                upload,
                download,
                grant,
                revoked: Arc::new(AtomicBool::new(false)),
            },
        );
        let (_, path) = file.keep()?;
        if let Err(e) = self.save(&mut s, settings) {
            fs::remove_file(&path).context("Failed to remove the unregistered agent file")?;
            return Err(e);
        }
        s.log(LOCAL, &format!("Handed over {name}"), "ok");
        self.changed.send_replace(true);
        Ok(Some(path))
    }

    pub(super) async fn agent_call(
        self: &Arc<Self>,
        client: &str,
        session: &str,
        access: Access,
        call: Call,
    ) -> Result<Value> {
        let capability = match access.permitted(&call) {
            Ok(c) => c,
            Err(e) => {
                self.state
                    .lock()
                    .unwrap()
                    .log("Sandbox agent", &access.name, "denied");
                return Err(e);
            }
        };
        let tool = serde_json::to_value(capability)?;
        let tool = match &call {
            Call::SandboxGuestTools { .. } => "sandbox_guest_tools",
            Call::SandboxGuestCall { .. } => "sandbox_guest_call",
            _ => tool.as_str().unwrap_or("sandbox_capabilities"),
        };
        let label = match &call {
            Call::SandboxGuestCall { server, tool, .. } => format!(
                "guest {}/{} · {}",
                server.chars().take(24).collect::<String>(),
                tool.chars().take(64).collect::<String>(),
                access.name
            ),
            _ => format!("{tool} · {}", access.name),
        };
        // The adapter polls the guest catalog. Only failures are worth an activity entry.
        let quiet = matches!(call, Call::SandboxGuestTools { .. });
        if matches!(
            call,
            Call::SandboxSnapshotCreate { .. } | Call::SandboxSnapshotRestore { .. }
        ) {
            let warning = if matches!(call, Call::SandboxSnapshotRestore { .. }) {
                "Replace the stopped sandbox's private disk with the last recovery point. All newer changes will be lost."
            } else {
                "Save the stopped sandbox's private disk. This replaces its previous recovery point."
            };
            self.ask_desktop(client, session, &access.name, tool, warning, false)
                .await?;
        }
        let broker = self.clone();
        let result = tokio::task::spawn_blocking(move || {
            ensure!(access.active(), "Access revoked or expired");
            let host = broker.host()?;
            let name = &access.name;
            let id = &access.execution_id;
            let grant = &access.grant;
            let limit = u64::from(grant.max_mib) << 20;
            ensure!(host.execution_id(name)? == *id, "Sandbox changed; request a new grant");
            let reply: Result<Value> = match call {
                Call::SandboxCapabilities { .. } => Ok(json!({
                    "tools":grant.tools, "max_mib":grant.max_mib,"expires_at":access.expires_at,
                })),
                Call::SandboxStatus { .. } => {
                    let info = host.inspect(name)?;
                    let mut status = json!({"state":info.state,"cpus":info.config.cpus(),
                        "memoryMiB":info.memory_mib,"diskMiB":info.config.disk_bytes() >> 20});
                    if info.state == cdsbx::State::Running {
                        let mut io = jobs::Capture::new(access.revoked.clone(), access.timeout(5));
                        let argv = ["/bin/cat","/proc/uptime","/proc/meminfo","/proc/loadavg"].map(String::from);
                        let (code, values) = io.run_checked(&host, name, &argv, 8192, Some(id))?;
                        ensure!(code == 0, "Cannot read guest usage");
                        let number = |line: &str| line.split_whitespace().next()?.parse::<f64>().ok().filter(|n| n.is_finite());
                        status["uptimeSeconds"] = json!(values.lines().next().and_then(number));
                        status["load1m"] = json!(values.lines().last().and_then(number));
                        let kib = |key| values.lines().find_map(|l| l.strip_prefix(key).and_then(number));
                        status["usedMemoryKiB"] = json!(kib("MemTotal:").zip(kib("MemAvailable:")).map(|(t,a)| t-a));
                    }
                    Ok(status)
                }
                Call::SandboxUpload { local, guest, .. } => {
                    ensure!(!guest.is_empty() && !guest.contains('\0'), "Missing or invalid guest path");
                    let base = access.upload.as_ref().context("Upload not granted")?.open(&grant.upload_base_dir)?;
                    let (mut file, filename) = base.source(&local)?;
                    let path = host.upload_checked(name, id, &mut file, &filename, &guest, limit, || access.active())?;
                    Ok(json!({"guest":path,"untrusted":true}))
                }
                Call::SandboxDownload { guest, local, .. } => {
                    ensure!(!guest.is_empty() && !guest.contains('\0'), "Missing or invalid guest path");
                    let base = access.download.as_ref().context("Download not granted")?.open(&grant.download_base_dir)?;
                    let bytes = base.write(&local, |file| {
                        host.download_checked(name, id, &guest, file, limit, || access.active())
                    }, || access.active())?;
                    Ok(json!({"local":local,"bytes":bytes}))
                }
                Call::SandboxNetworkStatus { .. } => {
                    let info = host.inspect(name)?;
                    let policy = info.config.network.describe().into_iter().map(|line| diagnostics::redact(&line)).collect::<Vec<_>>();
                    Ok(json!({"state":info.state,"network":policy,"publishedPorts":info.config.publish,
                        "emergencyBlock":broker.sandbox_home.join("network.block").try_exists()?}))
                }
                Call::SandboxNetworkEvents { cursor, .. } => {
                    let (events, next) = host.network_events(name, cursor.unwrap_or_default())?;
                    let start = events.len().saturating_sub(100);
                    let items = events[start..].iter().map(|e| json!({"time":e.time,"action":e.action,
                        "host":e.host,"port":e.port,"address":e.address,"protocol":e.protocol,
                        "bytesIn":e.bytes_in,"bytesOut":e.bytes_out})).collect::<Vec<_>>();
                    Ok(json!({"events":items,"cursor":next,"truncated":start>0,"untrusted":true}))
                }
                Call::SandboxSnapshotCreate { .. } | Call::SandboxSnapshotRestore { .. } => {
                    let restore = matches!(call, Call::SandboxSnapshotRestore {..});
                    host.recovery_checked(name, id, restore, || access.active())?;
                    Ok(json!({"restored":restore,"state":"stopped"}))
                }
                Call::SandboxStart { .. } => {
                    let mut guards = broker.guards.lock().unwrap();
                    ensure!(access.active(), "Access revoked or expired");
                    let guard = host.start_checked(name, id)?;
                    guards.insert(name.clone(), guard);
                    Ok(json!({"state":"running"}))
                }
                Call::SandboxStop { .. } => {
                    let mut guards = broker.guards.lock().unwrap();
                    ensure!(access.active(), "Access revoked or expired");
                    host.stop_checked(name, Some(id))?;
                    if let Some(guard) = guards.remove(name) {
                        guard.wait()?;
                    }
                    broker.guest_stop(name);
                    Ok(json!({"state":"stopped"}))
                }
                Call::SandboxGuestTools { passive, .. } => broker.guest_tools(name, id, passive),
                Call::SandboxGuestCall { server, tool, arguments, .. } => {
                    broker.guest_call(name, id, &server, &tool, arguments)
                }
                Call::SandboxExec { argv, timeout, .. } => {
                    recipe::command(&argv)?;
                    let timeout = timeout.unwrap_or(300);
                    ensure!(
                        (1..=3600).contains(&timeout),
                        "Timeout must be 1..3600 seconds"
                    );
                    let mut io = jobs::Capture::new(access.revoked.clone(), access.timeout(timeout));
                    let (code, output) = io.run_checked(&host, name, &argv, 32768, Some(id))?;
                    ensure!(!access.revoked.load(Ordering::Acquire), "Access revoked");
                    Ok(json!({"exitCode":code,"output":output,"untrusted":true}))
                }
                _ => unreachable!(),
            };
            ensure!(access.active() && host.execution_id(name)? == *id, "Access revoked, expired or sandbox changed");
            reply
        })
        .await?;
        if !quiet || result.is_err() {
            self.state.lock().unwrap().log(
                "Sandbox agent",
                &label,
                if result.is_ok() { "ok" } else { "error" },
            );
        }
        result
    }
}

#[cfg(feature = "sandbox")]
#[test]
fn grants_require_exec_and_enforce_direction_target_and_expiry() -> Result<()> {
    use Capability::*;
    let tmp = tempfile::tempdir()?;
    let mut grant = AgentGrant::default();
    assert_eq!(grant.tools, [SandboxStart, SandboxStop, SandboxExec].into());
    grant.tools = [SandboxUpload].into();
    grant.upload_base_dir = tmp.path().display().to_string();
    assert!(grant.validate().is_err());
    grant.tools.insert(SandboxExec);
    assert!(grant.validate().is_ok());
    let mut access = Access {
        name: "demo".into(),
        execution_id: "instance".into(),
        client: AgentClient::Copilot,
        grant,
        expires_at: None,
        upload: Some(Folder::grant(tmp.path().to_str().unwrap())?),
        download: None,
        revoked: Arc::new(AtomicBool::new(false)),
    };
    let upload = Call::SandboxUpload {
        sandbox: "demo".into(),
        local: "input".into(),
        guest: "/tmp/test".into(),
    };
    let download = Call::SandboxDownload {
        sandbox: "demo".into(),
        local: "output".into(),
        guest: "/etc/os-release".into(),
    };
    assert_eq!(access.permitted(&upload)?, Some(SandboxUpload));
    assert!(access.permitted(&download).is_err());
    assert!(access
        .permitted(&Call::SandboxCapabilities {
            sandbox: "other".into()
        })
        .is_err());
    assert!(access.permitted(&Call::ProjectList {}).is_err());
    access.grant.tools = [SandboxExec, SandboxDownload].into();
    assert!(access.grant.validate().is_err());
    access.grant.download_base_dir = access.grant.upload_base_dir.clone();
    access.download = access.upload.take();
    assert!(access.grant.validate().is_ok());
    assert_eq!(access.permitted(&download)?, Some(SandboxDownload));
    assert!(access.permitted(&upload).is_err());
    access.expires_at = Some(now());
    assert!(access.permitted(&download).is_err());
    access.expires_at = None;
    let mut state = State::default();
    state
        .settings
        .handovers
        .insert("key".into(), access.clone());
    state.retire_handovers(&BTreeMap::new());
    assert!(access.permitted(&download).is_err());
    Ok(())
}
