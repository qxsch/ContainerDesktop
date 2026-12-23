//! A generated config is a revocable capability for one persistent guest, not a desktop pairing.
use super::*;
use cd_models::sandbox::AgentAction;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone)]
pub(super) struct Access {
    pub name: String,
    pub execution_id: String,
    revoked: Arc<AtomicBool>,
}

impl State {
    pub(super) fn revoke_agent(&mut self, name: Option<&str>) {
        self.handovers.retain(|_, access| {
            if name.is_some_and(|n| n != access.name) {
                return true;
            }
            access.revoked.store(true, Ordering::Release);
            false
        });
    }
}

impl Broker {
    pub fn sandbox_agent(
        &self,
        action: AgentAction,
        downloads: &Path,
        adapter: &Path,
    ) -> Result<Option<PathBuf>> {
        let (name, execution_id, client) = match action {
            AgentAction::Revoke { name } => {
                let mut s = self.state.lock().unwrap();
                s.revoke_agent(Some(&name));
                s.log(LOCAL, &format!("Revoked agent access · {name}"), "ok");
                self.changed.send_replace(s.settings.enabled);
                return Ok(None);
            }
            AgentAction::Export {
                name,
                execution_id,
                client,
            } => (name, execution_id, client),
        };
        let host = self.host()?;
        ensure!(
            host.execution_id(&name)? == execution_id,
            "Sandbox changed; refresh the list"
        );
        ensure!(adapter.is_file(), "cd-mcp.exe is missing");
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
        ensure!(
            s.handovers.len() < 64 || s.handovers.values().any(|a| a.name == name),
            "Revoke an existing agent file first"
        );
        let (_, path) = file.keep()?;
        s.revoke_agent(Some(&name));
        s.handovers.insert(
            hash(token),
            Access {
                name: name.clone(),
                execution_id,
                revoked: Arc::new(AtomicBool::new(false)),
            },
        );
        s.log(LOCAL, &format!("Handed over {name}"), "ok");
        self.changed.send_replace(true);
        Ok(Some(path))
    }

    pub(super) async fn agent_call(self: &Arc<Self>, access: Access, call: Call) -> Result<Value> {
        let (tool, target) = match &call {
            Call::SandboxStart { sandbox } => ("sandbox_start", sandbox),
            Call::SandboxStop { sandbox } => ("sandbox_stop", sandbox),
            Call::SandboxExec { sandbox, .. } => ("sandbox_exec", sandbox),
            _ => bail!("The agent file only permits sandbox_start, sandbox_stop and sandbox_exec"),
        };
        ensure!(*target == access.name, "Sandbox not granted");
        let label = format!("{tool} · {}", access.name);
        let broker = self.clone();
        let result = tokio::task::spawn_blocking(move || {
            ensure!(!access.revoked.load(Ordering::Acquire), "Access revoked");
            let host = broker.host()?;
            let name = &access.name;
            let id = &access.execution_id;
            match call {
                Call::SandboxStart { .. } => {
                    let mut guards = broker.guards.lock().unwrap();
                    ensure!(!access.revoked.load(Ordering::Acquire), "Access revoked");
                    let guard = host.start_checked(name, id)?;
                    guards.insert(name.clone(), guard);
                    Ok(json!({"state":"running"}))
                }
                Call::SandboxStop { .. } => {
                    let mut guards = broker.guards.lock().unwrap();
                    ensure!(!access.revoked.load(Ordering::Acquire), "Access revoked");
                    host.stop_checked(name, Some(id))?;
                    if let Some(guard) = guards.remove(name) {
                        guard.wait()?;
                    }
                    Ok(json!({"state":"stopped"}))
                }
                Call::SandboxExec { argv, timeout, .. } => {
                    recipe::command(&argv)?;
                    let timeout = timeout.unwrap_or(300);
                    ensure!(
                        (1..=3600).contains(&timeout),
                        "Timeout must be 1..3600 seconds"
                    );
                    let mut io = jobs::Capture::new(access.revoked.clone(), timeout);
                    let (code, output) = io.run_checked(&host, name, &argv, 32768, Some(id))?;
                    ensure!(!access.revoked.load(Ordering::Acquire), "Access revoked");
                    Ok(json!({"exitCode":code,"output":output,"untrusted":true}))
                }
                _ => unreachable!(),
            }
        })
        .await?;
        self.state.lock().unwrap().log(
            "Sandbox agent",
            &label,
            if result.is_ok() { "ok" } else { "error" },
        );
        result
    }
}
