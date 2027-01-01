use super::*;
use cd_models::sandbox::{
    Check, Draft, FolderMount, Inventory, Item, LiveMounts, Manage, Review, Traits, Workflows,
};
use cdsbx::{plan_id, Config, Host, Launch, Policy, State as VmState};
use std::io::{Read, Write};

fn builtin(name: &str) -> bool {
    matches!(name, "base" | "dev" | "docker")
}

fn live_mounts(config: &Config) -> LiveMounts {
    match config.live_mounts {
        cdsbx::LiveMounts::Deny => LiveMounts::Deny,
        cdsbx::LiveMounts::ReadOnly => LiveMounts::ReadOnly,
        cdsbx::LiveMounts::ReadWrite => LiveMounts::ReadWrite,
    }
}

pub(super) fn workflows(config: &Config, instance: bool, managed: bool) -> Workflows {
    Workflows::evaluate(Traits {
        agent: config.agent.is_some(),
        command: !config.command.is_empty(),
        mounts: !config.mounts.is_empty(),
        writable_mounts: config.mounts.iter().any(|m| m.writable),
        live_mounts: live_mounts(config),
        ports: !config.publish.is_empty(),
        workspace: config.workspace.is_some(),
        git_clone: config.git_clone,
        jobs_off: config.disposable_jobs_off,
        tools_off: config.tools_inside_off,
        managed,
        instance,
    })
}

fn item(name: String, config: &Config) -> Item {
    let network = match &config.network {
        Policy::None => "Offline",
        Policy::Allowlist(_) => "Allowlist",
        Policy::Denylist(_) => "Denylist",
        Policy::Brokered(_) => "Brokered",
        Policy::Hybrid(_) => "Hybrid",
        Policy::Firewall(_) => "Firewall",
        Policy::Services(_) => "Services",
    };
    let mut lines = config.network.describe();
    if config.lockdown {
        lines.push("Lockdown enabled".into());
    }
    let mounts: Vec<_> = config
        .mounts
        .iter()
        .map(|m| FolderMount {
            host: m.host.display().to_string(),
            guest: m.guest.clone(),
            writable: m.writable,
        })
        .collect();
    lines.extend(mounts.iter().map(FolderMount::description));
    for port in &config.publish {
        lines.push(format!("127.0.0.1:{} -> guest {}", port.host, port.guest));
    }
    if let Some(agent) = &config.agent {
        lines.push(format!("Agent: {agent}"));
    }
    if !config.command.is_empty() {
        lines.push(format!("Command: {:?}", config.command));
    }
    match config.live_mounts {
        cdsbx::LiveMounts::Deny => {}
        cdsbx::LiveMounts::ReadOnly => lines.push("Agents may use read-only live mounts".into()),
        cdsbx::LiveMounts::ReadWrite => lines.push("Agents may use writable live mounts".into()),
    }
    if !config.mount_paths.is_empty() {
        lines.push(format!(
            "Live folders limited to {}",
            config.mount_paths.join(", ")
        ));
    }
    if config.disposable_jobs_off {
        lines.push("Disposable jobs turned off".into());
    }
    if config.tools_inside_off {
        lines.push("Tools inside turned off".into());
    }
    if !config.mcp_servers.is_empty() {
        lines.push(format!(
            "MCP servers: {}",
            config
                .mcp_servers
                .keys()
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let (audit_traffic, audit_journal) = match &config.network {
        Policy::Hybrid(h) => (h.enforce == cdsbx::policy::Enforcement::Audit, h.audit_log),
        _ => (false, false),
    };
    Item {
        name,
        profile: config.name().into(),
        audit_traffic,
        audit_journal,
        command: config.command.clone(),
        agent: config.agent.clone(),
        live_mounts: live_mounts(config),
        mount_paths: config.mount_paths.clone(),
        jobs_off: config.disposable_jobs_off,
        tools_off: config.tools_inside_off,
        mcp_servers: config.mcp_servers.keys().cloned().collect(),
        workflows: workflows(config, false, false),
        image: config
            .image
            .clone()
            .unwrap_or_else(|| config.profile.name().into()),
        cpus: config.cpus(),
        memory_mib: config.memory_mib(),
        disk_mib: config.disk_bytes() >> 20,
        idle_pause: config.idle_pause_secs,
        idle_stop: config.idle_stop_secs,
        mounts,
        network: network.into(),
        workspace: config
            .workspace
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
        details: lines.join("\n"),
        ..Item::default()
    }
}

fn options(host: &Host, name: &str) -> Result<String> {
    let plan = host.registered_plan(name)?;
    let mut body = String::new();
    fs::File::open(&plan.source)
        .context("Original profile YAML is unavailable; create a new profile instead")?
        .take(1024 * 1024 + 1)
        .read_to_string(&mut body)?;
    ensure!(body.len() <= 1024 * 1024, "Profile exceeds 1 MiB");
    let mut options: serde_yaml::Mapping = serde_yaml::from_str(&body)?;
    for key in ["version", "kind", "name", "extends", "resources"] {
        options.remove(key);
    }
    Ok(serde_yaml::to_string(&options)?)
}

fn review(text: String, id: String, approval: Option<String>) -> Result<Option<Review>> {
    if let Some(approval) = approval {
        ensure!(
            approval == id,
            "Configuration changed. Review the new plan before saving"
        );
        Ok(None)
    } else {
        Ok(Some(Review {
            text,
            approval: id,
            check: None,
        }))
    }
}

impl Broker {
    pub fn inventory(&self) -> Result<Inventory> {
        let host = self.host()?;
        let mut inventory = Inventory {
            available: true,
            mcp_enabled: self.state.lock().unwrap().settings.enabled,
            adapter: std::env::current_exe()?
                .with_file_name(ADAPTER)
                .to_string_lossy()
                .into_owned(),
            ..Inventory::default()
        };
        let runtime = self.runtime.join("runtime.json");
        let runtime_id = if runtime.try_exists()? {
            Some(hash(fs::read(runtime)?))
        } else {
            None
        };
        for name in host.profile_names()? {
            let config = host.profile(&name)?;
            let mut row = item(name.clone(), &config);
            if let Some(runtime_id) = &runtime_id {
                if recipe::job_eligible(&config) {
                    row.job_profile_id = Some(recipe::profile_id(&config, runtime_id)?);
                }
            }
            if builtin(&name) {
                row.state = "built-in".into();
            } else {
                let plan = host.registered_plan(&name)?;
                row.state = "custom".into();
                row.profile = plan.parent;
                if let Some(description) = plan.description {
                    row.details = format!("{description}\n{}", row.details);
                }
            }
            inventory.profiles.push(row);
        }
        let managed: BTreeSet<_> = self
            .state
            .lock()
            .unwrap()
            .jobs
            .iter()
            .filter(|e| e.job.active())
            .map(|e| e.job.id.clone())
            .collect();
        for vm in host.list()? {
            let mut row = item(vm.name, &vm.config);
            row.state = match vm.state {
                VmState::Running => "running",
                VmState::Paused => "paused",
                VmState::Stopped => "stopped",
            }
            .into();
            row.managed = managed.contains(&row.name);
            row.workflows = workflows(&vm.config, true, row.managed);
            if !row.managed && vm.config.check_agent_mounts().is_ok() {
                let id = host.execution_id(&row.name)?;
                let s = self.state.lock().unwrap();
                if let Some(access) = s
                    .settings
                    .handovers
                    .values()
                    .find(|a| a.name == row.name && a.execution_id == id && a.active())
                {
                    row.handed_over = true;
                    row.agent_client = Some(access.client);
                    row.grant = Some(access.grant.clone());
                    row.expires_at = access.expires_at;
                }
                row.execution_id = Some(id);
            }
            inventory.sandboxes.push(row);
        }
        Ok(inventory)
    }

    pub fn manage(&self, cmd: Manage) -> Result<Review> {
        let host = self.host()?;
        let name = match &cmd {
            Manage::Check { draft } => {
                return Ok(Review {
                    check: Some(self.check_profile(&host, draft)),
                    ..Default::default()
                })
            }
            Manage::Save { draft, .. } => &draft.name,
            Manage::ProfileOptions { name }
            | Manage::Remove { name, .. }
            | Manage::Start { name }
            | Manage::Pause { name }
            | Manage::Resume { name }
            | Manage::Stop { name } => name,
        };
        ensure!(
            !self
                .state
                .lock()
                .unwrap()
                .jobs
                .iter()
                .any(|e| e.job.id == *name && e.job.active()),
            "This VM belongs to an active job. Stop it from MCP > Verification"
        );
        match cmd {
            Manage::Check { .. } => unreachable!(),
            Manage::ProfileOptions { name } => {
                return Ok(Review {
                    text: options(&host, &name)?,
                    ..Default::default()
                })
            }
            Manage::Save { draft, approval } => {
                ensure!(
                    !draft.name.is_empty()
                        && draft.name.len() <= 48
                        && draft
                            .name
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                    "Use 1–48 lowercase letters, digits or hyphens"
                );
                if draft.options.is_some() {
                    ensure!(
                        draft.mounts.is_empty(),
                        "Map host folders on a new sandbox, not a profile"
                    );
                    return self.save_profile(&host, draft, approval);
                }
                let editing = draft.editing && approval.is_some();
                let name = draft.name.clone();
                let result = save_instance(&host, draft, approval)?;
                if editing {
                    self.revoke_instance(&name)?;
                }
                return Ok(result);
            }
            Manage::Start { name } => {
                let mut guards = self.guards.lock().unwrap();
                let guard = host.start_supervised(&name, Launch::Auto)?;
                guards.insert(name, guard);
            }
            Manage::Pause { name } => host.pause(&name)?,
            Manage::Resume { name } => host.resume(&name)?,
            Manage::Stop { name } => {
                let mut guards = self.guards.lock().unwrap();
                host.stop(&name)?;
                if let Some(guard) = guards.remove(&name) {
                    guard.wait()?;
                }
            }
            Manage::Remove {
                name,
                profile: true,
            } => {
                ensure!(!builtin(&name), "Built-in profiles cannot be removed");
                let plan = host.registered_plan(&name)?;
                host.remove_profile(&name)?;
                self.remove_source(&name, &plan.source)?;
            }
            Manage::Remove {
                name,
                profile: false,
            } => {
                host.remove(&name)?;
                self.revoke_instance(&name)?;
                self.guest_forget(&name)?;
                self.guards.lock().unwrap().remove(&name);
            }
        }
        Ok(Review::default())
    }

    fn remove_source(&self, name: &str, path: &Path) -> Result<()> {
        let dir = self.dir.join("profiles");
        if dir.exists()
            && path.parent() == Some(dir.canonicalize()?.as_path())
            && path.is_file()
            && path.metadata()?.len() <= 1024 * 1024
            && path.file_name().and_then(|n| n.to_str())
                == Some(format!("profile-{name}-{}.yaml", hash(fs::read(path)?)).as_str())
        {
            fs::remove_file(path)?;
        }
        Ok(())
    }

    /// Parse a profile draft the same way as saving, without installing anything.
    fn plan_draft(
        &self,
        host: &Host,
        draft: &Draft,
        name: &str,
    ) -> Result<(cdsbx::BuildPlan, String, tempfile::NamedTempFile)> {
        let mut body = draft.options.as_deref().unwrap_or_default().trim();
        if body.is_empty() {
            body = "{}";
        }
        ensure!(body.len() <= 1024 * 1024, "Profile exceeds 1 MiB");
        let mut yaml: serde_yaml::Mapping = serde_yaml::from_str(body)?;
        for (key, value) in [
            ("version", json!(1)),
            ("kind", json!("Profile")),
            ("name", json!(name)),
            ("extends", json!(draft.profile)),
            (
                "resources",
                json!({"cpus":draft.cpus,"memory":draft.memory_mib,"disk":draft.disk_mib}),
            ),
        ] {
            ensure!(
                yaml.insert(key.into(), serde_yaml::to_value(value)?)
                    .is_none(),
                "Use the form for {key}"
            );
        }
        let data = serde_yaml::to_string(&yaml)?;
        let dir = self.dir.join("profiles");
        fs::create_dir_all(&dir)?;
        let mut temp = tempfile::NamedTempFile::new_in(&dir)?;
        temp.write_all(data.as_bytes())?;
        temp.as_file().sync_all()?;
        let plan = host.plan_profile(temp.path(), None, None)?;
        // The host refuses what a credential does not allow on every request, and a start refuses it too, so a profile
        // that asks for it is not kept. A credential that this host does not define is left to a start.
        cdsbx::credentials::inventory::ensure_within_scopes(&plan.config.network, &host.credentials())?;
        Ok((plan, data, temp))
    }

    fn check_profile(&self, host: &Host, draft: &Draft) -> Check {
        let name = if !draft.name.is_empty()
            && draft.name.len() <= 48
            && draft
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !builtin(&draft.name)
            && draft.name != draft.profile
        {
            draft.name.as_str()
        } else {
            "profile-check"
        };
        match self.plan_draft(host, draft, name) {
            Ok((plan, _, _)) => Check {
                error: String::new(),
                workflows: workflows(&plan.config, false, false),
                agent: plan.config.agent.clone(),
                live_mounts: live_mounts(&plan.config),
                command: plan.config.command.clone(),
                mcp_servers: plan.config.mcp_servers.keys().cloned().collect(),
            },
            Err(e) => Check {
                error: format!("{e:#}"),
                ..Check::default()
            },
        }
    }

    fn save_profile(&self, host: &Host, draft: Draft, approval: Option<String>) -> Result<Review> {
        ensure!(
            !builtin(&draft.name),
            "Built-in profiles are read-only; extend one instead"
        );
        let previous = if draft.editing {
            Some(host.registered_plan(&draft.name)?)
        } else {
            ensure!(
                !host.profile_names()?.contains(&draft.name),
                "Profile already exists"
            );
            None
        };
        let old_id = previous.as_ref().map(plan_id).transpose()?;
        let (mut plan, data, temp) = self.plan_draft(host, &draft, &draft.name)?;
        let path = self.dir.join("profiles").canonicalize()?.join(format!(
            "profile-{}-{}.yaml",
            draft.name,
            hash(&data)
        ));
        plan.source = path.clone();
        let mut extra = String::new();
        if let Some(agent) = &plan.config.agent {
            extra += &format!("\nAgent: {agent} · launch {:?}", plan.config.command);
        }
        match plan.config.live_mounts {
            cdsbx::LiveMounts::Deny => {}
            cdsbx::LiveMounts::ReadOnly => {
                extra += "\nAgents may use sandboxes with read-only live host mounts"
            }
            cdsbx::LiveMounts::ReadWrite => {
                extra += if cfg!(target_os = "macos") {
                    "\nAgents may read and change live host mounts, including files that run on macOS"
                } else {
                    "\nAgents may read and change live host mounts, including files that run on Windows"
                }
            }
        }
        if !plan.config.mount_paths.is_empty() {
            extra += &format!(
                "\nLive host folders limited to {}",
                plan.config.mount_paths.join(", ")
            );
        }
        if plan.config.disposable_jobs_off {
            extra += "\nDisposable jobs turned off";
        }
        if plan.config.tools_inside_off {
            extra += "\nTools inside turned off";
        }
        for (name, server) in &plan.config.mcp_servers {
            extra += &format!(
                "\nMCP server {name}: {:?}",
                std::iter::once(&server.command)
                    .chain(&server.args)
                    .collect::<Vec<_>>()
            );
        }
        let text = format!(
            "Install {} based on {}\nRuntime: {}\nBuilder: {}\nBuild commands: {:?}{extra}\n\n{}",
            plan.name,
            plan.parent,
            plan.config.network.describe().join("\n"),
            plan.builder.network.describe().join("\n"),
            plan.commands,
            data
        );
        if let Some(preview) = review(text, plan_id(&(&old_id, &plan))?, approval)? {
            return Ok(preview);
        }
        let fresh = !path.try_exists()?;
        if fresh {
            temp.persist_noclobber(&path)?;
        } else {
            ensure!(
                fs::read(&path)? == data.as_bytes(),
                "Stored recipe was modified"
            );
        }
        if let Err(e) = host.install_profile(plan, false, Some(old_id.as_deref())) {
            if fresh {
                fs::remove_file(&path)?;
            }
            return Err(e);
        }
        if let Some(previous) = previous {
            if previous.source != path {
                self.remove_source(&draft.name, &previous.source)?;
            }
        }
        Ok(Review::default())
    }
}

fn save_instance(host: &Host, draft: Draft, approval: Option<String>) -> Result<Review> {
    let (mut cfg, old) = if draft.editing {
        let info = host.inspect(&draft.name)?;
        ensure!(
            info.state == VmState::Stopped,
            "Stop the sandbox before editing"
        );
        let id = plan_id(&info.config)?;
        (info.config, Some(id))
    } else {
        let mut config = host.profile(&draft.profile)?;
        config.resources.disk_mib = Some(draft.disk_mib);
        if !draft.workspace.trim().is_empty() {
            let path = Path::new(draft.workspace.trim());
            ensure!(
                path.is_absolute() && path.join(".git").exists(),
                "Enter an absolute Git root"
            );
            config.workspace_mode(path.canonicalize()?, "copy")?;
        }
        (config, None)
    };
    cfg.resources.cpus = Some(draft.cpus);
    cfg.resources.memory_mib = Some(draft.memory_mib);
    cfg.idle_pause_secs = draft.idle_pause.unwrap_or(cfg.idle_pause_secs);
    cfg.idle_stop_secs = draft.idle_stop;
    draft
        .validate_instance(live_mounts(&cfg), &cfg.mount_paths, cfg.idle_pause_secs)
        .map_err(anyhow::Error::msg)?;
    if draft.mounts.is_empty() {
        cfg.check_grants()?;
    } else {
        for mount in draft.mounts {
            let source = Path::new(&mount.host);
            ensure!(source.is_absolute(), "Enter an absolute host folder path");
            cfg.mounts.push(cdsbx::Mount {
                host: source.to_owned(),
                guest: mount.guest,
                writable: mount.writable,
            });
        }
        host.validate(&mut cfg)?;
    }
    let row = item(draft.name.clone(), &cfg);
    let text = format!(
        "{} · {} · {} CPUs · {} MiB RAM · {} MiB disk\n{}\n{}\n{}\n{}",
        row.name,
        row.profile,
        row.cpus,
        row.memory_mib,
        row.disk_mib,
        row.details,
        if draft.editing {
            "Keep the existing disk and workspace".into()
        } else if row.workspace.is_empty() {
            "No workspace".into()
        } else {
            format!(
                "Copy tracked files from {} (may include secrets)",
                row.workspace
            )
        },
        row.idle_pause
            .map(|s| format!("Pause after {s}s idle"))
            .unwrap_or_else(|| "No idle pause".into()),
        row.idle_stop
            .map(|s| format!("Stop after {s}s idle"))
            .unwrap_or_else(|| "No idle stop".into())
    );
    if let Some(preview) = review(text, plan_id(&(&draft.name, &old, &cfg))?, approval)? {
        return Ok(preview);
    }
    if let Some(old) = old {
        host.update_limits(
            &draft.name,
            draft.cpus,
            draft.memory_mib,
            cfg.idle_pause_secs,
            draft.idle_stop,
            &old,
        )?;
    } else {
        host.create(&draft.name, cfg)?;
    }
    Ok(Review::default())
}
