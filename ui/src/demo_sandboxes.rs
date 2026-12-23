use crate::demo::ok;
use cd_models::sandbox::*;
use serde_json::Value;
use std::{cell::RefCell, collections::BTreeMap};

struct Demo {
    inventory: Inventory,
    options: BTreeMap<String, String>,
}

thread_local! { static DATA:RefCell<Demo>=RefCell::new(sample()); }

fn sample() -> Demo {
    let profiles = [
        ("base", "base", 1, 512, 2048, "Offline"),
        ("dev", "dev", 2, 2048, 8192, "Offline"),
        ("docker", "docker", 4, 8192, 32768, "Offline"),
        ("shop-ci", "docker", 4, 8192, 32768, "Hybrid"),
        ("docs-preview", "dev", 2, 2048, 8192, "Allowlist"),
    ]
    .map(|(name, parent, cpus, memory_mib, disk_mib, network)| Item {
        name: name.into(),
        profile: parent.into(),
        state: if parent == name { "built-in" } else { "custom" }.into(),
        cpus,
        memory_mib,
        disk_mib,
        network: network.into(),
        details: format!("{network} network · Based on {parent}"),
        ..Item::default()
    })
    .to_vec();
    let sandboxes = [
        ("shop-integration", 3, "running", r"C:\src\shop"),
        ("docs-staging", 4, "paused", r"C:\src\docs"),
        ("demo-2", 1, "running", r"C:\src\shop"),
        ("mcp-shop", 1, "running", r"C:\src\shop"),
        ("clean-room", 0, "stopped", ""),
        ("db-migration", 2, "stopped", r"C:\src\ledger"),
    ]
    .map(|(name, index, state, workspace)| Item {
        name: name.into(),
        profile: profiles[index].name.clone(),
        state: state.into(),
        workspace: workspace.into(),
        managed: name == "mcp-shop",
        ..profiles[index].clone()
    })
    .to_vec();
    Demo {
        inventory: Inventory {
            available: crate::demo_extra::demo_full(),
            adapter: r"C:\Program Files\Container Desktop\cd-mcp.exe".into(),
            mcp_enabled: true,
            profiles,
            sandboxes,
        },
        options: BTreeMap::from([
            (
                "shop-ci".into(),
                "network:\n  mode: hybrid\n  domains: [registry-1.docker.io, auth.docker.io]".into(),
            ),
            (
                "docs-preview".into(),
                "network:\n  mode: allowlist\n  domains: [example.org]".into(),
            ),
        ]),
    }
}

pub fn handle(cmd: &str, args: Value) -> Result<String, String> {
    DATA.with_borrow_mut(|d| {
        let inv = &mut d.inventory;
        if cmd == "sandbox_inventory" {
            inv.mcp_enabled = crate::demo_mcp::enabled();
            for vm in &mut inv.sandboxes {
                vm.execution_id = (!vm.managed).then(|| "demo".into());
                if !inv.mcp_enabled {
                    vm.handed_over = false;
                }
            }
            if !crate::demo_mcp::sandbox_active() {
                inv.sandboxes.retain(|s| !s.managed);
            }
            return ok(&*inv);
        }
        if cmd == "sandbox_agent" {
            let action: AgentAction = serde_json::from_value(args["command"].clone()).map_err(|e| e.to_string())?;
            let (name, export) = match action {
                AgentAction::Export { name, .. } => (name, true),
                AgentAction::Revoke { name } => (name, false),
            };
            let vm = inv.sandboxes.iter_mut().find(|r| r.name == name).ok_or("Sandbox not found")?;
            vm.handed_over = export;
            return ok(export.then_some("Demo only: no file or access key was created."));
        }
        let command: Manage = serde_json::from_value(args["command"].clone()).map_err(|e| e.to_string())?;
        match command {
            Manage::ProfileOptions { name } => {
                return ok(Review {
                    text: d.options.get(&name).cloned().ok_or("Unknown profile")?,
                    ..Review::default()
                })
            }
            Manage::Save { draft, approval } => {
                if draft.cpus == 0 || draft.memory_mib < 512 || draft.disk_mib < 512 {
                    return Err("Invalid resource limits".into());
                }
                let profile = draft.options.is_some();
                let base = inv
                    .profiles
                    .iter()
                    .find(|r| r.name == draft.profile)
                    .cloned()
                    .ok_or("Unknown profile")?;
                let rows = if profile { &mut inv.profiles } else { &mut inv.sandboxes };
                let old = rows.iter().position(|r| r.name == draft.name);
                if old.is_some() != draft.editing {
                    return Err("Name already used or original missing".into());
                }
                if approval.is_none() {
                    return ok(Review {
                        approval: "demo".into(),
                        text: format!(
                            "{} · {} · {} CPUs · {} MiB RAM · {} MiB disk\n{}\n{}",
                            draft.name,
                            draft.profile,
                            draft.cpus,
                            draft.memory_mib,
                            draft.disk_mib,
                            base.details,
                            draft.options.unwrap_or_default()
                        ),
                    });
                }
                let mut network = base.network;
                if let Some(body) = draft.options {
                    if body.contains("mode: hybrid") {
                        network = "Hybrid".into();
                    }
                    if body.contains("mode: allowlist") {
                        network = "Allowlist".into();
                    }
                    d.options.insert(draft.name.clone(), body);
                }
                let item = Item {
                    name: draft.name,
                    profile: draft.profile,
                    state: if profile { "custom" } else { "stopped" }.into(),
                    cpus: draft.cpus,
                    memory_mib: draft.memory_mib,
                    disk_mib: draft.disk_mib,
                    idle_stop: draft.idle_stop,
                    workspace: draft.workspace,
                    details: format!("{network} networking"),
                    network,
                    managed: false,
                    ..Item::default()
                };
                if let Some(index) = old {
                    rows[index] = item;
                } else {
                    rows.push(item);
                }
            }
            Manage::Remove { name, profile } => {
                if profile {
                    inv.profiles.retain(|r| r.name != name);
                    d.options.remove(&name);
                } else {
                    inv.sandboxes.retain(|r| r.name != name);
                }
            }
            other => {
                let (name, state) = match other {
                    Manage::Start { name } | Manage::Resume { name } => (name, "running"),
                    Manage::Stop { name } => (name, "stopped"),
                    Manage::Pause { name } => (name, "paused"),
                    _ => unreachable!(),
                };
                inv.sandboxes.iter_mut().find(|r| r.name == name).ok_or("Sandbox not found")?.state = state.into();
            }
        }
        ok(Review::default())
    })
}
