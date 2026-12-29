use cd_models::mcp::*;
use serde_json::{json, Value};
use std::cell::RefCell;

thread_local! {
    static STATE: RefCell<Dashboard> = RefCell::new(sample());
}

fn now() -> u64 {
    (js_sys::Date::now() / 1000.0) as u64
}

pub fn sandbox_active() -> bool {
    STATE.with_borrow(|d| d.jobs.iter().any(|j| j.id == "mcp-shop" && j.active()))
}

pub fn enabled() -> bool {
    STATE.with_borrow(|d| d.enabled)
}

fn sample() -> Dashboard {
    let clients = [("copilot", "GitHub Copilot · Work", 1), ("claude", "Claude Code · Local", 0)]
        .map(|(id, name, connections)| Client {
            id: id.into(),
            name: name.into(),
            connections,
        })
        .to_vec();
    let projects = ["copilot", LOCAL]
        .map(|client| Share {
            client: client.into(),
            project: "shop".into(),
            root: r"C:\src\shop".into(),
            endpoint: "default".into(),
            logs: client != LOCAL,
            access: ProjectAccess { reports: client != LOCAL, registry:client != LOCAL,
                run_recipes:client != LOCAL && crate::demo_extra::demo_full(),
                job_profiles:if client != LOCAL && crate::demo_extra::demo_full() { [("dev".into(),"demo-dev".into())].into() }else{Default::default()}, ..Default::default() },
        })
        .to_vec();
    let mut jobs = vec![
        Job {id:"review-demo".into(),project:"shop".into(),client:"copilot".into(),kind:"registry_manifest".into(),status:"pending".into(),
            started:now()-12,plan:"Read manifest for docker.io/library/nginx:alpine from Docker Hub. No image will be pulled.".into(),report:json!({"review":true,"rememberable":false})},
        Job {id:"demo-3".into(),project:"shop".into(),client:"copilot".into(),kind:"verify".into(),status:"pending".into(),
            started:now()-22, plan:"Docker · 4 CPUs · 8192 MiB RAM · 32 GiB disk\nCopy working tree from C:\\src\\shop\nHTTPS: registry-1.docker.io, auth.docker.io\nRun: docker compose run --rm tests".into(),
            report:json!({"recipe":"integration","source":"working-tree"})},
        Job {id:"mcp-shop".into(),project:"shop".into(),client:"copilot".into(),kind:"sandbox".into(),status:"ready".into(),
            started:now()-110,plan:"dev · 2 CPUs · 2048 MiB RAM · 8 GiB disk\nCopy working tree from C:\\src\\shop\nNo network adapter".into(),report:json!({"profile":"dev","network":["No network adapter"]})},
        Job {id:"demo-1".into(),project:"shop".into(),client:LOCAL.into(),kind:"verify".into(),status:"passed".into(),
            started:now()-600, plan:"Private Docker · HEAD · offline".into(), report:json!({"recipe":"smoke","source":"head","durationMs":12044,"steps":[{"name":"Build","exitCode":0},{"name":"Test","exitCode":0}]})},
    ];
    if !crate::demo_extra::demo_full() {
        jobs.retain(|j|j.report["review"]==true);
    }
    let activity = [
        (22, "verify_run · shop", "pending"),
        (110, "sandbox_create · shop", "ok"),
        (167, "project_diagnose · shop", "ok"),
    ]
    .map(|(ago, action, outcome)| Activity {
        time: now() - ago,
        client: "GitHub Copilot".into(),
        action: action.into(),
        outcome: outcome.into(),
    })
    .to_vec();
    Dashboard {
        adapter: r"C:\Program Files\Container Desktop\cd-mcp.exe".into(),
        enabled: true,
        full: crate::demo_extra::demo_full(),
        clients,
        projects,
        jobs,
        activity,
        error: None,
    }
}

pub fn handle(cmd: &str, args: Value) -> Result<String, String> {
    STATE.with_borrow_mut(|d| {
        if cmd == "mcp_dashboard" {
            return serde_json::to_string(d).map_err(|e| e.to_string());
        }
        if cmd == "mcp_recipes" {
            return Ok(json!(["integration", "smoke"]).to_string());
        }
        let command: Admin = serde_json::from_value(args["command"].clone()).map_err(|e| e.to_string())?;
        let mut response = Value::Null;
        match command {
            Admin::Enable { enabled } => {
                d.enabled = enabled;
                if !enabled {
                    for c in &mut d.clients {
                        c.connections = 0;
                    }
                    for j in &mut d.jobs {
                        if j.active() {
                            j.status = "cancelled".into();
                        }
                    }
                }
            }
            Admin::Pair { name } => {
                if d.clients.iter().any(|c| c.name == name) {
                    return Err("Client name already used".into());
                }
                d.clients.push(Client {
                    id: name.clone(),
                    name,
                    connections: 0,
                });
                response = json!(
                    json!({"command":r"C:\Program Files\Container Desktop\cd-mcp.exe","args":[],"env":{"CD_MCP_TOKEN":"DEMO_ONLY"}})
                        .to_string()
                );
            }
            Admin::Forget { client } => {
                d.clients.retain(|c| c.id != client);
                d.projects.retain(|s| s.client != client);
                for job in d.jobs.iter_mut().filter(|j|j.client==client && j.active()) {
                    job.status = "cancelled".into();
                }
            }
            Admin::Share {
                client,
                project,
                root,
                logs,
                access,
            } => {
                access.validate(&root)?;
                if d.projects.iter().any(|s| s.client == client && s.project == project) {
                    return Err("Already shared".into());
                }
                d.projects.push(Share {
                    client,
                    project,
                    root,
                    logs,
                    endpoint: if access.jobs_only { String::new() } else {"default".into()},
                    access,
                });
            }
            Admin::Unshare { client, project } => {
                d.projects.retain(|p| p.project != project || p.client != client);
                for job in d.jobs.iter_mut().filter(|j|j.client==client && j.project==project && j.active()) {
                    job.status = "cancelled".into();
                }
            }
            Admin::Decide { job, decision } => {
                if let Some(j) = d.jobs.iter_mut().find(|j| j.id == job) {
                    j.status = if decision == Decision::Deny { "denied" } else { "passed" }.into();
                }
            }
            Admin::Cancel { job } => {
                if let Some(j) = d.jobs.iter_mut().find(|j| j.id == job) {
                    j.status = "cancelled".into();
                }
            }
            Admin::ClearApprovals { client } => {
                for j in &mut d.jobs {
                    if j.client == client && j.active() {
                        j.status = "cancelled".into();
                    }
                }
            }
            Admin::Run { project, recipe, source } => d.jobs.insert(
                0,
                Job {
                    id: format!("demo-{}", d.jobs.len() + 1),
                    project,
                    client: LOCAL.into(),
                    kind: "verify".into(),
                    status: "pending".into(),
                    started: now(),
                    plan: "Private Docker · workspace copy · offline".into(),
                    report: json!({"recipe":recipe,"source":source}),
                },
            ),
        }
        d.activity.insert(
            0,
            Activity {
                time: now(),
                client: "Desktop".into(),
                action: args["command"]["action"].as_str().unwrap_or_default().into(),
                outcome: "ok".into(),
            },
        );
        Ok(response.to_string())
    })
}
