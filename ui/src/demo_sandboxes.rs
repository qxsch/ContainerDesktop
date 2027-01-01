use crate::demo::ok;
use crate::recipe::{Net, Recipe};
use cd_models::sandbox::*;
use serde_json::Value;
use std::{cell::RefCell, collections::BTreeMap};

struct Demo {
    inventory: Inventory,
    options: BTreeMap<String, String>,
    mcp: BTreeMap<String, McpInventory>,
}

thread_local! { static DATA:RefCell<Demo>=RefCell::new(sample()); }

/// A sandbox of the demo, for the logs of the demo.
pub(crate) fn sandbox(name: &str) -> Option<Item> {
    DATA.with_borrow(|d| d.inventory.sandboxes.iter().find(|s| s.name == name).cloned())
}

fn sample() -> Demo {
    let profiles = [
        ("base", "base", 1, 512, 2048, "Offline"),
        ("dev", "dev", 2, 2048, 8192, "Offline"),
        ("docker", "docker", 4, 8192, 32768, "Offline"),
        ("shop-ci", "docker", 4, 8192, 32768, "Rules"),
        ("docs-preview", "dev", 2, 2048, 8192, "Allowlist"),
        ("agent-dev", "dev", 2, 4096, 8192, "Allowlist"),
        ("shop-learn", "docker", 4, 8192, 32768, "Rules"),
        ("shared-dev", "dev", 2, 2048, 8192, "Offline"),
        ("model-dev", "dev", 2, 4096, 8192, "Rules"),
    ]
    .map(|(name, parent, cpus, memory_mib, disk_mib, network)| Item {
        name: name.into(),
        profile: parent.into(),
        state: if parent == name { "built-in" } else { "custom" }.into(),
        cpus,
        memory_mib,
        disk_mib,
        network: network.into(),
        details: match name {
            "shop-ci" => "Default deny · 4 rules\nregistry-1.docker.io, auth.docker.io\n10.20.0.15:5432 (private, direct)".into(),
            "shop-learn" => "Default deny · unmatched public HTTP and HTTPS audited\nregistry-1.docker.io, auth.docker.io\nAudit log on".into(),
            "docs-preview" => "HTTPS only · example.org\nPublishes port 8080".into(),
            "agent-dev" => "HTTPS only · api.githubcopilot.com\nInstalled: GitHub Copilot CLI, Git, ripgrep".into(),
            "shared-dev" => format!("No network adapter\nLive folders limited to {SHARED_DEV_FOLDER}"),
            "model-dev" => "Default deny · 2 calls\nGITHUB → api.github.com (credential github)\nMODEL → api.example.org (credential model-api)".into(),
            _ => "No network adapter".into(),
        },
        audit_traffic: name == "shop-learn",
        audit_journal: name == "shop-learn",
        image:parent.into(),
        job_profile_id:(name!="docs-preview").then(||format!("demo-{name}")),
        command:if name=="agent-dev" {vec!["copilot".into(),"--allow-all-tools".into()]} else {vec![]},
        agent:(name=="agent-dev").then(||"GitHub Copilot CLI".into()),
        live_mounts:match name {
            "agent-dev" => LiveMounts::ReadOnly,
            "shared-dev" => LiveMounts::ReadWrite,
            _ => LiveMounts::Deny,
        },
        mount_paths:if name=="shared-dev" {vec![SHARED_DEV_FOLDER.into()]} else {vec![]},
        mcp_servers:if name=="agent-dev" {vec!["repo".into()]} else {vec![]},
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
        ("agent-workspace", 5, "running", r"C:\src\shop"),
        ("agent-review", 5, "running", ""),
        ("shop-learn-1", 6, "running", r"C:\src\shop"),
        ("shop-learn-2", 6, "stopped", ""),
        ("model-agent", 8, "running", ""),
    ]
    .map(|(name, index, state, workspace)| Item {
        name: name.into(),
        profile: profiles[index].name.clone(),
        state: state.into(),
        workspace: workspace.into(),
        managed: name == "mcp-shop",
        mounts: match name {
            "agent-review" => vec![FolderMount { host: r"C:\src\shop".into(), guest: "/workspace".into(), writable: false }],
            "db-migration" => vec![FolderMount { host: r"C:\data\ledger".into(), guest: "/data".into(), writable: true }],
            _ => Vec::new(),
        },
        ..profiles[index].clone()
    })
    .map(|mut vm| {
        append_mounts(&mut vm.details, &vm.mounts);
        vm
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
            ("shared-dev".into(), SHARED_DEV.into()),
            (
                "shop-ci".into(),
                SHOP_CI.into(),
            ),
            (
                "docs-preview".into(),
                "network:\n  mode: allowlist\n  domains: [example.org]".into(),
            ),
            (
                "agent-dev".into(),
                AGENT_DEV.into(),
            ),
            (
                "shop-learn".into(),
                SHOP_LEARN.into(),
            ),
            ("model-dev".into(), MODEL_DEV.into()),
        ]),
        mcp: BTreeMap::new(),
    }
}

/// The recipes of the profiles that have one, by profile name, for what reads them across profiles.
pub(crate) fn profile_options() -> Vec<(String, String)> {
    DATA.with_borrow(|d| d.options.iter().map(|(name, text)| (name.clone(), text.clone())).collect())
}

/// The one folder the demo's `shared-dev` profile lets sandboxes share live; the folder chooser of the demo picks inside it.
pub(crate) const SHARED_DEV_FOLDER: &str = r"C:\work";

/// Read-write live folders, limited to the folders a profile lists.
pub(crate) const SHARED_DEV: &str = r"runtime:
  liveMounts: read-write
  liveMountPaths:
    - C:\work";

/// A rules network in the fluent form: one line per rule, with modifiers only where they are needed, and tests.
pub(crate) const SHOP_CI: &str = "description: Shop CI with Docker Hub pulls and the staging database
network:
  mode: rules
  dns: policy
  transparent: true
  enterpriseRoots: true
  rules:
    - name: docker-hub
      allow: [https://registry-1.docker.io, https://auth.docker.io, https://production.cloudflare.docker.com]
    - name: github-read
      allow: [https://github.com, https://codeload.github.com]
      inspect: true
      methods: [GET, HEAD]
      limits:
        requestsPerMinute: 600
    - name: staging-db
      allow: tcp://10.20.0.15:5432
      private: true
    - name: no-office-lan
      deny: any://192.168.0.0/16
  tests:
    - request: https://registry-1.docker.io/v2/
      expect: allow
    - request: https://github.com/shop/app.git/git-receive-pack
      method: POST
      expect: deny";
pub(crate) const SHOP_LEARN: &str = "description: Learn what the shop build needs; unmatched public HTTP and HTTPS is audited
network:
  mode: rules
  enforce: audit
  auditLog: true
  dns: policy
  rules:
    - name: docker-hub
      allow: [https://registry-1.docker.io, https://auth.docker.io]";
pub(crate) const AGENT_DEV: &str = "runtime:
  command: [copilot, --allow-all-tools]
  agent: GitHub Copilot CLI
  liveMounts: read-only
mcpServers:
  repo:
    description: Repository search
    command: /usr/local/bin/repo-mcp
    args: [--stdio]
requiredHttps: [api.githubcopilot.com]";
/// Calls that the host makes with a credential the sandbox never sees. `*` is one path segment, `**` all below it.
pub(crate) const MODEL_DEV: &str = "description: Works on GitHub issues and asks a model; the host adds both credentials
network:
  mode: rules
  rules:
    - call: GET|POST https://api.github.com/repos/*/*/issues/**
      as: GITHUB
      credential: github
    - call: POST https://api.example.org/v1/chat
      as: MODEL
      credential: model-api
      query: stream
      send: {x-team: platform}";

fn append_mounts(details: &mut String, mounts: &[FolderMount]) {
    for mount in mounts {
        details.push('\n');
        details.push_str(&mount.description());
    }
}

fn workflows(vm: &Item, instance: bool) -> Workflows {
    Workflows::evaluate(Traits {
        agent: vm.agent.is_some(),
        command: !vm.command.is_empty(),
        mounts: !vm.mounts.is_empty(),
        writable_mounts: vm.mounts.iter().any(|m| m.writable),
        live_mounts: vm.live_mounts,
        ports: vm.details.contains("Publishes port"),
        workspace: instance && !vm.workspace.is_empty(),
        jobs_off: vm.jobs_off,
        tools_off: vm.tools_off,
        managed: vm.managed,
        instance,
        ..Traits::default()
    })
}

/// A profile as the backend resolves it from its recipe and parent.
#[derive(Debug, PartialEq)]
struct Effective {
    agent: Option<String>,
    command: Vec<String>,
    live_mounts: LiveMounts,
    mount_paths: Vec<String>,
    jobs_off: bool,
    tools_off: bool,
    mcp_servers: Vec<String>,
    network: String,
    audit_traffic: bool,
    audit_journal: bool,
}

fn effective(options: &str, base: &Item) -> Result<Effective, String> {
    let recipe = Recipe::parse(options)?;
    recipe.check()?;
    let own: Vec<String> = recipe.live_mount_paths.iter().map(|folder| folder.trim().to_owned()).filter(|folder| !folder.is_empty()).collect();
    let mount_paths = cdsbx_spec::paths::narrowed(&base.mount_paths, &own)?;
    let command = if recipe.command.is_empty() { base.command.clone() } else { recipe.command.clone() };
    let agent = if recipe.interactive { Some(recipe.agent.trim().to_owned()) } else { base.agent.clone() };
    if agent.is_some() && command.is_empty() {
        return Err("runtime.agent needs runtime.command to launch the agent".into());
    }
    let jobs_off = recipe.disposable_jobs.map_or(base.jobs_off, |on| !on);
    let tools_off = recipe.tools_inside.map_or(base.tools_off, |on| !on);
    if tools_off && !recipe.servers.is_empty() {
        return Err(crate::recipe::TOOLS_OFF_SERVERS.into());
    }
    let mut mcp_servers = base.mcp_servers.clone();
    mcp_servers.extend(recipe.servers.iter().map(|s| s.name.trim().to_owned()));
    mcp_servers.sort();
    mcp_servers.dedup();
    let network = match &recipe.network {
        _ if recipe.lockdown => "Offline".to_owned(),
        Net::Offline => "Offline".into(),
        Net::Allowlist => "Allowlist".into(),
        Net::Denylist => "Denylist".into(),
        Net::Open => "Allow all".into(),
        Net::Advanced(mode) => mode.chars().take(1).flat_map(char::to_uppercase).chain(mode.chars().skip(1)).collect(),
        Net::Policy(mode) => match mode {
            crate::recipe::policy::Mode::Hybrid => "Rules",
            crate::recipe::policy::Mode::Brokered => "Brokered",
            crate::recipe::policy::Mode::Firewall => "Firewall",
        }
        .into(),
        Net::Inherit if !recipe.required_https.is_empty() => "Allowlist".into(),
        Net::Inherit => base.network.clone(),
    };
    // Only a rules network audits; a profile that keeps its parent's network keeps its auditing too.
    let (audit_traffic, audit_journal) = match &recipe.network {
        Net::Policy(crate::recipe::policy::Mode::Hybrid) if !recipe.lockdown => (recipe.policy.enforce == "audit", recipe.policy.audit_log),
        Net::Inherit if recipe.required_https.is_empty() => (base.audit_traffic, base.audit_journal),
        _ => (false, false),
    };
    Ok(Effective { agent, command, live_mounts: recipe.live_mounts.unwrap_or(base.live_mounts), mount_paths, jobs_off, tools_off, mcp_servers, network, audit_traffic, audit_journal })
}

fn check(draft: &Draft, base: Option<&Item>) -> Check {
    let failed = |error: String| Check { error, ..Check::default() };
    let Some(base) = base else { return failed("Unknown parent profile".into()) };
    if draft.cpus == 0 || draft.memory_mib < 512 || draft.disk_mib < 512 {
        return failed("Invalid resource limits".into());
    }
    match effective(draft.options.as_deref().unwrap_or_default(), base) {
        Err(error) => failed(error),
        Ok(e) => Check {
            error: String::new(),
            workflows: Workflows::evaluate(Traits {
                agent: e.agent.is_some(),
                command: !e.command.is_empty(),
                live_mounts: e.live_mounts,
                ports: base.details.contains("Publishes port"),
                jobs_off: e.jobs_off,
                tools_off: e.tools_off,
                ..Traits::default()
            }),
            agent: e.agent,
            live_mounts: e.live_mounts,
            command: e.command,
            mcp_servers: e.mcp_servers,
        },
    }
}
type ToolInfo = (&'static str, &'static str, &'static str);

/// Tools that the demo's guest servers report, by command.
fn guest_tools(command: &str) -> Option<&'static [ToolInfo]> {
    Some(match command {
        "/usr/local/bin/repo-mcp" => &[
            ("search_code", "Search code", "Search the checked-out repository"),
            ("read_file", "Read file", "Read a file from the workspace"),
            ("open_pr", "Open pull request", "Push a branch and open a pull request"),
        ],
        "/opt/docs-mcp/bin/docs-mcp" => &[
            ("search_docs", "Search docs", "Search the engineering handbook"),
            ("get_page", "Get page", "Fetch one handbook page"),
        ],
        "npx" => &[
            ("list_tickets", "List tickets", "Open tickets of the project"),
            ("get_ticket", "Get ticket", "One ticket with its comments"),
            ("comment", "Comment", "Comment on a ticket"),
        ],
        "/usr/local/bin/mcp-server-sqlite" => &[
            ("query", "Query", "Run a read-only SQL query"),
            ("list_tables", "List tables", "Tables of the database"),
        ],
        _ => return None,
    })
}

fn guest_server(name: &str, command: &str, args: &[&str], source: McpSource, origin: &str, description: &str) -> McpServer {
    McpServer {
        spec: McpServerSpec {
            name: name.into(),
            description: description.into(),
            command: command.into(),
            args: args.iter().map(|a| (*a).into()).collect(),
            ..McpServerSpec::default()
        },
        source,
        origin: origin.into(),
        enabled: true,
        state: McpState::Discovered,
        error: String::new(),
        tools: Vec::new(),
    }
}

/// Everything a scan of the guest finds.
fn guest_scan(vm: &Item) -> Vec<McpServer> {
    let mut found: Vec<_> = vm
        .mcp_servers
        .iter()
        .map(|name| match name.as_str() {
            "repo" => guest_server("repo", "/usr/local/bin/repo-mcp", &["--stdio"], McpSource::Profile, &vm.profile, "Repository search"),
            other => guest_server(other, &format!("/usr/local/bin/{other}"), &[], McpSource::Profile, &vm.profile, ""),
        })
        .collect();
    found.push(guest_server("docs", "/opt/docs-mcp/bin/docs-mcp", &[], McpSource::System, "/etc/cdsbx/mcp.d/docs.json", "Engineering handbook"));
    if !vm.workspace.is_empty() {
        found.push(guest_server("tickets", "npx", &["-y", "@acme/tickets-mcp"], McpSource::Project, "/workspace/.mcp.json", "Project tickets"));
        let mut github = guest_server("github", "https://api.githubcopilot.com/mcp/", &[], McpSource::VsCode, "/workspace/.vscode/mcp.json", "");
        github.state = McpState::Unsupported;
        github.error = "HTTP servers are not supported; only stdio servers can be forwarded".into();
        found.push(github);
    }
    let mut sqlite = guest_server("sqlite", "/usr/local/bin/mcp-server-sqlite", &[], McpSource::Path, "/usr/local/bin/mcp-server-sqlite", "");
    (sqlite.state, sqlite.enabled) = (McpState::Suggestion, false);
    found.push(sqlite);
    found
}

/// Starts an enabled server and lists its tools, keeping the user's opt-outs.
fn guest_connect(server: &mut McpServer, running: bool) {
    if matches!(server.state, McpState::Suggestion | McpState::Unsupported) {
        return;
    }
    server.error.clear();
    if !server.enabled {
        server.state = McpState::Disabled;
        return;
    }
    if !running {
        server.state = McpState::Discovered;
        return;
    }
    let Some(tools) = guest_tools(&server.spec.command) else {
        server.state = McpState::Failed;
        server.error = format!("spawn {}: No such file or directory", server.spec.command);
        server.tools.clear();
        return;
    };
    let old = std::mem::take(&mut server.tools);
    server.tools = tools
        .iter()
        .map(|(name, title, description)| McpTool {
            name: (*name).into(),
            exposed: format!("guest_{}_{name}", server.spec.name),
            title: (*title).into(),
            description: (*description).into(),
            enabled: old.iter().find(|t| t.name == *name).is_none_or(|t| t.enabled),
        })
        .collect();
    server.state = McpState::Connected;
}

/// The first answer for a sandbox: a recent scan when it runs, else only the profile's servers.
fn mcp_sample(vm: &Item, running: bool, now: u64) -> McpInventory {
    let mut servers = guest_scan(vm);
    if !running {
        servers.retain(|s| s.source == McpSource::Profile);
    }
    for server in &mut servers {
        guest_connect(server, running);
        for tool in &mut server.tools {
            tool.enabled &= tool.name != "open_pr";
        }
    }
    McpInventory { sandbox: vm.name.clone(), running, discovered_at: running.then(|| now.saturating_sub(420)), servers }
}

fn mcp_apply(inv: &mut McpInventory, vm: &Item, action: McpAction, now: u64) -> Result<(), String> {
    let running = vm.state == "running";
    inv.running = running;
    let editable = |s: &McpServer, name: &str| s.spec.name == name && !matches!(s.state, McpState::Suggestion | McpState::Unsupported);
    match action {
        McpAction::Inspect { .. } => {}
        McpAction::Discover { .. } => {
            if !running {
                return Err("Start the sandbox to discover servers".into());
            }
            let mut servers: Vec<_> = inv.servers.iter().filter(|s| s.source == McpSource::Manual).cloned().collect();
            for mut found in guest_scan(vm) {
                if found.source == McpSource::Path && servers.iter().any(|s| s.spec.command == found.spec.command) {
                    continue;
                }
                if let Some(old) = inv.servers.iter().find(|s| s.source == found.source && s.spec.name == found.spec.name) {
                    found.enabled = old.enabled;
                    found.tools = old.tools.clone();
                }
                servers.push(found);
            }
            inv.servers = servers;
            inv.discovered_at = Some(now);
        }
        McpAction::SetServer { server, enabled, .. } => {
            let server = inv.servers.iter_mut().find(|s| editable(s, &server)).ok_or("Server not found")?;
            server.enabled = enabled;
        }
        McpAction::SetTool { server, tool, enabled, .. } => {
            let server = inv.servers.iter_mut().find(|s| editable(s, &server)).ok_or("Server not found")?;
            server.tools.iter_mut().find(|t| t.name == tool).ok_or("Tool not found")?.enabled = enabled;
        }
        McpAction::Add { spec, .. } => {
            spec.validate()?;
            if inv.servers.iter().any(|s| s.spec.name == spec.name && s.state != McpState::Suggestion) {
                return Err(format!("A server named {} already exists", spec.name));
            }
            inv.servers.retain(|s| s.source != McpSource::Path || (s.spec.command != spec.command && s.spec.name != spec.name));
            inv.servers.push(McpServer {
                spec,
                source: McpSource::Manual,
                origin: "Added in the desktop".into(),
                enabled: true,
                state: McpState::Discovered,
                error: String::new(),
                tools: Vec::new(),
            });
        }
        McpAction::Remove { server, .. } => {
            let index = inv
                .servers
                .iter()
                .position(|s| s.source == McpSource::Manual && s.spec.name == server)
                .ok_or("Only servers added in the desktop can be removed")?;
            inv.servers.remove(index);
        }
    }
    for server in &mut inv.servers {
        guest_connect(server, running);
    }
    Ok(())
}

fn mcp_sandbox(action: &McpAction) -> &str {
    match action {
        McpAction::Inspect { name }
        | McpAction::Discover { name, .. }
        | McpAction::SetServer { name, .. }
        | McpAction::SetTool { name, .. }
        | McpAction::Add { name, .. }
        | McpAction::Remove { name, .. } => name,
    }
}

pub fn handle(cmd: &str, args: Value) -> Result<String, String> {
    DATA.with_borrow_mut(|d| {
        let inv = &mut d.inventory;
        if cmd == "sandbox_inventory" {
            inv.mcp_enabled = crate::demo_mcp::enabled();
            for vm in &mut inv.profiles {
                vm.workflows = workflows(vm, false);
            }
            for vm in &mut inv.sandboxes {
                vm.workflows = workflows(vm, true);
                vm.execution_id = vm.workflows.tools_inside.supported.then(|| "demo".into());
                if !inv.mcp_enabled || vm.expires_at.is_some_and(|end| end <= (js_sys::Date::now()/1000.0) as u64) {
                    vm.handed_over = false;
                    vm.agent_client = None;
                    vm.grant = None;
                    vm.expires_at = None;
                }
            }
            if !crate::demo_mcp::sandbox_active() {
                inv.sandboxes.retain(|s| !s.managed);
            }
            return ok(&*inv);
        }
        if cmd == "sandbox_agent" {
            let action: AgentAction = serde_json::from_value(args["command"].clone()).map_err(|e| e.to_string())?;
            let (name, grant, client) = match action {
                AgentAction::Export { name, grant, client, .. } => {
                    grant.validate()?;
                    if !crate::demo_mcp::enabled() { return Err("Enable MCP first".into()); }
                    (name, Some(grant), Some(client))
                }
                AgentAction::Revoke { name } => (name, None, None),
            };
            let vm = inv.sandboxes.iter_mut().find(|r| r.name == name && !r.managed).ok_or("Persistent sandbox not found")?;
            vm.handed_over = grant.is_some();
            vm.agent_client = client;
            vm.expires_at = grant.as_ref().and_then(|g|g.hours).map(|hours|(js_sys::Date::now()/1000.0) as u64 + u64::from(hours)*3600);
            vm.grant = grant;
            return ok(vm.handed_over.then_some("Demo only: no file or access key was created."));
        }
        if cmd == "sandbox_mcp" {
            let action: McpAction = serde_json::from_value(args["command"].clone()).map_err(|e| e.to_string())?;
            let vm = inv.sandboxes.iter().find(|r| r.name == mcp_sandbox(&action) && !r.managed).ok_or("Persistent sandbox not found")?;
            let now = (js_sys::Date::now() / 1000.0) as u64;
            let guest = d.mcp.entry(vm.name.clone()).or_insert_with(|| mcp_sample(vm, vm.state == "running", now));
            mcp_apply(guest, vm, action, now)?;
            return ok(&*guest);
        }
        let command: Manage = serde_json::from_value(args["command"].clone()).map_err(|e| e.to_string())?;
        match command {
            Manage::Check { draft } => {
                let base = inv.profiles.iter().find(|r| r.name == draft.profile);
                return ok(Review { check: Some(check(&draft, base)), ..Review::default() });
            }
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
                let resolved = draft.options.as_deref().map(|options| effective(options, &base)).transpose()?;
                let idle_pause = draft.idle_pause.unwrap_or_else(||old.and_then(|i|rows[i].idle_pause));
                if !profile {
                    draft.validate_instance(base.live_mounts, &base.mount_paths, idle_pause)?;
                    for m in &draft.mounts {
                        let bytes = m.host.as_bytes();
                        if !m.host.starts_with('/') && !matches!(bytes, [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic()) {
                            return Err("Enter an absolute host folder path".into());
                        }
                    }
                }
                let mounts = old.map(|i|rows[i].mounts.clone()).unwrap_or(draft.mounts);
                if approval.is_none() {
                    let mut details = base.details.clone();
                    append_mounts(&mut details, &mounts);
                    if let Some(own) = resolved.as_ref().map(|e| &e.mount_paths).filter(|folders| !folders.is_empty() && **folders != base.mount_paths) {
                        details.push_str(&format!("\nLive host folders limited to {}", own.join(", ")));
                    }
                    if let Some(s) = idle_pause {
                        details.push_str(&format!("\nPause after {s}s idle"));
                    }
                    if let Some(s) = draft.idle_stop {
                        details.push_str(&format!("\nStop after {s}s idle"));
                    }
                    return ok(Review {
                        approval: "demo".into(),
                        text: format!(
                            "{} · {} · {} CPUs · {} MiB RAM · {} MiB disk\n{}\n{}",
                            draft.name,
                            draft.profile,
                            draft.cpus,
                            draft.memory_mib,
                            draft.disk_mib,
                            details,
                            draft.options.unwrap_or_default()
                        ),
                        ..Review::default()
                    });
                }
                let Effective { agent, command, live_mounts, mount_paths, jobs_off, tools_off, mcp_servers, network, audit_traffic, audit_journal } = resolved.unwrap_or(Effective {
                    agent: base.agent,
                    command: base.command,
                    live_mounts: base.live_mounts,
                    mount_paths: base.mount_paths,
                    jobs_off: base.jobs_off,
                    tools_off: base.tools_off,
                    mcp_servers: base.mcp_servers,
                    network: base.network,
                    audit_traffic: base.audit_traffic,
                    audit_journal: base.audit_journal,
                });
                if let Some(body) = draft.options {
                    d.options.insert(draft.name.clone(), body);
                }
                let mut details = format!("{network} networking");
                append_mounts(&mut details, &mounts);
                if !mount_paths.is_empty() {
                    details.push_str(&format!("\nLive folders limited to {}", mount_paths.join(", ")));
                }
                let item = Item {
                    job_profile_id:profile.then(||format!("demo-{}",draft.name)),
                    image:base.image,
                    command,
                    agent,
                    live_mounts,
                    mount_paths,
                    jobs_off,
                    tools_off,
                    mcp_servers,
                    audit_traffic,
                    audit_journal,
                    name: draft.name,
                    profile: draft.profile,
                    state: if profile { "custom" } else { "stopped" }.into(),
                    cpus: draft.cpus,
                    memory_mib: draft.memory_mib,
                    disk_mib: draft.disk_mib,
                    idle_pause,
                    idle_stop: draft.idle_stop,
                    workspace: draft.workspace,
                    mounts,
                    details,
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
                    d.mcp.remove(&name);
                }
            }
            other => {
                let (name, state) = match other {
                    Manage::Start { name } | Manage::Resume { name } => (name, "running"),
                    Manage::Stop { name } => (name, "stopped"),
                    Manage::Pause { name } => (name, "paused"),
                    _ => return Err("Not available in the preview".into()),
                };
                inv.sandboxes.iter_mut().find(|r| r.name == name).ok_or("Sandbox not found")?.state = state.into();
            }
        }
        ok(Review::default())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent_dev() -> Item {
        Item {
            name: "agent-dev".into(),
            profile: "dev".into(),
            agent: Some("GitHub Copilot CLI".into()),
            command: vec!["copilot".into(), "--allow-all-tools".into()],
            live_mounts: LiveMounts::ReadOnly,
            mcp_servers: vec!["repo".into()],
            network: "Allowlist".into(),
            ..Item::default()
        }
    }

    fn draft(options: &str) -> Draft {
        Draft { profile: "dev".into(), cpus: 2, memory_mib: 2048, disk_mib: 8192, options: Some(options.into()), ..Draft::default() }
    }

    #[test]
    fn recipes_resolve_agent_command_and_servers() {
        let dev = Item { name: "dev".into(), network: "Offline".into(), ..Item::default() };
        let agent = effective(AGENT_DEV, &dev).unwrap();
        assert_eq!(agent, Effective { network: "Allowlist".into(), ..Effective::from(agent_dev()) });
        let hybrid = effective("network:\n  mode: rules\n  domains: [a.example.org]\n  rules: []", &dev).unwrap();
        assert_eq!(hybrid.network, "Rules");
        assert!(!hybrid.audit_traffic && !hybrid.audit_journal);
        let learn = effective(SHOP_LEARN, &dev).unwrap();
        assert!(learn.audit_traffic && learn.audit_journal);
        assert!(!effective(SHOP_CI, &dev).unwrap().audit_traffic);
        let shop = check(&draft(SHOP_CI), Some(&dev));
        assert!(shop.error.is_empty(), "{}", shop.error);
        let recipe = Recipe::parse(SHOP_CI).unwrap();
        assert!(matches!(recipe.network, Net::Policy(_)));
        assert_eq!((recipe.policy.rules.len(), recipe.policy.tests.len()), (4, 2));
        for (body, error) in [
            ("runtime:\n  agent: Shell", "needs runtime.command"),
            ("mcpServers:\n  Repo:\n    command: x", "mcpServers.Repo"),
            ("mcpServers:\n  repo:\n    args: [x]", "server command"),
            ("extends: dev", "form"),
            ("agnet: typo", "unknown field"),
        ] {
            assert!(effective(body, &dev).unwrap_err().contains(error), "{body}");
        }
    }

    impl From<Item> for Effective {
        fn from(vm: Item) -> Self {
            Effective { agent: vm.agent, command: vm.command, live_mounts: vm.live_mounts, mount_paths: vm.mount_paths, jobs_off: vm.jobs_off, tools_off: vm.tools_off, mcp_servers: vm.mcp_servers, network: vm.network, audit_traffic: vm.audit_traffic, audit_journal: vm.audit_journal }
        }
    }

    #[test]
    fn a_profile_limits_the_live_folders_of_its_sandboxes_and_children_only_narrow_them() {
        let dev = Item { name: "dev".into(), ..Item::default() };
        let shared = Item { name: "shared-dev".into(), live_mounts: LiveMounts::ReadWrite, mount_paths: vec![SHARED_DEV_FOLDER.into()], ..Item::default() };
        assert_eq!(effective(SHARED_DEV, &dev).unwrap().mount_paths, shared.mount_paths, "the options of the demo profile say what its data says");
        assert_eq!(effective("runtime:\n  liveMounts: read-only", &shared).unwrap().mount_paths, shared.mount_paths, "inherited");
        assert_eq!(effective("runtime:\n  liveMountPaths:\n    - C:\\work\\shop", &shared).unwrap().mount_paths, [r"C:\work\shop"]);
        for (folder, error) in [(r"D:\other", "outside the folders the parent profile allows"), (r"C:\works", "outside the folders"), ("shop", "fully qualified")] {
            let error_of = effective(&format!("runtime:\n  liveMountPaths: ['{folder}']"), &shared).unwrap_err();
            assert!(error_of.contains(error), "{folder}: {error_of}");
        }

        let mount = |host: &str| Draft { mounts: vec![FolderMount { host: host.into(), guest: "/workspace".into(), writable: true }], ..Draft::default() };
        for host in [r"C:\work", r"C:\work\shop-web", r"c:\WORK\shop-web"] {
            assert_eq!(mount(host).validate_instance(LiveMounts::ReadWrite, &shared.mount_paths, None), Ok(()), "{host}");
        }
        for host in [r"C:\works", r"C:\workstation", r"D:\other"] {
            let refused = mount(host).validate_instance(LiveMounts::ReadWrite, &shared.mount_paths, None).unwrap_err();
            assert!(refused.starts_with(host) && refused.contains(r"(runtime.liveMountPaths): C:\work"), "{refused}");
        }
        assert_eq!(mount(r"D:\other").validate_instance(LiveMounts::ReadWrite, &[], None), Ok(()), "without folders every folder is fine");
    }

    #[test]
    fn checks_evaluate_workflows_and_inherit_from_the_parent() {
        let dev = Item { name: "dev".into(), ..Item::default() };
        let runtime_only = check(&draft("runtime:\n  command: [/bin/sh, -i]"), Some(&dev));
        assert!(runtime_only.error.is_empty());
        assert!(!runtime_only.workflows.agent_inside.supported);
        assert_eq!(runtime_only.workflows.agent_inside.reason, "Set runtime.agent in the profile recipe");
        assert!(runtime_only.workflows.disposable_jobs.supported);
        let inherited = check(&draft("requiredHttps: [example.org]"), Some(&agent_dev()));
        assert!(inherited.workflows.agent_inside.supported);
        assert_eq!(inherited.command, ["copilot", "--allow-all-tools"]);
        assert_eq!(inherited.live_mounts, LiveMounts::ReadOnly);
        assert_eq!(inherited.mcp_servers, ["repo"]);
        let denied = check(&draft("runtime:\n  liveMounts: deny"), Some(&agent_dev()));
        assert_eq!(denied.live_mounts, LiveMounts::Deny);
        assert_eq!(check(&draft(""), None).error, "Unknown parent profile");
        assert!(!check(&draft("runtime:\n  agent: x"), Some(&dev)).error.is_empty());
        let no_tools = Item { name: "no-tools".into(), tools_off: true, ..Item::default() };
        let both_off = check(&draft("runtime:\n  disposableJobs: false"), Some(&no_tools));
        assert_eq!((both_off.workflows.disposable_jobs.reason.as_str(), both_off.workflows.tools_inside.reason.as_str()), (JOBS_OFF, TOOLS_OFF));
        let server = "mcpServers:\n  repo:\n    command: x";
        assert_eq!(check(&draft(server), Some(&no_tools)).error, crate::recipe::TOOLS_OFF_SERVERS);
        let allowed = check(&draft(&format!("runtime:\n  toolsInside: true\n{server}")), Some(&no_tools));
        assert!(allowed.error.is_empty() && allowed.workflows.tools_inside.supported, "{}", allowed.error);
    }

    #[test]
    fn sandboxes_need_the_profile_to_allow_their_live_mounts() {
        let vm = |writable, live_mounts| Item {
            mounts: vec![FolderMount { host: r"C:\src".into(), guest: "/workspace".into(), writable }],
            live_mounts, ..agent_dev()
        };
        assert!(workflows(&vm(false, LiveMounts::ReadOnly), true).tools_inside.supported);
        let reason = |writable, level| workflows(&vm(writable, level), true).agent_inside.reason;
        assert_eq!(reason(true, LiveMounts::ReadOnly), "Writable host mounts need runtime.liveMounts: read-write");
        assert_eq!(reason(false, LiveMounts::Deny), "Live host mounts need runtime.liveMounts in the profile");
        assert!(workflows(&vm(true, LiveMounts::ReadWrite), true).agent_inside.supported);
    }
    #[test]
    fn guest_tools_are_on_until_the_user_opts_out() {
        let vm = Item { name: "agent-workspace".into(), profile: "agent-dev".into(), state: "running".into(), workspace: "C:\\src".into(), ..agent_dev() };
        let mut inv = mcp_sample(&vm, true, 1000);
        let server = |inv: &McpInventory, name: &str| inv.servers.iter().find(|s| s.spec.name == name).unwrap().clone();
        let repo = server(&inv, "repo");
        assert_eq!((repo.source, repo.state), (McpSource::Profile, McpState::Connected));
        assert_eq!(repo.tools.iter().filter(|t| t.enabled).count(), 2);
        assert_eq!(repo.tools[0].exposed, "guest_repo_search_code");
        assert_eq!(server(&inv, "github").state, McpState::Unsupported);
        assert_eq!(server(&inv, "sqlite").state, McpState::Suggestion);

        let set_tool = McpAction::SetTool { name: vm.name.clone(), server: "docs".into(), tool: "get_page".into(), enabled: false };
        mcp_apply(&mut inv, &vm, set_tool, 2000).unwrap();
        mcp_apply(&mut inv, &vm, McpAction::Discover { name: vm.name.clone(), execution_id: "demo".into() }, 2000).unwrap();
        assert_eq!(inv.discovered_at, Some(2000));
        assert!(!server(&inv, "docs").tools.iter().find(|t| t.name == "get_page").unwrap().enabled);

        let off = McpAction::SetServer { name: vm.name.clone(), server: "tickets".into(), enabled: false };
        mcp_apply(&mut inv, &vm, off, 2000).unwrap();
        assert_eq!(server(&inv, "tickets").state, McpState::Disabled);
        let suggestion = McpAction::SetServer { name: vm.name.clone(), server: "sqlite".into(), enabled: true };
        assert!(mcp_apply(&mut inv, &vm, suggestion, 2000).is_err());

        let spec = server(&inv, "sqlite").spec;
        mcp_apply(&mut inv, &vm, McpAction::Add { name: vm.name.clone(), spec }, 2000).unwrap();
        let sqlite = server(&inv, "sqlite");
        assert_eq!((sqlite.source, sqlite.state, sqlite.tools.len()), (McpSource::Manual, McpState::Connected, 2));
        mcp_apply(&mut inv, &vm, McpAction::Discover { name: vm.name.clone(), execution_id: "demo".into() }, 3000).unwrap();
        assert_eq!(inv.servers.iter().filter(|s| s.spec.name == "sqlite").count(), 1);
        assert!(mcp_apply(&mut inv, &vm, McpAction::Remove { name: vm.name.clone(), server: "repo".into() }, 3000).is_err());
        mcp_apply(&mut inv, &vm, McpAction::Remove { name: vm.name.clone(), server: "sqlite".into() }, 3000).unwrap();
        assert!(inv.servers.iter().all(|s| s.spec.name != "sqlite"));

        let stopped = Item { state: "stopped".into(), ..vm };
        assert!(mcp_apply(&mut inv, &stopped, McpAction::Discover { name: stopped.name.clone(), execution_id: "demo".into() }, 4000).is_err());
        assert_eq!(mcp_sample(&stopped, false, 0).servers.len(), 1);
    }
}
