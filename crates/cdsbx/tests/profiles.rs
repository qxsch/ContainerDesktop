use anyhow::Result;
use cdsbx::{plan_id, policy::Action, Config, Host, LiveMounts, Mount, Policy, Profile};
use std::fs;

fn host(dir: &tempfile::TempDir) -> Result<Host> {
    let pack = dir.path().join("pack");
    fs::create_dir(&pack)?;
    fs::write(pack.join("runtime.json"), "{}")?;
    Host::open(&dir.path().join("state"), &pack)
}

#[test]
fn same_recipe_on_different_bases_preserves_requirements() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let path = dir.path().join("agent.yaml");
    fs::write(
        &path,
        r#"
version: 1
kind: Profile
name: helper
runtime:
  command: [my-tool, --interactive]
environment:
  APP: example
requiredHttps: [LOGIN.example.org, api.example.org]
"#,
    )?;
    assert!(host.plan_profile(&path, None, None).is_err());
    for base in ["base", "dev", "docker"] {
        let name = format!("{base}-helper");
        let plan = host.plan_profile(&path, Some(base.into()), Some(name.clone()))?;
        assert!(matches!(plan.builder.network, Policy::None));
        assert!(plan.builder.env.is_empty());
        assert!(!plan.config.network.allows_https("other.example.org"));
        host.build_profile(plan, false)?;
        let config = host.profile(&name)?;
        assert_eq!(config.profile.name(), base);
        assert_eq!(config.command, ["my-tool", "--interactive"]);
        assert!(config.network.allows_https("login.example.org"));
        assert_eq!(config.env["APP"], "example");
    }
    assert_eq!(host.profile("docker-helper")?.memory_mib(), 8192);
    fs::write(&path, "version: 1\nkind: Profile\nname: layered\nextends: docker-helper\nresources: {cpus: 3}\nrequiredHttps: [tools.example.org]\n")?;
    let config = host.build_profile(host.plan_profile(&path, None, None)?, false)?;
    assert_eq!(
        (config.profile, config.cpus(), config.memory_mib()),
        (Profile::Docker, 3, 8192)
    );
    assert!(config.network.allows_https("tools.example.org"));
    assert!(config.network.allows_https("api.example.org"));
    assert_eq!(config.required_https.len(), 3);
    host.reset_all()?;
    assert_eq!(host.profile_names()?, ["base", "dev", "docker"]);
    Ok(())
}

#[test]
fn deny_wins_over_required_endpoints_and_no_implicit_build_access() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let path = dir.path().join("profile.yaml");
    let header =
        "version: 1\nkind: Profile\nname: test\nextends: dev\nrequiredHttps: [login.example.org]\n";
    for extra in [
        "network: {mode: denylist, domains: ['*.example.org']}",
        "network: {mode: none}",
        "network: null",
        "network: {mode: allowlist, domains: [example.org]}",
        "lockdown: true",
        "lockdwon: true",
        "runtime: {command: []}",
        "resources: {memory: 3GB}",
        "resources: {disk: 18446744073709551615GiB}",
        "extends: docker",
        "build: {npm: [--help]}",
        "build: {pypi: [--target]}",
        "build: {pypi: ['two words']}",
    ] {
        fs::write(&path, format!("{header}{extra}\n"))?;
        assert!(host.plan_profile(&path, None, None).is_err(), "{extra}");
    }

    fs::write(
        &path,
        format!("{header}build:\n  packages: [nodejs, npm]\n  npm: ['@org/tool@1.0.0']\n"),
    )?;
    let plan = host.plan_profile(&path, None, None)?;
    assert_eq!(
        plan.commands[0],
        ["/sbin/apk", "add", "--no-cache", "nodejs", "npm"]
    );
    assert!(matches!(plan.builder.network, Policy::None));
    assert!(plan.config.network.allows_https("login.example.org"));

    // The profile editor's "Allow all" build network.
    fs::write(
        &path,
        format!("{header}build:\n  packages: [git]\n  network:\n    mode: firewall\n    default: allow\n    dns: true\n"),
    )?;
    let plan = host.plan_profile(&path, None, None)?;
    assert!(matches!(
        &plan.builder.network,
        Policy::Firewall(f) if f.default == Action::Allow && f.dns && f.rules.is_empty()
    ));
    assert!(plan.config.network.allows_https("login.example.org"));
    Ok(())
}

#[test]
fn build_installs_prerequisites_then_npm_then_pypi_then_custom_commands() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let path = dir.path().join("python.yaml");
    let recipe = "version: 1
kind: Profile
name: python-tools
extends: dev
build:
  commands: [[python3, -c, 'import requests'], [mkdir, -p, /opt/tools]]
  pypi: ['requests[socks]==2.32.5', 'click>=8,<9']
  npm: [typescript]
  packages: [git, python3=3.13.1-r0]
";
    fs::write(&path, recipe)?;
    let plan = host.plan_profile(&path, None, None)?;
    assert_eq!(plan.commands[0], ["/sbin/apk", "add", "--no-cache", "git", "python3=3.13.1-r0", "nodejs", "npm", "py3-pip"]);
    assert_eq!(plan.commands[1], ["npm", "install", "--global", "--no-audit", "--no-fund", "typescript"]);
    assert_eq!(plan.commands[2], ["/usr/bin/python3", "-m", "venv", "--without-pip", "/opt/cdsbx-pypi"]);
    assert_eq!(plan.commands[3], [
        "/usr/bin/python3", "-m", "pip", "--python", "/opt/cdsbx-pypi", "install",
        "--disable-pip-version-check", "--no-cache-dir", "--", "requests[socks]==2.32.5", "click>=8,<9",
    ]);
    assert_eq!(plan.commands[4], ["python3", "-c", "import requests"]);
    assert_eq!(plan.commands[5], ["mkdir", "-p", "/opt/tools"]);
    assert!(plan.builder.env["PATH"].starts_with("/opt/cdsbx-pypi/bin:"));
    assert_eq!(plan.config.env["PATH"], plan.builder.env["PATH"]);
    assert!(matches!(plan.builder.network, Policy::None));

    fs::write(&path, format!("{recipe}  environment: {{PATH: /build/bin}}\nenvironment: {{PATH: /my/bin}}\n"))?;
    let plan = host.plan_profile(&path, None, None)?;
    assert_eq!(plan.builder.env["PATH"], "/build/bin");
    assert_eq!(plan.config.env["PATH"], "/my/bin");

    let header = "version: 1\nkind: Profile\nname: tools\nextends: dev\nbuild:\n";
    for (extra, expected) in [
        ("  npm: [typescript]", vec!["nodejs", "npm"]),
        ("  packages: [nodejs-current, npm=11.0.0-r0]\n  npm: [typescript]", vec!["nodejs-current", "npm=11.0.0-r0"]),
        ("  pypi: [requests]", vec!["python3", "py3-pip"]),
        ("  packages: [git]", vec!["git"]),
    ] {
        fs::write(&path, format!("{header}{extra}\n"))?;
        let plan = host.plan_profile(&path, None, None)?;
        assert_eq!(plan.commands[0][3..], expected, "{extra}");
    }
    fs::write(&path, format!("{header}  commands: [[echo, ready]]\n"))?;
    assert_eq!(host.plan_profile(&path, None, None)?.commands, [["echo", "ready"]]);
    Ok(())
}

#[test]
fn runtime_agent_live_mounts_and_mcp_servers_inherit() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let path = dir.path().join("agent.yaml");
    let untouched = plan_id(&host.profile("dev")?)?;
    fs::write(
        &path,
        r#"
version: 1
kind: Profile
name: coder
extends: dev
runtime:
  command: [agent, --yolo]
  agent: Example agent
  liveMounts: read-only
mcpServers:
  repo:
    command: /usr/local/bin/repo-mcp
    args: [--stdio]
    env: {LOG: warn}
"#,
    )?;
    let config = host.build_profile(host.plan_profile(&path, None, None)?, false)?;
    assert_eq!(config.agent.as_deref(), Some("Example agent"));
    assert_eq!(config.command, ["agent", "--yolo"]);
    assert_eq!(config.live_mounts, LiveMounts::ReadOnly);
    assert_eq!(config.mcp_servers["repo"].args, ["--stdio"]);
    fs::write(
        &path,
        "version: 1\nkind: Profile\nname: child\nextends: coder\nmcpServers:\n  docs: {command: docs-mcp}\n",
    )?;
    let child = host.plan_profile(&path, None, None)?.config;
    assert_eq!(
        (child.agent.as_deref(), child.live_mounts),
        (Some("Example agent"), LiveMounts::ReadOnly)
    );
    assert_eq!(
        child.mcp_servers.keys().collect::<Vec<_>>(),
        ["docs", "repo"]
    );

    let mut vm = config.clone();
    assert!(vm.check_agent_mounts().is_ok());
    let mount = |writable| Mount {
        host: dir.path().into(),
        guest: "/workspace".into(),
        writable,
    };
    vm.mounts.push(mount(false));
    assert!(vm.check_agent_mounts().is_ok());
    vm.mounts.push(mount(true));
    assert!(vm.check_agent_mounts().is_err());
    vm.live_mounts = LiveMounts::ReadWrite;
    assert!(vm.check_agent_mounts().is_ok());
    vm.live_mounts = LiveMounts::Deny;
    assert!(vm.check_agent_mounts().is_err());

    let header = "version: 1\nkind: Profile\nname: bad\nextends: dev\n";
    for extra in [
        "agent: {name: Example}",
        "runtime: {agent: Example}",
        "runtime: {agent: '', command: [a]}",
        "runtime: {command: [a], liveMounts: always}",
        "runtime: {liveMounts: read-write}\nlockdown: true",
        "mcpServers: {Repo: {command: x}}",
        "mcpServers: {repo: {command: ''}}",
        "mcpServers: {repo: {command: x, url: 'http://x'}}",
        "mcpServers: {repo: {command: x, cwd: relative}}",
    ] {
        fs::write(&path, format!("{header}{extra}\n"))?;
        assert!(host.plan_profile(&path, None, None).is_err(), "{extra}");
    }
    let project = dir.path().join("cdsbx.yaml");
    fs::write(
        &project,
        "version: 1\nkind: Sandbox\nname: work\nprofile: dev\nruntime: {liveMounts: read-write}\n",
    )?;
    assert!(host.plan(&project).is_err());
    assert_eq!(plan_id(&host.profile("dev")?)?, untouched);
    let dev = serde_json::to_string(&host.profile("dev")?)?;
    assert!(!dev.contains("mcp_servers") && !dev.contains("live_mounts") && !dev.contains("agent"));
    assert!(!dev.contains("disposable_jobs_off") && !dev.contains("tools_inside_off"));
    assert!(!dev.contains("mount_paths"));
    Ok(())
}

#[test]
fn live_mount_folders_limit_every_live_mount_and_children_only_narrow() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let (work, works, other) = (dir.path().join("work"), dir.path().join("works"), dir.path().join("other"));
    let shop = work.join("shop");
    for folder in [&shop, &works, &other] {
        fs::create_dir_all(folder)?;
    }
    // Single quotes keep the backslashes of a Windows path.
    let quoted = |folder: &std::path::Path| format!("'{}'", folder.display());
    let header = |name: &str, parent: &str| format!("version: 1\nkind: Profile\nname: {name}\nextends: {parent}\n");
    let path = dir.path().join("scoped.yaml");
    fs::write(
        &path,
        format!(
            "{}runtime:\n  liveMounts: read-write\n  liveMountPaths: [{}]\n",
            header("scoped", "dev"),
            quoted(&work)
        ),
    )?;
    let scoped = host.build_profile(host.plan_profile(&path, None, None)?, false)?;
    assert_eq!(scoped.mount_paths, [work.display().to_string()]);

    let project = dir.path().join("cdsbx.yaml");
    let sandbox = |body: &str| format!("version: 1\nkind: Sandbox\nname: work\nprofile: scoped\n{body}");
    let mount = |folder: &std::path::Path, mode: &str| {
        sandbox(&format!("mounts: [{{source: {}, target: /mnt/data, mode: {mode}}}]\n", quoted(folder)))
    };
    for mode in ["read-only", "read-write"] {
        for inside in [&work, &shop] {
            fs::write(&project, mount(inside, mode))?;
            assert_eq!(host.plan(&project)?.config.mounts.len(), 1, "{mode} {}", inside.display());
        }
        // `works` starts with the same letters as `work` and is still another folder.
        for outside in [&works, &other, &dir.path().to_path_buf()] {
            fs::write(&project, mount(outside, mode))?;
            let error = host.plan(&project).unwrap_err().to_string();
            assert!(
                error.contains("runtime.liveMountPaths") && error.contains(&work.display().to_string()),
                "{mode} {}: {error}",
                outside.display()
            );
        }
    }
    fs::write(&project, sandbox(&format!("workspace: {{source: {}, mode: read-only}}\n", quoted(&works))))?;
    assert!(host.plan(&project).is_err(), "a live workspace is a live mount");
    fs::write(&project, sandbox(&format!("workspace: {{source: {}, mode: copy}}\n", quoted(&works))))?;
    assert!(host.plan(&project)?.config.mounts.is_empty(), "a copy is not a mount");
    fs::write(&project, mount(&shop, "read-only"))?;
    assert!(host.explain(&project)?.yaml().contains("# liveMountPaths: ["));

    let child = |body: &str| -> Result<Config> {
        fs::write(&path, format!("{}{body}", header("child", "scoped")))?;
        Ok(host.plan_profile(&path, None, None)?.config)
    };
    assert_eq!(child("")?.mount_paths, scoped.mount_paths, "inherited");
    let narrower = child(&format!("runtime: {{liveMountPaths: [{}]}}\n", quoted(&shop)))?;
    assert_eq!(narrower.mount_paths, [shop.display().to_string()]);
    let wider = child(&format!("runtime: {{liveMountPaths: [{}]}}\n", quoted(&works))).unwrap_err();
    assert!(wider.to_string().contains("outside the folders the parent profile allows"), "{wider}");

    for (body, why) in [
        ("liveMountPaths: [projects]", "fully qualified"),
        ("liveMountPaths: []", "at least one folder"),
        ("liveMountPaths: ['/a/../b']", ".."),
        ("liveMountPaths: ['//server/share']", "network"),
    ] {
        fs::write(&path, format!("{}runtime: {{{body}}}\n", header("bad", "dev")))?;
        let error = host.plan_profile(&path, None, None).unwrap_err().to_string();
        assert!(error.contains(why), "{body}: {error}");
    }
    fs::write(&project, sandbox("runtime: {liveMountPaths: ['/work']}\n"))?;
    let error = host.plan(&project).unwrap_err().to_string();
    assert!(error.contains("liveMountPaths can only be set in a profile"), "{error}");
    Ok(())
}

#[test]
fn jobs_and_tools_opt_outs_inherit_and_reject_servers() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let path = dir.path().join("quiet.yaml");
    fs::write(
        &path,
        "version: 1\nkind: Profile\nname: quiet\nextends: dev\nruntime: {disposableJobs: false, toolsInside: false}\n",
    )?;
    let config = host.build_profile(host.plan_profile(&path, None, None)?, false)?;
    assert!(config.disposable_jobs_off && config.tools_inside_off);
    let child = |body: &str| -> Result<Config> {
        fs::write(
            &path,
            format!("version: 1\nkind: Profile\nname: child\nextends: quiet\n{body}"),
        )?;
        Ok(host.plan_profile(&path, None, None)?.config)
    };
    let inherited = child("")?;
    assert!(inherited.disposable_jobs_off && inherited.tools_inside_off);
    assert!(child("mcpServers: {repo: {command: x}}\n").is_err());
    let reopened = child("runtime: {toolsInside: true}\nmcpServers: {repo: {command: x}}\n")?;
    assert!(reopened.disposable_jobs_off && !reopened.tools_inside_off);
    assert!(child("runtime: {toolsInside: no}\n").is_err());

    let project = dir.path().join("cdsbx.yaml");
    let sandbox = "version: 1\nkind: Sandbox\nname: work\nprofile: quiet\n";
    fs::write(&project, format!("{sandbox}runtime: {{toolsInside: true}}\n"))?;
    assert!(host.plan(&project).is_err());
    fs::write(&project, sandbox)?;
    assert!(host.plan(&project)?.config.tools_inside_off);
    Ok(())
}

#[test]
fn documented_profiles_and_project_are_valid() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let file = dir.path().join("cdsbx.yaml");
    let guide = include_str!("../../../docs/cdsbx-profiles.md");
    fs::create_dir(dir.path().join("docs"))?;
    fs::create_dir(dir.path().join("output"))?;
    let mut checked = vec![];
    for example in guide.split("```yaml").skip(1) {
        let yaml = example.split("```").next().unwrap().trim();
        if !yaml.starts_with("version:") {
            continue;
        }
        fs::write(&file, yaml)?;
        let found = cdsbx::validate::check(yaml);
        assert!(!found.report.has_errors(), "{yaml}\n{:?}", found.report);
        if yaml.contains("kind: Profile") {
            let plan = host.plan_profile(&file, None, None)?;
            checked.push(plan.name);
        } else {
            let plan = host.plan(&file)?;
            assert!(matches!(plan.config.network, Policy::None));
            if plan.name == "shared-folders" {
                let mounts: Vec<_> = plan.config.mounts.iter().map(|m| (m.guest.as_str(), m.writable)).collect();
                assert_eq!(mounts, [("/mnt/docs", false), ("/mnt/results", true)]);
            } else {
                assert_eq!(plan.config.publish[0].host, 8080);
            }
            checked.push(plan.name);
        }
    }
    assert_eq!(
        checked,
        [
            "hello",
            "ghcp",
            "claude",
            "repo-agent",
            "work-folders",
            "model-client",
            "project-tools",
            "login-client",
            "webapp",
            "shared-folders"
        ]
    );
    Ok(())
}

#[test]
#[cfg(windows)]
fn documented_hybrid_policies_and_assertions_are_valid() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("network.yaml");
    for guide in [
        include_str!("../../../docs/cdsbx-firewall.md"),
        include_str!("../../../docs/cdsbx-inspection.md"),
        include_str!("../../../docs/cdsbx-upstream.md"),
        include_str!("../../../docs/cdsbx-audit.md"),
    ] {
        let mut checked = false;
        for example in guide.split("```yaml").skip(1) {
            let yaml = example.split("```").next().unwrap().trim();
            if yaml.contains("mode: hybrid") || yaml.contains("mode: rules") {
                fs::write(&file, yaml)?;
                assert!(matches!(cdsbx::read_policy(&file)?, Policy::Hybrid(_)));
                let found = cdsbx::validate::check(yaml);
                assert!(!found.report.has_errors(), "{yaml}\n{:?}", found.report);
                checked = true;
            }
        }
        assert!(checked);
    }
    Ok(())
}

#[test]
fn project_approval_is_scoped_to_resolved_grants_and_path() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let project = dir.path().join("cdsbx.yaml");
    let data = dir.path().join("data");
    fs::create_dir(&data)?;
    let header = "version: 1\nkind: Sandbox\nname: local\nprofile: dev\nresources: {memory: 1GiB, disk: 2GiB}\n";
    fs::write(
        &project,
        format!("{header}workspace: {{source: data, mode: ro}}"),
    )?;
    let plan = host.plan(&project)?;
    assert_eq!(plan.config.memory_mib(), 1024);
    assert_eq!(plan.config.disk_bytes(), 2 << 30);
    assert!(!host.approved(&plan)?);
    host.approve(&plan)?;
    assert!(host.approved(&host.plan(&project)?)?);
    let second = dir.path().join("other.yaml");
    fs::copy(&project, &second)?;
    assert!(!host.approved(&host.plan(&second)?)?);
    fs::write(
        &project,
        format!("{header}workspace: {{source: data, mode: rw}}"),
    )?;
    assert!(!host.approved(&host.plan(&project)?)?);
    for incompatible in [
        "publish: [{host: 8080, guest: 3000}]",
        "workspace: {source: data, mode: ro}",
        "network: {mode: allowlist, domains: [example.org]}",
    ] {
        fs::write(&project, format!("{header}lockdown: true\n{incompatible}"))?;
        assert!(host.plan(&project).is_err());
    }
    fs::write(&project, format!("{header}lockdown: true\n"))?;
    let locked = host.plan(&project)?;
    host.create(&locked.name, locked.config.clone())?;
    assert!(host
        .apply_policy(&locked.name, Policy::Allowlist(vec!["example.org".into()]))
        .is_err());
    assert_eq!(
        plan_id(&locked.config)?,
        plan_id(&host.inspect(&locked.name)?.config)?
    );
    assert!(host.publish(&locked.name, "8080:3000".parse()?).is_err());
    host.reset_all()?;
    assert!(!host.approved(&plan)?);
    assert!(data.is_dir() && project.is_file());
    Ok(())
}

#[test]
fn hybrid_constraints_survive_profile_project_and_offline_overrides() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let path = dir.path().join("parent.yaml");
    fs::write(
        &path,
        r#"
version: 1
kind: Profile
name: parent
extends: docker
network:
  mode: hybrid
  domains: ["*.example.org"]
  rules: [{action: deny, domains: [blocked.example.org]}]
"#,
    )?;
    host.build_profile(host.plan_profile(&path, None, None)?, false)?;
    let project = "version: 1\nkind: Sandbox\nname: demo\nprofile: parent\n";
    fs::write(&path, format!("{project}network: {{mode: hybrid, domains: [allowed.example.org, blocked.example.org]}}"))?;
    let plan = host.plan(&path)?;
    assert!(plan.config.network.allows_https("allowed.example.org"));
    assert!(!plan.config.network.allows_https("blocked.example.org"));
    fs::write(
        &path,
        format!("{project}network: {{mode: allowlist, domains: [outside.example.com]}}"),
    )?;
    assert!(host.plan(&path).is_err());
    fs::write(&path, format!("{project}network: {{mode: none}}"))?;
    let offline = host.plan(&path)?;
    host.create("demo", offline.config)?;
    assert!(host
        .apply_policy(
            "demo",
            Policy::Allowlist(vec!["outside.example.com".into()])
        )
        .is_err());
    fs::write(&path, "version: 1\nkind: Profile\nname: builder\nextends: dev\nbuild:\n  network:\n    mode: hybrid\n    rules: [{action: allow, protocol: tcp, host: true, ports: [8080]}]\n")?;
    assert!(host.plan_profile(&path, None, None).is_err());
    Ok(())
}

#[test]
fn old_records_remain_offline() -> Result<()> {
    let config: Config =
        serde_json::from_str(r#"{"profile":"docker","network":"none","mounts":[]}"#)?;
    assert_eq!(config.memory_mib(), 8192);
    assert_eq!(config.cpus(), 4);
    assert!(matches!(config.network, Policy::None));
    assert!(config.publish.is_empty());
    Ok(())
}

#[test]
fn idle_timers_read_both_spellings_and_a_bare_network_wrapper_needs_no_version() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let path = dir.path().join("cdsbx.yaml");
    let header = "version: 1\nkind: Sandbox\nname: idle\nprofile: dev\n";
    for (lifecycle, pause, stop) in [
        ("idle: {pause: 15m, stop: 2h}", Some(900), Some(7200)),
        ("idle: {stop: 8h}", None, Some(28800)),
        ("lifecycle: {idle: {pause: 30m, stop: 2h}}", Some(1800), Some(7200)),
        ("lifecycle: {idle: {after: 30m, action: pause}}", Some(1800), None),
        ("lifecycle: {idle: {after: 2h, action: stop}}", None, Some(7200)),
        ("lifecycle: {stopAfter: 8h}", None, Some(28800)),
        ("lifecycle: {idle: {pause: 10m}, stopAfter: 1h}", Some(600), Some(3600)),
    ] {
        fs::write(&path, format!("{header}{lifecycle}\n"))?;
        let plan = host.plan(&path)?;
        assert_eq!(
            (plan.config.idle_pause_secs, plan.config.idle_stop_secs),
            (pause, stop),
            "{lifecycle}"
        );
    }
    for bad in [
        "idle: {pause: 2h, stop: 15m}",
        "idle: {after: 15m, action: pause}",
        "idle: {pause: 15m}\nlifecycle: {stopAfter: 2h}",
        "lifecycle: {idle: {stop: 2h}, stopAfter: 1h}",
        "lifecycle: {idle: {after: 30m}}",
        "lifecycle: {idle: {pause: 30m, after: 1h, action: pause}}",
        "lifecycle: {idle: {pause: soon}}",
    ] {
        fs::write(&path, format!("{header}{bad}\n"))?;
        assert!(host.plan(&path).is_err(), "{bad}");
    }
    fs::write(&path, "network:\n  mode: rules\n  rules:\n    - allow: https://api.example.org\n")?;
    assert!(matches!(cdsbx::read_policy(&path)?, Policy::Hybrid(_)));
    Ok(())
}

#[test]
fn plan_says_where_each_value_comes_from_without_changing_the_plan() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let recipe = dir.path().join("tools.yaml");
    fs::write(
        &recipe,
        "version: 1\nkind: Profile\nname: tools\nextends: dev\nresources: {cpus: 3}\nenvironment: {FROM_PROFILE: one}\nruntime: {command: [/bin/sh, -i]}\n",
    )?;
    host.build_profile(host.plan_profile(&recipe, None, None)?, false)?;
    fs::create_dir(dir.path().join("data"))?;
    let path = dir.path().join("cdsbx.yaml");
    let sandbox = "version: 1\nkind: Sandbox\nname: demo\nprofile: tools\nresources: {memory: 3GiB}\nenvironment: {HERE: two}\nworkspace: {source: data, mode: read-only}\nidle: {pause: 15m, stop: 2h}\n";
    fs::write(&path, sandbox)?;
    let explained = host.explain(&path)?;
    assert_eq!(plan_id(&explained.plan)?, plan_id(&host.plan(&path)?)?);
    let from = |path: &str| {
        let s = explained.settings.iter().find(|s| s.path == path).unwrap_or_else(|| panic!("{path}"));
        (s.value.clone(), s.from)
    };
    use cdsbx::Origin::{Default, Here, Profile as Inherited};
    use serde_json::json;
    assert_eq!(from("resources.cpus"), (json!(3), Inherited));
    assert_eq!(from("resources.memory"), (json!("3GiB"), Here));
    assert_eq!(from("resources.disk"), (json!("8GiB"), Default));
    assert_eq!(from("runtime.command"), (json!(["/bin/sh", "-i"]), Inherited));
    assert_eq!(from("environment.FROM_PROFILE"), (json!("one"), Inherited));
    assert_eq!(from("environment.HERE"), (json!("two"), Here));
    assert_eq!(from("workspace.mode"), (json!("read-only"), Here));
    assert_eq!(from("network.mode"), (json!("none"), Default));
    assert_eq!(from("idle.pause"), (json!("15m"), Here));
    assert_eq!(from("idle.stop"), (json!("2h"), Here));
    let yaml = explained.yaml();
    for line in ["  cpus: 3", "  memory: 3GiB", "  disk: 8GiB", "  command: [/bin/sh, -i]", "  mode: read-only", "  pause: 15m"] {
        assert!(yaml.lines().any(|l| l.starts_with(line)), "{line}\n{yaml}");
    }
    assert!(yaml.contains("# from tools\n") && yaml.contains("# set here\n") && yaml.contains("# default\n"), "{yaml}");
    let parsed: serde_yaml::Value = serde_yaml::from_str(&yaml)?;
    assert_eq!(parsed["resources"]["memory"].as_str(), Some("3GiB"));
    assert_eq!(parsed["idle"]["stop"].as_str(), Some("2h"));
    let report = explained.json(false)?;
    assert_eq!(report["sources"]["resources.cpus"], "profile");
    assert_eq!(report["effective"]["workspace"]["mode"], "read-only");
    assert_eq!(report["planSha256"], plan_id(&explained.plan)?);
    // The older spellings resolve to the same plan, so an approval carries over.
    fs::write(&path, sandbox.replace("mode: read-only", "mode: ro").replace("idle: {pause: 15m, stop: 2h}", "lifecycle: {idle: {after: 15m, action: pause}, stopAfter: 2h}"))?;
    assert_eq!(plan_id(&host.plan(&path)?)?, plan_id(&explained.plan)?);
    Ok(())
}

#[test]
fn effective_rules_include_resolved_grants_inherited_denies_and_dns() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let recipe = dir.path().join("tools.yaml");
    fs::write(&recipe, "version: 1\nkind: Profile\nname: tools\nextends: dev\nnetwork:
  mode: rules
  dns: policy
  rules:
    - allow: https://api.example.org
    - deny: any://blocked.example.org
    - allow: tcp://10.20.40.15:5432
      private: true
    - deny: any://192.168.0.0/16\n")?;
    host.build_profile(host.plan_profile(&recipe, None, None)?, false)?;
    let path = dir.path().join("cdsbx.yaml");
    let header = "version: 1\nkind: Sandbox\nname: demo\nprofile: tools\n";
    for (block, dns, from) in [
        ("", "policy", "profile"),
        ("network: {mode: rules, dns: false, rules: [{allow: https://api.example.org}]}", "off", "here"),
    ] {
        fs::write(&path, format!("{header}{block}"))?;
        let explained = host.explain(&path)?;
        let output = explained.json(false)?;
        let network = &output["effective"]["network"];
        assert_eq!(network["dns"], dns);
        assert_eq!(output["sources"]["network.dns"], from);
        let rules = network["rules"].as_array().unwrap();
        assert_eq!(rules.len(), if block.is_empty() { 4 } else { 3 });
        for (i, rule) in rules.iter().enumerate() {
            let expected = if rule["action"] == "deny" { "profile" } else { from };
            assert_eq!(output["sources"][format!("network.rules[{i}]")], expected);
        }
        let yaml: serde_yaml::Value = serde_yaml::from_str(&explained.yaml())?;
        assert_eq!(serde_json::to_value(&yaml["network"])?, *network);
        assert_eq!(Policy::from_yaml(yaml["network"].clone())?, explained.plan.config.network);
        assert_eq!(output["planSha256"], plan_id(&host.plan(&path)?)?);
    }
    Ok(())
}

#[test]
fn effective_calls_and_inspection_are_yaml_not_storage_records() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host = host(&dir)?;
    let path = dir.path().join("cdsbx.yaml");
    for block in [
        "rules:\n    - {call: POST https://api.example.org/run, as: MODEL, credential: work}\n    - {call: 'GET|POST https://api.example.org/jobs/*/**', as: MODEL, credential: work, query: [state], send: {Accept: application/json}}",
        "transparent: true\n  sets: {api: {domains: [api.example.org]}}\n  rules:
    - {action: allow, protocol: https, domains: $api, inspect: true, methods: [POST], paths: [/run], inject: {credential: work}, limits: {requestsPerMinute: 3}}
    - {allow: tcp://host.cdsbx.internal:8080}",
    ] {
        fs::write(&path, format!("version: 1\nkind: Sandbox\nname: demo\nprofile: dev\nnetwork:\n  mode: rules\n  {block}\n"))?;
        let explained = host.explain(&path)?;
        let output = explained.json(false)?;
        let network = &output["effective"]["network"];
        assert_eq!(network["mode"], "rules");
        if block.contains("call:") {
            assert!(network.get("dns").is_none());
            assert_eq!(network["rules"][0]["as"], "MODEL");
            assert_eq!(network["rules"][0]["credential"], "work");
            assert_eq!(network["rules"][1]["call"], "GET|POST https://api.example.org/jobs/*/**");
            assert_eq!(network["rules"][1]["query"][0], "state");
        } else {
            assert_eq!(network["dns"], "policy");
            assert_eq!(output["sources"]["network.dns"], "default");
            assert_eq!(network["rules"][0]["domains"][0], "api.example.org");
            assert_eq!(network["rules"][0]["inspect"], true);
            assert_eq!(network["rules"][0]["inject"]["credential"], "work");
        }
        let yaml: serde_yaml::Value = serde_yaml::from_str(&explained.yaml())?;
        assert_eq!(Policy::from_yaml(yaml["network"].clone())?, explained.plan.config.network);
    }
    Ok(())
}
