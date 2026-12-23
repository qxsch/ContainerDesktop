use super::*;

fn setup(dir: &Path, runtime: PathBuf) -> Result<Arc<Broker>> {
    let b = Broker::open(
        dir.join("state"),
        EngineManager::new("test".into()),
        runtime,
    )?;
    let mut state = b.state.lock().unwrap();
    state.settings.enabled = true;
    for client in ["one", "two"] {
        state.settings.clients.insert(client.into(), client.into());
        state.sessions.insert(client.into(), client.into());
    }
    drop(state);
    Ok(b)
}

#[tokio::test]
async fn access_is_scoped_and_revocable() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let b = setup(tmp.path(), tmp.path().into())?;
    b.state.lock().unwrap().settings.projects.push(Share {
        client: "one".into(),
        project: "app".into(),
        root: String::new(),
        endpoint: "pipe".into(),
        logs: false,
    });
    let list = || Call::ProjectList {};
    assert_eq!(
        b.dispatch("one", "one", list()).await?["projects"][0]["project"],
        "app"
    );
    assert_eq!(
        b.dispatch("two", "two", list()).await?["projects"],
        json!([])
    );
    assert!(b.dispatch("one", "two", list()).await.is_err());
    b.admin(Admin::Forget {
        client: "one".into(),
    })?;
    assert!(b.dispatch("one", "one", list()).await.is_err());
    let restored = Broker::open(
        tmp.path().join("state"),
        b.manager.clone(),
        tmp.path().into(),
    )?;
    assert!(restored.dashboard().projects.is_empty());
    assert_eq!(restored.dashboard().clients.len(), 1);
    Ok(())
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn the_socket_is_private_serves_paired_clients_and_stops_with_mcp() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UnixStream,
    };
    let tmp = tempfile::tempdir()?;
    let b = setup(tmp.path(), tmp.path().into())?;
    let token = random::<32>()?;
    b.state.lock().unwrap().settings.clients.insert(hash(&token), "real".into());
    let path = b.dir.join(SOCKET);
    // Left behind by an app that was killed.
    drop(std::os::unix::net::UnixListener::bind(&path)?);
    b.changed.send_replace(true);
    let server = tokio::spawn(b.clone().serve());
    let open = |path: PathBuf| async move {
        for _ in 0..100 {
            if let Ok(stream) = UnixStream::connect(&path).await {
                return Ok(stream);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        bail!("no listener")
    };
    let mut client = open(path.clone()).await?;
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(&b.dir)?.permissions().mode() & 0o777, 0o700);
    client.write_all(token.as_bytes()).await?;
    assert_ne!(client.read_u8().await?, 0);
    let call = serde_json::to_vec(&Call::ProjectList {})?;
    client.write_u32(call.len() as u32).await?;
    client.write_all(&call).await?;
    let mut reply = vec![0; client.read_u32().await? as usize];
    client.read_exact(&mut reply).await?;
    let reply: Result<Value, String> = serde_json::from_slice(&reply)?;
    assert_eq!(reply.unwrap()["projects"], json!([]));

    let mut stranger = open(path.clone()).await?;
    stranger.write_all(random::<32>()?.as_bytes()).await?;
    assert_eq!(stranger.read_u8().await?, 0);

    b.admin(Admin::Enable { enabled: false })?;
    for _ in 0..100 {
        if !path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!path.exists());
    server.abort();
    Ok(())
}

#[test]
fn adapter_calls_cannot_supply_desktop_authority_or_additional_grants() {
    for value in [
        json!({"tool":"decide","arguments":{"decision":"always","job":"x"}}),
        json!({"tool":"project_list","arguments":{"client":"other"}}),
        json!({"tool":"sandbox_create","arguments":{"profile":"dev","project":"x","mounts":["C:"]}}),
    ] {
        assert!(serde_json::from_value::<Call>(value).is_err());
    }
}

#[cfg(feature = "sandbox")]
mod execution {
    use super::*;
    use cd_models::sandbox::{AgentAction, AgentClient, Draft, Manage};
    use std::{process::Command, thread, time::Instant};

    const RECIPE: &str = r#"version: 1
verification:
  smoke:
    profile: base
    workspace: copy
    timeout: 45s
    steps:
      - name: Test
        run: [/bin/sh, -ec, "mkdir reports; cp input reports/output; cat input"]
    artifacts: [reports/]
"#;

    fn prepare(tmp: &Path, runtime: PathBuf) -> Result<Arc<Broker>> {
        let b = setup(tmp, runtime)?;
        let repo = tmp.join("repo");
        fs::create_dir(&repo)?;
        fs::write(repo.join("containerdesktop.yaml"), RECIPE)?;
        fs::write(repo.join("input"), "committed")?;
        for args in [
            &["init", "-q"][..],
            &["add", "input"],
            &[
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "user.name=Test",
                "-c",
                "commit.gpgSign=false",
                "commit",
                "-qm",
                "fixture",
            ],
        ] {
            ensure!(
                Command::new("git")
                    .current_dir(&repo)
                    .args(args)
                    .status()?
                    .success(),
                "Git fixture failed"
            );
        }
        fs::write(repo.join("input"), "edited")?;
        for c in ["one", "two"] {
            b.admin(Admin::Share {
                client: c.into(),
                project: "app".into(),
                root: repo.to_string_lossy().into_owned(),
                logs: false,
            })?;
        }
        Ok(b)
    }

    fn verify(source: Source) -> Call {
        Call::VerifyRun {
            project: "app".into(),
            recipe: "smoke".into(),
            source: Some(source),
        }
    }

    fn save(b: &Broker, draft: &Draft) -> Result<()> {
        let plan = b.manage(Manage::Save {
            draft: draft.clone(),
            approval: None,
        })?;
        ensure!(!plan.approval.is_empty(), "missing review");
        b.manage(Manage::Save {
            draft: draft.clone(),
            approval: Some(plan.approval),
        })?;
        Ok(())
    }

    #[test]
    fn profile_crud_preserves_builtins_and_requires_matching_review() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        fs::write(tmp.path().join("runtime.json"), "{}")?;
        let b = setup(tmp.path(), tmp.path().into())?;
        let mut draft = Draft {
            name: "tools".into(),
            profile: "dev".into(),
            cpus: 2,
            memory_mib: 1024,
            disk_mib: 4096,
            options: Some("description: Private tools\nlockdown: true".into()),
            ..Draft::default()
        };
        let preview = b.manage(Manage::Save {
            draft: draft.clone(),
            approval: None,
        })?;
        assert_eq!(b.inventory()?.profiles.len(), 3);
        draft.cpus = 3;
        assert!(b
            .manage(Manage::Save {
                draft: draft.clone(),
                approval: Some(preview.approval)
            })
            .is_err());
        save(&b, &draft)?;
        assert!(save(&b, &draft).is_err());
        draft.editing = true;
        draft.options = Some(
            b.manage(Manage::ProfileOptions {
                name: "tools".into(),
            })?
            .text,
        );
        assert!(draft.options.as_ref().unwrap().contains("lockdown: true"));
        draft.memory_mib = 3072;
        save(&b, &draft)?;
        assert_eq!(b.inventory()?.profiles[3].memory_mib, 3072);
        b.manage(Manage::Remove {
            name: "tools".into(),
            profile: true,
        })?;
        assert_eq!(b.inventory()?.profiles.len(), 3);
        assert!(b
            .manage(Manage::Remove {
                name: "dev".into(),
                profile: true
            })
            .is_err());
        Ok(())
    }

    #[test]
    #[ignore = "requires WHP and CDSBX_RUNTIME"]
    fn desktop_instance_edits_keep_private_data_and_require_a_stop() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let b = setup(
            tmp.path(),
            std::env::var_os("CDSBX_RUNTIME")
                .context("set CDSBX_RUNTIME")?
                .into(),
        )?;
        let mut draft = Draft {
            name: "private".into(),
            profile: "base".into(),
            cpus: 1,
            memory_mib: 512,
            disk_mib: 2048,
            ..Draft::default()
        };
        save(&b, &draft)?;
        let name = draft.name.clone();
        let host = cdsbx::Host::open(&b.sandbox_home, &b.runtime)?;
        struct Sink;
        impl cdsbx::Streams for Sink {
            fn output(&mut self, _: bool, _: &[u8]) -> Result<()> {
                Ok(())
            }
        }
        b.manage(Manage::Start { name: name.clone() })?;
        ensure!(
            host.exec(&name, &["/bin/touch".into(), "marker".into()], &mut Sink)? == 0,
            "write failed"
        );
        draft.editing = true;
        draft.memory_mib = 768;
        assert!(save(&b, &draft).is_err());
        b.manage(Manage::Pause { name: name.clone() })?;
        assert_eq!(b.inventory()?.sandboxes[0].state, "paused");
        b.manage(Manage::Resume { name: name.clone() })?;
        b.manage(Manage::Stop { name: name.clone() })?;
        save(&b, &draft)?;
        assert_eq!(b.inventory()?.sandboxes[0].memory_mib, 768);
        b.manage(Manage::Start { name: name.clone() })?;
        ensure!(
            host.exec(
                &name,
                &["/bin/sh".into(), "-ec".into(), "test -f marker".into()],
                &mut Sink
            )? == 0,
            "lost private disk"
        );
        b.manage(Manage::Stop { name: name.clone() })?;
        b.manage(Manage::Remove {
            name,
            profile: false,
        })?;
        assert!(b.inventory()?.sandboxes.is_empty());
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires WHP and CDSBX_RUNTIME"]
    async fn agent_file_controls_one_persistent_instance_across_stops() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let b = setup(
            tmp.path(),
            std::env::var_os("CDSBX_RUNTIME")
                .context("set CDSBX_RUNTIME")?
                .into(),
        )?;
        let name = "demo-2".to_string();
        save(
            &b,
            &Draft {
                name: name.clone(),
                profile: "base".into(),
                cpus: 1,
                memory_mib: 512,
                disk_mib: 2048,
                ..Draft::default()
            },
        )?;
        let execution_id = b.inventory()?.sandboxes[0]
            .execution_id
            .clone()
            .context("missing execution id")?;
        let issue = || -> Result<String> {
            let path = b
                .sandbox_agent(
                    AgentAction::Export {
                        name: name.clone(),
                        execution_id: execution_id.clone(),
                        client: AgentClient::Copilot,
                    },
                    tmp.path(),
                    &std::env::current_exe()?,
                )?
                .unwrap();
            let file: Value = serde_json::from_slice(&fs::read(path)?)?;
            let entry = &file["mcpServers"]["agent-sandbox"];
            assert_eq!(entry["args"], json!(["--sandbox", "demo-2"]));
            let key = hash(
                entry["env"]["CD_MCP_TOKEN"]
                    .as_str()
                    .context("missing key")?,
            );
            b.state
                .lock()
                .unwrap()
                .sessions
                .insert("connection".into(), key.clone());
            Ok(key)
        };
        let command = |sandbox: &str, arg: &str| Call::SandboxExec {
            sandbox: sandbox.into(),
            argv: vec!["/bin/sh".into(), "-ec".into(), arg.into()],
            timeout: Some(10),
        };
        let key = issue()?;
        let run = |call| b.dispatch(&key, "connection", call);
        assert!(run(Call::ProjectList {}).await.is_err());
        assert!(run(Call::SandboxDestroy {
            sandbox: name.clone()
        })
        .await
        .is_err());
        assert!(run(command("other", "true")).await.is_err());
        assert!(run(Call::SandboxStart {
            sandbox: "other".into()
        })
        .await
        .is_err());
        assert_eq!(
            run(Call::SandboxStart {
                sandbox: name.clone()
            })
            .await?["state"],
            "running"
        );
        assert_eq!(
            run(command(&name, "echo hello > marker")).await?["exitCode"],
            0
        );
        assert_eq!(
            run(Call::SandboxStop {
                sandbox: name.clone()
            })
            .await?["state"],
            "stopped"
        );
        assert!(run(command(&name, "true")).await.is_err());
        assert_eq!(
            run(Call::SandboxStart {
                sandbox: name.clone()
            })
            .await?["state"],
            "running"
        );
        assert_eq!(run(command(&name, "cat marker")).await?["output"], "hello");
        assert_eq!(run(command(&name, "exit 7")).await?["exitCode"], 7);
        b.sandbox_agent(
            AgentAction::Revoke { name: name.clone() },
            tmp.path(),
            &std::env::current_exe()?,
        )?;
        assert!(run(command(&name, "true")).await.is_err());
        let second = issue()?;
        let host = cdsbx::Host::open(&b.sandbox_home, &b.runtime)?;
        host.stop(&name)?;
        b.guards.lock().unwrap().remove(&name).unwrap().wait()?;
        host.remove(&name)?;
        host.create(&name, host.profile("base")?)?;
        assert!(b
            .dispatch(
                &second,
                "connection",
                Call::SandboxStart {
                    sandbox: name.clone()
                }
            )
            .await
            .is_err());
        assert!(b
            .dispatch(&second, "connection", command(&name, "true"))
            .await
            .is_err());
        assert!(issue().is_err());
        b.manage(Manage::Remove {
            name,
            profile: false,
        })?;
        Ok(())
    }

    #[test]
    fn stale_approval_and_cross_client_requests_are_rejected() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        fs::write(tmp.path().join("runtime.json"), "{}")?;
        let b = prepare(tmp.path(), tmp.path().into())?;
        let pending = b.request("one", "one", verify(Source::Head))?;
        let id = pending["job"].as_str().unwrap();
        assert_eq!(pending["status"], "pending");
        assert!(b
            .request("two", "two", Call::VerifyStatus { job: id.into() })
            .is_err());
        assert!(b.cancel(Some("two"), id).is_err());
        fs::write(
            tmp.path().join("repo").join("containerdesktop.yaml"),
            RECIPE.replace("45s", "50s"),
        )?;
        assert!(b.decide(id, Decision::Always).is_err());
        assert_eq!(b.dashboard().jobs[0].status, "stale");
        assert_eq!(
            b.request("one", "one", verify(Source::Head))?["status"],
            "pending"
        );
        Ok(())
    }

    fn wait(b: &Broker, id: &str) -> Result<Job> {
        let start = Instant::now();
        loop {
            let job = b.dashboard().jobs.into_iter().find(|j| j.id == id).unwrap();
            if !job.active() || job.status == "ready" {
                return Ok(job);
            }
            ensure!(start.elapsed() < Duration::from_secs(90), "job timed out");
            thread::sleep(Duration::from_millis(100));
        }
    }

    #[test]
    #[ignore = "requires WHP and CDSBX_RUNTIME"]
    fn real_offline_verification_and_sandbox_lifecycle() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let b = prepare(
            tmp.path(),
            std::env::var_os("CDSBX_RUNTIME")
                .context("set CDSBX_RUNTIME")?
                .into(),
        )?;
        let result = (|| -> Result<()> {
            let mut ids = vec![];
            for (source, expected) in [(Source::Head, "committed"), (Source::WorkingTree, "edited")]
            {
                let value = b.request("one", "one", verify(source))?;
                let id = value["job"].as_str().unwrap();
                b.decide(id, Decision::Once)?;
                let job = wait(&b, id)?;
                ensure!(job.status == "passed", "{:?}", job.report);
                assert_eq!(
                    fs::read_to_string(
                        b.dir
                            .join("artifacts")
                            .join(id)
                            .join("reports")
                            .join("output")
                    )?,
                    expected
                );
                ids.push(id.to_string());
            }
            let comparison = b.request(
                "one",
                "one",
                Call::VerifyCompare {
                    baseline: ids[0].clone(),
                    candidate: ids[1].clone(),
                },
            )?;
            assert_eq!(comparison["sourceChanged"], true);
            assert_eq!(comparison["environmentChanges"], json!([]));
            let value = b.request(
                "one",
                "one",
                Call::SandboxCreate {
                    project: "app".into(),
                    profile: "base".into(),
                    domains: None,
                },
            )?;
            let vm = value["job"].as_str().unwrap();
            b.decide(vm, Decision::Session)?;
            let job = wait(&b, vm)?;
            ensure!(job.status == "ready", "{:?}", job.report);
            b.request("one", "one", Call::SandboxInspect { sandbox: vm.into() })?;
            let exec = b.request(
                "one",
                "one",
                Call::SandboxExec {
                    sandbox: vm.into(),
                    argv: vec!["/bin/touch".into(), "new-file".into()],
                    timeout: None,
                },
            )?;
            assert_eq!(wait(&b, exec["job"].as_str().unwrap())?.status, "passed");
            let changes = b.request("one", "one", Call::SandboxDiff { sandbox: vm.into() })?;
            assert_eq!(changes["changes"], json!(["A new-file"]));
            b.request("one", "one", Call::SandboxDestroy { sandbox: vm.into() })?;
            let job = wait(&b, vm)?;
            assert_eq!(job.status, "cancelled");
            assert!(cdsbx::Host::open(&b.sandbox_home, &b.runtime)?
                .list()?
                .is_empty());
            Ok(())
        })();
        b.shutdown();
        result
    }
}
