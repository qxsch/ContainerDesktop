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
        access: ProjectAccess::default(),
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
    b.state
        .lock()
        .unwrap()
        .settings
        .clients
        .insert(hash(&token), "real".into());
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
        json!({"tool":"sandbox_create","arguments":{"profile":"dev","project":"x","domains":["example.org"]}}),
    ] {
        assert!(serde_json::from_value::<Call>(value).is_err());
    }
}

#[tokio::test]
async fn desktop_consent_is_one_shot_and_revocable() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let b = setup(tmp.path(), tmp.path().into())?;
    let mut pending = b.pending();
    let ask = || {
        let broker = b.clone();
        tokio::spawn(async move {
            broker
                .ask_desktop(
                    "one",
                    "one",
                    "shop",
                    "image_pull",
                    "pull pinned image",
                    false,
                )
                .await
        })
    };
    let decision = |job: &str, decision| {
        b.admin(Admin::Decide {
            job: job.into(),
            decision,
        })
    };
    let first = ask();
    pending.wait_for(|n| *n == 1).await?;
    let job = b.dashboard().jobs[0].id.clone();
    assert!(decision(&job, Decision::Always).is_err());
    assert!(decision(&job, Decision::Session).is_err());
    decision(&job, Decision::Once)?;
    assert_eq!(first.await??, Decision::Once);
    assert!(decision(&job, Decision::Once).is_err());
    let second = ask();
    pending.wait_for(|n| *n == 1).await?;
    b.admin(Admin::Forget {
        client: "one".into(),
    })?;
    assert!(second.await?.is_err());
    assert!(b.dashboard().jobs.is_empty());
    Ok(())
}

#[test]
fn existing_shares_cannot_silently_gain_permissions() -> Result<()> {
    let share: Share = serde_json::from_value(
        json!({"client":"one","project":"shop","logs":true,"root":"","endpoint":"pipe"}),
    )?;
    assert!(!share.access.run_recipes && share.access.job_profiles.is_empty());
    assert!(consent::check_scope(
        &share,
        &Call::ContainerStart {
            project: "shop".into(),
            container: "api".into()
        }
    )
    .is_err());
    assert!(consent::check_scope(
        &share,
        &Call::ImagePackages {
            project: "shop".into(),
            image: "web".into()
        }
    )
    .is_err());
    assert!(consent::check_scope(
        &share,
        &Call::RegistryManifest {
            project: "shop".into(),
            image: "web".into()
        }
    )
    .is_err());
    assert!(consent::check_scope(
        &share,
        &Call::ProjectStats {
            project: "shop".into()
        }
    )
    .is_ok());
    Ok(())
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
                access: ProjectAccess {
                    run_recipes: true,
                    job_profiles: BTreeMap::from([(
                        "base".into(),
                        recipe::profile_id(
                            &b.host()?.profile("base")?,
                            &hash(fs::read(b.runtime.join("runtime.json"))?),
                        )?,
                    )]),
                    ..Default::default()
                },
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
    fn desktop_folder_mounts_are_checked_reviewed_and_fixed_at_creation() -> Result<()> {
        use cd_models::sandbox::FolderMount;
        let tmp = tempfile::tempdir()?;
        let runtime = tmp.path().join("runtime");
        fs::create_dir(&runtime)?;
        fs::write(runtime.join("runtime.json"), "{}")?;
        let b = setup(tmp.path(), runtime)?;
        let mut draft = Draft {
            name: "mapped".into(),
            profile: "dev".into(),
            cpus: 2,
            memory_mib: 1024,
            disk_mib: 2048,
            ..Draft::default()
        };
        for mode in ["read-only", "read-write"] {
            save(
                &b,
                &Draft {
                    name: mode.into(),
                    options: Some(format!("runtime:\n  liveMounts: {mode}")),
                    ..draft.clone()
                },
            )?;
        }
        let preview = |draft: &Draft| {
            b.manage(Manage::Save {
                draft: draft.clone(),
                approval: None,
            })
        };
        let input = tmp.path().join("input");
        let output = tmp.path().join("output");
        fs::create_dir(&input)?;
        fs::create_dir(&output)?;
        draft.mounts.push(FolderMount {
            host: input.display().to_string(),
            guest: "/workspace".into(),
            writable: false,
        });
        assert!(preview(&draft)
            .unwrap_err()
            .to_string()
            .contains("runtime.liveMounts"));
        draft.profile = "read-only".into();
        assert!(preview(&draft)?.text.contains("READ "));
        draft.mounts.push(FolderMount {
            host: output.display().to_string(),
            guest: "/mnt/out".into(),
            writable: true,
        });
        assert!(preview(&draft)
            .unwrap_err()
            .to_string()
            .contains("read-write"));
        draft.profile = "read-write".into();
        let plan = preview(&draft)?;
        assert!(plan.text.contains("WRITE ") && plan.text.contains("output -> /mnt/out"));
        draft.mounts[1].guest = "/mnt/changed".into();
        assert!(b
            .manage(Manage::Save {
                draft: draft.clone(),
                approval: Some(plan.approval)
            })
            .is_err());
        draft.mounts[1].host = input.display().to_string();
        assert!(preview(&draft)
            .unwrap_err()
            .to_string()
            .contains("overlapping writable"));
        draft.mounts[1].host = "relative".into();
        assert!(preview(&draft)
            .unwrap_err()
            .to_string()
            .contains("absolute"));
        draft.mounts[1].host = output.display().to_string();
        save(&b, &draft)?;
        draft.editing = true;
        assert!(preview(&draft).is_err());
        draft.mounts.clear();
        draft.idle_pause = Some(Some(60));
        draft.idle_stop = Some(60);
        assert!(preview(&draft).is_err());
        draft.idle_stop = Some(120);
        save(&b, &draft)?;
        let row = &b.inventory()?.sandboxes[0];
        assert_eq!(row.idle_pause, Some(60));
        assert_eq!(row.mounts.len(), 2);
        assert!(row
            .mounts
            .iter()
            .any(|m| m.writable && m.guest == "/mnt/changed"));
        Ok(())
    }

    #[test]
    fn desktop_folder_mounts_stay_inside_the_folders_a_profile_allows() -> Result<()> {
        use cd_models::sandbox::FolderMount;
        let tmp = tempfile::tempdir()?;
        let runtime = tmp.path().join("runtime");
        fs::create_dir(&runtime)?;
        fs::write(runtime.join("runtime.json"), "{}")?;
        let b = setup(tmp.path(), runtime)?;
        let (work, works) = (tmp.path().join("work"), tmp.path().join("works"));
        let shop = work.join("shop");
        for folder in [&shop, &works] {
            fs::create_dir_all(folder)?;
        }
        let profile = Draft {
            name: "scoped".into(),
            profile: "dev".into(),
            cpus: 2,
            memory_mib: 1024,
            disk_mib: 2048,
            options: Some(format!(
                "runtime:\n  liveMounts: read-write\n  liveMountPaths: ['{}']",
                work.display()
            )),
            ..Draft::default()
        };
        save(&b, &profile)?;
        let listed = b.inventory()?;
        let scoped = listed.profiles.iter().find(|p| p.name == "scoped").unwrap();
        assert_eq!(scoped.mount_paths, [work.display().to_string()]);
        assert!(scoped.details.contains("Live folders limited to"));
        let preview = |folder: &std::path::Path, writable: bool| {
            b.manage(Manage::Save {
                draft: Draft {
                    name: "mapped".into(),
                    profile: "scoped".into(),
                    options: None,
                    mounts: vec![FolderMount {
                        host: folder.display().to_string(),
                        guest: "/mnt/data".into(),
                        writable,
                    }],
                    ..profile.clone()
                },
                approval: None,
            })
        };
        for writable in [false, true] {
            assert!(preview(&work, writable).is_ok() && preview(&shop, writable).is_ok());
            let why = preview(&works, writable).unwrap_err().to_string();
            assert!(
                why.contains("runtime.liveMountPaths") && why.contains(&work.display().to_string()),
                "{why}"
            );
        }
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

    #[test]
    fn profiles_can_turn_off_jobs_and_tools_inside() -> Result<()> {
        use cd_models::sandbox::{AgentGrant, Capability::*, TOOLS_OFF};
        let tmp = tempfile::tempdir()?;
        let b = setup(tmp.path(), tmp.path().into())?;
        let host = b.host()?;
        let mut config = host.profile("base")?;
        assert!(recipe::job_eligible(&config));
        config.disposable_jobs_off = true;
        config.tools_inside_off = true;
        assert!(!recipe::job_eligible(&config));
        host.create("quiet", config)?;
        let row = &b.inventory()?.sandboxes[0];
        assert_eq!(row.workflows.tools_inside.reason, TOOLS_OFF);
        assert!(row.tools_off && row.details.contains("Tools inside turned off"));
        let export = b.sandbox_agent(
            AgentAction::Export {
                name: "quiet".into(),
                execution_id: host.execution_id("quiet")?,
                client: AgentClient::VsCode,
                grant: AgentGrant {
                    tools: [SandboxExec].into(),
                    ..Default::default()
                },
            },
            tmp.path(),
            &std::env::current_exe()?,
        );
        assert!(export.unwrap_err().to_string().contains("Tools inside is turned off"));
        Ok(())
    }

    #[test]
    fn logs_are_read_per_sandbox_with_their_history_and_a_cursor() -> Result<()> {
        use cd_models::sandbox::{LogCursor, Logs};
        let tmp = tempfile::tempdir()?;
        let b = setup(tmp.path(), tmp.path().into())?;
        let host = b.host()?;
        let config = host.profile("base")?;
        host.create("audited", config)?;
        let dir = b.sandbox_home.join("sessions").join("vm-audited");
        let line = |time: u64, action: &str, host: &str| {
            format!("{{\"time\":{time},\"action\":\"{action}\",\"protocol\":\"https\",\"host\":\"{host}\",\"port\":443}}\n")
        };
        fs::write(dir.join("network.log.1"), line(1, "allow", "old.example.org"))?;
        fs::write(
            dir.join("network.log"),
            line(2, "would-deny", "new.example.org") + "not json\n",
        )?;
        fs::write(dir.join("openvmm.log"), "first\nsecond\nthird\n")?;
        let ask = |names: &[&str], cursor| {
            b.logs(Logs::Network {
                sandboxes: names
                    .iter()
                    .map(|n| LogCursor {
                        name: (*n).into(),
                        cursor,
                    })
                    .collect(),
            })
        };
        let all = ask(&["audited", "missing"], 0)?.network;
        let hosts: Vec<_> = all[0].events.iter().map(|e| (e.action.as_str(), e.host.as_deref())).collect();
        assert_eq!(
            hosts,
            [("allow", Some("old.example.org")), ("would-deny", Some("new.example.org"))]
        );
        assert_eq!(all[0].events[1].sandbox, "audited");
        assert!(all[0].error.is_empty() && all[1].error.contains("cannot read sandbox"));
        let more = ask(&["audited"], all[0].cursor)?.network;
        assert!(more[0].events.is_empty() && more[0].cursor == all[0].cursor);
        assert_eq!(host.machine_log("audited", 100)?, "first\nsecond\nthird\n");
        assert_eq!(host.machine_log("audited", 12)?, "third\n");
        assert!(b.logs(Logs::Verify { name: "audited".into() }).is_err());
        Ok(())
    }

    #[test]
    fn a_profile_that_asks_more_of_a_credential_than_it_allows_is_not_saved() -> Result<()> {
        use cd_models::sandbox::CredentialAction as Act;
        let tmp = tempfile::tempdir()?;
        fs::write(tmp.path().join("runtime.json"), "{}")?;
        let b = setup(tmp.path(), tmp.path().into())?;
        b.credentials(Act::Define {
            name: "reader".into(),
            yaml: "{env: CD_TEST_READER_TOKEN_NEVER_SET, scopes: ['GET https://api.example.org/v1/**']}".into(),
            replace: false,
        })?;
        let draft = |name: &str, credential: &str, calls: &str| Draft {
            name: name.into(),
            profile: "dev".into(),
            cpus: 2,
            memory_mib: 1024,
            disk_mib: 2048,
            options: Some(format!(
                "network:\n  mode: rules\n  rules:\n    - call: {calls}\n      as: API\n      credential: {credential}\n"
            )),
            ..Draft::default()
        };
        let checked = |draft: &Draft| -> Result<String> {
            let review = b.manage(Manage::Check { draft: draft.clone() })?;
            Ok(review.check.context("a check answers")?.error)
        };
        let inside = draft("inside", "reader", "'GET https://api.example.org/v1/models'");
        assert_eq!(checked(&inside)?, "");
        save(&b, &inside)?;

        let beyond = draft("beyond", "reader", "['GET https://api.example.org/v1/models', 'POST https://api.example.org/v1/models']");
        let shown = checked(&beyond)?;
        assert!(shown.contains("credential `reader` does not allow POST https://api.example.org/v1/models"), "{shown}");
        assert!(!shown.contains("GET"), "only the address beyond the scopes is named: {shown}");
        let refused = b.manage(Manage::Save { draft: beyond.clone(), approval: None }).unwrap_err();
        assert!(format!("{refused:#}").contains("does not allow POST"), "{refused:#}");
        assert!(!b.inventory()?.profiles.iter().any(|p| p.name == "beyond"), "nothing was kept");

        // A credential that nothing defines here is left to a start: the profile may be written for another host.
        let elsewhere = draft("elsewhere", "nobody", "'POST https://api.example.org/v1/models'");
        assert_eq!(checked(&elsewhere)?, "");
        save(&b, &elsewhere)?;
        Ok(())
    }

    #[test]
    fn credentials_are_defined_listed_and_suggested_without_a_secret() -> Result<()> {
        use cd_models::sandbox::{CredentialAction as Act, SecretText};
        let tmp = tempfile::tempdir()?;
        let b = setup(tmp.path(), tmp.path().into())?;
        let listed = b.credentials(Act::List)?;
        let github = listed.credentials.iter().find(|c| c.name == "github").context("github is built in")?;
        assert_eq!(
            (github.origin.as_str(), github.source.as_str(), github.detail.as_str()),
            ("builtin", "provider", "provider gh")
        );
        assert!(listed.providers.iter().any(|p| p.name == "gh" && p.origin == "builtin"));
        assert!(listed.folder.ends_with("test-vms"));

        let team = |replace| Act::Define {
            name: "team".into(),
            yaml: "{env: CD_TEST_TEAM_TOKEN_NEVER_SET, scopes: ['GET https://api.example.org/**']}".into(),
            replace,
        };
        let defined = b.credentials(team(false))?;
        let row = defined.credentials.iter().find(|c| c.name == "team").context("team is defined")?;
        assert_eq!((row.origin.as_str(), row.source.as_str(), row.state.as_str()), ("file", "env", "missing"));
        assert!(defined.text.contains("team:") && defined.warnings.is_empty());
        assert!(b.credentials(team(false)).unwrap_err().to_string().contains("already defined"));
        b.credentials(team(true))?;

        let wide = b.credentials(Act::Define {
            name: "wide".into(),
            yaml: "{env: CD_TEST_WIDE_TOKEN_NEVER_SET, scopes: ['https://api.example.org/**']}".into(),
            replace: false,
        })?;
        assert!(wide.warnings.iter().any(|w| w.contains("is broad")), "{:?}", wide.warnings);
        assert!(b.credentials(Act::Define { name: "Bad Name".into(), yaml: "{}".into(), replace: false }).is_err());
        assert!(b.credentials(Act::Save { text: "version: 1\nkind: Credentials\ncredentials: {x: {nope: 1}}\n".into() }).is_err());

        let tested = b.credentials(Act::Test { name: "team".into() })?.test.context("a test answers")?;
        assert!(!tested.ok && tested.headers.is_empty());
        let set = b.credentials(Act::Set { name: "team".into(), secret: SecretText("abc".into()) });
        assert!(set.unwrap_err().to_string().contains("nothing to store"));

        let offered = b.credentials(Act::Suggest { profile: None, here: vec!["mine".into()] })?.suggestions;
        assert_eq!(offered[0].name, "mine");
        assert!(offered[0].here && offered[0].origin.is_none());
        let github = offered.iter().find(|s| s.name == "github").context("github is offered")?;
        assert_eq!(github.origin.as_deref(), Some("builtin"));

        b.credentials(Act::Remove { name: "team".into(), keep_secret: true })?;
        let after = b.credentials(Act::List)?;
        assert!(after.credentials.iter().all(|c| c.name != "team") && after.credentials.iter().any(|c| c.name == "wide"));
        let builtin = b.credentials(Act::Remove { name: "github".into(), keep_secret: true });
        assert!(builtin.unwrap_err().to_string().contains("built in"));
        Ok(())
    }

    #[test]
    fn provider_files_are_read_created_changed_and_removed_through_the_broker() -> Result<()> {
        use cd_models::sandbox::CredentialAction as Act;
        let tmp = tempfile::tempdir()?;
        let b = setup(tmp.path(), tmp.path().into())?;
        let starter = "version: 1\nkind: CredentialProvider\nname: acme\ncommand: [acme, token]\nscopes: ['GET https://api.example.org/**']\n".to_owned();

        // A provider is named by its own text, and a second one of that name is refused.
        let made = b.credentials(Act::SaveProvider { name: None, text: starter.clone() })?;
        assert!(made.providers.iter().any(|p| p.name == "acme" && p.origin == "file"));
        let twice = b.credentials(Act::SaveProvider { name: None, text: starter.clone() });
        assert!(twice.unwrap_err().to_string().contains("exists already"));
        assert_eq!(b.credentials(Act::ProviderText { name: "acme".into() })?.text, starter);

        // A built-in provider is read as the file that would replace it, and replacing it is said out loud.
        let builtin = b.credentials(Act::ProviderText { name: "gh".into() })?.text;
        assert!(builtin.contains("name: gh"), "{builtin}");
        let replaced = b.credentials(Act::SaveProvider { name: Some("gh".into()), text: builtin.clone() })?;
        assert!(replaced.warnings.iter().any(|w| w.contains("built-in provider")), "{:?}", replaced.warnings);
        assert!(replaced.providers.iter().any(|p| p.name == "gh" && p.origin == "file"));

        // A credential that names a provider is left without one when the provider goes.
        b.credentials(Act::Define { name: "uses-acme".into(), yaml: "{provider: acme}".into(), replace: false })?;
        let gone = b.credentials(Act::RemoveProvider { name: "acme".into() })?;
        assert!(gone.warnings.iter().any(|w| w.contains("uses-acme")), "{:?}", gone.warnings);
        assert!(gone.providers.iter().all(|p| p.name != "acme"));
        let back = b.credentials(Act::RemoveProvider { name: "gh".into() })?;
        assert!(back.providers.iter().any(|p| p.name == "gh" && p.origin == "builtin"));
        let again = b.credentials(Act::RemoveProvider { name: "gh".into() });
        assert!(again.unwrap_err().to_string().contains("built in"));

        // What cannot be used is refused, and a name cannot reach outside the folder.
        let bad = b.credentials(Act::SaveProvider { name: Some("acme".into()), text: starter.replace("version: 1", "version: 9") });
        assert!(bad.unwrap_err().to_string().contains("version"));
        let far = b.credentials(Act::ProviderText { name: "../credentials".into() });
        assert!(far.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn handover_survives_restart_but_not_rotation_revocation_or_disable() -> Result<()> {
        use cd_models::sandbox::{AgentGrant, Capability::*};
        let tmp = tempfile::tempdir()?;
        let b = setup(tmp.path(), tmp.path().into())?;
        let host = b.host()?;
        let name = "persist";
        host.create(name, host.profile("base")?)?;
        let reopen = || {
            Broker::open(
                tmp.path().join("state"),
                EngineManager::new("test".into()),
                tmp.path().into(),
            )
        };
        let issue = |broker: &Broker, hours| -> Result<String> {
            let file = broker
                .sandbox_agent(
                    AgentAction::Export {
                        name: name.into(),
                        execution_id: host.execution_id(name)?,
                        client: AgentClient::VsCode,
                        grant: AgentGrant {
                            hours,
                            tools: [SandboxExec, SandboxStatus].into(),
                            ..Default::default()
                        },
                    },
                    tmp.path(),
                    &std::env::current_exe()?,
                )?
                .unwrap();
            let config: Value = serde_json::from_slice(&fs::read(file)?)?;
            let token = config["servers"]["agent-sandbox"]["env"]["CD_MCP_TOKEN"]
                .as_str()
                .unwrap();
            assert!(!fs::read_to_string(broker.dir.join("permissions.json"))?.contains(token));
            Ok(hash(token))
        };
        let first = issue(&b, None)?;
        b.shutdown();
        drop(b);
        let b = reopen()?;
        assert!(b.dashboard().enabled);
        let row = &b.inventory()?.sandboxes[0];
        assert!(row.handed_over);
        assert_eq!(row.agent_client, Some(AgentClient::VsCode));
        assert_eq!(row.expires_at, None);
        {
            let mut s = b.state.lock().unwrap();
            assert_eq!(s.client_mode(&first), Some(3));
            assert!(s.sessions.is_empty());
            s.sessions.insert("fresh".into(), first.clone());
        }
        let status = || Call::SandboxStatus {
            sandbox: name.into(),
        };
        assert_eq!(
            b.dispatch(&first, "fresh", status()).await?["state"],
            "stopped"
        );
        assert!(b
            .dispatch(
                &first,
                "fresh",
                Call::SandboxStart {
                    sandbox: name.into()
                }
            )
            .await
            .is_err());
        let timed = issue(&b, Some(8))?;
        assert!(b.dispatch(&first, "fresh", status()).await.is_err());
        let expires = b.inventory()?.sandboxes[0].expires_at.unwrap();
        b.shutdown();
        let b = reopen()?;
        assert_eq!(b.state.lock().unwrap().client_mode(&first), None);
        assert_eq!(b.inventory()?.sandboxes[0].expires_at, Some(expires));
        b.sandbox_agent(
            AgentAction::Revoke { name: name.into() },
            tmp.path(),
            &std::env::current_exe()?,
        )?;
        let b = reopen()?;
        assert_eq!(b.state.lock().unwrap().client_mode(&timed), None);
        let last = issue(&b, None)?;
        b.admin(Admin::Enable { enabled: false })?;
        let b = reopen()?;
        b.admin(Admin::Enable { enabled: true })?;
        assert_eq!(b.state.lock().unwrap().client_mode(&last), None);
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires WHP and CDSBX_RUNTIME"]
    async fn agent_file_controls_one_persistent_instance_across_stops() -> Result<()> {
        use cd_models::sandbox::{AgentGrant, Capability::*};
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
        let incoming = tmp.path().join("incoming");
        let results = tmp.path().join("results");
        fs::create_dir(&incoming)?;
        fs::create_dir(&results)?;
        let payload: Vec<u8> = (0..=255).cycle().take(180_000).collect();
        fs::write(incoming.join("input.bin"), &payload)?;
        let issue = |b: &Broker| -> Result<String> {
            let mut grant = AgentGrant {
                upload_base_dir: incoming.display().to_string(),
                download_base_dir: results.display().to_string(),
                ..Default::default()
            };
            grant
                .tools
                .extend([SandboxUpload, SandboxDownload, SandboxStatus]);
            let path = b
                .sandbox_agent(
                    AgentAction::Export {
                        name: name.clone(),
                        execution_id: execution_id.clone(),
                        client: AgentClient::Copilot,
                        grant,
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
        let key = issue(&b)?;
        b.shutdown();
        let b = Broker::open(b.dir.clone(), b.manager.clone(), b.runtime.clone())?;
        {
            let mut state = b.state.lock().unwrap();
            assert_eq!(state.client_mode(&key), Some(3));
            state.sessions.insert("connection".into(), key.clone());
        }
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
        assert!(run(Call::SandboxStatus {
            sandbox: name.clone()
        })
        .await?["uptimeSeconds"]
            .is_number());
        let guest = "/tmp/transfer with spaces";
        run(Call::SandboxUpload {
            sandbox: name.clone(),
            local: "input.bin".into(),
            guest: guest.into(),
        })
        .await?;
        let destination = results.join("output.bin");
        run(Call::SandboxDownload {
            sandbox: name.clone(),
            guest: guest.into(),
            local: destination.display().to_string(),
        })
        .await?;
        assert_eq!(fs::read(destination)?, payload);
        assert_eq!(
            run(Call::SandboxStop {
                sandbox: name.clone()
            })
            .await?["state"],
            "stopped"
        );
        assert!(run(command(&name, "true")).await.is_err());
        let host = b.host()?;
        host.recovery_checked(&name, &execution_id, false, || true)?;
        run(Call::SandboxStart {
            sandbox: name.clone(),
        })
        .await?;
        assert_eq!(
            run(command(&name, "echo later > marker")).await?["exitCode"],
            0
        );
        run(Call::SandboxStop {
            sandbox: name.clone(),
        })
        .await?;
        host.recovery_checked(&name, &execution_id, true, || true)?;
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
        let second = issue(&b)?;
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
        assert!(issue(&b).is_err());
        b.manage(Manage::Remove {
            name,
            profile: false,
        })?;
        Ok(())
    }

    #[test]
    #[ignore = "requires WHP and CDSBX_RUNTIME"]
    fn launch_agent_starts_a_stopped_vm_with_an_interactive_profile() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let runtime = std::env::var_os("CDSBX_RUNTIME").context("set CDSBX_RUNTIME")?;
        let b = setup(tmp.path(), runtime.into())?;
        let host = b.host()?;
        let mut config = host.profile("base")?;
        config.agent = Some("Test agent".into());
        config.command = [
            "/bin/sh",
            "-ec",
            "test -t 0; read -t 10 line; echo reply-$line",
        ]
        .map(String::from)
        .to_vec();
        host.create("console", config)?;
        let id = host.execution_id("console")?;
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(AgentInput::Keys(b"ping\r".to_vec()))?;
        let mut output = vec![];
        let code = b.launch_agent("console", &id, (80, 24), rx, |bytes| {
            output.extend_from_slice(bytes);
            Ok(())
        })?;
        assert_eq!(host.inspect("console")?.state, cdsbx::State::Running);
        b.manage(Manage::Stop {
            name: "console".into(),
        })?;
        assert_eq!(code, 0, "{}", String::from_utf8_lossy(&output));
        assert!(String::from_utf8_lossy(&output).contains("reply-ping"));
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

    #[test]
    fn workspace_does_not_itself_grant_job_creation() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        fs::write(tmp.path().join("runtime.json"), "{}")?;
        let b = prepare(tmp.path(), tmp.path().into())?;
        b.state.lock().unwrap().settings.projects[0].access = ProjectAccess::default();
        let create = || Call::SandboxCreate {
            project: "app".into(),
            profile: "base".into(),
        };
        assert!(b.request("one", "one", create()).is_err());
        assert!(b.request("one", "one", verify(Source::Head)).is_err());
        b.state.lock().unwrap().settings.projects[0]
            .access
            .job_profiles
            .insert("base".into(), "older configuration".into());
        let value = b.request("one", "one", create())?;
        assert_eq!(value["status"], "pending");
        assert_eq!(b.dashboard().jobs[0].report["idleMinutes"], 15);
        assert!(b.request("one", "one", verify(Source::Head)).is_err());
        b.cancel(Some("one"), value["job"].as_str().unwrap())?;
        Ok(())
    }

    #[test]
    fn jobs_only_grant_pins_profile_and_runtime_without_a_workspace() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let manifest = tmp.path().join("runtime.json");
        fs::write(&manifest, "{}")?;
        let b = setup(tmp.path(), tmp.path().into())?;
        let mut online = Draft {
            name: "online".into(),
            profile: "dev".into(),
            cpus: 2,
            memory_mib: 1024,
            disk_mib: 4096,
            options: Some("network: {mode: allowlist, domains: [example.org]}".into()),
            ..Draft::default()
        };
        save(&b, &online)?;
        let mut access = ProjectAccess {
            jobs_only: true,
            ..Default::default()
        };
        assert!(access.validate("").is_err());
        for profile in b.inventory()?.profiles {
            if matches!(profile.name.as_str(), "dev" | "online") {
                access
                    .job_profiles
                    .insert(profile.name, profile.job_profile_id.unwrap());
            }
        }
        b.admin(Admin::Share {
            client: "one".into(),
            project: "jobs".into(),
            root: String::new(),
            logs: false,
            access,
        })?;
        let share = b.state.lock().unwrap().share("one", "jobs")?;
        assert!(share.endpoint.is_empty());
        let host = b.host()?;
        let resolve = |profile: &str| {
            recipe::Plan::resolve(
                &host,
                tmp.path(),
                &share,
                &Call::SandboxCreate {
                    project: "jobs".into(),
                    profile: profile.into(),
                },
            )
        };
        let plan = resolve("dev")?;
        assert!(
            plan.preapproved && plan.config.workspace.is_none() && !plan.config.network.online()
        );
        assert!(resolve("docker").is_err());
        let plan = resolve("online")?;
        assert!(plan.preapproved && plan.config.network.online());
        assert!(plan
            .config
            .network
            .describe()
            .join(" ")
            .contains("example.org"));
        online.editing = true;
        online.options = Some("network: {mode: none}".into());
        save(&b, &online)?;
        let changed = resolve("online")?;
        assert!(!changed.preapproved && !changed.config.network.online());
        fs::write(manifest, "{\"version\":2}")?;
        assert!(!resolve("dev")?.preapproved);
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
                },
            )?;
            let vm = value["job"].as_str().unwrap();
            assert_eq!(value["status"], "running");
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
