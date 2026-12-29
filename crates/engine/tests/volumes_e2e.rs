//! End-to-end checks of the volume features against a real engine.
//!
//! Opt-in: set `CD_VOLUME_E2E_ENDPOINT` (for example `npipe:////./pipe/docker_engine` or `unix:///var/run/docker.sock`);
//! without it every test returns at once. Run them one at a time (`-- --test-threads=1`). Everything these tests create
//! is named `cdvt-<random>-…`, every removal is guarded by that prefix, and nothing else on the engine is touched. The
//! registry push is tested only when `CD_VOLUME_E2E_REGISTRY` names a repository (for example `localhost:5000/cdvt`).

use cd_engine::volumes::{self, util, Volumes};
use cd_engine::Engine;
use cd_models::*;
use futures_util::FutureExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

const BUSYBOX: &str = "busybox:latest";

fn endpoint() -> Option<String> {
    std::env::var("CD_VOLUME_E2E_ENDPOINT").ok().filter(|e| !e.trim().is_empty())
}

fn shared() -> &'static Volumes {
    static SHARED: OnceLock<Volumes> = OnceLock::new();
    SHARED.get_or_init(|| {
        let root = std::env::temp_dir().join(format!("cd-volume-e2e-{}", util::new_id()));
        let volumes = Volumes::new(root, Arc::new(|_, _| {}));
        volumes::install(Ok(volumes.clone()));
        volumes
    })
}

struct Lab {
    engine: Engine,
    volumes: Volumes,
    prefix: String,
    scratch: PathBuf,
}

impl Lab {
    async fn new() -> Option<Lab> {
        let endpoint = endpoint()?;
        let engine = Engine::connect("cd-volume-e2e", &endpoint).await.expect("the engine must answer");
        let prefix = format!("cdvt-{}", &util::new_id()[..8]);
        let scratch = std::env::temp_dir().join(format!("{prefix}-files"));
        std::fs::create_dir_all(&scratch).unwrap();
        Some(Lab { engine, volumes: shared().clone(), prefix, scratch })
    }

    fn name(&self, tag: &str) -> String {
        format!("{}-{tag}", self.prefix)
    }

    fn docker(&self, args: &[&str]) -> (bool, String) {
        let output = Command::new("docker").env_remove("DOCKER_CONTEXT").env("DOCKER_HOST", endpoint().unwrap()).args(args).output().expect("the docker CLI is needed by the tests");
        let text = format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
        (output.status.success(), text)
    }

    /// Runs a shell script with the volume mounted at /v. Only the test's own volumes may be used.
    fn sh(&self, volume: &str, script: &str) -> String {
        assert!(volume.starts_with(&self.prefix), "refusing to touch {volume}");
        let (ok, text) = self.docker(&["run", "--rm", "-v", &format!("{volume}:/v"), BUSYBOX, "sh", "-c", script]);
        assert!(ok, "script failed on {volume}: {text}");
        text
    }

    fn make_volume(&self, name: &str) {
        assert!(name.starts_with(&self.prefix));
        let (ok, text) = self.docker(&["volume", "create", name]);
        assert!(ok, "{text}");
    }

    fn seed(&self, volume: &str) {
        self.sh(
            volume,
            "cd /v && echo hello > a.txt && mkdir -p d/e && echo deep > d/e/f.txt && ln -s a.txt link && echo secret > s.txt && chmod 600 s.txt \
             && chown 1000:1000 d/e/f.txt && ln a.txt hard.txt && mkdir empty && echo hid > .hidden && touch -d '2020-01-02 03:04:05' a.txt s.txt d/e/f.txt",
        );
    }

    /// Names, modes, owners, link targets, link counts and contents of everything in the volume.
    fn fingerprint(&self, volume: &str) -> String {
        self.sh(
            volume,
            r#"cd /v && find . -mindepth 1 | sort | while IFS= read -r f; do
                 printf '%s %s %s:%s links=%s' "$f" "$(stat -c %a "$f")" "$(stat -c %u "$f")" "$(stat -c %g "$f")" "$(stat -c %h "$f")"
                 if [ -L "$f" ]; then printf ' -> %s' "$(readlink "$f")"; elif [ -f "$f" ]; then printf ' mtime=%s sha=%s' "$(stat -c %Y "$f")" "$(sha256sum < "$f" | cut -c1-16)"; fi
                 echo
               done"#,
        )
    }

    async fn wait(&self, id: &str) -> VolumeJob {
        let deadline = Instant::now() + Duration::from_secs(300);
        loop {
            let job = self.volumes.jobs(&self.engine).into_iter().find(|j| j.id == id).expect("the job is listed");
            if !job.running() {
                return job;
            }
            assert!(Instant::now() < deadline, "job still running: {job:?}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    async fn done(&self, id: &str) -> VolumeJob {
        let job = self.wait(id).await;
        assert_eq!(job.state, VolumeJobState::Succeeded, "{} failed: {}", job.title, job.error);
        job
    }

    async fn failed(&self, id: &str) -> VolumeJob {
        let job = self.wait(id).await;
        assert_eq!(job.state, VolumeJobState::Failed, "{} should have failed: {job:?}", job.title);
        job
    }

    async fn savepoint(&self, volume: &str, spec: QuiesceSpec) -> SavePoint {
        let id = self.volumes.savepoint_create(&self.engine, SavePointRequest { volume: volume.into(), note: "test".into(), quiesce: spec }).await.unwrap();
        let job = self.done(&id).await;
        self.volumes.savepoints(&self.engine).await.unwrap().into_iter().find(|p| p.id == job.result).expect("the save point is listed")
    }

    async fn restore(&self, source: RestoreSource, target: &str, mode: RestoreMode, secret: Option<&str>) -> Result<String, String> {
        let request = RestoreRequest { source, target: target.into(), mode, stop_users: false, confirm_overwrite: mode.overwrites(), secret: secret.map(Secret::new) };
        self.volumes.restore(&self.engine, request).await.map_err(|e| format!("{e:#}"))
    }

    fn engine_has_volume(&self, name: &str) -> bool {
        self.docker(&["volume", "inspect", name]).0
    }

    /// Removes what this lab created, and only that.
    async fn cleanup(&self) {
        let (_, listing) = self.docker(&["ps", "-a", "--format", "{{.Names}}"]);
        let fs_prefix = format!("cd-fs-{}-", self.prefix);
        for name in listing.lines().map(str::trim).filter(|n| n.starts_with(&self.prefix) || n.starts_with(&fs_prefix)) {
            let _ = self.docker(&["rm", "-f", name]);
        }
        let job_ids: Vec<String> = self.volumes.jobs(&self.engine).into_iter().filter(|j| j.volume.starts_with(&self.prefix)).map(|j| j.id).collect();
        let (_, helpers) = self.docker(&["ps", "-a", "--format", "{{.ID}} {{.Label \"dev.containerdesktop.job\"}}"]);
        for line in helpers.lines() {
            let mut parts = line.split_whitespace();
            if let (Some(id), Some(job)) = (parts.next(), parts.next()) {
                if job_ids.iter().any(|j| j == job) {
                    let _ = self.docker(&["rm", "-f", id]);
                }
            }
        }
        let points = self.volumes.savepoints(&self.engine).await.unwrap_or_default();
        let mut doomed: Vec<String> = points.into_iter().filter(|p| p.source.starts_with(&self.prefix)).map(|p| p.volume).collect();
        let (_, volumes) = self.docker(&["volume", "ls", "-q"]);
        doomed.extend(volumes.lines().map(str::trim).filter(|v| v.starts_with(&self.prefix)).map(str::to_string));
        for name in doomed {
            let own = name.starts_with(&self.prefix) || name.starts_with("cdsp-");
            assert!(own, "refusing to remove {name}");
            if let Err(e) = cd_engine::fs::drop_volume_helper(&self.engine, &name).await {
                eprintln!("Could not remove the test helper of {name}: {e:#}");
            }
            let _ = self.docker(&["volume", "rm", "-f", &name]);
        }
        for record in self.volumes.backups(&self.engine).await.unwrap_or_default() {
            if record.volume.starts_with(&self.prefix) {
                let _ = self.volumes.backup_delete(&self.engine, &record.id).await;
            }
        }
        let _ = self.volumes.policy_delete(&self.engine, &self.prefix).await;
        let _ = std::fs::remove_dir_all(&self.scratch);
    }
}

/// Runs a test body and cleans up whatever happens.
macro_rules! lab_test {
    ($lab:ident, $body:block) => {{
        let Some($lab) = Lab::new().await else {
            eprintln!("skipped: CD_VOLUME_E2E_ENDPOINT is not set");
            return;
        };
        let outcome = std::panic::AssertUnwindSafe(async { $body }).catch_unwind().await;
        $lab.cleanup().await;
        if let Err(panic) = outcome {
            std::panic::resume_unwind(panic);
        }
    }};
}

fn tar_with(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (name, data) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(1_600_000_000);
        // Written into the header directly: the safe API refuses the hostile names some tests need.
        let bytes = name.as_bytes();
        header.as_old_mut().name[..bytes.len().min(100)].copy_from_slice(&bytes[..bytes.len().min(100)]);
        header.set_cksum();
        builder.append(&header, *data).unwrap();
    }
    builder.into_inner().unwrap()
}

fn no_quiesce() -> QuiesceSpec {
    QuiesceSpec::default()
}

#[tokio::test(flavor = "multi_thread")]
async fn clone_and_save_point_keep_everything_and_restore_replaces_safely() {
    lab_test!(lab, {
        let (source, copy, replica) = (lab.name("src"), lab.name("clone"), lab.name("from-sp"));
        lab.make_volume(&source);
        lab.seed(&source);
        let original = lab.fingerprint(&source);
        assert!(original.contains("hard.txt 644 0:0 links=2") && original.contains("link 777 0:0 links=1 -> a.txt") && original.contains("1000:1000"), "{original}");

        // Clone: refuses an existing name, then copies owners, modes, links and times.
        let taken = lab.volumes.clone_volume(&lab.engine, CloneRequest { source: source.clone(), name: source.clone(), quiesce: no_quiesce() }).await;
        assert!(taken.unwrap_err().to_string().contains("differs"));
        let id = lab.volumes.clone_volume(&lab.engine, CloneRequest { source: source.clone(), name: copy.clone(), quiesce: no_quiesce() }).await.unwrap();
        assert_eq!(lab.done(&id).await.result, copy);
        assert_eq!(lab.fingerprint(&copy), original, "a clone is the same, bit for bit where it matters");
        let again = lab.volumes.clone_volume(&lab.engine, CloneRequest { source: source.clone(), name: copy.clone(), quiesce: no_quiesce() }).await;
        assert!(again.unwrap_err().to_string().contains("already exists"), "nothing is overwritten by a clone");

        // Save point: hidden from the volume list and protected from ordinary edits and deletion.
        let point = lab.savepoint(&source, no_quiesce()).await;
        assert_eq!((point.source.as_str(), point.kind, point.source_exists), (source.as_str(), SavePointKind::Manual, true));
        assert_eq!(point.capture.consistency, Consistency::Idle, "no container had the volume mounted for writing");
        assert!(point.capture.application_consistent());
        let listed = lab.engine.volumes().await.unwrap();
        assert!(listed.iter().any(|v| v.name == point.volume && v.managed), "save point storage is flagged");
        assert!(listed.iter().any(|v| v.name == source && !v.managed));
        assert!(lab.engine.remove_volume(&point.volume).await.unwrap_err().to_string().contains("is a save point"));
        let protected = FsTarget::Volume { name: point.volume.clone() };
        assert!(lab.engine.fs_write(&protected, "/a.txt", "overwrite").await.unwrap_err().to_string().contains("is a save point"));
        assert_eq!(lab.fingerprint_of_savepoint(&point.volume), original);

        // Change the source, then restore: refused without confirmation, into an existing name as New, and for a bad id.
        lab.sh(&source, "cd /v && echo changed > a.txt && rm -rf d && echo new > extra.txt");
        let changed = lab.fingerprint(&source);
        assert_ne!(changed, original);
        let request = |mode, confirm| RestoreRequest { source: RestoreSource::SavePoint { id: point.id.clone() }, target: source.clone(), mode, stop_users: false, confirm_overwrite: confirm, secret: None };
        assert!(lab.volumes.restore(&lab.engine, request(RestoreMode::Replace, false)).await.unwrap_err().to_string().contains("Confirm"));
        assert!(lab.volumes.restore(&lab.engine, request(RestoreMode::New, false)).await.unwrap_err().to_string().contains("already exists"));
        assert_eq!(lab.fingerprint(&source), changed, "refused restores change nothing");

        let id = lab.volumes.restore(&lab.engine, request(RestoreMode::Replace, true)).await.unwrap();
        lab.done(&id).await;
        assert_eq!(lab.fingerprint(&source), original, "the volume is back to the save point");
        let points = lab.volumes.savepoints(&lab.engine).await.unwrap();
        let safety = points.iter().find(|p| p.source == source && p.kind == SavePointKind::BeforeRestore).expect("a save point of the replaced state was taken first");
        assert_eq!(lab.fingerprint_of_savepoint(&safety.volume), changed, "the state before the restore can be brought back");

        // A save point restores into a brand new volume, too.
        let id = lab.restore(RestoreSource::SavePoint { id: point.id.clone() }, &replica, RestoreMode::New, None).await.unwrap();
        lab.done(&id).await;
        assert_eq!(lab.fingerprint(&replica), original);

        // Merge keeps files the save point does not have.
        lab.sh(&replica, "cd /v && echo mine > only-here.txt && echo changed > a.txt");
        let id = lab.restore(RestoreSource::SavePoint { id: point.id.clone() }, &replica, RestoreMode::Merge, None).await.unwrap();
        lab.done(&id).await;
        let merged = lab.fingerprint(&replica);
        assert!(merged.contains("only-here.txt"), "merge does not delete");
        assert!(merged.contains(original.lines().find(|l| l.starts_with("./a.txt")).unwrap()), "merge overwrites files of the same name");

        // Deleting the save point removes only that volume.
        lab.volumes.savepoint_delete(&lab.engine, &point.id).await.unwrap();
        assert!(!lab.engine_has_volume(&point.volume) && lab.engine_has_volume(&source));
        assert!(lab.volumes.savepoint_delete(&lab.engine, "0123456789abcdef").await.is_err());
        assert!(lab.volumes.savepoint_delete(&lab.engine, "../../x").await.is_err());
    });
}

impl Lab {
    fn fingerprint_of_savepoint(&self, volume: &str) -> String {
        assert!(volume.starts_with("cdsp-"));
        let script = r#"cd /v && find . -mindepth 1 | sort | while IFS= read -r f; do
                 printf '%s %s %s:%s links=%s' "$f" "$(stat -c %a "$f")" "$(stat -c %u "$f")" "$(stat -c %g "$f")" "$(stat -c %h "$f")"
                 if [ -L "$f" ]; then printf ' -> %s' "$(readlink "$f")"; elif [ -f "$f" ]; then printf ' mtime=%s sha=%s' "$(stat -c %Y "$f")" "$(sha256sum < "$f" | cut -c1-16)"; fi
                 echo
               done"#;
        let (ok, text) = self.docker(&["run", "--rm", "-v", &format!("{volume}:/v:ro"), BUSYBOX, "sh", "-c", script]);
        assert!(ok, "{text}");
        text
    }

    fn start_writer(&self, volume: &str, tag: &str) -> String {
        let name = self.name(tag);
        let (ok, text) = self.docker(&["run", "-d", "--name", &name, "-v", &format!("{volume}:/v"), BUSYBOX, "sh", "-c", "while true; do date +%s%N > /v/tick; sleep 1; done"]);
        assert!(ok, "{text}");
        name
    }

    fn container_state(&self, name: &str) -> String {
        self.docker(&["inspect", "-f", "{{.State.Status}}", name]).1.trim().to_string()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn quiesce_distinguishes_live_copies_from_paused_and_stopped_ones() {
    lab_test!(lab, {
        let volume = lab.name("db");
        lab.make_volume(&volume);
        lab.seed(&volume);
        let writer = lab.start_writer(&volume, "app");
        tokio::time::sleep(Duration::from_secs(1)).await;

        let users = lab.volumes.users(&lab.engine, &volume).await.unwrap();
        assert_eq!(users.len(), 1);
        assert!(users[0].running && !users[0].read_only && users[0].name == writer);

        // Live: the writer keeps running; the save point says so.
        let live = lab.savepoint(&volume, no_quiesce()).await;
        assert_eq!(live.capture.consistency, Consistency::Live);
        assert!(!live.capture.application_consistent());
        assert_eq!(lab.container_state(&writer), "running");

        // Pause: frozen during capture, resumed afterwards. A flush command makes it application-consistent.
        let spec = QuiesceSpec { mode: QuiesceMode::Pause, hooks: vec![QuiesceHook { container: writer.clone(), before: "sync && echo flushed > /v/flush-marker".into(), after: "echo resumed > /v/after-marker".into() }] };
        let paused = lab.savepoint(&volume, spec).await;
        assert_eq!(paused.capture.consistency, Consistency::Paused);
        assert!(paused.capture.flushed && paused.capture.application_consistent());
        assert_eq!(paused.capture.containers, [writer.clone()]);
        assert_eq!(lab.container_state(&writer), "running", "paused containers are resumed");
        assert!(lab.fingerprint_of_savepoint(&paused.volume).contains("flush-marker"), "the flush ran before the copy");
        assert!(!lab.fingerprint_of_savepoint(&paused.volume).contains("after-marker"), "the after command runs once capture is done");
        assert!(lab.fingerprint(&volume).contains("after-marker"));

        // Pause without a flush command is labelled as such.
        let frozen = lab.savepoint(&volume, QuiesceSpec { mode: QuiesceMode::Pause, hooks: vec![] }).await;
        assert_eq!((frozen.capture.consistency, frozen.capture.flushed, frozen.capture.application_consistent()), (Consistency::Paused, false, false));

        // Stop: stopped during capture, started again afterwards.
        let stopped = lab.savepoint(&volume, QuiesceSpec { mode: QuiesceMode::Stop, hooks: vec![] }).await;
        assert_eq!(stopped.capture.consistency, Consistency::Stopped);
        assert!(stopped.capture.application_consistent());
        assert_eq!(lab.container_state(&writer), "running", "stopped containers are started again");
        for point in [&paused, &stopped] {
            let job = lab.volumes.jobs(&lab.engine).into_iter().find(|job| job.result == point.id).unwrap();
            let phase = |name: &str| job.log.iter().position(|line| line == name);
            let resume = phase("Resuming containers").unwrap();
            let copy = phase("Copying files").unwrap();
            if let Some(snapshot) = phase("Taking a read-only Btrfs snapshot") {
                assert!(snapshot < resume && resume < copy, "{:?}", job.log);
            } else {
                assert!(copy < resume, "{:?}", job.log);
            }
        }

        // A failing flush cancels the copy, but completed hooks may need to undo their changes.
        let before = lab.volumes.savepoints(&lab.engine).await.unwrap().len();
        let failing = QuiesceSpec { mode: QuiesceMode::Stop, hooks: vec![
            QuiesceHook { container: writer.clone(), before: "touch /v/flushing".into(), after: "mv /v/flushing /v/recovered".into() },
            QuiesceHook { container: writer.clone(), before: "exit 3".into(), after: String::new() },
        ] };
        let id = lab.volumes.savepoint_create(&lab.engine, SavePointRequest { volume: volume.clone(), note: String::new(), quiesce: failing }).await.unwrap();
        let job = lab.failed(&id).await;
        assert!(job.error.contains("the copy was cancelled"), "{}", job.error);
        assert!(lab.fingerprint(&volume).contains("./recovered"), "the earlier hook was unwound");
        assert_eq!(lab.container_state(&writer), "running");
        assert_eq!(lab.volumes.savepoints(&lab.engine).await.unwrap().len(), before, "no save point from a failed flush");

        // Restore over a volume that is being written: refused, unless the writers may be stopped (and are started again).
        let request = |stop| RestoreRequest { source: RestoreSource::SavePoint { id: live.id.clone() }, target: volume.clone(), mode: RestoreMode::Replace, stop_users: stop, confirm_overwrite: true, secret: None };
        let refused = lab.volumes.restore(&lab.engine, request(false)).await.unwrap_err().to_string();
        assert!(refused.contains(&writer) && refused.contains("still write"), "{refused}");
        let id = lab.volumes.restore(&lab.engine, request(true)).await.unwrap();
        lab.done(&id).await;
        assert_eq!(lab.container_state(&writer), "running", "writers stopped for a restore are started again");
        let restored = lab.fingerprint(&volume);
        assert!(!restored.contains("flush-marker") && !restored.contains("after-marker"), "the volume is the first save point again");
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn copies_leave_pre_paused_and_auto_remove_writers_alone() {
    lab_test!(lab, {
        let volume = lab.name("manual");
        lab.make_volume(&volume);
        let writer = lab.name("disposable");
        let (ok, message) = lab.docker(&["run", "--rm", "-d", "--name", &writer, "-v", &format!("{volume}:/v"), BUSYBOX, "sleep", "300"]);
        assert!(ok, "{message}");
        let stop = || SavePointRequest {
            volume: volume.clone(), note: String::new(), quiesce: QuiesceSpec { mode: QuiesceMode::Stop, hooks: vec![] },
        };
        let id = lab.volumes.savepoint_create(&lab.engine, stop()).await.unwrap();
        assert!(lab.failed(&id).await.error.contains("removed automatically"));
        assert_eq!(lab.container_state(&writer), "running");
        assert!(lab.docker(&["pause", &writer]).0);
        let frozen = lab.savepoint(&volume, QuiesceSpec { mode: QuiesceMode::Pause, hooks: vec![] }).await;
        assert_eq!(frozen.capture.consistency, Consistency::Paused);
        assert_eq!(lab.container_state(&writer), "paused");
        let id = lab.volumes.savepoint_create(&lab.engine, stop()).await.unwrap();
        assert!(lab.failed(&id).await.error.contains("paused"));
        assert_eq!(lab.container_state(&writer), "paused");
        assert!(lab.docker(&["unpause", &writer]).0);
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn volume_helpers_require_the_expected_mount_and_never_create_missing_volumes() {
    lab_test!(lab, {
        let volume = lab.name("collision");
        let target = FsTarget::Volume { name: volume.clone() };
        assert!(lab.engine.fs_list(&target, "/").await.is_err());
        assert!(!lab.engine_has_volume(&volume));
        lab.make_volume(&volume);
        let name = format!("cd-fs-{volume}");
        let (ok, message) = lab.docker(&["create", "--name", &name, "--label", "dev.containerdesktop.helper=fs",
            "--label", &format!("dev.containerdesktop.volume={volume}"), BUSYBOX, "sleep", "300"]);
        assert!(ok, "{message}");
        assert!(lab.engine.fs_list(&target, "/").await.is_err());
        lab.engine.remove_volume(&volume).await.unwrap();
        assert_eq!(lab.container_state(&name), "created", "an unrelated container must not be started or removed");

        let prefix = lab.name(&"a".repeat(80));
        for suffix in ["one", "two"] {
            let name = format!("{prefix}-{suffix}");
            lab.make_volume(&name);
            lab.engine.fs_write(&FsTarget::Volume { name: name.clone() }, "/marker", suffix).await.unwrap();
            assert_eq!(lab.sh(&name, "cat /v/marker"), suffix);
        }
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn restore_refuses_a_target_replaced_after_confirmation() {
    lab_test!(lab, {
        let name = lab.name("replaced");
        lab.make_volume(&name);
        let point = lab.savepoint(&name, no_quiesce()).await;
        let env = lab.volumes.env(&lab.engine);
        let plan = env.prepare_restore(RestoreRequest {
            source: RestoreSource::SavePoint { id: point.id },
            target: name.clone(),
            mode: RestoreMode::Replace,
            stop_users: false,
            confirm_overwrite: true,
            secret: None,
        }).await.unwrap();
        assert!(lab.docker(&["volume", "rm", &name]).0);
        assert!(lab.docker(&["volume", "create", "--label", "replacement=true", &name]).0);
        lab.seed(&name);
        let replacement = lab.fingerprint(&name);
        let jobs = volumes::jobs::Jobs::new(Arc::new(|_, _| {}));
        let ctx = jobs.start(&env.scope, VolumeJobKind::Restore, &name, "Restore", false, &[&name]).unwrap();
        let error = env.restore(&ctx, plan).await.unwrap_err();
        assert!(error.to_string().contains("changed during the operation"), "{error:#}");
        assert_eq!(lab.fingerprint(&name), replacement);
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn export_import_and_backups_round_trip_with_compression_and_encryption() {
    lab_test!(lab, {
        let (source, imported, from_key, from_backup) = (lab.name("src"), lab.name("imp"), lab.name("key"), lab.name("bak"));
        lab.make_volume(&source);
        lab.seed(&source);
        let original = lab.fingerprint(&source);
        let dir = lab.scratch.to_string_lossy().into_owned();

        // Export with a passphrase: a new file every time, never an overwrite, no tracking.
        let passphrase = "correct horse battery staple";
        let export = |encryption: EncryptionSpec, compression| ExportRequest { volume: source.clone(), dir: dir.clone(), compression, encryption, quiesce: no_quiesce() };
        let id = lab.volumes.export(&lab.engine, export(EncryptionSpec::Passphrase { passphrase: Secret::new(passphrase) }, BackupCompression::Gzip)).await.unwrap();
        let path = lab.done(&id).await.result;
        assert!(path.ends_with(".tar.gz.age") && Path::new(&path).is_file(), "{path}");
        let head = std::fs::read(&path).unwrap();
        assert!(head.starts_with(b"age-encryption.org/v1"), "the file is age encrypted");
        assert!(!String::from_utf8_lossy(&head).contains("hello"), "no plain text in an encrypted export");
        assert!(lab.volumes.backups(&lab.engine).await.unwrap().iter().all(|b| b.volume != source), "exports are not tracked");
        let id = lab.volumes.export(&lab.engine, export(EncryptionSpec::None, BackupCompression::None)).await.unwrap();
        let plain = lab.done(&id).await.result;
        assert!(plain.ends_with(".tar") && plain != path);
        assert!(lab.volumes.export(&lab.engine, ExportRequest { dir: "relative".into(), ..export(EncryptionSpec::None, BackupCompression::Gzip) }).await.is_err());
        assert!(lab.volumes.export(&lab.engine, export(EncryptionSpec::Passphrase { passphrase: Secret::new("short") }, BackupCompression::Gzip)).await.is_err());

        // Import: the secret is needed and checked up front; the right one gives back the same volume.
        let file = RestoreSource::File { path: path.clone() };
        assert!(lab.restore(file.clone(), &imported, RestoreMode::New, None).await.unwrap_err().contains("passphrase"));
        let id = lab.restore(file.clone(), &imported, RestoreMode::New, Some("wrong wrong wrong")).await.unwrap();
        let job = lab.failed(&id).await;
        assert!(job.error.contains("does not open"), "{}", job.error);
        assert!(!lab.engine_has_volume(&imported), "a failed import leaves no volume behind");
        let id = lab.restore(file.clone(), &imported, RestoreMode::New, Some(passphrase)).await.unwrap();
        lab.done(&id).await;
        assert_eq!(lab.fingerprint(&imported), original, "owners, modes, links and times survive export and import");
        let id = lab.restore(RestoreSource::File { path: plain.clone() }, &from_backup, RestoreMode::New, None).await.unwrap();
        lab.done(&id).await;
        assert_eq!(lab.fingerprint(&from_backup), original, "a plain tar imports without any secret");
        assert!(lab.restore(file.clone(), &imported, RestoreMode::New, Some(passphrase)).await.unwrap_err().contains("already exists"));

        // A backup to an age public key; the secret key is the only way back in.
        let keys = lab.volumes.keypair();
        assert!(!format!("{keys:?}").contains("AGE-SECRET-KEY"), "secret keys never print");
        let request = BackupRequest {
            volume: source.clone(),
            note: "nightly".into(),
            compression: BackupCompression::Gzip,
            encryption: EncryptionSpec::Recipient { recipient: keys.recipient.clone() },
            target: BackupTarget { local: true, registry: String::new() },
            quiesce: no_quiesce(),
        };
        let id = lab.volumes.backup_create(&lab.engine, request.clone()).await.unwrap();
        let record_id = lab.done(&id).await.result;
        let record = lab.volumes.backups(&lab.engine).await.unwrap().into_iter().find(|b| b.id == record_id).unwrap();
        assert!(record.local && record.sha256.len() == 64 && record.bytes > 0 && record.raw_bytes > 0);
        assert_eq!((record.encryption, record.recipient.as_str(), record.origin), (EncryptionKind::Recipient, keys.recipient.as_str(), BackupOrigin::Manual));
        let dir_of_backups = lab.volumes.backup_dir(&lab.engine).await.unwrap();
        let stored = dir_of_backups.join(format!("{record_id}.tar.gz.age"));
        assert!(stored.is_file());

        let from = RestoreSource::Backup { id: record_id.clone() };
        assert!(lab.restore(from.clone(), &from_key, RestoreMode::New, None).await.unwrap_err().contains("secret key"));
        let id = lab.restore(from.clone(), &from_key, RestoreMode::New, Some(keys.identity.expose())).await.unwrap();
        lab.done(&id).await;
        assert_eq!(lab.fingerprint(&from_key), original);

        // Tampering with the stored archive is caught by the recorded checksum before anything is written.
        let mut bytes = std::fs::read(&stored).unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0x55;
        std::fs::write(&stored, &bytes).unwrap();
        let tampered = lab.name("tampered");
        let id = lab.restore(from.clone(), &tampered, RestoreMode::New, Some(keys.identity.expose())).await.unwrap();
        let job = lab.failed(&id).await;
        assert!(job.error.contains("checksum"), "{}", job.error);
        assert!(!lab.engine_has_volume(&tampered));

        // Deleting a backup removes its file and record, nothing else.
        lab.volumes.backup_delete(&lab.engine, &record_id).await.unwrap();
        assert!(!stored.exists() && Path::new(&plain).exists(), "exports are never touched");
        assert!(lab.volumes.backup_delete(&lab.engine, "../../..").await.is_err());
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn hostile_and_failing_archives_never_damage_a_volume() {
    lab_test!(lab, {
        let (target, fresh) = (lab.name("victim"), lab.name("fresh"));
        lab.make_volume(&target);
        lab.seed(&target);
        let original = lab.fingerprint(&target);

        // Paths that leave the volume are refused before the volume is touched.
        let evil = lab.scratch.join("evil.tar");
        std::fs::write(&evil, tar_with(&[("good.txt", b"fine"), ("../escape.txt", b"nope")])).unwrap();
        let source = RestoreSource::File { path: evil.to_string_lossy().into_owned() };
        let id = lab.restore(source.clone(), &fresh, RestoreMode::New, None).await.unwrap();
        let job = lab.failed(&id).await;
        assert!(job.error.contains("climbs out"), "{}", job.error);
        assert!(!lab.engine_has_volume(&fresh), "no half-restored volume is left");
        let id = lab.restore(source, &target, RestoreMode::Replace, None).await.unwrap();
        let job = lab.failed(&id).await;
        assert!(job.error.contains("climbs out"));
        assert_eq!(lab.fingerprint(&target), original, "a refused archive never wipes the target");

        // A file that is not an archive at all is refused at once.
        let text = lab.scratch.join("notes.txt");
        std::fs::write(&text, b"just some notes").unwrap();
        assert!(lab.restore(RestoreSource::File { path: text.to_string_lossy().into_owned() }, &fresh, RestoreMode::New, None).await.unwrap_err().contains("not a volume archive"));
        assert!(lab.restore(RestoreSource::File { path: "relative.tar".into() }, &fresh, RestoreMode::New, None).await.is_err());

        // An archive that looks fine but cannot be unpacked by the engine: the volume is rolled back automatically.
        let long = "x".repeat(300);
        let broken = lab.scratch.join("broken.tar");
        let mut builder = tar::Builder::new(Vec::new());
        for (name, data) in [("new-file.txt", &b"data"[..]), (long.as_str(), &b"too long a name"[..])] {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            builder.append_data(&mut header, name, data).unwrap();
        }
        std::fs::write(&broken, builder.into_inner().unwrap()).unwrap();
        let id = lab.restore(RestoreSource::File { path: broken.to_string_lossy().into_owned() }, &target, RestoreMode::Replace, None).await.unwrap();
        let job = lab.failed(&id).await;
        assert!(job.error.contains("rolled back"), "{}", job.error);
        assert_eq!(lab.fingerprint(&target), original, "after the failed restore the volume is exactly as before");
        let points = lab.volumes.savepoints(&lab.engine).await.unwrap();
        assert!(points.iter().any(|p| p.source == target && p.kind == SavePointKind::BeforeImport), "the safety save point stays for the user");
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn schedules_apply_retention_only_to_what_they_created() {
    lab_test!(lab, {
        let volume = lab.prefix.clone();
        lab.make_volume(&volume);
        lab.seed(&volume);
        let manual_point = lab.savepoint(&volume, no_quiesce()).await;
        let manual_backup = {
            let request = BackupRequest { volume: volume.clone(), note: "mine".into(), ..Default::default() };
            let id = lab.volumes.backup_create(&lab.engine, request).await.unwrap();
            lab.done(&id).await.result
        };

        let mut policy = VolumePolicy::new(&volume);
        policy.savepoints = SavePointPlan { enabled: true, every_hours: 24, retention: Retention { keep_last: 2, max_age_days: 0 } };
        policy.backups = BackupPlan { enabled: true, every_hours: 24, retention: Retention { keep_last: 1, max_age_days: 0 }, ..Default::default() };
        let view = lab.volumes.policy_set(&lab.engine, policy.clone()).await.unwrap();
        assert!(view.savepoints.next_run.is_some() && view.backups.next_run.is_some(), "a plan that is on knows when it runs");
        let mut bad = policy.clone();
        bad.savepoints.every_hours = 0;
        assert!(lab.volumes.policy_set(&lab.engine, bad).await.is_err());

        for _ in 0..4 {
            let id = lab.volumes.policy_run(&lab.engine, &volume, PlanKind::SavePoints).await.unwrap();
            let job = lab.done(&id).await;
            assert!(job.title.starts_with("Scheduled save point"));
            tokio::time::sleep(Duration::from_millis(1100)).await;
        }
        let points = lab.volumes.savepoints(&lab.engine).await.unwrap();
        let scheduled: Vec<_> = points.iter().filter(|p| p.source == volume && p.kind == SavePointKind::Scheduled).collect();
        assert_eq!(scheduled.len(), 2, "retention keeps the newest two scheduled save points");
        assert!(points.iter().any(|p| p.id == manual_point.id), "manual save points are never removed by a schedule");

        for _ in 0..3 {
            let id = lab.volumes.policy_run(&lab.engine, &volume, PlanKind::Backups).await.unwrap();
            lab.done(&id).await;
            tokio::time::sleep(Duration::from_millis(1100)).await;
        }
        let backups = lab.volumes.backups(&lab.engine).await.unwrap();
        let mine: Vec<_> = backups.iter().filter(|b| b.volume == volume).collect();
        assert_eq!(mine.iter().filter(|b| b.origin == BackupOrigin::Schedule).count(), 1);
        assert!(mine.iter().any(|b| b.id == manual_backup && b.origin == BackupOrigin::Manual), "manual backups are never removed by a schedule");

        let view = lab.volumes.policy_get(&lab.engine, &volume).await.unwrap();
        assert!(view.savepoints.last_ok.is_some() && view.savepoints.last_error.is_empty() && view.backups.last_ok.is_some());
        assert!(view.savepoints.next_run.unwrap() > view.savepoints.last_ok.unwrap());

        // Deleting the policy forgets the schedule; what it created stays.
        lab.volumes.policy_delete(&lab.engine, &volume).await.unwrap();
        assert!(!lab.volumes.policy_get(&lab.engine, &volume).await.unwrap().policy.savepoints.enabled);
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn automatic_save_points_protect_edits_and_deletions() {
    lab_test!(lab, {
        let volume = lab.name("guarded");
        lab.make_volume(&volume);
        lab.seed(&volume);
        let original = lab.fingerprint(&volume);
        let target = FsTarget::Volume { name: volume.clone() };

        // Without the policy an edit takes no save point.
        lab.engine.fs_write(&target, "/a.txt", "edited without a policy").await.unwrap();
        assert!(lab.volumes.savepoints(&lab.engine).await.unwrap().iter().all(|p| p.source != volume));

        let mut policy = VolumePolicy::new(&volume);
        policy.before_change = BeforeChange { enabled: true, keep: 5 };
        lab.volumes.policy_set(&lab.engine, policy).await.unwrap();
        lab.engine.fs_write(&target, "/a.txt", "first protected edit").await.unwrap();
        lab.engine.fs_write(&target, "/b.txt", "second edit in the same window").await.unwrap();
        let points: Vec<_> = lab.volumes.savepoints(&lab.engine).await.unwrap().into_iter().filter(|p| p.source == volume).collect();
        assert_eq!(points.len(), 1, "one save point protects the edits of a window: {points:?}");
        assert_eq!(points[0].kind, SavePointKind::BeforeEdit);
        assert!(lab.fingerprint_of_savepoint(&points[0].volume).contains("./a.txt"));
        let id = lab.volumes.restore(&lab.engine, RestoreRequest { source: RestoreSource::SavePoint { id: points[0].id.clone() }, target: volume.clone(), mode: RestoreMode::Replace, stop_users: false, confirm_overwrite: true, secret: None }).await.unwrap();
        lab.done(&id).await;
        assert!(!lab.fingerprint(&volume).contains("b.txt"), "the edit can be undone");
        lab.engine.fs_write(&target, "/a.txt", "protected again").await.unwrap();
        let edited = lab.volumes.savepoints(&lab.engine).await.unwrap().into_iter().filter(|p| p.source == volume && p.kind == SavePointKind::BeforeEdit).count();
        assert_eq!(edited, 2, "a restore starts a fresh edit window");

        // Deleting the volume keeps its content as a save point that brings it back under a new name.
        lab.engine.remove_volume(&volume).await.unwrap();
        assert!(!lab.engine_has_volume(&volume));
        let orphan = lab.volumes.savepoints(&lab.engine).await.unwrap().into_iter().find(|p| p.source == volume && p.kind == SavePointKind::BeforeDelete).expect("a save point was taken before the delete");
        assert!(!orphan.source_exists);
        let revived = lab.name("revived");
        let id = lab.restore(RestoreSource::SavePoint { id: orphan.id.clone() }, &revived, RestoreMode::New, None).await.unwrap();
        lab.done(&id).await;
        assert!(lab.fingerprint(&revived).contains("./d/e/f.txt"));
        assert_eq!(lab.fingerprint(&revived).lines().count(), original.lines().count());
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn a_registry_holds_backups_when_one_is_available() {
    let Some(repository) = std::env::var("CD_VOLUME_E2E_REGISTRY").ok().filter(|r| !r.trim().is_empty()) else {
        eprintln!("skipped: CD_VOLUME_E2E_REGISTRY is not set");
        return;
    };
    lab_test!(lab, {
        let (source, restored) = (lab.name("reg"), lab.name("reg-back"));
        lab.make_volume(&source);
        lab.seed(&source);
        let original = lab.fingerprint(&source);
        let request = BackupRequest { volume: source.clone(), target: BackupTarget { local: false, registry: repository }, ..Default::default() };
        let id = lab.volumes.backup_create(&lab.engine, request).await.unwrap();
        let record_id = lab.done(&id).await.result;
        let record = lab.volumes.backups(&lab.engine).await.unwrap().into_iter().find(|b| b.id == record_id).unwrap();
        assert!(!record.local && !record.registry.is_empty(), "registry only: {record:?}");
        assert!(!lab.docker(&["image", "inspect", &record.registry]).0, "the publishing tag was removed");
        let id = lab.restore(RestoreSource::Backup { id: record_id }, &restored, RestoreMode::New, None).await.unwrap();
        lab.done(&id).await;
        assert_eq!(lab.fingerprint(&restored), original);
        assert!(!lab.docker(&["image", "inspect", &record.registry]).0, "the pulled image was removed");
        let direct = lab.name("reg-direct");
        lab.volumes.backup_delete(&lab.engine, &record.id).await.unwrap();
        let id = lab.restore(RestoreSource::Registry { reference: record.registry.clone() }, &direct, RestoreMode::New, None).await.unwrap();
        lab.done(&id).await;
        assert_eq!(lab.fingerprint(&direct), original, "an explicit reference works without a local record");
    });
}
