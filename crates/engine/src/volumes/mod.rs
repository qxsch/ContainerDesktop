//! Volume safety: clones, save points, backups, restore, schedules. One [`Volumes`] service per app; everything it does is
//! scoped to the engine a call is made with, runs as a job that goes on in the background, and is reported through the
//! `emit` callback.

pub mod archive;
pub mod backup;
mod capture;
pub mod jobs;
pub mod policy;
pub mod quiesce;
pub mod registry;
pub mod restore;
pub mod runner;
pub mod savepoint;
pub mod schedule;
pub mod transfer;
pub mod util;
pub mod vol;

use crate::client::Engine;
use anyhow::{anyhow, Result};
use cd_models::{BackupRecord, BackupRequest, CloneRequest, ExportRequest, KeyPair, PlanKind, PolicyView, QuiesceSpec, RestoreRequest, SavePoint, SavePointKind, SavePointRequest, Secret, VolumeJob, VolumeJobKind, VolumePolicy, VolumeUser};
use jobs::{Cancelled, Emit, JobCtx, Jobs, Reservation};
use quiesce::Journal;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

/// The label key that keeps prune away from save points.
pub const SAVEPOINT_FILTER: &str = cd_models::labels::SAVEPOINT;

/// Data-moving jobs that run at the same time; the others wait.
const PARALLEL_JOBS: usize = 2;
/// One save point protects the edits of this long in the Files tab.
const EDIT_WINDOW: Duration = Duration::from_secs(10 * 60);

/// A save point volume: it carries the marker label and a matching name.
pub fn is_managed(name: &str, labels: &HashMap<String, String>) -> bool {
    labels.contains_key(cd_models::labels::SAVEPOINT) && cd_models::is_save_point_volume(name)
}

static CURRENT: OnceLock<Result<Volumes, String>> = OnceLock::new();

/// The desktop must not bypass configured protection when its data folder is unavailable.
pub fn install(service: Result<Volumes, String>) {
    if CURRENT.set(service).is_err() {
        eprintln!("The volume service was already installed");
    }
}

pub(crate) fn current() -> Result<Option<&'static Volumes>> {
    CURRENT.get().map(|service| service.as_ref().map_err(|e| anyhow!("{e}"))).transpose()
}

/// Keep the reservation until the edit or deletion itself finishes, not just until its safety copy is ready.
pub(crate) async fn guard_change(engine: &Engine, volume: &str, deleting: bool) -> Result<Option<Reservation>> {
    if cd_models::is_save_point_volume(volume) && vol::inspect(engine, volume).await?.is_some_and(|v| is_managed(volume, &v.labels)) {
        return Err(anyhow!("{volume} is a save point. Manage it from the Save points list of its volume."));
    }
    let Some(svc) = current()? else { return Ok(None) };
    let env = svc.ensure(engine).await;
    let reservation = svc.0.jobs.reserve(&env.scope, volume)?;
    svc.protect_change(&env, volume, deleting).await?;
    Ok(Some(reservation))
}

struct Inner {
    root: PathBuf,
    jobs: Jobs,
    gate: Arc<Semaphore>,
    journals: Mutex<HashMap<String, Journal>>,
    ready: tokio::sync::Mutex<HashSet<String>>,
    reaped: Mutex<HashSet<String>>,
    edits: Mutex<HashMap<(String, String), Instant>>,
    running: Mutex<HashSet<(String, String, bool)>>,
    files: Mutex<()>,
}

#[derive(Clone)]
pub struct Volumes(Arc<Inner>);

/// What an operation needs: the engine it works on and where that engine's data lives.
#[derive(Clone)]
pub struct Env {
    pub svc: Volumes,
    pub engine: Engine,
    pub scope: String,
}

impl Env {
    pub fn dir(&self) -> PathBuf {
        self.svc.0.root.join(&self.scope)
    }

    pub fn journal(&self) -> Journal {
        let mut journals = self.svc.0.journals.lock().unwrap();
        journals.entry(self.scope.clone()).or_insert_with(|| Journal::new(self.dir().join("quiesce-journal.json"))).clone()
    }

    pub fn store(&self) -> backup::Store {
        backup::Store::new(self.dir().join("backups"))
    }
}

impl Volumes {
    /// `root` is the app's data folder for volume safety; every engine gets a folder of its own below it.
    pub fn new(root: PathBuf, emit: Emit) -> Volumes {
        Volumes(Arc::new(Inner {
            root,
            jobs: Jobs::new(emit),
            gate: Arc::new(Semaphore::new(PARALLEL_JOBS)),
            journals: Mutex::new(HashMap::new()),
            ready: tokio::sync::Mutex::new(HashSet::new()),
            reaped: Mutex::new(HashSet::new()),
            edits: Mutex::new(HashMap::new()),
            running: Mutex::new(HashSet::new()),
            files: Mutex::new(()),
        }))
    }

    pub fn env(&self, engine: &Engine) -> Env {
        Env { svc: self.clone(), engine: engine.clone(), scope: util::scope_of(engine) }
    }

    /// The first call for an engine puts back containers an interrupted run left frozen and clears unfinished files.
    pub async fn ensure(&self, engine: &Engine) -> Env {
        let env = self.env(engine);
        let mut ready = self.0.ready.lock().await;
        let reap = {
            let mut reaped = self.0.reaped.lock().unwrap();
            !reaped.contains(&env.scope) && crate::backend::owns(&engine.endpoint) && reaped.insert(env.scope.clone())
        };
        if reap {
            self.reap_snapshots(&engine.endpoint);
        }
        if ready.insert(env.scope.clone()) {
            let recovered = quiesce::recover(engine, &env.journal()).await;
            let copies = env.discard_incomplete().await;
            let backups = env.store().sweep();
            if !matches!(recovered, Ok(0)) || copies.is_err() || backups.is_err() {
                match self.0.jobs.start(&env.scope, VolumeJobKind::Recovery, "", "Volume recovery", false, &[]) {
                    Ok(ctx) => {
                        for error in [copies, backups].into_iter().filter_map(Result::err) {
                            ctx.warn(&format!("Cleanup of unfinished copies failed: {error:#}"));
                        }
                        ctx.finish(recovered.map(|n| format!("{n} container(s) resumed")));
                    }
                    Err(e) => eprintln!("Cannot report volume recovery: {e:#}"),
                }
            }
        }
        env
    }

    /// A killed app can leave snapshots in an engine that kept running. The engine only removes them when it restarts.
    fn reap_snapshots(&self, endpoint: &str) {
        let jobs = self.0.jobs.clone();
        let endpoint = endpoint.to_string();
        tokio::spawn(async move {
            let args = || std::iter::once("reap".to_string()).chain(jobs.running_ids().into_iter().filter(|id| util::is_id(id))).collect();
            if let Err(e) = crate::backend::snapshot_command_with(&endpoint, args).await {
                eprintln!("Leftover volume snapshots will be removed when the engine restarts: {e:#}");
            }
        });
    }

    // ------------------------------------------------------------ jobs

    pub fn jobs(&self, engine: &Engine) -> Vec<VolumeJob> {
        self.0.jobs.list(&util::scope_of(engine))
    }

    pub fn cancel(&self, engine: &Engine, id: &str) -> Result<()> {
        self.0.jobs.cancel(&util::scope_of(engine), id)
    }

    pub fn dismiss(&self, engine: &Engine, id: &str) -> Result<()> {
        self.0.jobs.dismiss(&util::scope_of(engine), id)
    }

    /// For the moment the app quits: running jobs are asked to stop (a step that protects data is given up to `wait` to
    /// finish), then containers they paused or stopped are put back. While a job is still running nothing is put back,
    /// because that would start containers in the middle of a restore; the journal does it at the next start instead.
    pub async fn shutdown(&self, engine: Option<&Engine>, wait: Duration) {
        if self.0.jobs.cancel_all() > 0 {
            let deadline = Instant::now() + wait;
            while self.0.jobs.running_count() > 0 && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        if let (Some(engine), 0) = (engine, self.0.jobs.running_count()) {
            let env = self.env(engine);
            if let Err(e) = quiesce::recover(engine, &env.journal()).await {
                eprintln!("Volume recovery will be retried on startup: {e:#}");
            }
        }
    }

    /// Runs `work` as a job in the background and returns its id. `locks` are the volumes it needs to itself.
    pub(crate) fn spawn<F, Fut>(&self, env: &Env, kind: VolumeJobKind, volume: &str, title: &str, scheduled: bool, locks: &[&str], work: F) -> Result<String>
    where
        F: FnOnce(Env, JobCtx) -> Fut + Send + 'static,
        Fut: Future<Output = Result<String>> + Send + 'static,
    {
        let ctx = self.0.jobs.start(&env.scope, kind, volume, title, scheduled, locks)?;
        let id = ctx.id().to_string();
        let gate = self.0.gate.clone();
        let env = env.clone();
        tokio::spawn(async move {
            let outcome = async {
                if gate.available_permits() == 0 {
                    ctx.phase("Waiting for another volume operation");
                }
                let _permit = tokio::select! {
                    permit = gate.acquire_owned() => permit.map_err(|e| anyhow!("{e}"))?,
                    _ = ctx.cancelled() => return Err(Cancelled.into()),
                };
                ctx.phase("Starting");
                work(env, ctx.clone()).await
            }
            .await;
            ctx.finish(outcome);
        });
        Ok(id)
    }

    /// Like [`spawn`](Self::spawn) but waits for the result. The job is shown like any other.
    async fn run_inline<F, Fut>(&self, env: &Env, volume: &str, title: &str, work: F) -> Result<String>
    where
        F: FnOnce(Env, JobCtx) -> Fut,
        Fut: Future<Output = Result<String>>,
    {
        let ctx = self.0.jobs.start(&env.scope, VolumeJobKind::SavePoint, volume, title, false, &[])?;
        let result = tokio::select! {
            permit = self.0.gate.acquire() => {
                let _permit = permit?;
                work(env.clone(), ctx.clone()).await
            }
            _ = ctx.cancelled() => Err(Cancelled.into()),
        };
        match &result {
            Ok(text) => ctx.finish(Ok(text.clone())),
            Err(e) if jobs::is_cancelled(e) => ctx.finish(Err(Cancelled.into())),
            Err(e) => ctx.finish(Err(anyhow!("{e:#}"))),
        }
        result
    }

    // ------------------------------------------------------------ users, clone, save points

    pub async fn users(&self, engine: &Engine, volume: &str) -> Result<Vec<VolumeUser>> {
        util::check_volume_name(volume)?;
        quiesce::users(engine, volume).await
    }

    pub async fn clone_volume(&self, engine: &Engine, request: CloneRequest) -> Result<String> {
        let env = self.ensure(engine).await;
        env.check_clone(&request).await?;
        let title = format!("Clone {} to {}", request.source, request.name);
        let (source, target) = (request.source.clone(), request.name.clone());
        self.spawn(&env, VolumeJobKind::Clone, &source, &title, false, &[&source, &target], move |env, ctx| async move { env.clone_volume(&ctx, &request).await })
    }

    pub async fn savepoint_create(&self, engine: &Engine, request: SavePointRequest) -> Result<String> {
        let env = self.ensure(engine).await;
        util::check_volume_name(&request.volume)?;
        request.quiesce.validate().map_err(|e| anyhow!(e))?;
        vol::require(engine, &request.volume).await?;
        if cd_models::is_save_point_volume(&request.volume) {
            return Err(anyhow!("{} is a save point itself.", request.volume));
        }
        let volume = request.volume.clone();
        self.spawn(&env, VolumeJobKind::SavePoint, &volume, &format!("Save point of {volume}"), false, &[&volume], move |env, ctx| async move {
            let point = env.take_savepoint(&ctx, &request.volume, SavePointKind::Manual, &request.note, &request.quiesce).await?;
            Ok(point.id)
        })
    }

    pub async fn savepoints(&self, engine: &Engine) -> Result<Vec<SavePoint>> {
        self.ensure(engine).await.savepoints().await
    }

    pub async fn savepoint_delete(&self, engine: &Engine, id: &str) -> Result<()> {
        let env = self.ensure(engine).await;
        let (point, _) = env.checked_point(id).await?;
        let _guard = self.0.jobs.reserve(&env.scope, &point.source)?;
        env.delete_savepoint(id).await
    }

    // ------------------------------------------------------------ restore, export, backups

    pub async fn restore(&self, engine: &Engine, request: RestoreRequest) -> Result<String> {
        let env = self.ensure(engine).await;
        let plan = env.prepare_restore(request).await?;
        let (kind, title) = plan.describe();
        let target = plan.target().to_string();
        let locks = plan.locks();
        let lock_refs: Vec<&str> = locks.iter().map(String::as_str).collect();
        self.spawn(&env, kind, &target, &title, false, &lock_refs, move |env, ctx| async move { env.restore(&ctx, plan).await })
    }

    pub async fn export(&self, engine: &Engine, request: ExportRequest) -> Result<String> {
        let env = self.ensure(engine).await;
        let plan = env.prepare_export(&request).await?;
        let volume = request.volume.clone();
        self.spawn(&env, VolumeJobKind::Export, &volume, &format!("Export {volume}"), false, &[&volume], move |env, ctx| async move { env.export(&ctx, plan).await })
    }

    pub async fn backup_create(&self, engine: &Engine, request: BackupRequest) -> Result<String> {
        let env = self.ensure(engine).await;
        env.check_backup(&request).await?;
        let volume = request.volume.clone();
        self.spawn(&env, VolumeJobKind::Backup, &volume, &format!("Back up {volume}"), false, &[&volume], move |env, ctx| async move {
            let record = env.create_backup(&ctx, &request, cd_models::BackupOrigin::Manual).await?;
            Ok(record.id)
        })
    }

    pub async fn backups(&self, engine: &Engine) -> Result<Vec<BackupRecord>> {
        let env = self.ensure(engine).await;
        env.store().list()
    }

    pub async fn backup_delete(&self, engine: &Engine, id: &str) -> Result<()> {
        let env = self.ensure(engine).await;
        let backup = env.store().get(id)?;
        let _guard = self.0.jobs.reserve(&env.scope, &backup.volume)?;
        env.delete_backup(id)
    }

    /// The folder the backups of this engine live in (created when missing).
    pub async fn backup_dir(&self, engine: &Engine) -> Result<PathBuf> {
        let env = self.ensure(engine).await;
        let store = env.store();
        store.ensure_dir()?;
        Ok(store.dir().to_path_buf())
    }

    /// A fresh age key pair. The secret key is handed out once and never stored.
    pub fn keypair(&self) -> KeyPair {
        use age::secrecy::ExposeSecret;
        let identity = age::x25519::Identity::generate();
        KeyPair { recipient: identity.to_public().to_string(), identity: Secret::new(identity.to_string().expose_secret().to_string()) }
    }

    // ------------------------------------------------------------ policies

    pub async fn policies(&self, engine: &Engine) -> Result<Vec<PolicyView>> {
        let env = self.ensure(engine).await;
        env.policies()
    }

    pub async fn policy_get(&self, engine: &Engine, volume: &str) -> Result<PolicyView> {
        let env = self.ensure(engine).await;
        env.policy_view(volume)
    }

    pub async fn policy_set(&self, engine: &Engine, policy: VolumePolicy) -> Result<PolicyView> {
        let env = self.ensure(engine).await;
        let _guard = self.0.jobs.reserve(&env.scope, &policy.volume)?;
        env.policy_set(policy)
    }

    pub async fn policy_delete(&self, engine: &Engine, volume: &str) -> Result<()> {
        let env = self.ensure(engine).await;
        let _guard = self.0.jobs.reserve(&env.scope, volume)?;
        env.policy_delete(volume)
    }

    pub async fn policy_run(&self, engine: &Engine, volume: &str, plan: PlanKind) -> Result<String> {
        let env = self.ensure(engine).await;
        env.run_plan(volume, plan, false)
    }

    // ------------------------------------------------------------ guards used by the file browser and volume removal

    fn reset_edit_window(&self, scope: &str, volume: &str) {
        self.0.edits.lock().unwrap().remove(&(scope.to_string(), volume.to_string()));
    }

    async fn protect_change(&self, env: &Env, volume: &str, deleting: bool) -> Result<()> {
        let policy = env.policy_view(volume)?.policy.before_change;
        if deleting {
            self.reset_edit_window(&env.scope, volume);
        }
        if !policy.enabled {
            return Ok(());
        }
        let key = (env.scope.clone(), volume.to_string());
        if !deleting && self.0.edits.lock().unwrap().get(&key).is_some_and(|t| t.elapsed() < EDIT_WINDOW) {
            return Ok(());
        }
        let (kind, action, note) = if deleting {
            if !quiesce::users(&env.engine, volume).await?.is_empty() {
                return Err(anyhow!("A container still uses {volume}. Remove the container first."));
            }
            (SavePointKind::BeforeDelete, "deleting", "Before the volume was deleted")
        } else {
            (SavePointKind::BeforeEdit, "changing", "Before changing files")
        };
        self.run_inline(env, volume, &format!("Save point before {action} {volume}"), |env, ctx| async move {
            let point = env.take_savepoint(&ctx, volume, kind, note, &QuiesceSpec::default()).await?;
            env.enforce_automatic(&ctx, &point, policy.keep).await;
            ctx.check()?;
            Ok(point.id)
        })
        .await
        .map_err(|e| anyhow!("Could not protect {volume} before {action} it. Nothing was changed: {e:#}"))?;
        if !deleting {
            self.0.edits.lock().unwrap().insert(key, Instant::now());
        }
        Ok(())
    }

    // ------------------------------------------------------------ bookkeeping used by the schedule

    pub(crate) fn plan_running(&self, scope: &str, volume: &str, kind: PlanKind) -> bool {
        self.0.running.lock().unwrap().contains(&(scope.to_string(), volume.to_string(), kind == PlanKind::Backups))
    }

    pub(crate) fn mark_plan(&self, scope: &str, volume: &str, kind: PlanKind, running: bool) -> bool {
        let key = (scope.to_string(), volume.to_string(), kind == PlanKind::Backups);
        let mut set = self.0.running.lock().unwrap();
        if running {
            set.insert(key)
        } else {
            set.remove(&key)
        }
    }

    pub(crate) fn files_lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.0.files.lock().unwrap()
    }
}
