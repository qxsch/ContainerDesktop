//! Restoring a volume from a save point, a backup, an archive file or a registry.
//!
//! The rules that keep user data safe:
//! * `New` creates a volume that must not exist; nothing is overwritten, and a failed restore removes what it created.
//! * `Replace` and `Merge` need explicit confirmation, a save point of the current state is taken first (a failure to
//!   take it stops everything), containers that write to the volume must be stopped, and a failed restore is rolled back
//!   from that save point.
//! * An archive is read completely and checked (checksum, decryption, no paths that leave the volume) before any byte
//!   reaches a volume.

use super::archive::{self, Needs};
use super::jobs::JobCtx;
use super::quiesce;
use super::registry;
use super::runner::{self, bind, Helper, COPY_SCRIPT, REPLACE_SCRIPT, WIPE_SCRIPT};
use super::transfer::{self, Expect};
use super::{util, vol, Env};
use anyhow::{anyhow, Result};
use cd_models::{check_registry_reference, EncryptionKind, QuiesceMode, QuiesceSpec, RestoreMode, RestoreRequest, RestoreSource, SavePoint, SavePointKind, Secret, VolumeJobKind, VolumeUser};
use std::path::{Path, PathBuf};

enum Source {
    SavePoint(SavePoint),
    /// An archive on this machine.
    Archive { path: PathBuf, expect: Expect },
    /// A backup that lives in a registry only; it is pulled first.
    Registry { reference: String },
}

/// A restore that has been checked and is ready to run.
pub struct RestorePlan {
    request: RestoreRequest,
    source: Source,
}

impl RestorePlan {
    pub fn target(&self) -> &str {
        self.request.target.trim()
    }

    /// The volumes the job works on: nothing else may run on them meanwhile.
    pub fn locks(&self) -> Vec<String> {
        let mut locks = vec![self.target().to_string()];
        if let Source::SavePoint(point) = &self.source {
            locks.push(point.volume.clone());
        }
        locks
    }

    pub fn describe(&self) -> (VolumeJobKind, String) {
        let target = self.target();
        let (kind, what) = match &self.request.source {
            RestoreSource::SavePoint { .. } => (VolumeJobKind::Restore, "a save point".to_string()),
            RestoreSource::Backup { .. } => (VolumeJobKind::Restore, "a backup".to_string()),
            RestoreSource::Registry { .. } => (VolumeJobKind::Restore, "the registry".to_string()),
            RestoreSource::File { path } => (VolumeJobKind::Import, Path::new(path.trim()).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "a file".to_string())),
        };
        let title = match self.request.mode {
            RestoreMode::New => format!("Create {target} from {what}"),
            RestoreMode::Replace => format!("Replace {target} with {what}"),
            RestoreMode::Merge => format!("Merge {what} into {target}"),
        };
        (kind, title)
    }

    fn safety_kind(&self) -> SavePointKind {
        match self.request.source {
            RestoreSource::File { .. } => SavePointKind::BeforeImport,
            _ => SavePointKind::BeforeRestore,
        }
    }
}

fn needs_message(kind: EncryptionKind) -> Option<anyhow::Error> {
    match kind {
        EncryptionKind::None => None,
        EncryptionKind::Passphrase => Some(archive::secret_missing(Needs::Passphrase)),
        EncryptionKind::Recipient => Some(archive::secret_missing(Needs::Key)),
    }
}

fn check_secret(path: &Path, secret: Option<&Secret>) -> Result<()> {
    match archive::needs_secret(path)? {
        Some(needs) if secret.is_none() => Err(archive::secret_missing(needs)),
        _ => Ok(()),
    }
}

fn writer_names(users: &[VolumeUser]) -> Vec<String> {
    users.iter().filter(|u| quiesce::writes(u)).map(|u| u.name.clone()).collect()
}

impl Env {
    /// Checks everything that can be checked before a job starts, so mistakes are reported at once.
    pub async fn prepare_restore(&self, request: RestoreRequest) -> Result<RestorePlan> {
        let target = request.target.trim().to_string();
        util::check_volume_name(&target)?;
        if cd_models::is_save_point_volume(&target) {
            return Err(anyhow!("That name is reserved for save points."));
        }
        let secret = request.secret.as_ref().filter(|s| !s.is_empty());

        let source = match &request.source {
            RestoreSource::SavePoint { id } => Source::SavePoint(self.savepoint(id).await?),
            RestoreSource::Backup { id } => {
                let store = self.store();
                let record = store.get(id)?;
                if record.local {
                    let path = store.archive_path(&record);
                    check_secret(&path, secret)?;
                    Source::Archive { path, expect: Expect { sha256: Some(record.sha256.clone()).filter(|s| !s.is_empty()), raw_bytes: Some(record.raw_bytes).filter(|b| *b > 0) } }
                } else if !record.registry.is_empty() {
                    if secret.is_none() {
                        if let Some(e) = needs_message(record.encryption) {
                            return Err(e);
                        }
                    }
                    Source::Registry { reference: record.registry.clone() }
                } else {
                    return Err(anyhow!("This backup has neither a file nor a registry copy any more."));
                }
            }
            RestoreSource::File { path } => {
                let path = PathBuf::from(path.trim());
                if !path.is_absolute() {
                    return Err(anyhow!("Choose the archive with the file picker; the path must be absolute."));
                }
                check_secret(&path, secret)?;
                Source::Archive { path, expect: Expect::default() }
            }
            RestoreSource::Registry { reference } => {
                let reference = reference.trim().to_string();
                check_registry_reference(&reference).map_err(|e| anyhow!(e))?;
                if !registry::names_a_version(&reference) {
                    return Err(anyhow!("Enter the full reference including the tag, such as ghcr.io/me/volume-backups:pgdata-20260101t000000z-0123abcd."));
                }
                Source::Registry { reference }
            }
        };

        let exists = vol::exists(&self.engine, &target).await?;
        match request.mode {
            RestoreMode::New => {
                if exists {
                    return Err(anyhow!("A volume named {target} already exists, so nothing is restored into it. Pick another name, or choose Replace or Merge to overwrite it."));
                }
            }
            RestoreMode::Replace | RestoreMode::Merge => {
                if !exists {
                    return Err(anyhow!("The volume {target} does not exist. Restore into a new volume instead."));
                }
                if !request.confirm_overwrite {
                    return Err(anyhow!("Confirm that {target} may be overwritten. A save point of its current state is taken first."));
                }
                let writers = writer_names(&quiesce::users(&self.engine, &target).await?);
                if !writers.is_empty() && !request.stop_users {
                    return Err(anyhow!("{} still write to {target}. Stop them first, or choose to stop them for the restore and start them again.", writers.join(", ")));
                }
            }
        }
        Ok(RestorePlan { request, source })
    }

    pub async fn restore(&self, ctx: &JobCtx, plan: RestorePlan) -> Result<String> {
        let safety_kind = plan.safety_kind();
        let RestorePlan { request, source } = plan;
        let secret = request.secret.clone().filter(|s| !s.is_empty());
        let mut temp: Option<PathBuf> = None;
        let outcome = async {
            let resolved = self.resolve(ctx, source, secret.as_ref(), &mut temp).await?;
            self.restore_resolved(ctx, &request, safety_kind, resolved, secret.as_ref()).await
        }
        .await;
        if let Some(path) = temp {
            let _ = std::fs::remove_file(path);
        }
        outcome
    }

    async fn resolve(&self, ctx: &JobCtx, source: Source, secret: Option<&Secret>, temp: &mut Option<PathBuf>) -> Result<Resolved> {
        match source {
            Source::SavePoint(point) => Ok(Resolved::Volume(point)),
            Source::Archive { path, expect } => Ok(Resolved::File { path, expect }),
            Source::Registry { reference } => {
                let dir = self.dir().join("restore-tmp");
                std::fs::create_dir_all(&dir)?;
                let dest = dir.join(format!("{}.archive", ctx.id()));
                *temp = Some(dest.clone());
                let record = registry::pull(&self.engine, ctx, &reference, &dest).await?;
                if secret.is_none() {
                    if let Some(e) = needs_message(record.encryption) {
                        return Err(e);
                    }
                }
                // The pull verified the checksum already.
                Ok(Resolved::File { path: dest, expect: Expect { sha256: None, raw_bytes: Some(record.raw_bytes).filter(|b| *b > 0) } })
            }
        }
    }

    async fn restore_resolved(&self, ctx: &JobCtx, request: &RestoreRequest, safety_kind: SavePointKind, resolved: Resolved, secret: Option<&Secret>) -> Result<String> {
        let target = request.target.trim();
        let mut total = None;
        if let Resolved::File { path, expect } = &resolved {
            total = Some(transfer::verify_archive(ctx, path, secret, expect).await?.stream_bytes);
        }
        ctx.check()?;
        match request.mode {
            RestoreMode::New => {
                ctx.phase("Creating the volume");
                vol::create_new(&self.engine, target, Default::default(), ctx.id()).await?;
                if let Err(e) = self.fill(ctx, target, &resolved, secret, total, false, true).await {
                    vol::remove_created(&self.engine, target).await;
                    return Err(e);
                }
                Ok(target.to_string())
            }
            RestoreMode::Replace | RestoreMode::Merge => self.restore_over(ctx, request, safety_kind, &resolved, secret, total).await,
        }
    }

    /// Puts the files of the source into `target`: a copy from a save point, or the archive streamed into it.
    async fn fill(&self, ctx: &JobCtx, target: &str, resolved: &Resolved, secret: Option<&Secret>, total: Option<u64>, wipe_first: bool, verify: bool) -> Result<()> {
        match resolved {
            Resolved::Volume(point) => {
                ctx.phase(if wipe_first { "Replacing the files" } else { "Copying files" });
                let binds = [bind(&point.volume, "/from", true), bind(target, "/to", false)];
                if wipe_first {
                    runner::run_script(&self.engine, ctx, &binds, REPLACE_SCRIPT, &[]).await
                } else {
                    runner::run_script(&self.engine, ctx, &binds, COPY_SCRIPT, &[if verify { "verify" } else { "merge" }]).await
                }
            }
            Resolved::File { path, .. } => {
                let helper = Helper::start(&self.engine, ctx, &[bind(target, "/to", false)]).await?;
                let result = async {
                    if wipe_first {
                        ctx.phase("Clearing the volume");
                        helper.exec(WIPE_SCRIPT, &[]).await?;
                    }
                    transfer::upload_archive(&self.engine, ctx, helper.id(), path, secret, total).await.map(|_| ())
                }
                .await;
                helper.finish().await;
                result
            }
        }
    }

    async fn restore_over(&self, ctx: &JobCtx, request: &RestoreRequest, safety_kind: SavePointKind, resolved: &Resolved, secret: Option<&Secret>, total: Option<u64>) -> Result<String> {
        let target = request.target.trim();
        ctx.phase("Preparing the volume");
        // The file browser's helper container holds the volume open for writing.
        crate::fs::drop_volume_helper(&self.engine, target).await;
        let stopped = if request.stop_users {
            let stop = QuiesceSpec { mode: QuiesceMode::Stop, hooks: Vec::new() };
            Some(quiesce::begin(&self.engine, &self.journal(), ctx, target, &stop).await?)
        } else {
            None
        };
        let result = self.restore_over_stopped(ctx, request, safety_kind, resolved, secret, total).await;
        if let Some(stopped) = stopped {
            stopped.end(ctx).await;
        }
        result
    }

    async fn restore_over_stopped(&self, ctx: &JobCtx, request: &RestoreRequest, safety_kind: SavePointKind, resolved: &Resolved, secret: Option<&Secret>, total: Option<u64>) -> Result<String> {
        let target = request.target.trim();
        let replace = request.mode == RestoreMode::Replace;
        if !request.stop_users {
            // A container may have started since the request was checked.
            let writers = writer_names(&quiesce::users(&self.engine, target).await?);
            if !writers.is_empty() {
                return Err(anyhow!("{} started writing to {target}. Nothing was changed.", writers.join(", ")));
            }
        }

        ctx.phase("Saving the current state first");
        let note = format!("Before {} {target}", if replace { "replacing" } else { "merging into" });
        let safety = self.take_savepoint(ctx, target, safety_kind, &note, &QuiesceSpec::default()).await.map_err(|e| anyhow!("The current state of {target} could not be saved first, so nothing was changed: {e:#}"))?;
        ctx.note(&format!("Save point {} holds the state of {target} before the restore.", safety.id));

        // From here on the volume changes; a cancel would leave it half written, so it is not offered.
        ctx.set_cancellable(false);
        ctx.check()?;
        let applied = self.fill(ctx, target, resolved, secret, total, replace, replace).await;
        match applied {
            Ok(()) => {
                let keep = self.policy_view(target).map(|v| v.policy.before_change.keep).unwrap_or(5);
                self.enforce_automatic(ctx, target, keep).await;
                Ok(target.to_string())
            }
            Err(error) => {
                ctx.clear_cancel();
                ctx.phase("The restore failed. Rolling back to the saved state");
                let binds = [bind(&safety.volume, "/from", true), bind(target, "/to", false)];
                match runner::run_script(&self.engine, ctx, &binds, REPLACE_SCRIPT, &[]).await {
                    Ok(()) => Err(anyhow!("The restore failed, and {target} was rolled back to its previous state. Cause: {error:#}")),
                    Err(rollback) => Err(anyhow!(
                        "The restore failed ({error:#}) and the automatic rollback failed too ({rollback:#}). Your previous data is safe in save point {} of {target}: restore it from the Save points tab.",
                        safety.id
                    )),
                }
            }
        }
    }
}

enum Resolved {
    Volume(SavePoint),
    File { path: PathBuf, expect: Expect },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(source: RestoreSource, mode: RestoreMode) -> RestorePlan {
        RestorePlan {
            request: RestoreRequest { source, target: " data ".into(), mode, stop_users: false, confirm_overwrite: true, secret: Some(Secret::new("never shown")) },
            source: Source::Registry { reference: String::new() },
        }
    }

    #[test]
    fn jobs_are_described_without_secrets_and_imports_are_told_from_restores() {
        let (kind, title) = plan(RestoreSource::File { path: "C:\\Users\\me\\old.tar.gz.age".into() }, RestoreMode::New).describe();
        assert_eq!((kind, title.as_str()), (VolumeJobKind::Import, "Create data from old.tar.gz.age"));
        let (kind, title) = plan(RestoreSource::SavePoint { id: "x".into() }, RestoreMode::Replace).describe();
        assert_eq!((kind, title.as_str()), (VolumeJobKind::Restore, "Replace data with a save point"));
        assert_eq!(plan(RestoreSource::Backup { id: "x".into() }, RestoreMode::Merge).describe().1, "Merge a backup into data");
        assert!(!format!("{:?}", plan(RestoreSource::Backup { id: "x".into() }, RestoreMode::New).request).contains("never shown"));
    }

    #[test]
    fn only_overwriting_restores_need_the_overwrite_rules() {
        assert!(!RestoreMode::New.overwrites());
        assert!(RestoreMode::Replace.overwrites() && RestoreMode::Merge.overwrites());
        let p = plan(RestoreSource::File { path: "x".into() }, RestoreMode::Replace);
        assert_eq!(p.safety_kind(), SavePointKind::BeforeImport);
        assert_eq!(plan(RestoreSource::Backup { id: "x".into() }, RestoreMode::Replace).safety_kind(), SavePointKind::BeforeRestore);
    }

    #[test]
    fn writers_are_the_running_containers_with_a_writable_mount() {
        let user = |name: &str, state: &str, ro: bool| VolumeUser { id: name.into(), name: name.into(), image: String::new(), state: state.into(), running: state == "running", read_only: ro };
        let users = [user("db", "running", false), user("web", "running", true), user("old", "exited", false)];
        assert_eq!(writer_names(&users), ["db"]);
    }

    #[test]
    fn encrypted_backups_ask_for_the_right_kind_of_secret() {
        assert!(needs_message(EncryptionKind::None).is_none());
        assert!(needs_message(EncryptionKind::Passphrase).unwrap().to_string().contains("passphrase"));
        assert!(needs_message(EncryptionKind::Recipient).unwrap().to_string().contains("secret key"));
    }
}
