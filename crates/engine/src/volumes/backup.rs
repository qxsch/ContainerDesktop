//! Backups: the archives the app keeps in its own folder, what is recorded about each, and the operations that make them.
//!
//! Every file is named after the backup's id (16 hex digits), never after anything a manifest says, so a manifest cannot
//! point deletion or restore at another place on the host.

use super::jobs::{is_cancelled, JobCtx};
use super::{archive, quiesce, registry, transfer, util, vol, Env};
use anyhow::{anyhow, Context, Result};
use bollard::models::Volume;
use cd_models::{BackupOrigin, BackupRecord, BackupRequest, EncryptionKind, EncryptionSpec, ExportRequest};
use std::io;
use std::path::{Path, PathBuf};

pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn new(dir: PathBuf) -> Store {
        Store { dir }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn manifest_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    pub fn archive_path(&self, record: &BackupRecord) -> PathBuf {
        self.dir.join(format!("{}.{}", record.id, archive::extension(record.compression, record.encryption != EncryptionKind::None)))
    }

    pub fn partial_path(&self, record: &BackupRecord) -> PathBuf {
        let mut path = self.archive_path(record).into_os_string();
        path.push(".partial");
        PathBuf::from(path)
    }

    /// Creates the folder, readable by the user only where the platform has such permissions.
    pub fn ensure_dir(&self) -> Result<()> {
        std::fs::create_dir_all(&self.dir).map_err(|e| anyhow!("cannot create the backup folder {}: {e}", self.dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }

    pub fn write_manifest(&self, record: &BackupRecord) -> Result<()> {
        if !util::is_id(&record.id) {
            return Err(anyhow!("invalid backup id"));
        }
        self.ensure_dir()?;
        util::write_json(&self.manifest_path(&record.id), record)
    }

    /// Backups of this engine, newest first. Retention must not act on a partial catalog.
    pub fn list(&self) -> Result<Vec<BackupRecord>> {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(anyhow!("Cannot read the backup folder {}: {e}", self.dir.display())),
        };
        let mut records = Vec::new();
        for entry in entries {
            let path = entry?.path();
            let Some(stem) = path.file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_suffix(".json")) else { continue };
            if !util::is_id(stem) {
                continue;
            }
            records.push(self.get(stem)?);
        }
        records.sort_by(|a, b| b.created.cmp(&a.created).then_with(|| b.id.cmp(&a.id)));
        Ok(records)
    }

    pub fn get(&self, id: &str) -> Result<BackupRecord> {
        if !util::is_id(id) {
            return Err(anyhow!("That is not a backup id."));
        }
        let path = self.manifest_path(id);
        let bytes = std::fs::read(&path).with_context(|| format!("Cannot read the backup record {}", path.display()))?;
        let mut record: BackupRecord = serde_json::from_slice(&bytes).with_context(|| format!("Invalid backup record {}", path.display()))?;
        if record.id != id {
            return Err(anyhow!("The backup id does not match {}.", path.display()));
        }
        record.local = match std::fs::metadata(self.archive_path(&record)) {
            Ok(meta) => meta.is_file(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(anyhow!("Cannot read archive metadata for {id}: {e}")),
        };
        Ok(record)
    }

    /// Removes the archive and the record of a backup this app made. A copy in a registry is not touched.
    pub fn delete(&self, id: &str) -> Result<()> {
        let record = self.get(id)?;
        match std::fs::remove_file(self.archive_path(&record)) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(anyhow!("The backup file could not be removed: {e}")),
        }
        std::fs::remove_file(self.manifest_path(&record.id)).map_err(|e| anyhow!("The backup record could not be removed: {e}"))
    }

    /// Removes what an interrupted run left: unfinished files, and records of backups that have neither a file nor a
    /// registry copy. Only called when no backup job of this engine can be running.
    pub fn sweep(&self) -> Result<()> {
        if !self.dir.try_exists()? {
            return Ok(());
        }
        for entry in std::fs::read_dir(&self.dir)? {
            let path = entry?.path();
            let Some((id, ext)) = path.file_name().and_then(|n| n.to_str()).and_then(|n| n.split_once('.')) else { continue };
            if util::is_id(id) && matches!(ext, "tar.partial" | "tar.gz.partial" | "tar.age.partial" | "tar.gz.age.partial" | "json.tmp") {
                std::fs::remove_file(&path)?;
            }
        }
        for record in self.list()? {
            if !record.local && record.registry.is_empty() {
                std::fs::remove_file(self.manifest_path(&record.id))?;
            }
        }
        Ok(())
    }
}

/// Publish without replacing a file of the same name. Unlinking the partial file is separate:
/// a cleanup failure must not make the caller discard the manifest of a complete backup.
fn publish(partial: &Path, dest: &Path) -> Result<()> {
    let exists = || anyhow!("{} already exists; nothing was overwritten.", dest.display());
    match std::fs::hard_link(partial, dest) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(exists()),
        Err(_) => {
            // A check followed by rename would overwrite a file created between the two on Unix.
            let mut source = std::fs::File::open(partial)?;
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(dest).map_err(|e| match e.kind() {
                io::ErrorKind::AlreadyExists => exists(),
                _ => anyhow!("Could not save {}: {e}", dest.display()),
            })?;
            if let Err(e) = io::copy(&mut source, &mut file).and_then(|_| file.sync_all()) {
                drop(file);
                std::fs::remove_file(dest)?;
                return Err(e.into());
            }
            Ok(())
        }
    }
}

fn cleanup(ctx: &JobCtx, path: &Path) {
    if let Err(e) = std::fs::remove_file(path) {
        ctx.warn(&format!("Could not remove {}: {e}", path.display()));
    }
}

/// An export that has been checked and is ready to run.
pub struct ExportPlan {
    request: ExportRequest,
    volume: Volume,
    dir: PathBuf,
}

impl Env {
    pub(super) fn delete_backup(&self, id: &str) -> Result<()> {
        let _guard = self.svc.0.jobs.reserve(&self.scope, &format!("backup:{id}"))?;
        self.store().delete(id)
    }

    pub async fn check_backup(&self, request: &BackupRequest) -> Result<Volume> {
        util::check_volume_name(&request.volume)?;
        request.quiesce.validate().map_err(|e| anyhow!(e))?;
        request.encryption.validate().map_err(|e| anyhow!(e))?;
        archive::encryptor(&request.encryption, None)?;
        request.target.validate().map_err(|e| anyhow!(e))?;
        if cd_models::is_save_point_volume(&request.volume) {
            return Err(anyhow!("{} is a save point; back up the volume it belongs to.", request.volume));
        }
        vol::require(&self.engine, &request.volume).await
    }

    /// Writes a backup into the backup folder and, when asked, pushes it to a registry. A failed or cancelled run leaves
    /// no unfinished file behind.
    pub async fn create_backup(&self, ctx: &JobCtx, request: &BackupRequest, origin: BackupOrigin) -> Result<BackupRecord> {
        let volume = self.check_backup(request).await?;
        let store = self.store();
        store.ensure_dir()?;
        let encryption = request.encryption.kind();
        let mut record = BackupRecord {
            id: util::new_id(),
            volume: request.volume.clone(),
            created: util::now_secs(),
            origin,
            note: request.note.trim().chars().take(200).collect(),
            compression: request.compression,
            encryption,
            recipient: match &request.encryption {
                EncryptionSpec::Recipient { recipient } => recipient.trim().to_string(),
                _ => String::new(),
            },
            local: true,
            context: self.engine.context.clone(),
            ..Default::default()
        };
        let partial = store.partial_path(&record);
        let final_path = store.archive_path(&record);

        let quiesce = quiesce::begin(&self.engine, &self.journal(), ctx, &request.volume, &request.quiesce).await?;
        record.capture = quiesce.capture.clone();
        let written = transfer::write_archive(&self.engine, ctx, &volume, &partial, request.compression, &request.encryption).await;
        quiesce.end(ctx).await;
        let done = written?;
        record.bytes = done.bytes;
        record.raw_bytes = done.raw_bytes;
        record.sha256 = done.sha256;

        // The record goes first: a crash between the two steps leaves an unfinished file and a record that the next start
        // sweeps away, never an archive nobody knows about.
        let stored = store.write_manifest(&record).and_then(|()| {
            publish(&partial, &final_path).inspect_err(|_| cleanup(ctx, &store.manifest_path(&record.id)))
        });
        cleanup(ctx, &partial);
        stored?;

        let registry = request.target.registry.trim();
        if !registry.is_empty() {
            ctx.phase("Pushing to the registry");
            match registry::push(&self.engine, ctx, registry, &record, &final_path).await {
                Ok(reference) => {
                    record.registry = reference;
                    store.write_manifest(&record)?;
                }
                Err(e) if is_cancelled(&e) || !request.target.local => {
                    if let Err(cleanup) = store.delete(&record.id) {
                        ctx.warn(&format!("Could not remove the local backup after the interrupted transfer: {cleanup:#}"));
                    }
                    return Err(e);
                }
                Err(e) => return Err(anyhow!("The backup is saved in the backup folder (id {}), but it could not be pushed to the registry: {e:#}", record.id)),
            }
        }
        if !request.target.local {
            std::fs::remove_file(&final_path).map_err(|e| anyhow!("Backed up to {}, but could not remove the local copy: {e}", record.registry))?;
            record.local = false;
            store.write_manifest(&record)?;
        }
        Ok(record)
    }

    pub async fn prepare_export(&self, request: &ExportRequest) -> Result<ExportPlan> {
        util::check_volume_name(&request.volume)?;
        request.quiesce.validate().map_err(|e| anyhow!(e))?;
        request.encryption.validate().map_err(|e| anyhow!(e))?;
        archive::encryptor(&request.encryption, None)?;
        if cd_models::is_save_point_volume(&request.volume) {
            return Err(anyhow!("{} is a save point; export the volume it belongs to.", request.volume));
        }
        let volume = vol::require(&self.engine, &request.volume).await?;
        let dir = PathBuf::from(request.dir.trim());
        if request.dir.trim().is_empty() || !dir.is_absolute() {
            return Err(anyhow!("Choose a folder for the export."));
        }
        if !dir.is_dir() {
            return Err(anyhow!("{} is not a folder.", dir.display()));
        }
        Ok(ExportPlan { request: request.clone(), volume, dir })
    }

    /// Writes the volume to a new file in the chosen folder. The file is never overwritten and is not tracked.
    pub async fn export(&self, ctx: &JobCtx, plan: ExportPlan) -> Result<String> {
        let ExportPlan { request, volume, dir } = plan;
        let ext = archive::extension(request.compression, request.encryption.kind() != EncryptionKind::None);
        let stem = format!("volume-{}-{}", util::safe_part(&request.volume, 60), util::utc_stamp(util::now_secs()));
        let dest = (0..1000)
            .map(|n| dir.join(if n == 0 { format!("{stem}.{ext}") } else { format!("{stem}-{n}.{ext}") }))
            .find(|p| !p.exists())
            .ok_or_else(|| anyhow!("Too many exports with the same name in {}.", dir.display()))?;
        let partial = dir.join(format!(".{stem}-{}.partial", ctx.id()));

        let quiesce = quiesce::begin(&self.engine, &self.journal(), ctx, &request.volume, &request.quiesce).await?;
        let capture = quiesce.capture.clone();
        let written = transfer::write_archive(&self.engine, ctx, &volume, &partial, request.compression, &request.encryption).await;
        quiesce.end(ctx).await;
        written?;
        let published = publish(&partial, &dest);
        cleanup(ctx, &partial);
        published?;
        if !capture.application_consistent() {
            ctx.warn("The export may not be application-consistent. Stop writers or flush every writer before pausing.");
        }
        Ok(dest.to_string_lossy().into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cd_models::BackupCompression;

    fn store() -> Store {
        Store::new(std::env::temp_dir().join(format!("cd-backups-{}", util::new_id())).join("backups"))
    }

    fn record(id: &str, created: i64) -> BackupRecord {
        BackupRecord { id: id.into(), volume: "data".into(), created, compression: BackupCompression::Gzip, local: true, ..Default::default() }
    }

    fn cleanup(store: &Store) {
        let _ = std::fs::remove_dir_all(store.dir().parent().unwrap());
    }

    #[test]
    fn records_are_listed_newest_first_with_the_state_of_their_file() {
        let store = store();
        let (a, b) = (record("0000000000000001", 100), record("0000000000000002", 200));
        store.write_manifest(&a).unwrap();
        store.write_manifest(&b).unwrap();
        std::fs::write(store.archive_path(&b), b"x").unwrap();
        let list = store.list().unwrap();
        assert_eq!(list.iter().map(|r| (r.id.as_str(), r.local)).collect::<Vec<_>>(), [("0000000000000002", true), ("0000000000000001", false)]);
        assert_eq!(store.archive_path(&b).file_name().unwrap(), "0000000000000002.tar.gz");
        cleanup(&store);
    }

    #[test]
    fn a_manifest_cannot_point_anywhere_else() {
        let store = store();
        store.ensure_dir().unwrap();
        let mut evil = record("0000000000000003", 1);
        evil.id = "../../../etc/passwd".into();
        std::fs::write(store.dir().join("0000000000000003.json"), serde_json::to_vec(&evil).unwrap()).unwrap();
        assert!(store.list().is_err(), "an invalid manifest must not produce an incomplete catalog");
        assert!(store.get("0000000000000003").is_err());
        assert!(store.write_manifest(&evil).is_err());
        assert!(store.delete("../victim").is_err());
        assert!(store.delete("0000000000000099").is_err());
        let outside = store.dir().parent().unwrap().join("victim.txt");
        std::fs::write(&outside, b"keep").unwrap();
        assert!(store.get("..\\victim").is_err());
        assert!(outside.exists());
        cleanup(&store);
    }

    #[test]
    fn deleting_removes_the_archive_and_the_record_only() {
        let store = store();
        let rec = record("0000000000000004", 1);
        store.write_manifest(&rec).unwrap();
        std::fs::write(store.archive_path(&rec), b"x").unwrap();
        let neighbour = store.dir().join("notes.txt");
        std::fs::write(&neighbour, b"mine").unwrap();
        store.delete(&rec.id).unwrap();
        assert!(!store.archive_path(&rec).exists() && store.list().unwrap().is_empty());
        assert!(neighbour.exists(), "files the app did not make are never touched");
        cleanup(&store);
    }

    #[test]
    fn a_start_after_a_crash_removes_unfinished_files_and_dead_records() {
        let store = store();
        let kept = record("0000000000000005", 1);
        let dead = record("0000000000000006", 2);
        let mut remote = record("0000000000000007", 3);
        remote.registry = "ghcr.io/me/backups:x".into();
        for r in [&kept, &dead, &remote] {
            store.write_manifest(r).unwrap();
        }
        std::fs::write(store.archive_path(&kept), b"x").unwrap();
        std::fs::write(store.partial_path(&dead), b"half").unwrap();
        let unrelated = store.dir().join("notes.partial");
        std::fs::write(&unrelated, b"mine").unwrap();
        store.sweep().unwrap();
        assert!(unrelated.exists());
        let ids: Vec<String> = store.list().unwrap().into_iter().map(|r| r.id).collect();
        assert_eq!(ids, ["0000000000000007", "0000000000000005"]);
        assert!(!store.partial_path(&dead).exists());
        cleanup(&store);
    }

    #[test]
    fn publishing_never_replaces_an_existing_file() {
        let dir = std::env::temp_dir().join(format!("cd-publish-{}", util::new_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (partial, dest) = (dir.join("a.tar.partial"), dir.join("a.tar"));
        std::fs::write(&partial, b"new").unwrap();
        std::fs::write(&dest, b"precious").unwrap();
        assert!(publish(&partial, &dest).unwrap_err().to_string().contains("already exists"));
        assert_eq!(std::fs::read(&dest).unwrap(), b"precious");
        std::fs::remove_file(&dest).unwrap();
        publish(&partial, &dest).unwrap();
        std::fs::remove_file(&partial).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"new");
        let _ = std::fs::remove_dir_all(dir);
    }
}
