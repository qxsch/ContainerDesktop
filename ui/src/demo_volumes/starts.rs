//! The commands that start a volume job: they check the request like the backend does, then hand the work to the runner.

use super::jobs::{quiesce, steps, Job};
use super::*;

fn check_name(name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("Give the new volume a name.".to_string());
    }
    let valid = name.len() <= 200 && valid_object_name(name) && !is_save_point_volume(name);
    if !valid {
        return Err(format!("“{name}” is not a valid volume name. Use letters, digits, _ . and -, starting with a letter or digit."));
    }
    if with(|d| d.volumes.iter().any(|v| v.name == name)) {
        return Err(format!("A volume named {name} already exists."));
    }
    Ok(name.to_string())
}

fn need_volume(name: &str) -> Result<(), String> {
    if volume_exists(name) { Ok(()) } else { Err(format!("The volume {name} does not exist.")) }
}

fn short(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

pub(super) fn clone(req: CloneRequest) -> Result<String, String> {
    need_volume(&req.source)?;
    let name = check_name(&req.name)?;
    req.quiesce.validate()?;
    let q = quiesce(&req.quiesce, &writer_names(&req.source));
    let size = volume_size(&req.source);
    let title = format!("Clone {} to {name}", req.source);
    Ok(Job::new(VolumeJobKind::Clone, &req.source, title, size).run(q, steps("Copying files", 4), move |d| {
        add_volume(d, &name, size, false)?;
        copy_volume_tree(d.recovery.engine, &req.source, &name, false);
        Ok(format!("Created the volume {name}"))
    }))
}

pub(super) fn savepoint(req: SavePointRequest) -> Result<String, String> {
    need_volume(&req.volume)?;
    req.quiesce.validate()?;
    let writers = writer_names(&req.volume);
    let capture = capture_of(&req.quiesce, &writers);
    let q = quiesce(&req.quiesce, &writers);
    let size = volume_size(&req.volume);
    let volume = req.volume.clone();
    let note = req.note.trim().to_string();
    Ok(Job::new(VolumeJobKind::SavePoint, &volume, format!("Save point of {volume}"), size).run(q, steps("Copying files", 4), move |d| {
        let point = new_point(&volume, SavePointKind::Manual, &note, capture, size);
        let result = format!("Save point {} created", short(&point.id));
        store_point(d, point)?;
        Ok(result)
    }))
}

// ---------------------------------------------------------------- backups and exports

fn extension(compression: BackupCompression, encryption: EncryptionKind) -> String {
    let gz = if compression == BackupCompression::Gzip { ".gz" } else { "" };
    let age = if encryption == EncryptionKind::None { "" } else { ".age" };
    format!(".tar{gz}{age}")
}

/// The size of the stored archive for a volume of `raw` bytes.
fn archive_bytes(raw: u64, compression: BackupCompression, encryption: EncryptionKind) -> u64 {
    let packed = if compression == BackupCompression::Gzip { raw * 55 / 100 } else { raw };
    if encryption == EncryptionKind::None { packed } else { packed + 200 }
}

fn backup_work(compression: BackupCompression, encryption: EncryptionKind, target: &BackupTarget) -> Vec<String> {
    let mut work = steps("Reading the volume", 3);
    if compression == BackupCompression::Gzip {
        work.push("Compressing".to_string());
    }
    if encryption != EncryptionKind::None {
        work.push("Encrypting".to_string());
    }
    if target.local {
        work.push("Writing to the backup folder".to_string());
    }
    if !target.registry.trim().is_empty() {
        work.push(format!("Pushing to {}", target.registry.trim()));
    }
    work
}

fn backup_record(volume: &str, origin: BackupOrigin, note: &str, compression: BackupCompression, encryption: &EncryptionSpec, target: &BackupTarget, capture: CaptureInfo, raw: u64) -> BackupRecord {
    let kind = encryption.kind();
    let registry = target.registry.trim();
    BackupRecord {
        id: format!("bk-{}", hex(8)),
        volume: volume.to_string(),
        created: now_secs(),
        origin,
        note: note.to_string(),
        compression,
        encryption: kind,
        recipient: match encryption {
            EncryptionSpec::Recipient { recipient } => recipient.trim().to_string(),
            _ => String::new(),
        },
        capture,
        bytes: archive_bytes(raw, compression, kind),
        raw_bytes: raw,
        sha256: hex(64),
        local: target.local,
        registry: if registry.is_empty() { String::new() } else { registry_reference(registry, volume, &format!("{}-{}", stamp(), hex(8))) },
        context: String::new(),
    }
}

fn store_backup(s: &mut State, mut record: BackupRecord, encryption: &EncryptionSpec) {
    if let EncryptionSpec::Passphrase { passphrase } = encryption {
        s.secrets.insert(record.id.clone(), passphrase.expose().to_string());
    }
    record.context = s.engine.context().name;
    copy_volume_tree(s.engine, &record.volume, &format!("backup:{}", record.id), false);
    s.backups.insert(0, record);
}

fn where_saved(record: &BackupRecord) -> String {
    match (record.local, record.registry.is_empty()) {
        (true, true) => "Saved in the backup folder".to_string(),
        (true, false) => format!("Saved in the backup folder and pushed to {}", record.registry),
        (false, _) => format!("Pushed to {}", record.registry),
    }
}

pub(super) fn backup(req: BackupRequest) -> Result<String, String> {
    need_volume(&req.volume)?;
    req.encryption.validate()?;
    req.target.validate()?;
    req.quiesce.validate()?;
    let writers = writer_names(&req.volume);
    let capture = capture_of(&req.quiesce, &writers);
    let q = quiesce(&req.quiesce, &writers);
    let raw = volume_size(&req.volume);
    let work = backup_work(req.compression, req.encryption.kind(), &req.target);
    let volume = req.volume.clone();
    Ok(Job::new(VolumeJobKind::Backup, &volume, format!("Back up {volume}"), raw).run(q, work, move |d| {
        let record = backup_record(&volume, BackupOrigin::Manual, req.note.trim(), req.compression, &req.encryption, &req.target, capture, raw);
        let result = where_saved(&record);
        store_backup(&mut d.recovery, record, &req.encryption);
        Ok(result)
    }))
}

pub(super) fn export(req: ExportRequest) -> Result<String, String> {
    need_volume(&req.volume)?;
    req.encryption.validate()?;
    req.quiesce.validate()?;
    let q = quiesce(&req.quiesce, &writer_names(&req.volume));
    let size = volume_size(&req.volume);
    let dir = match req.dir.trim().trim_end_matches(['/', '\\']) {
        "" => downloads(),
        dir => dir.to_string(),
    };
    let sep = if dir.contains('\\') { '\\' } else { '/' };
    let path = format!("{dir}{sep}{}-{}{}", req.volume, stamp(), extension(req.compression, req.encryption.kind()));
    let mut work = steps("Reading the volume", 3);
    if req.compression == BackupCompression::Gzip {
        work.push("Compressing".to_string());
    }
    if req.encryption.kind() != EncryptionKind::None {
        work.push("Encrypting".to_string());
    }
    work.push("Writing the file".to_string());
    Ok(Job::new(VolumeJobKind::Export, &req.volume, format!("Export {}", req.volume), size).run(q, work, move |_| Ok(path)))
}

// ---------------------------------------------------------------- restore and import

/// What opens an archive.
enum Lock {
    Open,
    Passphrase(String),
    Key,
}

impl Lock {
    fn accepts(&self, secret: &str) -> bool {
        match self {
            Lock::Open => true,
            Lock::Passphrase(expected) => secret == expected,
            Lock::Key => secret.starts_with("AGE-SECRET-KEY-1"),
        }
    }
}

struct Source {
    label: String,
    size: u64,
    kind: VolumeJobKind,
    lock: Lock,
}

fn backup_lock(record: &BackupRecord) -> Lock {
    match record.encryption {
        EncryptionKind::None => Lock::Open,
        EncryptionKind::Passphrase => Lock::Passphrase(state(|s| s.secrets.get(&record.id).cloned().unwrap_or_default())),
        EncryptionKind::Recipient => Lock::Key,
    }
}

fn from_backup(record: &BackupRecord) -> Source {
    Source { label: format!("the backup of {}", record.volume), size: record.raw_bytes, kind: VolumeJobKind::Restore, lock: backup_lock(record) }
}

fn resolve(source: &RestoreSource) -> Result<Source, String> {
    match source {
        RestoreSource::SavePoint { id } => {
            let point = state(|s| s.points.iter().find(|p| p.id == *id).cloned()).ok_or("That save point no longer exists.")?;
            Ok(Source { label: format!("the save point of {}", point.source), size: point.size.unwrap_or(0), kind: VolumeJobKind::Restore, lock: Lock::Open })
        }
        RestoreSource::Backup { id } => {
            let record = state(|s| s.backups.iter().find(|b| b.id == *id).cloned()).ok_or("That backup no longer exists.")?;
            if !record.local && record.registry.is_empty() {
                return Err("The archive of that backup is no longer in the backup folder.".to_string());
            }
            Ok(from_backup(&record))
        }
        RestoreSource::File { path } => {
            let path = path.trim();
            if path.is_empty() {
                return Err("Choose the archive to import.".to_string());
            }
            let name = path.rsplit(['/', '\\']).next().unwrap_or(path).to_string();
            let lock = if path.ends_with(".age") { Lock::Passphrase(DEMO_PASSPHRASE.to_string()) } else { Lock::Open };
            Ok(Source { label: name, size: 612 * MB, kind: VolumeJobKind::Import, lock })
        }
        RestoreSource::Registry { reference } => {
            check_registry_reference(reference)?;
            let known = state(|s| s.backups.iter().find(|b| b.registry == *reference).cloned());
            Ok(match known {
                Some(record) => from_backup(&record),
                None => Source { label: reference.trim().to_string(), size: 300 * MB, kind: VolumeJobKind::Import, lock: Lock::Open },
            })
        }
    }
}

pub(super) fn restore(req: RestoreRequest) -> Result<String, String> {
    let source = resolve(&req.source)?;
    let secret = req.secret.as_ref().map(|s| s.expose().to_string()).unwrap_or_default();
    let (target, writers) = if req.mode.overwrites() {
        let target = req.target.trim().to_string();
        need_volume(&target)?;
        if !req.confirm_overwrite {
            return Err(format!("Confirm that the files in {target} may be overwritten."));
        }
        let writers = writer_names(&target);
        if !writers.is_empty() && !req.stop_users {
            return Err(format!("{} still write to {target}. Allow the restore to stop them, or stop them first.", writers.join(", ")));
        }
        (target, writers)
    } else {
        (check_name(&req.target)?, Vec::new())
    };
    let locked = !matches!(source.lock, Lock::Open);
    if locked && secret.trim().is_empty() {
        return Err("This archive is encrypted. Enter its passphrase or secret key.".to_string());
    }
    let wrong = locked && !source.lock.accepts(&secret);
    let imported = source.kind == VolumeJobKind::Import;
    let verb = if imported { "Import" } else { "Restore" };
    let title = format!("{verb} {} into {target}", source.label);

    let mut q = quiesce(&QuiesceSpec::default(), &writers);
    if !writers.is_empty() {
        q.before.push(format!("Stopping {}", writers.join(", ")));
        q.after.push(format!("Starting {}", writers.join(", ")));
    }
    let mut work = Vec::new();
    if wrong {
        work.push("Reading the archive".to_string());
        work.push("Decrypting".to_string());
    } else {
        if req.mode.overwrites() {
            work.push("Saving the current files as a save point".to_string());
        }
        if locked {
            work.push("Decrypting".to_string());
        }
        work.extend(steps("Restoring files", 4));
    }
    if wrong {
        // Fail before the containers were touched, as the backend does while it opens the archive.
        q.after.clear();
        q.before.clear();
    }

    let mode = req.mode;
    let size = source.size;
    let tree = match req.source {
        RestoreSource::SavePoint { id } => format!("cdsp-{id}"),
        RestoreSource::Backup { id } => format!("backup:{id}"),
        RestoreSource::Registry { reference } => state(|s| s.backups.iter().find(|b| b.registry == reference).map(|b| format!("backup:{}", b.id))).unwrap_or_default(),
        RestoreSource::File { .. } => String::new(),
    };
    Ok(Job::new(source.kind, &target, title, size).run(q, work, move |d| {
        if wrong {
            return Err("Cannot decrypt the archive: wrong passphrase or secret key.".to_string());
        }
        if mode.overwrites() {
            let kind = if imported { SavePointKind::BeforeImport } else { SavePointKind::BeforeRestore };
            let consistency = if writers.is_empty() { Consistency::Idle } else { Consistency::Stopped };
            automatic(d, &target, kind, CaptureInfo { consistency, containers: writers, flushed: false })?;
            let volume = d.volumes.iter_mut().find(|v| v.name == target).ok_or("The volume no longer exists.")?;
            volume.size = Some(if mode == RestoreMode::Merge { volume.size.unwrap_or(0).max(size) } else { size });
            d.recovery.last_edit.remove(&target);
        } else {
            add_volume(d, &target, size, false)?;
        }
        copy_volume_tree(d.recovery.engine, &tree, &target, mode == RestoreMode::Merge);
        Ok(format!("Restored into {target}"))
    }))
}

// ---------------------------------------------------------------- schedules

/// Marks one plan as running, creating the policy entry when only defaults existed.
fn mark_running(volume: &str, plan: PlanKind) -> Result<(), String> {
    state(|s| {
        let view = s.policies.entry(volume.to_string()).or_insert_with(|| PolicyView { policy: VolumePolicy::new(volume), ..Default::default() });
        let status = match plan {
            PlanKind::SavePoints => &mut view.savepoints,
            PlanKind::Backups => &mut view.backups,
        };
        if status.running {
            return Err("That schedule is already running.".to_string());
        }
        status.running = true;
        Ok(())
    })
}

fn finish_status(s: &mut State, volume: &str, plan: PlanKind, result: &Result<String, String>) {
    let now = now_secs();
    let Some(PolicyView { policy, savepoints, backups }) = s.policies.get_mut(volume) else { return };
    let (status, enabled, hours) = match plan {
        PlanKind::SavePoints => (savepoints, policy.savepoints.enabled, policy.savepoints.every_hours),
        PlanKind::Backups => (backups, policy.backups.enabled, policy.backups.every_hours),
    };
    status.running = false;
    status.last_run = Some(now);
    match result {
        Ok(_) => {
            status.last_ok = Some(now);
            status.last_error.clear();
            status.failures = 0;
        }
        Err(why) => {
            status.last_error = why.clone();
            status.failures += 1;
        }
    }
    status.next_run = enabled.then(|| now + i64::from(hours) * HOUR);
}

fn prune_points(d: &mut Demo, volume: &str, retention: Retention) -> usize {
    let mut items: Vec<(i64, String)> = d.recovery.points.iter().filter(|p| p.source == volume && p.kind == SavePointKind::Scheduled).map(|p| (p.created, p.id.clone())).collect();
    items.sort_by(|a, b| b.0.cmp(&a.0));
    let gone = expired(&items, retention, now_secs());
    gone.iter().for_each(|id| {
        remove_point(d, id);
    });
    gone.len()
}

fn prune_backups(s: &mut State, volume: &str, retention: Retention) -> usize {
    let mut items: Vec<(i64, String)> = s.backups.iter().filter(|b| b.volume == volume && b.origin == BackupOrigin::Schedule).map(|b| (b.created, b.id.clone())).collect();
    items.sort_by(|a, b| b.0.cmp(&a.0));
    let gone = expired(&items, retention, now_secs());
    for id in &gone {
        drop_volume_tree(s.engine, &format!("backup:{id}"));
    }
    s.backups.retain(|b| !gone.contains(&b.id));
    gone.len()
}

fn removed(n: usize, what: &str) -> String {
    match n {
        0 => String::new(),
        1 => format!("; removed 1 old {what}"),
        n => format!("; removed {n} old {what}s"),
    }
}

/// "Run now" of a plan, which is what the schedule does when it is due.
pub(super) fn run_plan(volume: &str, plan: PlanKind) -> Result<String, String> {
    need_volume(volume)?;
    let policy = policy_view(volume).policy;
    mark_running(volume, plan)?;
    let writers = writer_names(volume);
    let capture = capture_of(&policy.quiesce, &writers);
    let q = quiesce(&policy.quiesce, &writers);
    let raw = volume_size(volume);
    let owner = volume.to_string();
    let end = move |s: &mut State, result: &Result<String, String>| finish_status(s, &owner, plan, result);
    let volume = volume.to_string();
    Ok(match plan {
        PlanKind::SavePoints => {
            let retention = policy.savepoints.retention;
            Job::new(VolumeJobKind::SavePoint, &volume, format!("Scheduled save point of {volume}"), raw)
                .scheduled()
                .on_end(end)
                .run(q, steps("Copying files", 4), move |d| {
                    let point = new_point(&volume, SavePointKind::Scheduled, "", capture, raw);
                    let result = format!("Save point {} created", short(&point.id));
                    store_point(d, point)?;
                    Ok(format!("{result}{}", removed(prune_points(d, &volume, retention), "save point")))
                })
        }
        PlanKind::Backups => {
            let plan = policy.backups;
            let encryption = match plan.recipient.trim() {
                "" => EncryptionSpec::None,
                recipient => EncryptionSpec::Recipient { recipient: recipient.to_string() },
            };
            let work = backup_work(plan.compression, encryption.kind(), &plan.target);
            Job::new(VolumeJobKind::Backup, &volume, format!("Scheduled backup of {volume}"), raw)
                .scheduled()
                .on_end(end)
                .run(q, work, move |d| {
                    let registry = plan.target.registry.trim();
                    if !registry.is_empty() && !registry.starts_with("localhost") {
                        return Err(REGISTRY_DENIED.to_string());
                    }
                    let record = backup_record(&volume, BackupOrigin::Schedule, "", plan.compression, &encryption, &plan.target, capture, raw);
                    let result = where_saved(&record);
                    store_backup(&mut d.recovery, record, &encryption);
                    Ok(format!("{result}{}", removed(prune_backups(&mut d.recovery, &volume, plan.retention), "backup")))
                })
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archives_shrink_when_compressed_and_grow_when_encrypted() {
        assert_eq!(archive_bytes(1000, BackupCompression::None, EncryptionKind::None), 1000);
        assert_eq!(archive_bytes(1000, BackupCompression::Gzip, EncryptionKind::None), 550);
        assert!(archive_bytes(1000, BackupCompression::Gzip, EncryptionKind::Passphrase) > 550);
        assert_eq!(extension(BackupCompression::Gzip, EncryptionKind::Recipient), ".tar.gz.age");
        assert_eq!(extension(BackupCompression::None, EncryptionKind::None), ".tar");
    }

    #[test]
    fn a_lock_opens_with_its_secret_only() {
        assert!(Lock::Open.accepts(""));
        assert!(Lock::Passphrase("correct horse".into()).accepts("correct horse"));
        assert!(!Lock::Passphrase("correct horse".into()).accepts("wrong"));
        assert!(Lock::Key.accepts("AGE-SECRET-KEY-1ABC"));
        assert!(!Lock::Key.accepts("passphrase"));
    }

    #[test]
    fn the_cleanup_text_counts() {
        assert_eq!(removed(0, "backup"), "");
        assert_eq!(removed(1, "backup"), "; removed 1 old backup");
        assert_eq!(removed(3, "save point"), "; removed 3 old save points");
    }
}
