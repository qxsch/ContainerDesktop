//! Demo backend for volume recovery and backups: save points, backups, schedules and the jobs that make them. It all lives
//! in memory, and jobs play out over a few seconds through `events::VOLUME_JOB` like the real backend's.

mod jobs;
mod starts;

use crate::demo::{arg_str, emit, ok, rnd, with, Demo, DemoEngine};
use crate::demo_extra::{copy_volume_tree, drop_volume_tree};
use cd_models::*;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use wasm_bindgen::JsValue;

const MB: u64 = 1_000_000;
const HOUR: i64 = 3600;
const DAY: i64 = 24 * HOUR;
/// Opens the encrypted demo backup; any other passphrase makes the restore fail, which shows a failed job.
const DEMO_PASSPHRASE: &str = "demo-passphrase";
const REGISTRY_DENIED: &str = "The registry refused the upload. Check login and write access in Images → Registries.";

pub(crate) struct State {
    engine: DemoEngine,
    points: Vec<SavePoint>,
    backups: Vec<BackupRecord>,
    /// Passphrases of backups made in this demo session, so a wrong one can fail. Never leaves this module.
    secrets: HashMap<String, String>,
    policies: HashMap<String, PolicyView>,
    jobs: Vec<VolumeJob>,
    cancelled: HashSet<String>,
    last_edit: HashMap<String, i64>,
}

fn state<R>(f: impl FnOnce(&mut State) -> R) -> R {
    with(|d| f(&mut d.recovery))
}

// ---------------------------------------------------------------- time and ids

fn now_ms() -> i64 {
    js_sys::Date::now() as i64
}

fn now_secs() -> i64 {
    now_ms() / 1000
}

fn iso(secs: i64) -> String {
    js_sys::Date::new(&JsValue::from_f64(secs as f64 * 1000.0)).to_iso_string().as_string().unwrap_or_default()
}

fn hex(len: usize) -> String {
    (0..len).map(|_| char::from_digit((rnd() * 16.0) as u32 % 16, 16).unwrap_or('0')).collect()
}

/// `20261004-0930`, for file names and registry tags.
fn stamp() -> String {
    let d = js_sys::Date::new_0();
    format!("{:04}{:02}{:02}-{:02}{:02}", d.get_full_year(), d.get_month() + 1, d.get_date(), d.get_hours(), d.get_minutes())
}

fn arg<T: DeserializeOwned>(args: &Value, key: &str) -> Result<T, String> {
    serde_json::from_value(args.get(key).cloned().unwrap_or(Value::Null)).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------- seed data

fn capture(consistency: Consistency, flushed: bool, containers: &[&str]) -> CaptureInfo {
    CaptureInfo { consistency, flushed, containers: containers.iter().map(|c| c.to_string()).collect() }
}

fn seed_point(id: &str, source: &str, kind: SavePointKind, age: i64, note: &str, capture: CaptureInfo, mb: u64) -> SavePoint {
    SavePoint { id: id.into(), volume: format!("cdsp-{id}"), source: source.into(), kind, created: now_secs() - age, note: note.into(), capture, source_exists: true, size: Some(mb * MB) }
}

impl State {
    pub(crate) fn seed(engine: DemoEngine) -> State {
        let now = now_secs();
        let points = vec![
            seed_point("b81d02e4a6c97f35", "shop_pgdata", SavePointKind::Scheduled, 2 * HOUR, "", capture(Consistency::Paused, true, &["shop-db-1"]), 609),
            seed_point("7c40e9d1f3a2b568", "shop_redis", SavePointKind::Manual, 5 * HOUR, "Flushed with redis-cli save", capture(Consistency::Paused, true, &["shop-redis-1"]), 11),
            seed_point("3f9a1c7e5b2d8046", "shop_pgdata", SavePointKind::Manual, DAY + 3 * HOUR, "Before the schema migration", capture(Consistency::Live, false, &[]), 612),
            seed_point("e46a90c2d71b5f83", "shop_pgdata", SavePointKind::BeforeRestore, 3 * DAY, "Taken before restoring a backup", capture(Consistency::Stopped, false, &["shop-db-1"]), 598),
            seed_point("d2f6a8031b9e4c75", "legacy_uploads", SavePointKind::Manual, 9 * DAY, "Last copy before the cleanup", capture(Consistency::Idle, false, &[]), 148),
        ]
        .into_iter()
        .map(|mut p| {
            p.source_exists = p.source != "legacy_uploads";
            p
        })
        .collect();

        let backups = vec![
            BackupRecord {
                id: "bk-5d2e7f48".into(),
                volume: "shop_pgdata".into(),
                created: now - 4 * DAY,
                origin: BackupOrigin::Schedule,
                compression: BackupCompression::Gzip,
                capture: capture(Consistency::Paused, true, &["shop-db-1"]),
                bytes: 298 * MB,
                raw_bytes: 612 * MB,
                sha256: "5d2e".repeat(16),
                local: false,
                registry: "ghcr.io/acme/volume-backups:shop_pgdata-20261001-0200".into(),
                context: engine.context().name,
                ..Default::default()
            },
            BackupRecord {
                id: "bk-3a91c0e7".into(),
                volume: "shop_pgdata".into(),
                created: now - 3 * DAY,
                note: format!("Encrypted with the passphrase {DEMO_PASSPHRASE} (demo only)"),
                compression: BackupCompression::Gzip,
                encryption: EncryptionKind::Passphrase,
                capture: capture(Consistency::Stopped, false, &["shop-db-1"]),
                bytes: 301 * MB,
                raw_bytes: 612 * MB,
                sha256: "3a91".repeat(16),
                local: true,
                context: engine.context().name,
                ..Default::default()
            },
        ];
        // The backup plan keeps failing because the registry refuses the upload, so a failed run shows in the tab.
        let mut policy = VolumePolicy::new("shop_pgdata");
        policy.savepoints = SavePointPlan { enabled: true, every_hours: 24, retention: Retention { keep_last: 7, max_age_days: 30 } };
        policy.backups = BackupPlan {
            enabled: true,
            every_hours: 24,
            retention: Retention { keep_last: 5, max_age_days: 0 },
            compression: BackupCompression::Gzip,
            recipient: String::new(),
            target: BackupTarget { local: true, registry: "ghcr.io/acme/volume-backups".into() },
        };
        policy.before_change = BeforeChange { enabled: true, keep: 5 };
        policy.quiesce = QuiesceSpec {
            mode: QuiesceMode::Pause,
            hooks: vec![QuiesceHook { container: "shop-db-1".into(), before: "psql -U postgres -c CHECKPOINT".into(), after: String::new() }],
        };
        let view = PolicyView {
            policy,
            savepoints: PlanStatus { last_run: Some(now - 2 * HOUR), last_ok: Some(now - 2 * HOUR), next_run: Some(now + 22 * HOUR), ..Default::default() },
            backups: PlanStatus { last_run: Some(now - HOUR), last_ok: Some(now - 4 * DAY), last_error: REGISTRY_DENIED.into(), next_run: Some(now + 23 * HOUR), running: false, failures: 3 },
        };
        State {
            engine,
            points,
            backups,
            secrets: HashMap::from([("bk-3a91c0e7".to_string(), DEMO_PASSPHRASE.to_string())]),
            policies: HashMap::from([("shop_pgdata".to_string(), view)]),
            jobs: Vec::new(),
            cancelled: HashSet::new(),
            last_edit: HashMap::new(),
        }
    }

    pub(crate) fn seed_volumes(&self) -> Vec<VolumeSummary> {
        self.points.iter().map(|p| managed_volume(&p.volume, p.size.unwrap_or(0), p.created)).collect()
    }
}

fn managed_volume(name: &str, size: u64, created: i64) -> VolumeSummary {
    VolumeSummary {
        name: name.into(),
        driver: "local".into(),
        mountpoint: format!("/var/lib/docker/volumes/{name}/_data"),
        created: iso(created),
        size: Some(size),
        ref_count: Some(0),
        compose_project: None,
        managed: true,
    }
}

// ---------------------------------------------------------------- volumes and their users

fn volume_exists(name: &str) -> bool {
    with(|d| d.volumes.iter().any(|v| v.name == name && !v.managed))
}

fn volume_size(name: &str) -> u64 {
    with(|d| d.volumes.iter().find(|v| v.name == name).and_then(|v| v.size).unwrap_or(0))
}

fn add_volume(d: &mut Demo, name: &str, size: u64, managed: bool) -> Result<(), String> {
    if d.volumes.iter().any(|v| v.name == name) {
        return Err(format!("A volume named {name} already exists. Nothing was overwritten."));
    }
    let volume = VolumeSummary { managed, ..managed_volume(name, size, now_secs()) };
    d.volumes.push(volume);
    Ok(())
}

/// Containers that mount a demo volume, and whether read-only.
fn mounts(volume: &str) -> &'static [(&'static str, bool)] {
    match volume {
        "shop_pgdata" => &[("shop-db-1", false)],
        "shop_redis" => &[("shop-redis-1", false)],
        "monitoring_prometheus" => &[("prometheus", false), ("grafana", true)],
        "monitoring_grafana" => &[("grafana", false)],
        _ => &[],
    }
}

fn users_of(volume: &str) -> Vec<VolumeUser> {
    with(|d| {
        mounts(volume)
            .iter()
            .filter_map(|(name, read_only)| d.containers.iter().find(|c| c.name == *name).map(|c| (c, *read_only)))
            .map(|(c, read_only)| VolumeUser { id: c.id.clone(), name: c.name.clone(), image: c.image.clone(), state: c.state.clone(), running: c.is_running(), read_only })
            .collect()
    })
}

/// Running containers that can write to the volume: the ones a quiesce acts on.
fn writer_names(volume: &str) -> Vec<String> {
    users_of(volume).into_iter().filter(VolumeUser::writer).map(|u| u.name).collect()
}

/// What a copy taken under `spec` can claim about its consistency.
fn capture_of(spec: &QuiesceSpec, writers: &[String]) -> CaptureInfo {
    if writers.is_empty() {
        return CaptureInfo { consistency: Consistency::Idle, ..Default::default() };
    }
    let flushed = writers.iter().all(|name| spec.hooks.iter().any(|h| h.container == *name && !h.before.trim().is_empty()));
    let consistency = match spec.mode {
        QuiesceMode::None => return CaptureInfo::default(),
        QuiesceMode::Pause => Consistency::Paused,
        QuiesceMode::Stop => Consistency::Stopped,
    };
    CaptureInfo { consistency, flushed, containers: writers.to_vec() }
}

fn new_point(volume: &str, kind: SavePointKind, note: &str, capture: CaptureInfo, size: u64) -> SavePoint {
    let id = hex(16);
    SavePoint { volume: format!("cdsp-{id}"), id, source: volume.into(), kind, created: now_secs(), note: note.into(), capture, source_exists: true, size: Some(size) }
}

fn store_point(d: &mut Demo, point: SavePoint) -> Result<(), String> {
    add_volume(d, &point.volume, point.size.unwrap_or(0), true)?;
    copy_volume_tree(d.recovery.engine, &point.source, &point.volume, false);
    d.recovery.points.insert(0, point);
    Ok(())
}

fn remove_point(d: &mut Demo, id: &str) -> Option<SavePoint> {
    let at = d.recovery.points.iter().position(|p| p.id == id)?;
    let point = d.recovery.points.remove(at);
    if point.kind == SavePointKind::BeforeEdit {
        d.recovery.last_edit.remove(&point.source);
    }
    d.volumes.retain(|v| v.name != point.volume);
    drop_volume_tree(d.recovery.engine, &point.volume);
    Some(point)
}

fn automatic(d: &mut Demo, name: &str, kind: SavePointKind, capture: CaptureInfo) -> Result<(), String> {
    let size = d.volumes.iter().find(|v| v.name == name && !v.managed).ok_or("That volume no longer exists.")?.size.unwrap_or(0);
    store_point(d, new_point(name, kind, "", capture, size))?;
    let keep = d.recovery.policies.get(name).map_or(5, |p| p.policy.before_change.keep.max(1));
    let remove: Vec<_> = d.recovery.points.iter().filter(|p| p.source == name && p.kind.automatic()).skip(keep as usize).map(|p| p.id.clone()).collect();
    for id in remove {
        remove_point(d, &id);
    }
    Ok(())
}

pub(crate) fn before_edit(name: &str) -> Result<(), String> {
    let capture = capture_of(&QuiesceSpec::default(), &writer_names(name));
    with(|d| {
        let s = &d.recovery;
        if s.jobs.iter().any(|j| j.running() && j.volume == name) {
            return Err(format!("{name} is busy; wait for the volume operation to finish."));
        }
        if s.policies.get(name).is_some_and(|p| p.policy.before_change.enabled) && !s.last_edit.get(name).is_some_and(|t| now_secs() - t < 600) {
            automatic(d, name, SavePointKind::BeforeEdit, capture)?;
            d.recovery.last_edit.insert(name.into(), now_secs());
        }
        Ok(())
    })
}

pub(crate) fn remove(name: &str) -> Result<(), String> {
    with(|d| {
        let volume = d.volumes.iter().find(|v| v.name == name && !v.managed).ok_or("That volume does not exist.")?;
        if volume.ref_count.unwrap_or(0) > 0 || d.recovery.jobs.iter().any(|j| j.running() && j.volume == name) {
            return Err(format!("{name} is in use."));
        }
        if d.recovery.policies.get(name).is_some_and(|p| p.policy.before_change.enabled) {
            automatic(d, name, SavePointKind::BeforeDelete, capture(Consistency::Idle, false, &[]))?;
        }
        d.volumes.retain(|v| v.name != name);
        d.recovery.last_edit.remove(name);
        drop_volume_tree(d.recovery.engine, name);
        Ok(())
    })
}

/// The ids retention removes from `items` (created, id), newest first: the newest `keep_last` stay, older ones go once
/// they are past `max_age_days` (immediately when that is 0).
fn expired(items: &[(i64, String)], retention: Retention, now: i64) -> Vec<String> {
    items
        .iter()
        .skip(retention.keep_last.max(1) as usize)
        .filter(|(created, _)| retention.max_age_days == 0 || now - created > i64::from(retention.max_age_days) * DAY)
        .map(|(_, id)| id.clone())
        .collect()
}

fn registry_reference(registry: &str, volume: &str, stamp: &str) -> String {
    format!("{}:{volume}-{stamp}", registry.trim())
}

// ---------------------------------------------------------------- policies

fn policy_view(volume: &str) -> PolicyView {
    state(|s| s.policies.get(volume).cloned()).unwrap_or_else(|| PolicyView { policy: VolumePolicy::new(volume), ..Default::default() })
}

fn set_policy(policy: VolumePolicy) -> Result<PolicyView, String> {
    policy.validate()?;
    let now = now_secs();
    Ok(state(|s| {
        let old = s.policies.remove(&policy.volume).unwrap_or_default();
        if old.policy.before_change != policy.before_change {
            s.last_edit.remove(&policy.volume);
        }
        let view = PolicyView {
            savepoints: PlanStatus { next_run: policy.savepoints.enabled.then(|| now + i64::from(policy.savepoints.every_hours) * HOUR), ..old.savepoints },
            backups: PlanStatus { next_run: policy.backups.enabled.then(|| now + i64::from(policy.backups.every_hours) * HOUR), ..old.backups },
            policy,
        };
        s.policies.insert(view.policy.volume.clone(), view.clone());
        view
    }))
}

fn keypair() -> KeyPair {
    // The bech32 alphabet, which is what age keys use.
    const ALPHABET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let pick = |n: usize| (0..n).map(|_| char::from(ALPHABET[(rnd() * ALPHABET.len() as f64) as usize % ALPHABET.len()])).collect::<String>();
    KeyPair { recipient: format!("age1{}", pick(58)), identity: Secret::new(format!("AGE-SECRET-KEY-1{}", pick(58).to_uppercase())) }
}

fn downloads() -> String {
    if crate::platform::is_mac() { "/Users/demo/Downloads".into() } else { r"C:\Users\demo\Downloads".into() }
}

fn backup_dir() -> String {
    if crate::platform::is_mac() {
        "/Users/demo/Library/Application Support/ContainerDesktop/backups".into()
    } else {
        r"C:\Users\demo\AppData\Roaming\ContainerDesktop\backups".into()
    }
}

pub fn handle(cmd: &str, args: &Value) -> Result<String, String> {
    match cmd {
        "volume_users" => ok(users_of(&arg_str(args, "volume"))),
        "volume_jobs" => ok(state(|s| {
            let mut jobs = s.jobs.clone();
            jobs.sort_by(|a, b| b.started_ms.cmp(&a.started_ms));
            jobs
        })),
        "volume_job_cancel" => {
            let id = arg_str(args, "id");
            state(|s| {
                if s.jobs.iter().any(|j| j.id == id && j.running()) {
                    s.cancelled.insert(id);
                }
            });
            ok(())
        }
        "volume_job_dismiss" => {
            let id = arg_str(args, "id");
            state(|s| s.jobs.retain(|j| j.id != id || j.running()));
            ok(())
        }
        "volume_clone" => starts::clone(arg(args, "request")?).and_then(ok),
        "volume_savepoint_create" => starts::savepoint(arg(args, "request")?).and_then(ok),
        "volume_restore" => starts::restore(arg(args, "request")?).and_then(ok),
        "volume_export" => starts::export(arg(args, "request")?).and_then(ok),
        "volume_backup_create" => starts::backup(arg(args, "request")?).and_then(ok),
        "volume_policy_run" => starts::run_plan(&arg_str(args, "volume"), arg(args, "plan")?).and_then(ok),
        "volume_savepoints" => {
            let names: HashSet<String> = with(|d| d.volumes.iter().filter(|v| !v.managed).map(|v| v.name.clone()).collect());
            ok(state(|s| {
                for p in s.points.iter_mut() {
                    p.source_exists = names.contains(&p.source);
                }
                let mut points = s.points.clone();
                points.sort_by(|a, b| b.created.cmp(&a.created));
                points
            }))
        }
        "volume_savepoint_delete" => match with(|d| remove_point(d, &arg_str(args, "id"))) {
            Some(_) => {
                emit(cd_models::events::CHANGED, &());
                ok(())
            }
            None => Err("That save point no longer exists.".to_string()),
        },
        "volume_backups" => ok(state(|s| {
            let mut backups = s.backups.clone();
            backups.sort_by(|a, b| b.created.cmp(&a.created));
            backups
        })),
        "volume_backup_delete" => {
            let id = arg_str(args, "id");
            match state(|s| s.backups.iter().position(|b| b.id == id).map(|i| {
                s.secrets.remove(&id);
                drop_volume_tree(s.engine, &format!("backup:{id}"));
                s.backups.remove(i)
            })) {
                Some(_) => ok(()),
                None => Err("That backup no longer exists.".to_string()),
            }
        }
        "volume_backup_dir" => ok(backup_dir()),
        "volume_policies" => ok(state(|s| s.policies.values().cloned().collect::<Vec<_>>())),
        "volume_policy_get" => ok(policy_view(&arg_str(args, "volume"))),
        "volume_policy_set" => set_policy(arg(args, "policy")?).and_then(ok),
        "volume_policy_delete" => {
            let volume = arg_str(args, "volume");
            state(|s| {
                s.policies.remove(&volume);
                s.last_edit.remove(&volume);
            });
            ok(())
        }
        "volume_keypair" => ok(keypair()),
        other => Err(format!("demo: unknown command {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hook(container: &str, before: &str) -> QuiesceHook {
        QuiesceHook { container: container.into(), before: before.into(), after: String::new() }
    }

    #[test]
    fn a_copy_claims_only_what_happened_to_the_writers() {
        let db = vec!["shop-db-1".to_string()];
        let live = QuiesceSpec::default();
        assert_eq!(capture_of(&live, &db).consistency, Consistency::Live);
        assert_eq!(capture_of(&live, &[]).consistency, Consistency::Idle);
        let paused = QuiesceSpec { mode: QuiesceMode::Pause, hooks: vec![hook("shop-db-1", "sync")] };
        let capture = capture_of(&paused, &db);
        assert!(capture.flushed && capture.application_consistent());
        let unflushed = QuiesceSpec { mode: QuiesceMode::Pause, hooks: Vec::new() };
        assert!(!capture_of(&unflushed, &db).application_consistent());
        assert_eq!(capture_of(&QuiesceSpec { mode: QuiesceMode::Stop, hooks: Vec::new() }, &db).consistency, Consistency::Stopped);
    }

    #[test]
    fn retention_keeps_the_newest_and_the_young() {
        let items: Vec<(i64, String)> = (0..5).map(|i| (1_000_000 - i * DAY, format!("p{i}"))).collect();
        let now = 1_000_000;
        assert_eq!(expired(&items, Retention { keep_last: 3, max_age_days: 0 }, now), ["p3", "p4"]);
        assert_eq!(expired(&items, Retention { keep_last: 3, max_age_days: 3 }, now), ["p4"]);
        assert!(expired(&items, Retention { keep_last: 9, max_age_days: 0 }, now).is_empty());
        assert_eq!(expired(&items, Retention { keep_last: 0, max_age_days: 0 }, now).len(), 4);
    }

    #[test]
    fn a_registry_without_a_tag_gets_one() {
        assert_eq!(registry_reference("ghcr.io/me/backups", "data", "20261004-0930"), "ghcr.io/me/backups:data-20261004-0930");
        assert_eq!(registry_reference("localhost:5000/backups", "data", "x"), "localhost:5000/backups:data-x");
    }
}
