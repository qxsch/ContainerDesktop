//! Schedules and retention: what is stored, when a plan is due, and which items retention may remove.

use super::{util, Env};
use anyhow::{anyhow, Result};
use cd_models::{PlanKind, PlanStatus, PolicyView, Retention, VolumePolicy};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// A plan that is switched on starts this long afterwards, so a fresh app start does not begin with heavy work.
pub const FIRST_RUN_DELAY: i64 = 300;

/// One item retention looks at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub id: String,
    /// Unix seconds.
    pub created: i64,
}

/// The ids retention removes: the newest `keep_last` always stay; of the rest, everything when `max_age_days` is 0, else
/// what is at least that many days old. The caller passes only items the plan itself created.
pub fn expired(items: &[Item], retention: &Retention, now: i64, just_created: &str) -> Vec<String> {
    let mut newest_first: Vec<&Item> = items.iter().collect();
    // Timestamps have only second precision and ids are random. Never discard the copy we just made.
    newest_first.sort_by_key(|item| (item.id != just_created, std::cmp::Reverse(item.created), &item.id));
    newest_first
        .into_iter()
        .skip(retention.keep_last.max(1) as usize)
        .filter(|item| retention.max_age_days == 0 || now.saturating_sub(item.created) >= i64::from(retention.max_age_days) * 86_400)
        .map(|item| item.id.clone())
        .collect()
}

/// When a plan should run after the user changed it. A plan that stays on with the same interval keeps its due time.
pub fn next_after_edit(old: Option<(bool, u32)>, enabled: bool, every_hours: u32, status: &PlanStatus, now: i64) -> Option<i64> {
    if !enabled {
        return None;
    }
    if let (Some((true, every)), Some(next)) = (old, status.next_run) {
        if every == every_hours {
            return Some(next);
        }
    }
    let regular = status.last_ok.map(|t| t + i64::from(every_hours) * 3600);
    Some(regular.unwrap_or(now + FIRST_RUN_DELAY).max(now + FIRST_RUN_DELAY))
}

/// When to try again: after the interval on success; after a failure sooner, with growing pauses, but never later
/// than the interval.
pub fn next_after_run(every_hours: u32, ok: bool, failures: u32, now: i64) -> i64 {
    let interval = i64::from(every_hours) * 3600;
    if ok {
        now + interval
    } else {
        now + interval.min(3600i64 << failures.saturating_sub(1).min(3))
    }
}

pub fn is_due(enabled: bool, status: &PlanStatus, now: i64) -> bool {
    enabled && !status.running && status.next_run.is_some_and(|t| t <= now)
}

pub fn plan_enabled(policy: &VolumePolicy, kind: PlanKind) -> bool {
    match kind {
        PlanKind::SavePoints => policy.savepoints.enabled,
        PlanKind::Backups => policy.backups.enabled,
    }
}

pub fn plan_every(policy: &VolumePolicy, kind: PlanKind) -> u32 {
    match kind {
        PlanKind::SavePoints => policy.savepoints.every_hours,
        PlanKind::Backups => policy.backups.every_hours,
    }
}

pub fn status_mut(view: &mut PolicyView, kind: PlanKind) -> &mut PlanStatus {
    match kind {
        PlanKind::SavePoints => &mut view.savepoints,
        PlanKind::Backups => &mut view.backups,
    }
}

#[derive(Serialize, Deserialize, Default)]
struct File {
    policies: Vec<PolicyView>,
}

fn load_file(path: &Path) -> Result<Vec<PolicyView>> {
    let file: File = util::read_json(path)?;
    let mut seen = std::collections::HashSet::new();
    for view in &file.policies {
        let name = &view.policy.volume;
        view.policy.validate().map_err(|e| anyhow!("Invalid volume policy for {name} in {}: {e}", path.display()))?;
        if !seen.insert(name) {
            return Err(anyhow!("Duplicate volume policy for {name} in {}", path.display()));
        }
    }
    Ok(file.policies)
}

fn save_file(path: &Path, policies: &[PolicyView]) -> Result<()> {
    let mut policies = policies.to_vec();
    for view in &mut policies {
        view.savepoints.running = false;
        view.backups.running = false;
    }
    util::write_json(path, &File { policies })
}

impl Env {
    fn policy_path(&self) -> std::path::PathBuf {
        self.dir().join("policies.json")
    }

    fn with_running(&self, mut view: PolicyView) -> PolicyView {
        view.savepoints.running = self.svc.plan_running(&self.scope, &view.policy.volume, PlanKind::SavePoints);
        view.backups.running = self.svc.plan_running(&self.scope, &view.policy.volume, PlanKind::Backups);
        view
    }

    pub fn policies(&self) -> Result<Vec<PolicyView>> {
        let _guard = self.svc.files_lock();
        let mut list: Vec<PolicyView> = load_file(&self.policy_path())?.into_iter().map(|v| self.with_running(v)).collect();
        list.sort_by(|a, b| a.policy.volume.cmp(&b.policy.volume));
        Ok(list)
    }

    /// The policy of a volume, or the defaults (everything off) when it has none.
    pub fn policy_view(&self, volume: &str) -> Result<PolicyView> {
        let _guard = self.svc.files_lock();
        let found = load_file(&self.policy_path())?.into_iter().find(|v| v.policy.volume == volume);
        Ok(self.with_running(found.unwrap_or_else(|| PolicyView { policy: VolumePolicy::new(volume), ..Default::default() })))
    }

    pub fn policy_set(&self, mut policy: VolumePolicy) -> Result<PolicyView> {
        util::check_volume_name(&policy.volume)?;
        policy.backups.recipient = policy.backups.recipient.trim().to_string();
        policy.backups.target.registry = policy.backups.target.registry.trim().to_string();
        policy.validate().map_err(|e| anyhow!(e))?;
        if let Some(recipient) = Some(policy.backups.recipient.as_str()).filter(|r| !r.is_empty()) {
            recipient.parse::<age::x25519::Recipient>().map_err(|e| anyhow!("The age public key is not valid: {e}"))?;
        }
        let now = util::now_secs();
        let _guard = self.svc.files_lock();
        let path = self.policy_path();
        let mut list = load_file(&path)?;
        let index = list.iter().position(|v| v.policy.volume == policy.volume);
        let old = index.map(|i| list[i].clone());
        let mut view = old.clone().unwrap_or_default();
        view.policy = policy;
        for kind in [PlanKind::SavePoints, PlanKind::Backups] {
            let before = old.as_ref().map(|o| (plan_enabled(&o.policy, kind), plan_every(&o.policy, kind)));
            let (enabled, every) = (plan_enabled(&view.policy, kind), plan_every(&view.policy, kind));
            let status = status_mut(&mut view, kind);
            status.next_run = next_after_edit(before, enabled, every, status, now);
        }
        match index {
            Some(i) => list[i] = view.clone(),
            None => list.push(view.clone()),
        }
        save_file(&path, &list)?;
        if old.is_none_or(|v| v.policy.before_change != view.policy.before_change) {
            self.svc.reset_edit_window(&self.scope, &view.policy.volume);
        }
        Ok(self.with_running(view))
    }

    pub fn policy_delete(&self, volume: &str) -> Result<()> {
        let _guard = self.svc.files_lock();
        let path = self.policy_path();
        let mut list = load_file(&path)?;
        let before = list.len();
        list.retain(|v| v.policy.volume != volume);
        if list.len() != before {
            save_file(&path, &list)?;
            self.svc.reset_edit_window(&self.scope, volume);
        }
        Ok(())
    }

    /// Records how a run of a plan went and when the next one is due.
    pub(crate) fn plan_finished(&self, volume: &str, kind: PlanKind, outcome: &Result<String>, cancelled: bool) -> Result<()> {
        let now = util::now_secs();
        let _guard = self.svc.files_lock();
        let path = self.policy_path();
        let mut list = load_file(&path)?;
        let Some(view) = list.iter_mut().find(|v| v.policy.volume == volume) else { return Ok(()) };
        let enabled = plan_enabled(&view.policy, kind);
        let every = plan_every(&view.policy, kind);
        let status = status_mut(view, kind);
        status.last_run = Some(now);
        match outcome {
            Ok(_) => {
                status.last_ok = Some(now);
                status.last_error.clear();
                status.failures = 0;
            }
            Err(e) => {
                status.last_error = if cancelled { "Cancelled".to_string() } else { format!("{e:#}") };
                if !cancelled {
                    status.failures = status.failures.saturating_add(1);
                }
            }
        }
        status.next_run = enabled.then(|| next_after_run(every, outcome.is_ok(), status.failures, now));
        save_file(&path, &list)
    }

    /// Notes a failure that happened before a job could start (the volume is gone, say).
    pub(crate) fn plan_failed_early(&self, volume: &str, kind: PlanKind, message: &str) -> Result<()> {
        self.plan_finished(volume, kind, &Err(anyhow!("{message}")), false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn items(ages_days: &[i64], now: i64) -> Vec<Item> {
        ages_days.iter().enumerate().map(|(i, d)| Item { id: format!("item{i}"), created: now - d * 86_400 }).collect()
    }

    #[test]
    fn the_newest_items_always_stay_and_the_rest_go_by_count_or_age() {
        let now = 1_800_000_000;
        let all = items(&[0, 1, 2, 3, 10, 20], now);
        let by_count = Retention { keep_last: 3, max_age_days: 0 };
        assert_eq!(expired(&all, &by_count, now, "item0"), ["item3", "item4", "item5"]);
        let by_age = Retention { keep_last: 3, max_age_days: 15 };
        assert_eq!(expired(&all, &by_age, now, "item0"), ["item5"], "items beyond the newest 3 stay while younger than 15 days");
        let keep_all = Retention { keep_last: 10, max_age_days: 1 };
        assert!(expired(&all, &keep_all, now, "item0").is_empty(), "fewer items than keep_last: nothing is removed whatever their age");
        assert!(expired(&[], &by_count, now, "item0").is_empty());
        let one = Retention { keep_last: 0, max_age_days: 0 };
        assert_eq!(expired(&all, &one, now, "item0").len(), 5, "at least one item is always kept");
        assert_eq!(expired(&items(&[0, 0], now), &one, now, "item1"), ["item0"]);
        assert_eq!(expired(&items(&[0, 0], now), &one, now, "item0"), ["item1"]);
    }

    #[test]
    fn retention_does_not_depend_on_the_order_items_arrive_in() {
        let now = 1_800_000_000;
        let mut all = items(&[5, 0, 9, 2], now);
        let retention = Retention { keep_last: 2, max_age_days: 0 };
        let a = expired(&all, &retention, now, "item1");
        all.reverse();
        assert_eq!(expired(&all, &retention, now, "item1"), a);
        assert_eq!(a.len(), 2);
    }

    #[test]
    fn a_new_plan_starts_soon_and_an_unchanged_plan_keeps_its_time() {
        let now = 1_000_000;
        let fresh = PlanStatus::default();
        assert_eq!(next_after_edit(None, true, 24, &fresh, now), Some(now + FIRST_RUN_DELAY));
        assert_eq!(next_after_edit(None, false, 24, &fresh, now), None);
        let ran = PlanStatus { last_ok: Some(now - 3600), next_run: Some(now + 7200), ..Default::default() };
        assert_eq!(next_after_edit(Some((true, 3)), true, 3, &ran, now), Some(now + 7200));
        assert_eq!(next_after_edit(Some((true, 3)), true, 6, &ran, now), Some(now - 3600 + 6 * 3600), "a new interval counts from the last success");
        assert_eq!(next_after_edit(Some((false, 3)), true, 3, &ran, now), Some(now - 3600 + 3 * 3600));
        let stale = PlanStatus { last_ok: Some(now - 100 * 3600), ..Default::default() };
        assert_eq!(next_after_edit(Some((false, 24)), true, 24, &stale, now), Some(now + FIRST_RUN_DELAY), "overdue plans run soon, not instantly");
    }

    #[test]
    fn failures_retry_sooner_with_growing_pauses_but_not_beyond_the_interval() {
        let now = 1_000_000;
        assert_eq!(next_after_run(24, true, 0, now), now + 24 * 3600);
        assert_eq!(next_after_run(24, false, 1, now), now + 3600);
        assert_eq!(next_after_run(24, false, 2, now), now + 2 * 3600);
        assert_eq!(next_after_run(24, false, 3, now), now + 4 * 3600);
        assert_eq!(next_after_run(24, false, 50, now), now + 8 * 3600);
        assert_eq!(next_after_run(2, false, 50, now), now + 2 * 3600);
    }

    #[test]
    fn plans_are_due_only_when_on_idle_and_their_time_has_come() {
        let status = PlanStatus { next_run: Some(100), ..Default::default() };
        assert!(is_due(true, &status, 100));
        assert!(!is_due(true, &status, 99));
        assert!(!is_due(false, &status, 200));
        assert!(!is_due(true, &PlanStatus { running: true, ..status.clone() }, 200));
        assert!(!is_due(true, &PlanStatus::default(), 200));
    }

    #[test]
    fn schedules_survive_a_restart_and_unreadable_policies_never_disable_protection() {
        let dir = std::env::temp_dir().join(format!("cd-policy-{}", util::new_id()));
        let path = dir.join("policies.json");
        assert!(load_file(&path).unwrap().is_empty());
        let mut view = PolicyView { policy: VolumePolicy::new("data"), ..Default::default() };
        view.savepoints.running = true;
        view.backups.last_error = "boom".into();
        save_file(&path, &[view]).unwrap();
        let loaded = load_file(&path).unwrap();
        assert_eq!(loaded.len(), 1);
        assert!(!loaded[0].savepoints.running, "running is never persisted");
        assert_eq!(loaded[0].backups.last_error, "boom");
        for broken in ["{ not json", "{}"] {
            std::fs::write(&path, broken).unwrap();
            assert!(load_file(&path).is_err());
            assert!(load_file(&path).is_err(), "an error must not move the damaged file out of the way");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), broken);
        }
        assert!(load_file(&dir).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
