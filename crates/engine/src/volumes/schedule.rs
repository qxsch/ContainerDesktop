//! Running the schedules: due plans become jobs, and every run applies retention to what that plan created.

use super::jobs::{is_cancelled, JobCtx};
use super::policy::{self, Item};
use super::{util, vol, Env, Volumes};
use crate::client::Engine;
use anyhow::{anyhow, Result};
use cd_models::{BackupOrigin, BackupRequest, EncryptionSpec, PlanKind, SavePointKind, VolumeJobKind, VolumePolicy};

/// Marks a plan as running until the job that runs it is done (or was never started).
struct PlanGuard {
    env: Env,
    volume: String,
    kind: PlanKind,
}

impl Drop for PlanGuard {
    fn drop(&mut self) {
        self.env.svc.mark_plan(&self.env.scope, &self.volume, self.kind, false);
    }
}

/// What a scheduled backup does: scheduled runs cannot ask for a passphrase, so they encrypt to a public key.
pub fn backup_request(policy: &VolumePolicy) -> BackupRequest {
    let recipient = policy.backups.recipient.trim();
    BackupRequest {
        volume: policy.volume.clone(),
        note: "Scheduled backup".to_string(),
        compression: policy.backups.compression,
        encryption: if recipient.is_empty() { EncryptionSpec::None } else { EncryptionSpec::Recipient { recipient: recipient.to_string() } },
        target: policy.backups.target.clone(),
        quiesce: policy.quiesce.clone(),
    }
}

impl Env {
    /// Starts one run of a plan as a job: a save point or a backup of the volume, then retention.
    pub fn run_plan(&self, volume: &str, kind: PlanKind, scheduled: bool) -> Result<String> {
        let policy = self.policy_view(volume)?.policy;
        if !self.svc.mark_plan(&self.scope, volume, kind, true) {
            return Err(anyhow!("This schedule is already running."));
        }
        let guard = PlanGuard { env: self.clone(), volume: volume.to_string(), kind };
        let (job_kind, title) = match kind {
            PlanKind::SavePoints => (VolumeJobKind::SavePoint, format!("Scheduled save point of {volume}")),
            PlanKind::Backups => (VolumeJobKind::Backup, format!("Scheduled backup of {volume}")),
        };
        self.svc.spawn(self, job_kind, volume, &title, scheduled, &[volume], move |env, ctx| async move {
            let _guard = guard;
            let outcome = match kind {
                PlanKind::SavePoints => env.scheduled_savepoint(&ctx, &policy).await,
                PlanKind::Backups => env.scheduled_backup(&ctx, &policy).await,
            };
            let cancelled = outcome.as_ref().err().is_some_and(is_cancelled);
            if let Err(e) = env.plan_finished(&policy.volume, kind, &outcome, cancelled) {
                ctx.warn(&format!("Cannot save the schedule's last result and next run: {e:#}"));
            }
            outcome
        })
    }

    async fn scheduled_savepoint(&self, ctx: &JobCtx, policy: &VolumePolicy) -> Result<String> {
        let point = self.take_savepoint(ctx, &policy.volume, SavePointKind::Scheduled, "Scheduled save point", &policy.quiesce).await?;
        ctx.phase("Applying retention");
        let points = self.savepoints().await?;
        let items: Vec<Item> = points.iter().filter(|p| p.source == policy.volume && p.kind == SavePointKind::Scheduled).map(|p| Item { id: p.id.clone(), created: p.created }).collect();
        for id in policy::expired(&items, &policy.savepoints.retention, util::now_secs(), &point.id) {
            if let Err(e) = self.delete_savepoint(&id).await {
                ctx.warn(&format!("An old save point was kept: {e}"));
            }
        }
        Ok(point.id)
    }

    async fn scheduled_backup(&self, ctx: &JobCtx, policy: &VolumePolicy) -> Result<String> {
        let record = self.create_backup(ctx, &backup_request(policy), BackupOrigin::Schedule).await?;
        ctx.phase("Applying retention");
        let store = self.store();
        let mine: Vec<_> = store.list()?.into_iter().filter(|r| r.origin == BackupOrigin::Schedule && r.volume == policy.volume).collect();
        let items: Vec<Item> = mine.iter().map(|r| Item { id: r.id.clone(), created: r.created }).collect();
        for id in policy::expired(&items, &policy.backups.retention, util::now_secs(), &record.id) {
            let registry = mine.iter().find(|r| r.id == id).map(|r| r.registry.clone()).unwrap_or_default();
            match self.delete_backup(&id) {
                Ok(()) if !registry.is_empty() => ctx.note(&format!("Removed an old backup; its copy in the registry ({registry}) stays.")),
                Ok(()) => {}
                Err(e) => ctx.warn(&format!("An old backup was kept: {e}")),
            }
        }
        Ok(record.id)
    }
}

impl Volumes {
    /// Starts every plan of this engine that is due. Called about once a minute while the app runs.
    pub async fn tick(&self, engine: &Engine) -> Result<()> {
        let env = self.ensure(engine).await;
        let views = env.policies()?;
        let now = util::now_secs();
        for view in views {
            for kind in [PlanKind::SavePoints, PlanKind::Backups] {
                let (enabled, status) = match kind {
                    PlanKind::SavePoints => (view.policy.savepoints.enabled, &view.savepoints),
                    PlanKind::Backups => (view.policy.backups.enabled, &view.backups),
                };
                if !policy::is_due(enabled, status, now) {
                    continue;
                }
                match vol::exists(engine, &view.policy.volume).await {
                    Ok(true) => {}
                    Ok(false) => {
                        env.plan_failed_early(&view.policy.volume, kind, "The volume does not exist any more.")?;
                        continue;
                    }
                    // The engine did not answer; try again at the next tick.
                    Err(e) => {
                        eprintln!("Cannot check volume {} for scheduled work: {e:#}", view.policy.volume);
                        continue;
                    }
                }
                // Busy volumes and plans that are already running simply wait for the next tick.
                if !self.0.jobs.locked(&env.scope, &view.policy.volume) {
                    if let Err(e) = env.run_plan(&view.policy.volume, kind, true) {
                        eprintln!("Cannot start scheduled work on {}: {e:#}", view.policy.volume);
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cd_models::BackupCompression;

    #[test]
    fn scheduled_backups_encrypt_to_the_public_key_and_never_to_a_passphrase() {
        let mut policy = VolumePolicy::new("data");
        assert_eq!(backup_request(&policy).encryption, EncryptionSpec::None);
        policy.backups.recipient = "  age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p ".into();
        policy.backups.compression = BackupCompression::None;
        let request = backup_request(&policy);
        assert_eq!(request.encryption, EncryptionSpec::Recipient { recipient: "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p".into() });
        assert_eq!((request.volume.as_str(), request.compression), ("data", BackupCompression::None));
        assert!(request.target.local && request.quiesce.is_live());
    }
}
