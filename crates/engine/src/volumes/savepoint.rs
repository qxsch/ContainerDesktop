//! Save points and clones: copies of a volume that stay inside the engine.
//!
//! A save point is a volume named `cdsp-<id>` with the facts about it in its labels (which cannot change afterwards), so
//! the engine itself is the list of save points and every engine has its own.

use super::jobs::JobCtx;
use super::policy::{self, Item};
use super::runner::{self, bind, COPY_SCRIPT};
use super::{is_managed, quiesce, util, vol, Env};
use anyhow::{anyhow, Result};
use bollard::models::Volume;
use cd_models::{labels as l, CaptureInfo, CloneRequest, Consistency, Retention, SavePoint, SavePointKind};
use std::collections::{HashMap, HashSet};

pub fn volume_name(id: &str) -> String {
    format!("cdsp-{id}")
}

fn clip(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

pub fn encode(id: &str, source: &str, kind: SavePointKind, created: i64, note: &str, capture: &CaptureInfo) -> HashMap<String, String> {
    let mut labels = HashMap::new();
    labels.insert(l::SAVEPOINT.to_string(), "1".to_string());
    labels.insert(l::ID.to_string(), id.to_string());
    labels.insert(l::SOURCE.to_string(), source.to_string());
    labels.insert(l::KIND.to_string(), kind.key().to_string());
    labels.insert(l::CREATED.to_string(), created.to_string());
    labels.insert(l::NOTE.to_string(), clip(note.trim(), 200));
    labels.insert(l::CONSISTENCY.to_string(), capture.consistency.key().to_string());
    labels.insert(l::FLUSHED.to_string(), capture.flushed.to_string());
    labels.insert(l::QUIESCED.to_string(), clip(&capture.containers.join(","), 500));
    labels
}

/// Reads a save point back from the labels of its volume. Volumes that only look similar (a name without the marker
/// label, a label on a differently named volume) are not save points and are never touched as such.
pub fn decode(name: &str, labels: &HashMap<String, String>) -> Option<SavePoint> {
    if !labels.contains_key(l::SAVEPOINT) {
        return None;
    }
    let id = name.strip_prefix("cdsp-").filter(|id| util::is_id(id))?;
    if labels.get(l::ID).map(String::as_str) != Some(id) {
        return None;
    }
    let get = |key: &str| labels.get(key).cloned().unwrap_or_default();
    Some(SavePoint {
        id: id.to_string(),
        volume: name.to_string(),
        source: get(l::SOURCE),
        kind: SavePointKind::from_key(&get(l::KIND)),
        created: get(l::CREATED).parse().unwrap_or_default(),
        note: get(l::NOTE),
        capture: CaptureInfo {
            consistency: Consistency::from_key(&get(l::CONSISTENCY)),
            flushed: get(l::FLUSHED) == "true",
            containers: get(l::QUIESCED).split(',').filter(|c| !c.is_empty()).map(str::to_string).collect(),
        },
        source_exists: false,
        size: None,
    })
}

/// How the copy script is told to check its result: a live source may change while it is copied, so only a copy of a
/// source nobody was writing is held to an exact entry count.
pub fn verify_arg(capture: &CaptureInfo) -> &'static str {
    if capture.consistency == Consistency::Live {
        "live"
    } else {
        "verify"
    }
}

impl Env {
    // Docker sets immutable labels at creation. Keep incomplete copies out of the catalog until the helper succeeds.
    fn pending_points(&self) -> Result<HashMap<String, String>> {
        util::read_json(&self.dir().join("pending-points.json"))
    }

    fn mark_pending(&self, id: &str, job: Option<&str>) -> Result<()> {
        let _guard = self.svc.files_lock();
        let mut pending = self.pending_points()?;
        if let Some(job) = job {
            if pending.insert(id.to_string(), job.to_string()).is_some() {
                return Err(anyhow!("Save point {id} is already in progress."));
            }
        } else {
            pending.remove(id);
        }
        util::write_json(&self.dir().join("pending-points.json"), &pending)
    }

    pub(super) async fn discard_incomplete(&self) -> Result<()> {
        for (id, job) in self.pending_points()? {
            if !util::is_id(&id) || !util::is_id(&job) {
                return Err(anyhow!("Invalid pending save point in {}.", self.dir().display()));
            }
            vol::remove_created(&self.engine, &volume_name(&id), &job).await?;
            self.mark_pending(&id, None)?;
        }
        Ok(())
    }

    /// Save points of this engine, newest first.
    pub async fn savepoints(&self) -> Result<Vec<SavePoint>> {
        let all = vol::list_all(&self.engine).await?;
        let pending = self.pending_points()?;
        let user_volumes: HashSet<&str> = all.iter().filter(|v| !is_managed(&v.name, &v.labels)).map(|v| v.name.as_str()).collect();
        let mut points: Vec<SavePoint> = all
            .iter()
            .filter_map(|v| {
                let mut point = decode(&v.name, &v.labels)?;
                if pending.contains_key(&point.id) {
                    return None;
                }
                point.source_exists = user_volumes.contains(point.source.as_str());
                Some(point)
            })
            .collect();
        points.sort_by(|a, b| b.created.cmp(&a.created).then_with(|| b.id.cmp(&a.id)));
        Ok(points)
    }

    pub(super) async fn checked_point(&self, id: &str) -> Result<(SavePoint, Volume)> {
        if !util::is_id(id) {
            return Err(anyhow!("That is not a save point id."));
        }
        let name = volume_name(id);
        let found = vol::require(&self.engine, &name).await?;
        let mut point = decode(&found.name, &found.labels).ok_or_else(|| anyhow!("That save point no longer exists."))?;
        if self.pending_points()?.contains_key(id) {
            return Err(anyhow!("This save point is not complete."));
        }
        point.source_exists = !point.source.is_empty() && vol::exists(&self.engine, &point.source).await?;
        Ok((point, found))
    }

    pub async fn delete_savepoint(&self, id: &str) -> Result<()> {
        let (point, volume) = self.checked_point(id).await?;
        let _guard = self.svc.0.jobs.reserve(&self.scope, &point.volume)?;
        if !quiesce::users(&self.engine, &point.volume).await?.is_empty() {
            return Err(anyhow!("A container still uses this save point."));
        }
        vol::recheck(&self.engine, &volume).await?;
        let options = bollard::query_parameters::RemoveVolumeOptionsBuilder::default().force(false).build();
        self.engine.docker().remove_volume(&point.volume, Some(options)).await.map_err(|e| anyhow!("The save point could not be removed: {e}"))?;
        if point.kind == SavePointKind::BeforeEdit {
            self.svc.reset_edit_window(&self.scope, &point.source);
        }
        Ok(())
    }

    /// Copies `source` into a new save point. Containers are frozen or stopped first when `spec` says so, and put back
    /// afterwards whatever happens. A failed or cancelled copy leaves nothing behind.
    pub async fn take_savepoint(&self, ctx: &JobCtx, source: &str, kind: SavePointKind, note: &str, spec: &cd_models::QuiesceSpec) -> Result<SavePoint> {
        let from = vol::require(&self.engine, source).await?;
        let id = util::new_id();
        let name = volume_name(&id);
        let quiesce = quiesce::begin(&self.engine, &self.journal(), ctx, source, spec).await?;
        let capture = quiesce.capture.clone();
        let created = util::now_secs();
        let copied = async {
            ctx.phase("Creating the save point");
            self.mark_pending(&id, Some(ctx.id()))?;
            let result = async {
                let to = vol::create_new(&self.engine, &name, encode(&id, source, kind, created, note, &capture), ctx.id()).await?;
                ctx.phase("Copying files");
                let binds = [bind(&from, "/from", true), bind(&to, "/to", false)];
                runner::run_script(&self.engine, ctx, &binds, COPY_SCRIPT, &[verify_arg(&capture)]).await
            }.await;
            // An interrupted create request may have reached Docker even if the response never arrived.
            if let Err(e) = result {
                match vol::remove_created(&self.engine, &name, ctx.id()).await {
                    Ok(()) => self.mark_pending(&id, None)?,
                    Err(cleanup) => ctx.warn(&format!("Could not remove the incomplete copy {name}: {cleanup}")),
                }
                return Err(e);
            }
            self.mark_pending(&id, None)
        }
        .await;
        quiesce.end(ctx).await;
        copied?;
        Ok(SavePoint { id, volume: name, source: source.to_string(), kind, created, note: note.trim().to_string(), capture, source_exists: true, size: None })
    }

    /// Removes the oldest automatic save points of `volume` beyond `keep`, never one that is in use.
    pub async fn enforce_automatic(&self, ctx: &JobCtx, newest: &SavePoint, keep: u32) {
        let points = match self.savepoints().await {
            Ok(points) => points,
            Err(e) => return ctx.warn(&format!("Could not apply save point retention: {e:#}")),
        };
        let items: Vec<Item> = points.iter().filter(|p| p.source == newest.source && p.kind.automatic()).map(|p| Item { id: p.id.clone(), created: p.created }).collect();
        let doomed = policy::expired(&items, &Retention { keep_last: keep.max(1), max_age_days: 0 }, util::now_secs(), &newest.id);
        for id in doomed {
            ctx.phase("Removing old automatic save points");
            if let Err(e) = self.delete_savepoint(&id).await {
                ctx.warn(&format!("An old automatic save point was kept: {e}"));
            }
        }
    }

    pub async fn check_clone(&self, request: &CloneRequest) -> Result<Volume> {
        util::check_volume_name(&request.source)?;
        util::check_volume_name(&request.name)?;
        request.quiesce.validate().map_err(|e| anyhow!(e))?;
        if cd_models::is_save_point_volume(&request.source) {
            return Err(anyhow!("Save points are restored from the Save points list, not cloned."));
        }
        if cd_models::is_save_point_volume(&request.name) {
            return Err(anyhow!("That name is reserved for save points."));
        }
        if request.source == request.name {
            return Err(anyhow!("Pick a name that differs from the source volume."));
        }
        let source = vol::require(&self.engine, &request.source).await?;
        if vol::exists(&self.engine, &request.name).await? {
            return Err(anyhow!("A volume named {} already exists. Nothing is overwritten; pick another name.", request.name));
        }
        Ok(source)
    }

    pub async fn clone_volume(&self, ctx: &JobCtx, request: &CloneRequest) -> Result<String> {
        let source = self.check_clone(request).await?;
        let quiesce = quiesce::begin(&self.engine, &self.journal(), ctx, &request.source, &request.quiesce).await?;
        let capture = quiesce.capture.clone();
        let copied = async {
            ctx.phase("Creating the new volume");
            let mut labels = HashMap::new();
            labels.insert("dev.containerdesktop.clone-of".to_string(), request.source.clone());
            let target = vol::create_new(&self.engine, &request.name, labels, ctx.id()).await?;
            ctx.phase("Copying files");
            let binds = [bind(&source, "/from", true), bind(&target, "/to", false)];
            if let Err(e) = runner::run_script(&self.engine, ctx, &binds, COPY_SCRIPT, &[verify_arg(&capture)]).await {
                if let Err(cleanup) = vol::remove_created(&self.engine, &request.name, ctx.id()).await {
                    ctx.warn(&format!("Could not remove the unfinished clone: {cleanup}"));
                }
                return Err(e);
            }
            Ok(())
        }
        .await;
        quiesce.end(ctx).await;
        copied?;
        if capture.consistency == Consistency::Live {
            ctx.warn("The source was in use while it was copied. Files that were being written may be incomplete in the clone.");
        }
        Ok(request.name.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_round_trip_every_fact_of_a_save_point() {
        let capture = CaptureInfo { consistency: Consistency::Paused, flushed: true, containers: vec!["db".into(), "web".into()] };
        let id = "0123456789abcdef";
        let labels = encode(id, "pgdata", SavePointKind::BeforeRestore, 1_700_000_000, "  before the upgrade ", &capture);
        let point = decode(&volume_name(id), &labels).unwrap();
        assert_eq!((point.id.as_str(), point.volume.as_str(), point.source.as_str()), (id, "cdsp-0123456789abcdef", "pgdata"));
        assert_eq!((point.kind, point.created, point.note.as_str()), (SavePointKind::BeforeRestore, 1_700_000_000, "before the upgrade"));
        assert_eq!(point.capture, capture);
        assert!(point.capture.application_consistent());
    }

    #[test]
    fn only_volumes_with_both_the_marker_and_the_matching_name_are_save_points() {
        let id = "0123456789abcdef";
        let labels = encode(id, "pgdata", SavePointKind::Manual, 1, "", &CaptureInfo::default());
        assert!(decode("pgdata", &labels).is_none(), "the name decides, not only the labels");
        assert!(decode("cdsp-fedcba9876543210", &labels).is_none(), "the id label must match the name");
        let mut unmarked = labels.clone();
        unmarked.remove(l::SAVEPOINT);
        assert!(decode(&volume_name(id), &unmarked).is_none(), "a volume that merely looks like one is not touched");
        assert!(decode("cdsp-short", &labels).is_none());
    }

    #[test]
    fn long_notes_and_container_lists_fit_in_labels() {
        let capture = CaptureInfo { consistency: Consistency::Stopped, flushed: false, containers: (0..200).map(|i| format!("container-{i}")).collect() };
        let labels = encode("0123456789abcdef", "v", SavePointKind::Manual, 1, &"n".repeat(1000), &capture);
        assert_eq!(labels[l::NOTE].len(), 200);
        assert!(labels[l::QUIESCED].len() <= 500);
    }

    #[test]
    fn a_live_source_is_not_held_to_an_exact_entry_count() {
        assert_eq!(verify_arg(&CaptureInfo::default()), "live");
        assert_eq!(verify_arg(&CaptureInfo { consistency: Consistency::Idle, ..Default::default() }), "verify");
        assert_eq!(verify_arg(&CaptureInfo { consistency: Consistency::Paused, ..Default::default() }), "verify");
    }
}
