//! Image update awareness: whether tags moved in their registries, Cosign verification against trusted signers, and
//! the week-long rollback points that every pull which replaces an image leaves behind.

use crate::{err, AppState};
use cd_engine::image_updates::{recorded_digest, RollbackStore, SignerStore};
use cd_engine::Engine;
use cd_models::{events, ImageUpdate, RollbackPoint, SignatureCheck, TrustedSigner, UpdateState};
use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};
use tauri::{AppHandle, Emitter as _, Manager as _, State};

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or_default()
}

/// The last check of each engine, so the Updates tab shows it again after the window went elsewhere.
static UPDATES: LazyLock<Mutex<HashMap<String, Vec<ImageUpdate>>>> = LazyLock::new(Default::default);
#[derive(Default)]
struct SignatureCache {
    generation: u64,
    checks: HashMap<String, SignatureCheck>,
}
static SIGNATURES: LazyLock<Mutex<SignatureCache>> = LazyLock::new(Default::default);

fn rollback_store(app: &AppHandle) -> Result<RollbackStore, String> {
    Ok(RollbackStore::new(app.path().app_local_data_dir().map_err(err)?.join("image-rollbacks.json")))
}

fn signer_store(app: &AppHandle) -> Result<SignerStore, String> {
    Ok(SignerStore::new(app.path().app_local_data_dir().map_err(err)?.join("trusted-signers.json")))
}

/// The images a prune must keep: both sides of every rollback point that has not expired.
pub fn keep_ids(app: &AppHandle, engine: &Engine) -> Result<HashSet<String>, String> {
    rollback_store(app)?.ids(&crate::image_ops::pin_key(engine), now()).map_err(err)
}

/// Remembers the image a pull replaced under `reference`. A failure only costs the rollback, never the pull.
pub fn record_pull(app: &AppHandle, engine: &Engine, reference: &str, previous: Option<&str>, current: &str) -> Result<(), String> {
    if let Some(previous) = previous {
        rollback_store(app)?.record(&crate::image_ops::pin_key(engine), reference, previous, current, now()).map_err(err)?;
    }
    Ok(())
}

/// Brings the checked row of a tag that was just pulled or rolled back up to date, without asking the registry again:
/// a pull got what the registry had, so a row that offered an update is current now, and a rollback offers it again.
pub async fn refresh_tag(engine: &Engine, reference: &str) {
    let key = crate::image_ops::pin_key(engine);
    let wanted = cd_models::canonical_image(reference);
    if !UPDATES.lock().unwrap().get(&key).is_some_and(|rows| rows.iter().any(|u| cd_models::canonical_image(&u.reference) == wanted)) {
        return;
    }
    let Ok(tags) = engine.local_tags().await else { return };
    let Some(tag) = tags.iter().find(|t| cd_models::canonical_image(&t.reference) == wanted) else { return };
    let local = recorded_digest(&tag.reference, &tag.repo_digests);
    let mut cache = UPDATES.lock().unwrap();
    for row in cache.get_mut(&key).into_iter().flatten().filter(|u| cd_models::canonical_image(&u.reference) == wanted) {
        row.image_id = tag.image_id.clone();
        row.local_digest = local.clone();
        row.state = match (&row.local_digest, &row.remote_digest) {
            (Some(l), Some(r)) if l == r => UpdateState::Current,
            (Some(_), Some(_)) => UpdateState::Available,
            _ => UpdateState::Unknown,
        };
        row.checked = now();
    }
}

/// Compares every local tag, or those of `ids`, with what its registry has now.
#[tauri::command(rename_all = "snake_case")]
pub async fn image_updates_check(state: State<'_, AppState>, ids: Option<Vec<String>>) -> Result<Vec<ImageUpdate>, String> {
    let engine = state.engine()?;
    let wanted: Option<HashSet<String>> = ids.map(|ids| ids.iter().map(|id| cd_models::normalize_image_id(id)).collect());
    let tags: Vec<_> = engine
        .local_tags()
        .await
        .map_err(err)?
        .into_iter()
        .filter(|t| wanted.as_ref().is_none_or(|w| w.contains(&t.image_id)))
        .collect();
    let checked = now();
    let mut updates: Vec<ImageUpdate> = tags
        .iter()
        .map(|t| ImageUpdate {
            image_id: t.image_id.clone(),
            reference: t.reference.clone(),
            local_digest: recorded_digest(&t.reference, &t.repo_digests),
            checked,
            ..Default::default()
        })
        .collect();
    let asked: Vec<usize> = (0..updates.len()).filter(|i| updates[*i].local_digest.is_some()).collect();
    let references: Vec<String> = asked.iter().map(|i| updates[*i].reference.clone()).collect();
    let answers = cd_engine::registry::tag_digests(&references).await;
    for update in updates.iter_mut().filter(|u| u.local_digest.is_none()) {
        update.detail = "Built or loaded here, so there is no registry digest to compare with.".into();
    }
    for (i, answer) in asked.into_iter().zip(answers) {
        let update = &mut updates[i];
        match answer {
            Ok(remote) => {
                update.state = if Some(&remote) == update.local_digest.as_ref() { UpdateState::Current } else { UpdateState::Available };
                update.remote_digest = Some(remote);
            }
            Err(e) => {
                update.state = UpdateState::Failed;
                update.detail = e.to_string();
            }
        }
    }
    let mut cache = UPDATES.lock().unwrap();
    let key = crate::image_ops::pin_key(&engine);
    match wanted {
        // A check of some images replaces only their rows.
        Some(wanted) => {
            let rows = cache.entry(key.clone()).or_default();
            rows.retain(|u| !wanted.contains(&u.image_id) && !updates.iter().any(|n| n.reference == u.reference));
            rows.extend(updates);
            rows.sort_by(|a, b| a.reference.cmp(&b.reference));
        }
        None => {
            cache.insert(key.clone(), updates);
        }
    }
    Ok(cache.get(&key).cloned().unwrap_or_default())
}

/// The last check of the selected engine, without asking any registry.
#[tauri::command(rename_all = "snake_case")]
pub fn image_updates(state: State<'_, AppState>) -> Result<Vec<ImageUpdate>, String> {
    let engine = state.engine()?;
    Ok(UPDATES.lock().unwrap().get(&crate::image_ops::pin_key(&engine)).cloned().unwrap_or_default())
}

/// Verifies the Cosign signatures of `digest`, or of the digest the local image was pulled as.
#[tauri::command(rename_all = "snake_case")]
pub async fn image_verify(app: AppHandle, state: State<'_, AppState>, reference: String, digest: Option<String>) -> Result<SignatureCheck, String> {
    let engine = state.engine()?;
    let digest = match digest.filter(|d| !d.is_empty()) {
        Some(digest) => digest,
        None => {
            let tags = engine.local_tags().await.map_err(err)?;
            let tag = tags.iter().find(|t| t.reference == reference).ok_or_else(|| format!("{reference} is not a local image"))?;
            recorded_digest(&tag.reference, &tag.repo_digests).ok_or("This image was built or loaded here, so it has no registry digest to verify.")?
        }
    };
    let generation = SIGNATURES.lock().unwrap().generation;
    let signers = signer_store(&app)?.list().map_err(err)?;
    let check = cd_engine::registry::verify_signature(&reference, &digest, &signers, now()).await;
    let mut cache = SIGNATURES.lock().unwrap();
    if generation != cache.generation {
        return Err("Trusted signers changed during verification. Verify the signature again.".into());
    }
    cache.checks.insert(cd_models::signature_key(&reference, &digest), check.clone());
    Ok(check)
}

/// The signature checks made since the app started, by repository and digest.
#[tauri::command(rename_all = "snake_case")]
pub fn image_signatures() -> Vec<SignatureCheck> {
    SIGNATURES.lock().unwrap().checks.values().cloned().collect()
}

#[tauri::command(rename_all = "snake_case")]
pub fn image_signers(app: AppHandle) -> Result<Vec<TrustedSigner>, String> {
    signer_store(&app)?.list().map_err(err)
}

/// Replaces the trusted signers. Earlier checks are forgotten, as they were made against the old list.
#[tauri::command(rename_all = "snake_case")]
pub fn image_signers_save(app: AppHandle, signers: Vec<TrustedSigner>) -> Result<Vec<TrustedSigner>, String> {
    let mut cache = SIGNATURES.lock().unwrap();
    let saved = signer_store(&app)?.save(signers).map_err(err)?;
    cache.generation += 1;
    cache.checks.clear();
    Ok(saved)
}

/// The rollback points of the selected engine whose week is not over and whose images are still there.
#[tauri::command(rename_all = "snake_case")]
pub async fn image_rollbacks(app: AppHandle, state: State<'_, AppState>) -> Result<Vec<RollbackPoint>, String> {
    let engine = state.engine()?;
    let present = engine.image_ids().await.map_err(err)?;
    rollback_store(&app)?.tidy(&crate::image_ops::pin_key(&engine), &present, now()).map_err(err)
}

/// Points the tag at the image it had before the last pull; doing it again undoes it. Containers keep the image they
/// were created from, so they change only when they are created again.
#[tauri::command(rename_all = "snake_case")]
pub async fn image_rollback(app: AppHandle, state: State<'_, AppState>, reference: String) -> Result<RollbackPoint, String> {
    let engine = state.engine()?;
    let store = rollback_store(&app)?;
    let key = crate::image_ops::pin_key(&engine);
    let point = store.point(&key, &reference, now()).map_err(err)?;
    let present = engine.image_ids().await.map_err(err)?;
    if !present.contains(&point.previous_id) {
        return Err("The earlier image was removed from the engine, so there is nothing to go back to.".into());
    }
    if engine.image_id_of(&reference).await.map_err(err)?.as_deref() != Some(point.current_id.as_str()) {
        return Err(format!("{reference} has changed or was removed since this rollback point was created. The tag was not overwritten."));
    }
    engine.move_tag(&point.previous_id, &reference).await.map_err(err)?;
    let point = store.swap(&key, &reference, now()).map_err(err)?;
    refresh_tag(&engine, &reference).await;
    let _ = app.emit(events::CHANGED, ());
    Ok(point)
}
