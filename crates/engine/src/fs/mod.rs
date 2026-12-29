//! File system inspection: containers and volumes live, images through their layers.

mod helper;
mod layers;
mod live;
mod util;

use crate::client::Engine;
use anyhow::{anyhow, Result};
use bollard::query_parameters as qp;
use cd_models::{FsFile, FsListing, FsTarget, ImageLayers, PathRevision};
use futures_util::StreamExt;
use layers::ImageIndex;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

pub use helper::HELPER_LABEL;
pub(crate) use layers::{convert as layer_entry, merge_layer, LayerEntry};
pub(crate) use helper::{ensure_image as ensure_busybox, is_volume_helper, IMAGE as BUSYBOX};

const IMAGE_CACHE_SLOTS: usize = 3;

fn cache() -> &'static Mutex<Vec<(String, Arc<ImageIndex>)>> {
    static CACHE: OnceLock<Mutex<Vec<(String, Arc<ImageIndex>)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(Vec::new()))
}

fn cache_dir() -> PathBuf {
    std::env::temp_dir().join("container-desktop-images")
}

/// A temp file path in the app's scratch folder (cleared by `clear_image_cache`).
pub(crate) fn scratch_file(name: &str) -> PathBuf {
    let dir = cache_dir();
    let _ = std::fs::create_dir_all(&dir);
    dir.join(name)
}

/// Removes exported images from the temp folder (called on start and exit).
pub fn clear_image_cache() {
    cache().lock().unwrap().clear();
    let _ = std::fs::remove_dir_all(cache_dir());
}

/// Removes idle volume helpers, or all helpers on shutdown.
pub async fn sweep_helpers(engine: &Engine, idle: Duration) {
    helper::sweep(engine, idle, None).await;
}

/// Startup cleanup can race a freshly opened terminal or an automatic GPU probe.
pub async fn sweep_previous_helpers(engine: &Engine, started: i64) {
    helper::sweep(engine, Duration::ZERO, Some(started)).await;
}

pub async fn drop_volume_helper(engine: &Engine, volume: &str) -> Result<()> {
    helper::drop_volume(engine, volume).await
}

impl Engine {
    async fn live_root(&self, target: &FsTarget) -> Result<live::Root> {
        match target {
            FsTarget::Container { id } => {
                let info = self
                    .docker()
                    .inspect_container(id, None::<qp::InspectContainerOptions>)
                    .await
                    .map_err(|e| anyhow!("{e}"))?;
                let running = info.state.as_ref().and_then(|s| s.running).unwrap_or(false);
                Ok(live::Root { container: id.clone(), prefix: String::new(), running })
            }
            FsTarget::Volume { name } => {
                let container = helper::ensure(self, name).await?;
                Ok(live::Root { container, prefix: helper::MOUNT.to_string(), running: true })
            }
            FsTarget::Image { .. } => Err(anyhow!("images are read-only")),
        }
    }

    async fn image_index(&self, id: &str) -> Result<Arc<ImageIndex>> {
        use sha2::{Digest, Sha256};
        let key = format!("{:x}", Sha256::digest(format!("{}\0{id}", self.endpoint)));
        let cached = || cache().lock().unwrap().iter().find(|(k, _)| *k == key).map(|(_, i)| i.clone());
        if let Some(index) = cached() {
            return Ok(index);
        }
        // The layer tab, history and comparison can request the same export concurrently.
        static BUILD: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        let _guard = BUILD.lock().await;
        if let Some(index) = cached() {
            return Ok(index);
        }
        let dir = cache_dir();
        tokio::fs::create_dir_all(&dir).await?;
        let tar = dir.join(format!("{key}.tar"));
        if !tar.exists() {
            self.export_image_to(id, &tar).await?;
        }
        let arch = self.info().await.map(|i| i.arch).unwrap_or_default();
        let tar_for_build = tar.clone();
        let index = tokio::task::spawn_blocking(move || ImageIndex::build(&tar_for_build, &arch)).await??;
        let index = Arc::new(index);

        let mut slots = cache().lock().unwrap();
        slots.push((key, index.clone()));
        while slots.len() > IMAGE_CACHE_SLOTS {
            let (_, old) = slots.remove(0);
            let _ = std::fs::remove_file(old.tar_path());
        }
        Ok(index)
    }

    pub(crate) async fn export_image_to(&self, id: &str, dest: &Path) -> Result<()> {
        use tokio::io::AsyncWriteExt;
        let partial = dest.with_extension("partial");
        let mut file = tokio::fs::File::create(&partial).await?;
        let mut stream = Box::pin(self.docker().export_image(id));
        while let Some(chunk) = stream.next().await {
            match chunk {
                Ok(bytes) => file.write_all(&bytes).await?,
                Err(e) => {
                    drop(file);
                    let _ = tokio::fs::remove_file(&partial).await;
                    return Err(anyhow!("could not export the image: {e}"));
                }
            }
        }
        file.flush().await?;
        drop(file);
        tokio::fs::rename(&partial, dest).await?;
        Ok(())
    }

    /// Reads the layers of an image (exports it once, then serves everything from the export).
    pub async fn image_layers(&self, id: &str) -> Result<ImageLayers> {
        Ok(self.image_index(id).await?.summary(id))
    }

    /// Use the same export for layer totals and the size of the merged filesystem.
    pub async fn image_efficiency(&self, id: &str) -> Result<(ImageLayers, u64)> {
        let index = self.image_index(id).await?;
        let summary = index.summary(id);
        let visible = tokio::task::spawn_blocking(move || index.visible_bytes()).await?;
        Ok((summary, visible))
    }

    pub async fn image_path_history(&self, id: &str, path: &str) -> Result<Vec<PathRevision>> {
        let index = self.image_index(id).await?;
        let path = util::normalize(path);
        Ok(tokio::task::spawn_blocking(move || index.history(&path)).await?)
    }

    pub async fn image_text(&self, id: &str, layer: Option<u32>, path: &str) -> Result<Option<String>> {
        let index = self.image_index(id).await?;
        let path = util::normalize(path);
        tokio::task::spawn_blocking(move || index.text(layer, &path)).await?
    }

    /// Use an archive-only tool source, never an image reference that might trigger a pull.
    pub async fn image_archive(&self, id: &str) -> Result<PathBuf> {
        Ok(self.image_index(id).await?.tar_path().to_owned())
    }

    pub async fn fs_list(&self, target: &FsTarget, path: &str) -> Result<FsListing> {
        let path = util::normalize(path);
        match target {
            FsTarget::Image { id, layer } => {
                let index = self.image_index(id).await?;
                let layer = *layer;
                tokio::task::spawn_blocking(move || index.list(layer, &path)).await?
            }
            _ => {
                let root = self.live_root(target).await?;
                live::list(self, &root, &path).await
            }
        }
    }

    pub async fn fs_read(&self, target: &FsTarget, path: &str) -> Result<FsFile> {
        let path = util::normalize(path);
        match target {
            FsTarget::Image { id, layer } => {
                let index = self.image_index(id).await?;
                let layer = *layer;
                let limit = util::read_limit(&path);
                tokio::task::spawn_blocking(move || index.read(layer, &path, limit)).await?
            }
            _ => {
                let root = self.live_root(target).await?;
                live::read(self, &root, &path).await
            }
        }
    }

    async fn edit_guard(&self, target: &FsTarget) -> Result<Option<crate::volumes::jobs::Reservation>> {
        match target {
            FsTarget::Volume { name } => crate::volumes::guard_change(self, name, false).await,
            _ => Ok(None),
        }
    }

    pub async fn fs_write(&self, target: &FsTarget, path: &str, text: &str) -> Result<()> {
        let _guard = self.edit_guard(target).await?;
        let root = self.live_root(target).await?;
        live::write(self, &root, &util::normalize(path), text).await
    }

    pub async fn fs_upload(&self, target: &FsTarget, dir: &str, name: &str, data: &[u8]) -> Result<()> {
        let _guard = self.edit_guard(target).await?;
        let root = self.live_root(target).await?;
        live::upload(self, &root, &util::normalize(dir), name, data).await
    }

    pub async fn fs_mkdir(&self, target: &FsTarget, path: &str) -> Result<()> {
        let _guard = self.edit_guard(target).await?;
        let root = self.live_root(target).await?;
        live::mkdir(self, &root, &util::normalize(path)).await
    }

    pub async fn fs_delete(&self, target: &FsTarget, path: &str) -> Result<()> {
        let _guard = self.edit_guard(target).await?;
        let root = self.live_root(target).await?;
        live::delete(self, &root, &util::normalize(path)).await
    }

    pub async fn fs_rename(&self, target: &FsTarget, from: &str, to: &str) -> Result<()> {
        let _guard = self.edit_guard(target).await?;
        let root = self.live_root(target).await?;
        live::rename(self, &root, &util::normalize(from), &util::normalize(to)).await
    }

    /// Saves a file (or folder as .tar) into `dest_dir` and returns its location.
    pub async fn fs_download(&self, target: &FsTarget, path: &str, dest_dir: &Path) -> Result<PathBuf> {
        let path = util::normalize(path);
        match target {
            FsTarget::Image { id, layer } => {
                let index = self.image_index(id).await?;
                let layer = *layer;
                let dest_dir = dest_dir.to_path_buf();
                tokio::task::spawn_blocking(move || -> Result<PathBuf> {
                    std::fs::create_dir_all(&dest_dir)?;
                    let name = util::file_name(&path).to_string();
                    let dest = dest_dir.join(&name);
                    let dest = if dest.exists() { dest_dir.join(format!("{name}.copy")) } else { dest };
                    index.save_file(layer, &path, &dest)?;
                    Ok(dest)
                })
                .await?
            }
            _ => {
                let root = self.live_root(target).await?;
                live::download(self, &root, &path, dest_dir).await
            }
        }
    }

    /// Releases what a browser session held, e.g. the helper container of a volume.
    pub async fn fs_close(&self, target: &FsTarget) -> Result<()> {
        if let FsTarget::Volume { name } = target {
            helper::drop_volume(self, name).await?;
        }
        Ok(())
    }
}
