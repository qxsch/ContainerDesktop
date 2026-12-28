//! Local image operations against the engine: adding a tag, saving images to a TAR file, loading a TAR file, and a
//! prune that spares the images the user pinned.

use crate::client::Engine;
use crate::create::said;
use anyhow::{anyhow, Result};
use bollard::errors::Error as DockerError;
use bollard::query_parameters as qp;
use bytes::Bytes;
use cd_models as m;
use futures_util::StreamExt;
use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncSeekExt};

const CHUNK: usize = 256 * 1024;
const REPORT_EVERY: Duration = Duration::from_millis(120);
const TAR_END: u64 = 1024;

/// A file that is written under a temporary name and only given its real one when it is complete. It is removed
/// again when the work is abandoned, and the work can be abandoned at any await.
struct Partial {
    path: PathBuf,
    keep: bool,
}

impl Drop for Partial {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Whether the first bytes of a file can be a TAR archive, or one that gzip, xz, bzip2 or zstd compressed.
pub fn looks_like_archive(head: &[u8]) -> Result<()> {
    const COMPRESSED: [&[u8]; 4] = [&[0x1f, 0x8b], &[0xfd, b'7', b'z', b'X', b'Z', 0], b"BZh", &[0x28, 0xb5, 0x2f, 0xfd]];
    if COMPRESSED.iter().any(|magic| head.starts_with(magic)) {
        return Ok(());
    }
    if head.len() >= 512 {
        // A TAR header ends with the sum of its own bytes, counted with the sum field as spaces.
        let sum: u32 = head[..512].iter().enumerate().map(|(i, b)| if (148..156).contains(&i) { 32 } else { u32::from(*b) }).sum();
        let field = String::from_utf8_lossy(&head[148..156]);
        let written = u32::from_str_radix(field.trim_matches(|c: char| c == '\0' || c == ' '), 8);
        if written == Ok(sum) {
            return Ok(());
        }
    }
    Err(anyhow!("That file is not an image archive. Choose a TAR file written by docker save (it may be compressed)."))
}

/// A TAR archive ends with at least two empty blocks, so a stream that stopped early leaves a file without them.
fn ends_like_a_tar(path: &Path) -> std::io::Result<bool> {
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    if len < 512 + TAR_END {
        return Ok(false);
    }
    file.seek(SeekFrom::Start(len - TAR_END))?;
    let mut tail = [0u8; TAR_END as usize];
    file.read_exact(&mut tail)?;
    Ok(tail.iter().all(|b| *b == 0))
}

/// The lines of `Loaded image: name` and `Loaded image ID: sha256:…` a load answers with.
fn loaded_images(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| line.trim().strip_prefix("Loaded image ID:").or_else(|| line.trim().strip_prefix("Loaded image:")))
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty())
        .collect()
}

impl Engine {
    /// Adds a tag to an image, which is named by its ID so the tag cannot land on another image. A tag that is already
    /// on another image moves to this one. `remove_old` takes one of the image's other tags off again, a rename.
    pub async fn image_tag(&self, id: &str, target: &str, remove_old: Option<&str>) -> Result<m::Retagged> {
        let (repository, tag) = m::tag_target(target).map_err(|e| anyhow!(e))?;
        let tagged = format!("{repository}:{tag}");
        let docker = self.docker();
        let image = docker.inspect_image(id).await.map_err(said)?;
        let tags = image.repo_tags.unwrap_or_default();
        let wanted = m::canonical_image(&tagged);
        if tags.iter().any(|t| m::canonical_image(t) == wanted) {
            return Err(anyhow!("The image already has the tag {tagged}."));
        }
        let image_id = image.id.unwrap_or_else(|| id.to_string());
        let options = qp::TagImageOptionsBuilder::default().repo(&repository).tag(&tag).build();
        docker.tag_image(&image_id, Some(options)).await.map_err(said)?;

        let mut outcome = m::Retagged { tagged, ..Default::default() };
        if let Some(old) = remove_old.map(str::trim).filter(|o| !o.is_empty()) {
            // Only a tag the image has is removed: by name the engine would delete an image, not untag it, when the
            // name is an ID.
            if !tags.iter().any(|t| t == old) {
                outcome.warning = format!("The tag was added. {old} is not a tag of this image, so it was left alone.");
            } else {
                let options = qp::RemoveImageOptionsBuilder::default().force(false).noprune(true).build();
                match docker.remove_image(old, Some(options), None).await {
                    Ok(_) => outcome.removed = Some(old.to_string()),
                    Err(e) => outcome.warning = format!("The tag was added, but {old} could not be removed: {}", said(e)),
                }
            }
        }
        Ok(outcome)
    }

    /// Writes the images into one TAR file. The file is complete or it is not there: the archive is written next to
    /// the destination under a temporary name, checked, and only then renamed. An existing destination is replaced,
    /// so the caller must have asked for that. `report` gets the bytes written so far.
    pub async fn images_save(&self, names: &[String], destination: &Path, report: &(impl Fn(u64) + Send + Sync)) -> Result<u64> {
        if names.is_empty() {
            return Err(anyhow!("There is no image to save."));
        }
        let file_name = destination.file_name().ok_or_else(|| anyhow!("{} is not a file name.", destination.display()))?;
        if destination.is_dir() {
            return Err(anyhow!("{} is a folder. Choose a file name.", destination.display()));
        }
        let folder = destination.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        let unique = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or_default();
        let part = folder.join(format!(".{}.{}-{unique}.cd-part", file_name.to_string_lossy(), std::process::id()));
        // create_new never follows a link or reuses a file that is already there.
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&part)
            .map_err(|e| anyhow!("{} cannot be written: {e}", folder.display()))?;
        let mut partial = Partial { path: part, keep: false };
        let mut out = std::io::BufWriter::with_capacity(1 << 20, file);

        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut stream = self.docker().export_images(&refs).boxed();
        let mut written: u64 = 0;
        let mut last = Instant::now();
        report(0);
        while let Some(chunk) = stream.next().await {
            let bytes = chunk.map_err(said)?;
            out.write_all(&bytes).map_err(|e| anyhow!("Writing {} failed: {e}", destination.display()))?;
            written += bytes.len() as u64;
            if last.elapsed() >= REPORT_EVERY {
                last = Instant::now();
                report(written);
            }
        }
        out.flush().map_err(|e| anyhow!("Writing {} failed: {e}", destination.display()))?;
        let file = out.into_inner().map_err(|e| anyhow!("Writing {} failed: {}", destination.display(), e.error()))?;
        file.sync_all().map_err(|e| anyhow!("Writing {} failed: {e}", destination.display()))?;
        drop(file);

        if written == 0 {
            return Err(anyhow!("The engine sent no data for the image."));
        }
        if !ends_like_a_tar(&partial.path).unwrap_or(false) {
            return Err(anyhow!("The engine stopped sending before the archive was complete. Nothing was saved."));
        }
        std::fs::rename(&partial.path, destination).map_err(|e| anyhow!("{} could not be written: {e}", destination.display()))?;
        partial.keep = true;
        report(written);
        Ok(written)
    }

    /// Loads the images of a TAR file (or one that gzip, xz, bzip2 or zstd compressed) into the engine, and returns the
    /// names or IDs it reports. The file is only read. `report` gets the bytes sent so far and the size of the file.
    pub async fn images_load(&self, source: &Path, report: &(impl Fn(u64, u64) + Send + Sync)) -> Result<Vec<String>> {
        let shown = source.display();
        let meta = tokio::fs::metadata(source).await.map_err(|e| anyhow!("{shown} could not be opened: {e}"))?;
        if !meta.is_file() {
            return Err(anyhow!("{shown} is not a file."));
        }
        let total = meta.len();
        if total == 0 {
            return Err(anyhow!("{shown} is empty."));
        }
        let mut file = tokio::fs::File::open(source).await.map_err(|e| anyhow!("{shown} could not be opened: {e}"))?;
        let mut head = [0u8; 512];
        let mut filled = 0;
        while filled < head.len() {
            match file.read(&mut head[filled..]).await.map_err(|e| anyhow!("{shown} could not be read: {e}"))? {
                0 => break,
                n => filled += n,
            }
        }
        looks_like_archive(&head[..filled])?;
        file.seek(SeekFrom::Start(0)).await.map_err(|e| anyhow!("{shown} could not be read: {e}"))?;

        let sent = Arc::new(AtomicU64::new(0));
        let counter = sent.clone();
        let body = futures_util::stream::unfold(file, move |mut file| {
            let counter = counter.clone();
            async move {
                let mut buffer = vec![0u8; CHUNK];
                match file.read(&mut buffer).await {
                    Ok(0) => None,
                    Ok(n) => {
                        buffer.truncate(n);
                        counter.fetch_add(n as u64, Ordering::Relaxed);
                        Some((Ok::<Bytes, std::io::Error>(Bytes::from(buffer)), file))
                    }
                    Err(e) => Some((Err(e), file)),
                }
            }
        });
        let options = qp::ImportImageOptionsBuilder::default().quiet(false).build();
        let mut responses = self.docker().import_image(options, bollard::body_try_stream(body), None).boxed();

        let mut loaded = Vec::new();
        let mut ticker = tokio::time::interval(REPORT_EVERY);
        report(0, total);
        loop {
            tokio::select! {
                item = responses.next() => match item {
                    Some(item) => {
                        let info = item.map_err(said)?;
                        loaded.extend(loaded_images(info.stream.as_deref().unwrap_or_default()));
                    }
                    None => break,
                },
                _ = ticker.tick() => report(sent.load(Ordering::Relaxed), total),
            }
        }
        // The engine answers only after it has the whole file, so an end without a word means it took nothing.
        if loaded.is_empty() {
            return Err(anyhow!("The engine did not load any image from {shown}."));
        }
        report(total, total);
        loaded.dedup();
        Ok(loaded)
    }

    /// The ID of every image the engine has, the intermediate ones of a build chain included.
    pub async fn image_ids(&self) -> Result<HashSet<String>> {
        let options = qp::ListImagesOptionsBuilder::default().all(true).build();
        let images = self.docker().list_images(Some(options)).await.map_err(said)?;
        Ok(images.iter().map(|i| m::normalize_image_id(&i.id)).collect())
    }

    /// Removes the images a prune would remove, except the pinned ones. The engine's own prune cannot leave chosen
    /// images out, so this goes through the images one by one and asks the engine to remove each that is unused:
    /// without force, so the engine still refuses an image a container or another image needs. Like the engine's
    /// prune, `all_unused` also takes tagged images; otherwise only untagged ones go.
    pub async fn prune_images_except(&self, all_unused: bool, keep: &HashSet<String>) -> Result<m::ImagePrune> {
        let docker = self.docker();
        let images = docker.list_images(Some(qp::ListImagesOptionsBuilder::default().shared_size(true).build())).await.map_err(said)?;
        // Containers the app hides, such as the file browser's helpers, still hold their image.
        let containers = docker.list_containers(Some(qp::ListContainersOptionsBuilder::default().all(true).build())).await.map_err(said)?;
        let used_ids: HashSet<String> = containers.iter().filter_map(|c| c.image_id.as_deref()).map(m::normalize_image_id).collect();
        let used_names: HashSet<String> = containers.iter().filter_map(|c| c.image.as_deref()).filter(|n| !n.starts_with("sha256:")).map(m::canonical_image).collect();

        let mut images = images;
        // Newest first: an image goes before the one it was built from.
        images.sort_by(|a, b| b.created.cmp(&a.created));
        let mut outcome = m::ImagePrune { estimated: true, ..Default::default() };
        for image in images {
            let id = m::normalize_image_id(&image.id);
            let tags: Vec<String> = image.repo_tags.iter().filter(|t| t.as_str() != "<none>:<none>").cloned().collect();
            if (!all_unused && !tags.is_empty()) || used_ids.contains(&id) || tags.iter().any(|t| used_names.contains(&m::canonical_image(t))) {
                continue;
            }
            if keep.contains(&id) {
                outcome.kept += 1;
                continue;
            }
            let label = tags.first().cloned().unwrap_or_else(|| m::short_id(&id));
            let references = if tags.is_empty() { vec![image.id.clone()] } else { tags };
            let mut removed = false;
            for reference in &references {
                // A dangling parent can itself be pinned. Never let Docker prune ancestors implicitly.
                let options = qp::RemoveImageOptionsBuilder::default().force(false).noprune(true).build();
                match docker.remove_image(reference, Some(options), None).await {
                    Ok(items) => removed |= items.iter().any(|i| i.deleted.is_some()),
                    // In use, needed by another image, or already gone: the engine's prune skips these quietly too.
                    Err(DockerError::DockerResponseServerError { status_code: 404 | 409, .. }) => {}
                    Err(e) => {
                        outcome.failed.push(format!("{label}: {}", said(e)));
                        break;
                    }
                }
            }
            if removed {
                outcome.deleted += 1;
                let unique = if image.shared_size >= 0 { image.size - image.shared_size } else { image.size };
                outcome.reclaimed += unique.max(0) as u64;
            }
        }
        Ok(outcome)
    }
}

#[cfg(test)]
mod tests;
