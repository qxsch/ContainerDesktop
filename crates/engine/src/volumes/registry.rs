//! A backup travels as a one-layer image containing `backup/archive` and `backup/manifest.json`.
//! Transfers use the same engine and registry credentials as Images. The image is never run.

use super::archive::{ChanReader, ChanWriter};
use super::jobs::{Cancelled, JobCtx};
use super::runner::{patient, JOB_KIND, JOB_LABEL};
use super::util;
use crate::client::Engine;
use crate::fs::HELPER_LABEL;
use anyhow::{anyhow, bail, ensure, Context, Result};
use bollard::errors::Error as DockerError;
use bollard::models as bm;
use bollard::query_parameters as qp;
use bytes::Bytes;
use cd_models::{check_registry_reference, registry::valid_digest, BackupRecord, BackupTarget};
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::mpsc;

const MANIFEST_PATH: &str = "backup/manifest.json";
const ARCHIVE_PATH: &str = "backup/archive";
const MANIFEST_LIMIT: u64 = 1 << 20;

/// Include the backup id even when two copies of the same volume start in the same second.
pub fn tag_for(record: &BackupRecord) -> String {
    format!("{}-{}-{}", util::safe_part(&record.volume, 40), util::utc_stamp(record.created), record.id).to_ascii_lowercase()
}

async fn image_id(engine: &Engine, reference: &str) -> Result<Option<String>> {
    match engine.docker().inspect_image(reference).await {
        Ok(info) => Ok(Some(info.id.filter(|id| valid_digest(id)).context("Docker did not identify the backup image")?)),
        Err(DockerError::DockerResponseServerError { status_code: 404, .. }) => Ok(None),
        Err(_) => bail!("Cannot check the local image for {reference}."),
    }
}

async fn remove_image(engine: &Engine, ctx: &JobCtx, reference: &str, id: &str, imported: bool) {
    let cleanup: Result<()> = async {
        let remove = if reference != id && image_id(engine, reference).await?.as_deref() == Some(id) {
            reference
        } else if imported {
            // An import can fail before tagging. Removing by ID would also delete a newly added tag.
            let info = engine.docker().inspect_image(id).await?;
            ensure!(info.repo_tags.unwrap_or_default().is_empty(), "The imported image was retagged");
            id
        } else {
            return Ok(());
        };
        let options = qp::RemoveImageOptionsBuilder::default().force(false).noprune(true).build();
        engine.docker().remove_image(remove, Some(options), None).await?;
        Ok(())
    }.await;
    if let Err(e) = cleanup {
        ctx.warn(&format!("Could not remove the temporary image {id}: {e}"));
    }
}

/// Writes the image layer: the manifest and the archive, nothing else.
fn write_image_tar<W: Write>(out: W, manifest: &[u8], archive: impl Read, archive_len: u64) -> Result<()> {
    let header = |size: u64| {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(size);
        header.set_mode(0o600);
        header.set_mtime(0);
        header
    };
    let mut tar = tar::Builder::new(out);
    tar.append_data(&mut header(manifest.len() as u64), MANIFEST_PATH, manifest)?;
    tar.append_data(&mut header(archive_len), ARCHIVE_PATH, archive)?;
    tar.finish()?;
    Ok(())
}

struct Watched<R> {
    inner: R,
    cancel: std::sync::Arc<AtomicBool>,
    ctx: JobCtx,
}

impl<R: Read> Read for Watched<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err(io::Error::other(Cancelled));
        }
        let n = self.inner.read(buf)?;
        self.ctx.add_bytes(n as u64);
        Ok(n)
    }
}

/// Pushes a stored backup to `repository` (no tag: one is made) and returns the reference it can be restored from.
pub async fn push(engine: &Engine, ctx: &JobCtx, repository: &str, record: &BackupRecord, archive: &Path) -> Result<String> {
    let repository = repository.trim();
    BackupTarget { local: false, registry: repository.into() }.validate().map_err(|e| anyhow!(e))?;
    let tag = tag_for(record);
    let reference = format!("{repository}:{tag}");
    ensure!(image_id(engine, &reference).await?.is_none(), "A local image already uses {reference}. It was left unchanged.");
    ctx.reset_bytes(Some(record.bytes));
    ctx.phase("Preparing the image");
    let id = import_image(engine, ctx, record, archive).await?;
    ctx.reset_bytes(None);
    ctx.phase("Pushing to the registry");
    let pushed = tokio::select! {
        biased;
        _ = ctx.cancelled() => Err(Cancelled.into()),
        result = engine.registry_push(repository, &tag, &id) => result,
    };
    remove_image(engine, ctx, &reference, &id, true).await;
    pushed?;
    ctx.note(&format!("Pushed {reference}"));
    Ok(reference)
}

async fn import_image(engine: &Engine, ctx: &JobCtx, record: &BackupRecord, archive: &Path) -> Result<String> {
    let manifest = serde_json::to_vec_pretty(record)?;
    let (tx, mut rx) = mpsc::channel::<io::Result<Bytes>>(8);
    let (path, cancel, progress) = (archive.to_path_buf(), ctx.cancel_flag(), ctx.clone());
    let builder = tokio::task::spawn_blocking(move || -> Result<()> {
        let mut writer = ChanWriter::new(tx);
        let built = (|| -> Result<()> {
            let file = File::open(&path).map_err(|e| anyhow!("cannot open {}: {e}", path.display()))?;
            let len = file.metadata()?.len();
            write_image_tar(&mut writer, &manifest, Watched { inner: file, cancel, ctx: progress }, len)
        })();
        match built {
            Ok(()) => writer.flush().map_err(|e| anyhow!("{e}")),
            Err(e) => {
                writer.abort(format!("{e:#}"));
                Err(e)
            }
        }
    });
    let body = bollard::body_try_stream(futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx)));
    // Import by ID first. Tagging is a separate, collision-checked operation.
    let options = qp::CreateImageOptionsBuilder::default().from_src("-").build();
    let docker = patient(engine);
    let mut stream = docker.create_image(Some(options), Some(body), None);
    let mut id = None;
    let imported: Result<()> = loop {
        tokio::select! {
            item = stream.next() => match item {
                Some(Ok(info)) if info.error.is_none() && info.error_detail.is_none() => {
                    if let Some(digest) = info.status.filter(|s| valid_digest(s)) {
                        id = Some(digest);
                    }
                }
                Some(_) => break Err(anyhow!("The engine could not create the backup image.")),
                None => break Ok(()),
            },
            _ = ctx.cancelled() => break Err(Cancelled.into()),
        }
    };
    drop(stream);
    let built = builder.await.map_err(|e| anyhow!("{e}"))?;
    if let Err(e) = imported.and(built) {
        if let Some(id) = &id {
            remove_image(engine, ctx, id, id, true).await;
        }
        ctx.check()?;
        return Err(e);
    }
    id.context("The engine did not return an ID for the imported backup image.")
}

/// Pulls the backup at `reference`, verifies it against the checksum in its manifest and stores the archive at `dest`
/// (which must not exist). Returns the manifest. The image is removed again unless it was there before.
pub async fn pull(engine: &Engine, ctx: &JobCtx, reference: &str, dest: &Path) -> Result<BackupRecord> {
    check_registry_reference(reference).map_err(|e| anyhow!(e))?;
    if let Some(id) = image_id(engine, reference).await? {
        ensure!(reference.contains('@'), "A local image already uses {reference}. Restore by digest or move the local tag first.");
        return extract(engine, ctx, &id, dest).await;
    }
    ctx.phase("Pulling from the registry");
    tokio::select! {
        _ = ctx.cancelled() => return Err(Cancelled.into()),
        result = engine.registry_pull(reference, &|_| {}) => {
            result.map_err(|_| anyhow!("Cannot pull {reference}. Check the backup reference and read access in Images > Registries. Authenticated transfers require a local engine."))?;
        }
    }
    let id = image_id(engine, reference).await?.context("The engine did not return the pulled backup image.")?;
    let result = extract(engine, ctx, &id, dest).await;
    remove_image(engine, ctx, reference, &id, false).await;
    result
}

async fn extract(engine: &Engine, ctx: &JobCtx, reference: &str, dest: &Path) -> Result<BackupRecord> {
    let mut labels = HashMap::new();
    labels.insert(HELPER_LABEL.to_string(), JOB_KIND.to_string());
    labels.insert(JOB_LABEL.to_string(), ctx.id().to_string());
    let body = bm::ContainerCreateBody { image: Some(reference.to_string()), cmd: Some(vec!["/backup/archive".to_string()]), labels: Some(labels), ..Default::default() };
    let id = engine.docker().create_container(None::<qp::CreateContainerOptions>, body).await.map_err(|e| anyhow!("could not read the image: {e}"))?.id;
    let outcome = async {
        let manifest = tokio::select! {
            result = read_manifest(engine, &id) => result?,
            _ = ctx.cancelled() => return Err(Cancelled.into()),
        };
        ctx.reset_bytes(Some(manifest.bytes));
        ctx.phase("Downloading the archive");
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(dest).with_context(|| format!("Cannot create {}", dest.display()))?;
        let copied = copy_archive(engine, ctx, &id, file, manifest.bytes).await.and_then(|sha| {
            ensure!(sha == manifest.sha256, "The archive in the registry does not match the checksum recorded when it was made.");
            Ok(manifest)
        });
        if copied.is_err() {
            if let Err(e) = std::fs::remove_file(dest) {
                ctx.warn(&format!("Could not remove the incomplete archive {}: {e}", dest.display()));
            }
        }
        copied
    }
    .await;
    let options = qp::RemoveContainerOptionsBuilder::default().force(true).v(true).build();
    if let Err(e) = engine.docker().remove_container(&id, Some(options)).await {
        ctx.warn(&format!("Could not remove the backup reader {id}: {e}"));
    }
    outcome
}

async fn read_manifest(engine: &Engine, container: &str) -> Result<BackupRecord> {
    let docker = engine.docker().clone();
    let options = qp::DownloadFromContainerOptionsBuilder::default().path(&format!("/{MANIFEST_PATH}")).build();
    let mut stream = docker.download_from_container(container, Some(options));
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| anyhow!("This image is not a Container Desktop volume backup."))?;
        bytes.extend_from_slice(&chunk);
        if bytes.len() as u64 > MANIFEST_LIMIT * 2 {
            return Err(anyhow!("The manifest in this image is too large."));
        }
    }
    parse_manifest(&bytes)
}

fn parse_manifest(tar_bytes: &[u8]) -> Result<BackupRecord> {
    let mut archive = tar::Archive::new(tar_bytes);
    let mut entries = archive.entries().map_err(|e| anyhow!("{e}"))?;
    let entry = entries.next().ok_or_else(|| anyhow!("This image is not a Container Desktop volume backup."))?.map_err(|e| anyhow!("{e}"))?;
    ensure!(entry.header().entry_type().is_file() && entry.size() <= MANIFEST_LIMIT, "Invalid backup manifest");
    let mut text = Vec::new();
    entry.take(MANIFEST_LIMIT).read_to_end(&mut text)?;
    let record: BackupRecord = serde_json::from_slice(&text).map_err(|_| anyhow!("This image is not a Container Desktop volume backup."))?;
    if !util::is_id(&record.id) || !valid_digest(&format!("sha256:{}", record.sha256)) || record.bytes == 0 {
        return Err(anyhow!("This image is not a Container Desktop volume backup."));
    }
    Ok(record)
}

/// Streams the archive out of the image into a newly created file and returns its SHA-256.
async fn copy_archive(engine: &Engine, ctx: &JobCtx, container: &str, mut file: File, bytes: u64) -> Result<String> {
    let (tx, rx) = mpsc::channel::<std::result::Result<Bytes, String>>(8);
    let (cancel, progress) = (ctx.cancel_flag(), ctx.clone());
    let writer = tokio::task::spawn_blocking(move || -> Result<String> {
        let mut archive = tar::Archive::new(ChanReader::new(rx));
        let mut entries = archive.entries().map_err(|e| anyhow!("{e}"))?;
        let mut entry = entries.next().ok_or_else(|| anyhow!("The image does not contain an archive."))?.map_err(|e| anyhow!("{e}"))?;
        if !entry.header().entry_type().is_file() {
            return Err(anyhow!("The image does not contain an archive."));
        }
        ensure!(entry.size() == bytes, "The archive size does not match the backup manifest.");
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(Cancelled.into());
            }
            let n = entry.read(&mut buf).map_err(|e| anyhow!("{e}"))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            file.write_all(&buf[..n])?;
            progress.add_bytes(n as u64);
        }
        file.sync_all()?;
        Ok(util::hex(&hasher.finalize()))
    });
    let docker = patient(engine);
    let options = qp::DownloadFromContainerOptionsBuilder::default().path(&format!("/{ARCHIVE_PATH}")).build();
    let mut stream = docker.download_from_container(container, Some(options));
    let mut streamed: Result<()> = Ok(());
    loop {
        tokio::select! {
            item = stream.next() => match item {
                Some(Ok(bytes)) => {
                    if tx.send(Ok(bytes)).await.is_err() {
                        break;
                    }
                }
                Some(Err(e)) => {
                    let message = format!("downloading the archive failed: {e}");
                    let _ = tx.send(Err(message.clone())).await;
                    streamed = Err(anyhow!(message));
                    break;
                }
                None => break,
            },
            _ = ctx.cancelled() => {
                streamed = Err(Cancelled.into());
                break;
            }
        }
    }
    drop(tx);
    let written = writer.await.map_err(|e| anyhow!("{e}"))?;
    streamed?;
    ctx.check()?;
    written
}

#[cfg(test)]
mod tests {
    use super::*;
    use cd_models::BackupCompression;

    fn record() -> BackupRecord {
        BackupRecord { id: "0123456789abcdef".into(), volume: "My Data/Vol".into(), created: 1_700_000_000, compression: BackupCompression::Gzip, bytes: 5000, sha256: "ab".repeat(32), ..Default::default() }
    }

    #[test]
    fn tags_are_unique_per_backup_and_valid() {
        let tag = tag_for(&record());
        let other = BackupRecord { id: "0123456700000000".into(), ..record() };
        assert_ne!(tag, tag_for(&other));
        assert!(check_registry_reference(&format!("localhost:5000/team/backups:{tag}")).is_ok());
    }

    #[test]
    fn the_image_layer_holds_the_manifest_and_the_archive_and_nothing_else() {
        let manifest = serde_json::to_vec(&record()).unwrap();
        let archive = vec![7u8; 5000];
        let mut layer = Vec::new();
        write_image_tar(&mut layer, &manifest, archive.as_slice(), archive.len() as u64).unwrap();
        let mut reader = tar::Archive::new(layer.as_slice());
        let mut seen = Vec::new();
        for entry in reader.entries().unwrap() {
            let mut entry = entry.unwrap();
            let mut data = Vec::new();
            entry.read_to_end(&mut data).unwrap();
            seen.push((entry.path().unwrap().to_string_lossy().into_owned(), data));
        }
        assert_eq!(seen.iter().map(|(p, _)| p.as_str()).collect::<Vec<_>>(), [MANIFEST_PATH, ARCHIVE_PATH]);
        assert_eq!(seen[1].1, archive);
        let mut only_manifest = Vec::new();
        {
            let mut tar = tar::Builder::new(&mut only_manifest);
            let mut header = tar::Header::new_gnu();
            header.set_size(manifest.len() as u64);
            header.set_cksum();
            tar.append_data(&mut header, MANIFEST_PATH, manifest.as_slice()).unwrap();
            tar.finish().unwrap();
        }
        assert_eq!(parse_manifest(&only_manifest).unwrap().id, "0123456789abcdef");
        assert!(parse_manifest(b"").is_err());
    }
}
