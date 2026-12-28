//! A registry as a place for backups. An archive travels as a one-layer image (`backup/archive` and `backup/manifest.json`
//! on top of nothing) so any OCI registry takes it, and the Docker CLI does the push and pull: it already knows the
//! credentials `docker login` stored, so this app never reads them.

use super::archive::{ChanReader, ChanWriter};
use super::jobs::{Cancelled, JobCtx};
use super::runner::{patient, JOB_KIND, JOB_LABEL};
use super::util::{self, tail_lines};
use crate::builders::docker_cmd;
use crate::client::Engine;
use crate::fs::HELPER_LABEL;
use anyhow::{anyhow, Result};
use bollard::models as bm;
use bollard::query_parameters as qp;
use bytes::Bytes;
use cd_models::{check_registry_reference, BackupRecord};
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::mpsc;

const MANIFEST_PATH: &str = "backup/manifest.json";
const ARCHIVE_PATH: &str = "backup/archive";
const MANIFEST_LIMIT: u64 = 1 << 20;

/// The tag a backup gets: unique per backup, so a push never replaces anything in the registry.
pub fn tag_for(record: &BackupRecord) -> String {
    format!("{}-{}-{}", util::safe_part(&record.volume, 40), util::utc_stamp(record.created), &record.id[..record.id.len().min(8)]).to_ascii_lowercase()
}

/// Whether a reference already names a tag or a digest.
pub fn names_a_version(reference: &str) -> bool {
    reference.contains('@') || reference.rsplit('/').next().is_some_and(|last| last.contains(':'))
}

fn hint(reference: &str, stderr: &str) -> String {
    let detail = tail_lines(stderr, 4);
    let lower = detail.to_ascii_lowercase();
    let host = reference.split('/').next().unwrap_or(reference);
    if lower.contains("denied") || lower.contains("unauthorized") || lower.contains("authentication required") || lower.contains("no basic auth credentials") {
        format!("{detail}. Sign in first with “docker login {host}”; Container Desktop uses the credentials the Docker CLI stored and never reads them.")
    } else if lower.contains("executable file not found") || lower.contains("not recognized") {
        "The docker command line is needed for registry backups, and it was not found.".to_string()
    } else {
        detail
    }
}

async fn docker_cli(engine: &Engine, ctx: &JobCtx, args: &[&str], reference: &str) -> Result<()> {
    let mut cmd = docker_cmd(&engine.context);
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let child = cmd.spawn().map_err(|e| anyhow!("could not run the docker CLI: {e}"))?;
    let output = tokio::select! {
        output = child.wait_with_output() => output.map_err(|e| anyhow!("the docker CLI failed: {e}"))?,
        _ = ctx.cancelled() => return Err(Cancelled.into()),
    };
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    Err(anyhow!("docker {} failed: {}", args.first().copied().unwrap_or(""), hint(reference, &stderr)))
}

async fn remove_image(engine: &Engine, reference: &str) {
    let options = qp::RemoveImageOptionsBuilder::default().force(false).noprune(false).build();
    let _ = engine.docker().remove_image(reference, Some(options), None).await;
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
            return Err(io::Error::new(io::ErrorKind::Interrupted, Cancelled));
        }
        let n = self.inner.read(buf)?;
        self.ctx.add_bytes(n as u64);
        Ok(n)
    }
}

/// Pushes a stored backup to `repository` (no tag: one is made) and returns the reference it can be restored from.
pub async fn push(engine: &Engine, ctx: &JobCtx, repository: &str, record: &BackupRecord, archive: &Path) -> Result<String> {
    let repository = repository.trim().trim_end_matches('/');
    check_registry_reference(repository).map_err(|e| anyhow!(e))?;
    if names_a_version(repository) {
        return Err(anyhow!("Enter the registry repository without a tag, such as ghcr.io/me/volume-backups. A unique tag is added to every backup, so nothing in the registry is overwritten."));
    }
    let reference = format!("{repository}:{}", tag_for(record));
    ctx.reset_bytes(Some(record.bytes));
    ctx.phase("Preparing the image");
    import_image(engine, ctx, repository, &tag_for(record), record, archive).await?;
    ctx.reset_bytes(None);
    ctx.phase("Pushing to the registry");
    let pushed = docker_cli(engine, ctx, &["push", "-q", "--", &reference], &reference).await;
    remove_image(engine, &reference).await;
    pushed?;
    ctx.note(&format!("Pushed {reference}"));
    Ok(reference)
}

async fn import_image(engine: &Engine, ctx: &JobCtx, repository: &str, tag: &str, record: &BackupRecord, archive: &Path) -> Result<()> {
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
    let options = qp::CreateImageOptionsBuilder::default().from_src("-").repo(repository).tag(tag).build();
    let docker = patient(engine);
    let mut stream = docker.create_image(Some(options), Some(body), None);
    let mut imported: Result<()> = Ok(());
    loop {
        tokio::select! {
            item = stream.next() => match item {
                Some(Ok(_)) => {}
                Some(Err(e)) => {
                    imported = Err(anyhow!("the engine could not create the image: {e}"));
                    break;
                }
                None => break,
            },
            _ = ctx.cancelled() => {
                imported = Err(Cancelled.into());
                break;
            }
        }
    }
    drop(stream);
    let built = builder.await.map_err(|e| anyhow!("{e}"))?;
    ctx.check()?;
    imported?;
    built
}

/// Pulls the backup at `reference`, verifies it against the checksum in its manifest and stores the archive at `dest`
/// (which must not exist). Returns the manifest. The image is removed again unless it was there before.
pub async fn pull(engine: &Engine, ctx: &JobCtx, reference: &str, dest: &Path) -> Result<BackupRecord> {
    check_registry_reference(reference).map_err(|e| anyhow!(e))?;
    let existed = engine.docker().inspect_image(reference).await.is_ok();
    ctx.phase("Pulling from the registry");
    let pulled = docker_cli(engine, ctx, &["pull", "-q", "--", reference], reference).await;
    let result = match pulled {
        Ok(()) => extract(engine, ctx, reference, dest).await,
        Err(e) => Err(e),
    };
    if !existed {
        remove_image(engine, reference).await;
    }
    if result.is_err() {
        let _ = std::fs::remove_file(dest);
    }
    result
}

async fn extract(engine: &Engine, ctx: &JobCtx, reference: &str, dest: &Path) -> Result<BackupRecord> {
    let mut labels = HashMap::new();
    labels.insert(HELPER_LABEL.to_string(), JOB_KIND.to_string());
    labels.insert(JOB_LABEL.to_string(), ctx.id().to_string());
    let body = bm::ContainerCreateBody { image: Some(reference.to_string()), cmd: Some(vec!["/backup/archive".to_string()]), labels: Some(labels), ..Default::default() };
    let id = engine.docker().create_container(None::<qp::CreateContainerOptions>, body).await.map_err(|e| anyhow!("could not read the image: {e}"))?.id;
    let outcome = async {
        let manifest = read_manifest(engine, &id).await?;
        if manifest.sha256.is_empty() {
            return Err(anyhow!("This image has no checksum; it is not a Container Desktop volume backup."));
        }
        ctx.reset_bytes(Some(manifest.bytes).filter(|b| *b > 0));
        ctx.phase("Downloading the archive");
        let sha = copy_archive(engine, ctx, &id, dest).await?;
        if sha != manifest.sha256 {
            return Err(anyhow!("The archive in the registry does not match the checksum recorded when it was made. It is not restored."));
        }
        Ok(manifest)
    }
    .await;
    let options = qp::RemoveContainerOptionsBuilder::default().force(true).v(false).build();
    let _ = engine.docker().remove_container(&id, Some(options)).await;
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
    let mut text = Vec::new();
    entry.take(MANIFEST_LIMIT).read_to_end(&mut text)?;
    let record: BackupRecord = serde_json::from_slice(&text).map_err(|_| anyhow!("This image is not a Container Desktop volume backup."))?;
    if !util::is_id(&record.id) {
        return Err(anyhow!("This image is not a Container Desktop volume backup."));
    }
    Ok(record)
}

/// Streams the archive out of the image into `dest` (created new) and returns its SHA-256.
async fn copy_archive(engine: &Engine, ctx: &JobCtx, container: &str, dest: &Path) -> Result<String> {
    let (tx, rx) = mpsc::channel::<std::result::Result<Bytes, String>>(8);
    let (dest, cancel, progress) = (dest.to_path_buf(), ctx.cancel_flag(), ctx.clone());
    let writer = tokio::task::spawn_blocking(move || -> Result<String> {
        let mut archive = tar::Archive::new(ChanReader::new(rx));
        let mut entries = archive.entries().map_err(|e| anyhow!("{e}"))?;
        let mut entry = entries.next().ok_or_else(|| anyhow!("The image does not contain an archive."))?.map_err(|e| anyhow!("{e}"))?;
        if !entry.header().entry_type().is_file() {
            return Err(anyhow!("The image does not contain an archive."));
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        let mut file = options.open(&dest).map_err(|e| anyhow!("cannot create {}: {e}", dest.display()))?;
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
        BackupRecord { id: "0123456789abcdef".into(), volume: "My Data/Vol".into(), created: 1_700_000_000, compression: BackupCompression::Gzip, sha256: "ab".repeat(32), ..Default::default() }
    }

    #[test]
    fn tags_are_unique_per_backup_and_valid() {
        let tag = tag_for(&record());
        assert_eq!(tag, "my-data-vol-20231114t221320z-01234567");
        assert!(tag.len() <= 128 && tag.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.')));
    }

    #[test]
    fn repositories_with_a_tag_or_digest_are_recognised() {
        assert!(!names_a_version("ghcr.io/me/volume-backups"));
        assert!(!names_a_version("localhost:5000/backups"), "a port is not a tag");
        assert!(names_a_version("ghcr.io/me/backups:nightly"));
        assert!(names_a_version("me/backups@sha256:abcd"));
    }

    #[test]
    fn denied_pushes_tell_the_user_how_to_sign_in_without_this_app_reading_credentials() {
        let message = hint("ghcr.io/me/b:t", "denied: requested access to the resource is denied\n");
        assert!(message.contains("docker login ghcr.io") && message.contains("never reads them"), "{message}");
        assert_eq!(hint("x/y:t", "some other failure\n"), "some other failure");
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
