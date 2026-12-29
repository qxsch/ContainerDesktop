//! Moving the files of a volume to and from archive files, with the engine's archive API.

use super::archive::{self, ChanReader, ChanWriter, Done, Report, Sink, ENGINE_STOPPED, LIMITS};
use super::jobs::{Cancelled, JobCtx};
use super::runner::{bind, patient, Helper};
use crate::client::Engine;
use anyhow::{anyhow, Result};
use bollard::query_parameters as qp;
use bytes::Bytes;
use cd_models::{BackupCompression, EncryptionSpec, Secret};
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::mpsc;

const BLOCK: usize = 256 * 1024;

/// What an archive is expected to be, from the record made when it was written.
#[derive(Debug, Clone, Default)]
pub struct Expect {
    pub sha256: Option<String>,
    pub raw_bytes: Option<u64>,
}

pub fn sha256_file(path: &Path, cancel: &AtomicBool) -> Result<String> {
    let mut file = std::fs::File::open(path).map_err(|e| anyhow!("cannot open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; BLOCK];
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(Cancelled.into());
        }
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(super::util::hex(&hasher.finalize()))
}

/// Only remove an unfinished file if this operation actually created it.
pub async fn write_archive(engine: &Engine, ctx: &JobCtx, volume: &bollard::models::Volume, path: &Path, compression: BackupCompression, encryption: &EncryptionSpec) -> Result<Done> {
    encryption.validate().map_err(|e| anyhow!(e))?;
    let sink = Sink::create(path, compression, encryption)?;
    ctx.reset_bytes(None);
    ctx.phase("Writing the archive");
    let outcome = async {
        let helper = Helper::start(engine, ctx, &[bind(volume, "/vol", true)]).await?;
        let outcome = stream_out(engine, ctx, helper.id(), sink).await;
        helper.finish(ctx).await;
        outcome
    }.await;
    if outcome.is_err() {
        if let Err(e) = std::fs::remove_file(path) {
            ctx.warn(&format!("Could not remove {}: {e}", path.display()));
        }
    }
    outcome
}

async fn stream_out(engine: &Engine, ctx: &JobCtx, container: &str, sink: Sink) -> Result<Done> {
    let (tx, rx) = mpsc::channel::<std::result::Result<Bytes, String>>(8);
    let cancel = ctx.cancel_flag();
    let progress = ctx.clone();
    let writer = tokio::task::spawn_blocking(move || -> Result<Done> {
        let mut reader = ChanReader::new(rx);
        let mut sink = sink;
        let mut buf = vec![0u8; BLOCK];
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(Cancelled.into());
            }
            let n = reader.read(&mut buf).map_err(|e| anyhow!("{e}"))?;
            if n == 0 {
                break;
            }
            sink.write_all(&buf[..n]).map_err(|e| anyhow!("writing the archive failed: {e}"))?;
            progress.add_bytes(n as u64);
        }
        sink.finish()
    });

    // `/vol/.` is the content of the folder, without a folder name in front of every path.
    let options = qp::DownloadFromContainerOptionsBuilder::default().path("/vol/.").build();
    let mut stream = engine.docker().download_from_container(container, Some(options));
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
                    let message = format!("reading the volume failed: {e}");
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

/// Reads an archive completely without touching any volume: it must be a valid tar stream (after decryption and
/// decompression), match its recorded checksum, and contain nothing that could leave the volume.
pub async fn verify_archive(ctx: &JobCtx, path: &Path, secret: Option<&Secret>, expect: &Expect) -> Result<Report> {
    ctx.phase("Checking the archive");
    ctx.reset_bytes(expect.raw_bytes);
    let (path, secret, ctx2, sha) = (path.to_path_buf(), secret.cloned(), ctx.clone(), expect.sha256.clone());
    let report = tokio::task::spawn_blocking(move || -> Result<Report> {
        if let Some(expected) = sha.filter(|s| !s.is_empty()) {
            if sha256_file(&path, &ctx2.cancel_flag())? != expected {
                return Err(anyhow!("The archive does not match the checksum recorded when it was made. It was changed or damaged afterwards, so it is not restored."));
            }
        }
        let reader = archive::open(&path, secret.as_ref())?;
        archive::validate_stream(reader, io::sink(), &LIMITS, ctx2.cancel_flag(), |n| ctx2.add_bytes(n))
    })
    .await
    .map_err(|e| anyhow!("{e}"))??;
    if report.setuid > 0 {
        ctx.warn(&format!("{} file(s) in the archive have the setuid or setgid bit. They are restored as they are.", report.setuid));
    }
    Ok(report)
}

/// Extracts a verified archive into `/to` of the container (a volume mounted there). Ownership and modes come from the
/// archive. The stream is checked again on its way, so the bytes the engine receives are the bytes that were checked.
pub async fn upload_archive(engine: &Engine, ctx: &JobCtx, container: &str, path: &Path, secret: Option<&Secret>, total: Option<u64>) -> Result<Report> {
    ctx.reset_bytes(total);
    ctx.phase("Restoring files");
    let (tx, mut rx) = mpsc::channel::<io::Result<Bytes>>(8);
    let (path, secret, ctx2) = (path.to_path_buf(), secret.cloned(), ctx.clone());
    let checker = tokio::task::spawn_blocking(move || -> Result<Report> {
        let reader = archive::open(&path, secret.as_ref())?;
        let mut writer = ChanWriter::new(tx);
        match archive::validate_stream(reader, &mut writer, &LIMITS, ctx2.cancel_flag(), |n| ctx2.add_bytes(n)) {
            Ok(report) => {
                writer.flush().map_err(|e| anyhow!("{e}"))?;
                Ok(report)
            }
            Err(e) => {
                writer.abort(format!("{e:#}"));
                Err(e)
            }
        }
    });

    let body = bollard::body_try_stream(futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx)));
    let options = qp::UploadToContainerOptionsBuilder::default().path("/to").copy_uidgid("true").build();
    let docker = patient(engine);
    let uploaded = tokio::select! {
        done = docker.upload_to_container(container, Some(options), body) => done.map_err(|e| anyhow!("the engine could not unpack the archive: {e}")),
        _ = ctx.cancelled() => Err(Cancelled.into()),
    };
    let checked = checker.await.map_err(|e| anyhow!("{e}"))?;
    ctx.check()?;
    match (uploaded, checked) {
        (Ok(()), Ok(report)) => Ok(report),
        // A refusal by the checker is the cause; an engine that "stopped reading" is only its consequence.
        (_, Err(e)) if !format!("{e:#}").contains(ENGINE_STOPPED) => Err(e),
        (Err(e), _) => Err(e),
        (Ok(()), Err(e)) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksums_of_files_match_the_known_digest() {
        let path = std::env::temp_dir().join(format!("cd-sha-{}", super::super::util::new_id()));
        std::fs::write(&path, b"abc").unwrap();
        let digest = sha256_file(&path, &AtomicBool::new(false)).unwrap();
        assert_eq!(digest, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert!(super::super::jobs::is_cancelled(&sha256_file(&path, &AtomicBool::new(true)).unwrap_err()));
        let _ = std::fs::remove_file(path);
    }
}
