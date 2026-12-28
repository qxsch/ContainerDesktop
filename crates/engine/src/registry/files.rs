//! Read just the requested layer. Nothing is extracted to disk, followed or run.

use anyhow::{bail, ensure, Context, Result};
use cd_models::{
    registry::{File, Response},
    FsKind,
};
use std::io::Read;
use tokio::sync::Semaphore;

use super::http::Registry;

const PREVIEW: u64 = 64 << 10;
static DOWNLOAD: Semaphore = Semaphore::const_new(1);

impl Registry {
    pub(super) async fn files(&self, repo: &str, digest: &str, path: Option<String>) -> Result<Response> {
        let permit = DOWNLOAD.try_acquire().context("Another layer is loading")?;
        let data = self.blob(repo, digest, 128 << 20).await?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            browse(&data, path.as_deref())
        })
        .await?
    }
}

fn preview(data: &[u8]) -> Result<Response> {
    let text = std::str::from_utf8(data).context("Binary preview not supported")?;
    ensure!(!text.contains('\0'), "Binary preview not supported");
    Ok(Response::Preview(text.into()))
}

fn browse(data: &[u8], path: Option<&str>) -> Result<Response> {
    // An empty path selects the payload of an attestation or signature, not a tar member.
    if path == Some("") {
        ensure!(data.len() <= 4 << 20, "Artifact payload exceeds the 4 MiB preview limit");
        return preview(data);
    }
    let reader: Box<dyn Read + '_> = if data.starts_with(&[0x1f, 0x8b]) {
        Box::new(flate2::read::MultiGzDecoder::new(data))
    } else if data.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        bail!("Browsing zstd-compressed layers is not supported");
    } else {
        Box::new(data)
    };
    let mut archive = tar::Archive::new(reader.take(512 << 20));
    let mut files = Vec::new();
    let mut path_bytes = 0;
    for item in archive.entries()? {
        let mut entry = item.context("Invalid layer archive")?;
        let Some(e) = crate::fs::layer_entry(&mut entry, false) else {
            continue;
        };
        path_bytes += e.path.len();
        ensure!(
            files.len() < 50_000 && path_bytes <= 4 << 20,
            "Layer exceeds the 50,000 entry or 4 MiB path limit"
        );
        let kind = match e.kind {
            _ if e.deleted => "deleted",
            _ if e.opaque => "opaque directory",
            _ if e.hardlink => "hard link",
            FsKind::File => "file",
            FsKind::Dir => "directory",
            FsKind::Symlink => "symlink",
            FsKind::Other => "other",
        };
        let readable = kind == "file" && entry.size() <= PREVIEW;
        if path == Some(e.path.as_str()) {
            ensure!(readable, "Only regular text files up to 64 KiB can be previewed");
            let mut bytes = Vec::new();
            entry.take(PREVIEW).read_to_end(&mut bytes)?;
            return preview(&bytes);
        }
        files.push(File {
            path: e.path,
            size: e.size,
            kind: kind.into(),
            readable,
        });
    }
    ensure!(archive.into_inner().limit() > 0, "Expanded layer exceeds 512 MiB");
    ensure!(path.is_none(), "File not found in layer");
    Ok(Response::Files(files))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::GzEncoder, Compression};

    #[test]
    fn compressed_layer_lists_deletions_and_previews_only_small_regular_files() {
        let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
        for (path, data) in [("etc/.wh.old", vec![]), ("etc/info", b"hello".to_vec()), ("big", vec![1; 65537])] {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_cksum();
            tar.append_data(&mut h, path, &data[..]).unwrap();
        }
        let data = tar.into_inner().unwrap().finish().unwrap();
        let Response::Files(files) = browse(&data, None).unwrap() else {
            panic!()
        };
        assert_eq!(files[0].kind, "deleted");
        assert!(!files[0].readable);
        assert!(matches!(browse(&data, Some("etc/info")), Ok(Response::Preview(s)) if s == "hello"));
        assert!(browse(&data, Some("big")).is_err());
        assert!(browse(&data, Some("etc/old")).is_err());
    }
}
