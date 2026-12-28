//! Inspect one layer or merge the visible paths of a remote image. Nothing is extracted, followed or run.

use crate::fs::{layer_entry, merge_layer, LayerEntry};
use anyhow::{bail, ensure, Context, Result};
use cd_models::{
    registry::{valid_digest, File, Response},
    FsKind,
};
use std::collections::BTreeMap;
use std::io::Read;
use tokio::sync::Semaphore;

use super::http::Registry;

const PREVIEW: u64 = 64 << 10;
const COMPRESSED: usize = 128 << 20;
const EXPANDED: u64 = 512 << 20;
static DOWNLOAD: Semaphore = Semaphore::const_new(1);

impl Registry {
    pub(super) async fn files(&self, repo: &str, digest: &str, path: Option<String>) -> Result<Response> {
        let permit = DOWNLOAD.try_acquire().context("Another layer is loading")?;
        let data = self.blob(repo, digest, COMPRESSED).await?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            browse(&data, path.as_deref())
        })
        .await?
    }

    pub(super) async fn filesystem(&self, repo: &str, layers: Vec<String>) -> Result<Response> {
        ensure!((1..=128).contains(&layers.len()), "Select a platform with 1 to 128 layers");
        ensure!(layers.iter().all(|d| valid_digest(d)), "Invalid layer digest");
        let _permit = DOWNLOAD.try_acquire().context("Another layer is loading")?;
        let mut remaining = 512 << 20;
        let mut index = Vec::new();
        let mut expanded = 0;
        let mut count = 0;
        let mut paths = 0;
        for digest in layers {
            let data = self.blob(repo, &digest, COMPRESSED.min(remaining)).await?;
            remaining -= data.len();
            let Layer::Entries(entries, bytes) = tokio::task::spawn_blocking(move || read_layer(&data, None)).await?? else {
                unreachable!("A listing cannot return a text preview")
            };
            expanded += bytes;
            count += entries.len();
            paths += entries.iter().map(|e| e.path.len()).sum::<usize>();
            ensure!(expanded <= 1 << 30 && count <= 100_000 && paths <= 8 << 20, "Image exceeds the merged view limit. Browse individual layers instead.");
            index.push(entries);
        }
        tokio::task::spawn_blocking(move || merged(&index)).await.map_err(Into::into)
    }
}

fn merged(index: &[Vec<LayerEntry>]) -> Response {
    let mut visible = BTreeMap::new();
    for (layer, entries) in index.iter().enumerate() {
        merge_layer(&mut visible, layer, entries);
    }
    Response::Files(visible.into_values().map(|(layer, i)| file(&index[layer][i], layer)).collect())
}

fn file(e: &LayerEntry, layer: usize) -> File {
    let kind = match e.kind {
        _ if e.deleted => "deleted",
        _ if e.opaque => "opaque directory",
        _ if e.hardlink => "hard link",
        FsKind::File => "file",
        FsKind::Dir => "directory",
        FsKind::Symlink => "symlink",
        FsKind::Other => "other",
    };
    File {
        path: e.path.clone(),
        size: e.size,
        kind: kind.into(),
        readable: kind == "file" && e.size <= PREVIEW,
        layer,
    }
}

enum Layer {
    Entries(Vec<LayerEntry>, u64),
    Text(String),
}

fn preview(data: &[u8]) -> Result<Layer> {
    let text = std::str::from_utf8(data).context("Binary preview not supported")?;
    ensure!(!text.contains('\0'), "Binary preview not supported");
    Ok(Layer::Text(text.into()))
}

fn browse(data: &[u8], path: Option<&str>) -> Result<Response> {
    match read_layer(data, path)? {
        Layer::Entries(entries, _) => Ok(Response::Files(entries.iter().map(|e| file(e, 0)).collect())),
        Layer::Text(text) => Ok(Response::Preview(text)),
    }
}

fn read_layer(data: &[u8], path: Option<&str>) -> Result<Layer> {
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
    let mut archive = tar::Archive::new(reader.take(EXPANDED));
    let mut files = Vec::new();
    let mut path_bytes = 0;
    for item in archive.entries()? {
        let mut entry = item.context("Invalid layer archive")?;
        let Some(mut e) = layer_entry(&mut entry, false) else {
            continue;
        };
        e.link = None;
        path_bytes += e.path.len();
        ensure!(
            files.len() < 50_000 && path_bytes <= 4 << 20,
            "Layer exceeds the 50,000 entry or 4 MiB path limit"
        );
        if path == Some(e.path.as_str()) && !e.deleted && !e.opaque {
            ensure!(file(&e, 0).readable && entry.size() <= PREVIEW, "Only regular text files up to 64 KiB can be previewed");
            let mut bytes = Vec::new();
            entry.take(PREVIEW).read_to_end(&mut bytes)?;
            return preview(&bytes);
        }
        files.push(e);
    }
    let remaining = archive.into_inner().limit();
    ensure!(remaining > 0, "Expanded layer exceeds 512 MiB");
    ensure!(path.is_none(), "File not found in layer");
    Ok(Layer::Entries(files, EXPANDED - remaining))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::GzEncoder, Compression};

    #[test]
    fn merged_files_preview_the_winning_layer_and_hide_deleted_paths() {
        let entries = |paths: &[&str]| {
            let mut tar = tar::Builder::new(Vec::new());
            for path in paths {
                let mut h = tar::Header::new_gnu();
                h.set_size(1);
                h.set_cksum();
                tar.append_data(&mut h, path, &b"x"[..]).unwrap();
            }
            let Layer::Entries(entries, _) = read_layer(&tar.into_inner().unwrap(), None).unwrap() else { panic!() };
            entries
        };
        let index = [
            entries(&["bin/app", "etc/old", "lib/a", "lib/b", "readme"]),
            entries(&["bin/app", "etc/.wh.old", "lib/new", "lib/.wh..wh..opq"]),
        ];
        let Response::Files(files) = merged(&index) else { panic!() };
        let paths: Vec<_> = files.iter().map(|f| (f.path.as_str(), f.layer)).collect();
        assert_eq!(paths, [("bin/app", 1), ("lib/new", 1), ("readme", 0)]);
        let Response::Files(root) = merged(&[entries(&["old"]), entries(&[".wh..wh..opq", "new"])]) else { panic!() };
        assert_eq!(root.len(), 1);
        assert_eq!(root[0].path, "new");
    }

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
