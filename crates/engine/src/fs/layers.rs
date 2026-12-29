//! Reads an exported image (`docker save`) into an index of its layers, so layers and the merged
//! file system can be browsed without running the image.

use super::util::{self, FileMeta};
use anyhow::{anyhow, Context, Result};
use cd_models::{FsChange, FsContent, FsEntry, FsFile, FsKind, FsListing, ImageLayer, ImageLayers, PathRevision};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[derive(Clone, Debug)]
pub struct LayerEntry {
    /// Path without a leading slash (`usr/bin/ls`).
    pub path: String,
    pub kind: FsKind,
    pub size: u64,
    pub mode: u32,
    pub uid: u64,
    pub gid: u64,
    pub mtime: i64,
    pub link: Option<String>,
    pub hardlink: bool,
    /// Offset of the file data inside an uncompressed layer tar.
    pub offset: Option<u64>,
    /// A whiteout: the path was deleted in this layer.
    pub deleted: bool,
    /// `.wh..wh..opq`: everything below `path` from lower layers is hidden.
    pub opaque: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Compression {
    None,
    Gzip,
}

pub struct Layer {
    digest: String,
    blob_offset: u64,
    blob_size: u64,
    compression: Compression,
    entries: Vec<LayerEntry>,
    paths: HashMap<String, usize>,
    size: u64,
    files: u32,
}

pub struct ImageIndex {
    tar: PathBuf,
    platform: String,
    layers: Vec<Layer>,
    steps: Vec<(String, String, Option<usize>)>,
    merged: OnceLock<BTreeMap<String, (usize, usize)>>,
}

#[derive(Deserialize)]
struct ManifestItem {
    #[serde(rename = "Config")]
    config: String,
    #[serde(rename = "Layers")]
    layers: Vec<String>,
}

#[derive(Deserialize, Default)]
struct ImageConfig {
    #[serde(default)]
    architecture: String,
    #[serde(default)]
    os: String,
    #[serde(default)]
    variant: String,
    #[serde(default)]
    rootfs: RootFs,
    #[serde(default)]
    history: Vec<HistoryItem>,
}

#[derive(Deserialize, Default)]
struct RootFs {
    #[serde(default)]
    diff_ids: Vec<String>,
}

#[derive(Deserialize, Default)]
struct HistoryItem {
    #[serde(default)]
    created: String,
    #[serde(default)]
    created_by: String,
    #[serde(default)]
    empty_layer: bool,
}

fn clean_command(raw: &str) -> String {
    let s = raw.trim();
    let s = s.strip_prefix("/bin/sh -c #(nop) ").unwrap_or(s);
    let s = s.strip_prefix("/bin/sh -c ").map(|r| format!("RUN {r}")).unwrap_or_else(|| s.to_string());
    s.trim().to_string()
}

fn normalize_arch(arch: &str) -> &str {
    match arch {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

fn clean_path(raw: &str) -> String {
    raw.replace('\\', "/").trim_start_matches("./").trim_start_matches('/').trim_end_matches('/').to_string()
}

pub(crate) fn convert<R: Read>(entry: &mut tar::Entry<'_, R>, plain: bool) -> Option<LayerEntry> {
    let raw = entry.path().ok()?.to_string_lossy().to_string();
    let path = clean_path(&raw);
    if path.is_empty() || path == "." {
        return None;
    }
    let header = entry.header();
    let etype = header.entry_type();
    if etype.is_pax_global_extensions() || etype.is_pax_local_extensions() || etype.is_gnu_longname() || etype.is_gnu_longlink() {
        return None;
    }
    let (kind, hardlink) = if etype.is_dir() {
        (FsKind::Dir, false)
    } else if etype.is_symlink() {
        (FsKind::Symlink, false)
    } else if etype.is_hard_link() {
        (FsKind::File, true)
    } else if etype.is_file() || etype == tar::EntryType::Continuous {
        (FsKind::File, false)
    } else {
        (FsKind::Other, false)
    };
    let link = entry.link_name().ok().flatten().map(|l| l.to_string_lossy().to_string());
    let header = entry.header();
    let mut out = LayerEntry {
        path: path.clone(),
        kind,
        size: if kind == FsKind::File && !hardlink { header.size().unwrap_or(0) } else { 0 },
        mode: header.mode().unwrap_or(0),
        uid: header.uid().unwrap_or(0),
        gid: header.gid().unwrap_or(0),
        mtime: header.mtime().unwrap_or(0) as i64,
        link,
        hardlink,
        offset: if plain { Some(entry.raw_file_position()) } else { None },
        deleted: false,
        opaque: false,
    };
    let name = util::file_name(&path).to_string();
    if let Some(stripped) = name.strip_prefix(".wh.") {
        let parent = util::parent(&format!("/{path}")).trim_start_matches('/').to_string();
        if stripped == ".wh..opq" {
            out.path = parent;
            out.opaque = true;
            out.kind = FsKind::Dir;
        } else {
            out.path = if parent.is_empty() { stripped.to_string() } else { format!("{parent}/{stripped}") };
            out.deleted = true;
        }
    }
    Some(out)
}

/// Whiteouts hide lower layers, never entries from the same tar (regardless of tar order).
pub(crate) fn merge_layer(map: &mut BTreeMap<String, (usize, usize)>, layer: usize, entries: &[LayerEntry]) {
    for e in entries.iter().filter(|e| e.opaque || e.deleted) {
        if e.opaque && e.path.is_empty() {
            map.clear();
            continue;
        }
        let prefix = format!("{}/", e.path);
        let doomed: Vec<String> = map
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .map(|(k, _)| k.clone())
            .collect();
        for k in doomed {
            map.remove(&k);
        }
        if e.deleted {
            map.remove(&e.path);
        }
    }
    for (index, e) in entries.iter().enumerate() {
        if !e.opaque && !e.deleted {
            map.insert(e.path.clone(), (layer, index));
        }
    }
}

/// A window into the exported image that behaves like a file of its own (offsets start at 0).
struct Slice {
    file: File,
    start: u64,
    len: u64,
    pos: u64,
}

impl Slice {
    fn new(file: &File, start: u64, len: u64) -> Result<Slice> {
        Ok(Slice { file: file.try_clone()?, start, len, pos: 0 })
    }
}

impl Read for Slice {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let remaining = self.len.saturating_sub(self.pos);
        let n = (buf.len() as u64).min(remaining) as usize;
        if n == 0 {
            return Ok(0);
        }
        self.file.seek(SeekFrom::Start(self.start + self.pos))?;
        let read = self.file.read(&mut buf[..n])?;
        self.pos += read as u64;
        Ok(read)
    }
}

impl Seek for Slice {
    fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
        let target = match to {
            SeekFrom::Start(p) => p as i64,
            SeekFrom::Current(d) => self.pos as i64 + d,
            SeekFrom::End(d) => self.len as i64 + d,
        };
        if target < 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "seek before start"));
        }
        self.pos = target as u64;
        Ok(self.pos)
    }
}

fn scan_layer(file: &File, blob_offset: u64, blob_size: u64, compression: Compression) -> Result<Vec<LayerEntry>> {
    let mut out = Vec::new();
    let slice = Slice::new(file, blob_offset, blob_size)?;
    match compression {
        Compression::None => {
            let mut archive = tar::Archive::new(slice);
            for entry in archive.entries_with_seek()? {
                let mut entry = entry?;
                if let Some(e) = convert(&mut entry, true) {
                    out.push(e);
                }
            }
        }
        Compression::Gzip => {
            let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(slice));
            for entry in archive.entries()? {
                let mut entry = entry?;
                if let Some(e) = convert(&mut entry, false) {
                    out.push(e);
                }
            }
        }
    }
    Ok(out)
}

fn sniff(file: &mut File, offset: u64) -> Result<Compression> {
    file.seek(SeekFrom::Start(offset))?;
    let mut magic = [0u8; 4];
    let n = file.read(&mut magic)?;
    if n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
        Ok(Compression::Gzip)
    } else if n == 4 && magic == [0x28, 0xb5, 0x2f, 0xfd] {
        Err(anyhow!("this image uses zstd-compressed layers, which are not supported yet"))
    } else {
        Ok(Compression::None)
    }
}

impl ImageIndex {
    pub fn build(tar_path: &Path, prefer_arch: &str) -> Result<ImageIndex> {
        let mut file = File::open(tar_path)?;

        // Offsets of every file in the export, so the manifest, config and layers can be read directly.
        let mut files: HashMap<String, (u64, u64)> = HashMap::new();
        {
            let mut archive = tar::Archive::new(file.try_clone()?);
            for entry in archive.entries_with_seek()? {
                let entry = entry?;
                if entry.header().entry_type().is_file() {
                    files.insert(clean_path(&entry.path()?.to_string_lossy()), (entry.raw_file_position(), entry.size()));
                }
            }
        }
        let read_json = |file: &mut File, name: &str| -> Result<Vec<u8>> {
            let (offset, size) = *files.get(name).ok_or_else(|| anyhow!("{name} is missing in the exported image"))?;
            file.seek(SeekFrom::Start(offset))?;
            let mut data = vec![0u8; size as usize];
            file.read_exact(&mut data)?;
            Ok(data)
        };

        let manifest: Vec<ManifestItem> =
            serde_json::from_slice(&read_json(&mut file, "manifest.json")?).context("could not read manifest.json")?;
        let want = normalize_arch(prefer_arch).to_string();
        let mut chosen: Option<(ManifestItem, ImageConfig)> = None;
        for item in manifest {
            let config: ImageConfig = read_json(&mut file, &clean_path(&item.config))
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default();
            let matches = normalize_arch(&config.architecture) == want;
            if chosen.is_none() || matches {
                let found = matches;
                chosen = Some((item, config));
                if found {
                    break;
                }
            }
        }
        let (item, config) = chosen.ok_or_else(|| anyhow!("the exported image has no manifest"))?;
        let platform = if config.os.is_empty() {
            String::new()
        } else if config.variant.is_empty() {
            format!("{}/{}", config.os, config.architecture)
        } else {
            format!("{}/{}/{}", config.os, config.architecture, config.variant)
        };

        let mut layers = Vec::new();
        for (i, name) in item.layers.iter().enumerate() {
            let (offset, blob_size) = *files
                .get(&clean_path(name))
                .ok_or_else(|| anyhow!("layer {name} is missing in the exported image"))?;
            let compression = sniff(&mut file, offset)?;
            let entries = scan_layer(&file, offset, blob_size, compression)?;
            let mut paths = HashMap::new();
            let (mut size, mut count) = (0u64, 0u32);
            for (idx, e) in entries.iter().enumerate() {
                if !e.deleted && !e.opaque {
                    paths.insert(e.path.clone(), idx);
                    if e.kind != FsKind::Dir {
                        size += e.size;
                        count += 1;
                    }
                } else if e.deleted {
                    paths.entry(e.path.clone()).or_insert(idx);
                }
            }
            layers.push(Layer {
                digest: config.rootfs.diff_ids.get(i).cloned().unwrap_or_else(|| name.clone()),
                blob_offset: offset,
                blob_size,
                compression,
                entries,
                paths,
                size,
                files: count,
            });
        }

        let mut steps = Vec::new();
        let mut next_layer = 0usize;
        for h in &config.history {
            let index = if h.empty_layer || next_layer >= layers.len() {
                None
            } else {
                next_layer += 1;
                Some(next_layer - 1)
            };
            steps.push((clean_command(&h.created_by), h.created.clone(), index));
        }
        while next_layer < layers.len() {
            steps.push((String::new(), String::new(), Some(next_layer)));
            next_layer += 1;
        }

        Ok(ImageIndex { tar: tar_path.to_path_buf(), platform, layers, steps, merged: OnceLock::new() })
    }

    pub fn tar_path(&self) -> &Path {
        &self.tar
    }

    pub fn summary(&self, id: &str) -> ImageLayers {
        let layers = self
            .steps
            .iter()
            .map(|(created_by, created, index)| {
                let layer = index.and_then(|i| self.layers.get(i));
                ImageLayer {
                    index: index.map(|i| i as u32),
                    digest: layer.map(|l| l.digest.clone()).unwrap_or_default(),
                    size: layer.map(|l| l.size).unwrap_or(0),
                    files: layer.map(|l| l.files).unwrap_or(0),
                    created_by: created_by.clone(),
                    created: created.clone(),
                }
            })
            .collect();
        ImageLayers {
            id: id.to_string(),
            platform: self.platform.clone(),
            total_size: self.layers.iter().map(|l| l.size).sum(),
            layers,
        }
    }

    // ---- merged view ----

    fn merged(&self) -> &BTreeMap<String, (usize, usize)> {
        self.merged.get_or_init(|| {
            let mut map: BTreeMap<String, (usize, usize)> = BTreeMap::new();
            for (li, layer) in self.layers.iter().enumerate() {
                merge_layer(&mut map, li, &layer.entries);
            }
            map
        })
    }

    fn entry(&self, loc: (usize, usize)) -> &LayerEntry {
        &self.layers[loc.0].entries[loc.1]
    }

    /// Uncompressed file bytes still visible after overwrites and whiteouts.
    pub fn visible_bytes(&self) -> u64 {
        self.merged().values().map(|&loc| self.entry(loc))
            .filter(|e| e.kind != FsKind::Dir).map(|e| e.size).sum()
    }

    /// Whiteouts apply to lower layers only, even if they occur after the replacement in the tar.
    pub fn history(&self, path: &str) -> Vec<PathRevision> {
        let key = path.trim_start_matches('/');
        let mut present = None;
        let mut revisions = Vec::new();
        for (i, layer) in self.layers.iter().enumerate() {
            if let Some(e) = layer.paths.get(key).map(|&j| &layer.entries[j]).filter(|e| !e.deleted) {
                revisions.push(PathRevision {
                    layer: i as u32,
                    change: if present.is_some() { FsChange::Modified } else { FsChange::Added },
                    kind: e.kind,
                    size: e.size,
                });
                present = Some(e.kind);
            } else if let Some(kind) = present {
                if layer.entries.iter().any(|e| {
                    (e.deleted && e.path == key) || ((e.opaque || e.deleted)
                        && (e.path.is_empty() || key.strip_prefix(&e.path).is_some_and(|rest| rest.starts_with('/'))))
                }) {
                    revisions.push(PathRevision { layer: i as u32, change: FsChange::Deleted, kind, size: 0 });
                    present = None;
                }
            }
        }
        revisions
    }

    /// Read an exact revision or the merged file. Absence is different from a failed or partial read.
    pub fn text(&self, layer: Option<u32>, path: &str) -> Result<Option<String>> {
        let loc = match layer {
            Some(i) => self.layers.get(i as usize).context("No such layer")?.paths
                .get(path.trim_start_matches('/')).map(|&j| (i as usize, j)),
            None => self.merged().get(self.resolve(path).trim_start_matches('/')).copied(),
        };
        let Some(loc) = loc.filter(|&loc| !self.entry(loc).deleted) else { return Ok(None) };
        let e = self.entry(self.data_entry(loc));
        if e.kind != FsKind::File || e.deleted || e.hardlink {
            return Err(anyhow!("{path} is not a readable regular file"));
        }
        if e.size > util::TEXT_LIMIT {
            return Err(anyhow!("{path} exceeds the 1 MiB text comparison limit"));
        }
        let data = self.read_range(loc, util::TEXT_LIMIT)?;
        if data.len() as u64 != e.size {
            return Err(anyhow!("Incomplete file data for {path}"));
        }
        if data.contains(&0) {
            return Err(anyhow!("{path} is binary; only UTF-8 text can be compared"));
        }
        Ok(Some(String::from_utf8(data).with_context(|| format!("{path} is not UTF-8 text"))?))
    }

    /// Follows symlinks in every component of `path` (merged view only).
    fn resolve(&self, path: &str) -> String {
        let merged = self.merged();
        let mut current = util::normalize(path);
        for _ in 0..24 {
            let mut resolved = String::new();
            let mut changed = false;
            let comps: Vec<&str> = current.split('/').filter(|c| !c.is_empty()).collect();
            for (i, comp) in comps.iter().enumerate() {
                let candidate = format!("{}/{}", resolved, comp);
                let key = candidate.trim_start_matches('/').to_string();
                if let Some(loc) = merged.get(&key) {
                    let e = self.entry(*loc);
                    if e.kind == FsKind::Symlink {
                        if let Some(target) = &e.link {
                            let base = util::resolve_link(&candidate, target);
                            let rest: Vec<&str> = comps[i + 1..].to_vec();
                            current = util::normalize(&format!("{base}/{}", rest.join("/")));
                            changed = true;
                            break;
                        }
                    }
                }
                resolved = candidate;
            }
            if !changed {
                return util::normalize(&resolved);
            }
        }
        current
    }

    fn to_fs(&self, e: &LayerEntry, path: &str, kind: FsKind, change: Option<FsChange>) -> FsEntry {
        FsEntry {
            name: util::file_name(path).to_string(),
            path: path.to_string(),
            kind,
            size: e.size,
            mode: util::mode_string(e.mode),
            mtime: e.mtime,
            owner: util::owner_name(e.uid, e.gid),
            link_target: if e.kind == FsKind::Symlink { e.link.clone() } else { None },
            change,
        }
    }

    fn synthetic_dir(path: &str) -> FsEntry {
        FsEntry {
            name: util::file_name(path).to_string(),
            path: path.to_string(),
            kind: FsKind::Dir,
            mode: util::mode_string(0o755),
            owner: "root:root".to_string(),
            ..Default::default()
        }
    }

    pub fn list(&self, layer: Option<u32>, path: &str) -> Result<FsListing> {
        match layer {
            None => self.list_merged(path),
            Some(l) => self.list_layer(l as usize, path),
        }
    }

    fn list_merged(&self, path: &str) -> Result<FsListing> {
        let merged = self.merged();
        let dir = self.resolve(path);
        let key = dir.trim_start_matches('/').to_string();
        let prefix = if key.is_empty() { String::new() } else { format!("{key}/") };
        if !key.is_empty() {
            match merged.get(&key) {
                Some(loc) if self.entry(*loc).kind != FsKind::Dir => return Err(anyhow!("{path} is not a directory")),
                None if !merged.range(prefix.clone()..).next().map(|(k, _)| k.starts_with(&prefix)).unwrap_or(false) => {
                    return Err(anyhow!("No such directory: {path}"))
                }
                _ => {}
            }
        }
        let mut found: BTreeMap<String, FsEntry> = BTreeMap::new();
        for (k, loc) in merged.range(prefix.clone()..) {
            let Some(rest) = k.strip_prefix(&prefix) else { break };
            let (name, deeper) = match rest.split_once('/') {
                Some((first, _)) => (first, true),
                None => (rest, false),
            };
            let child_path = util::join(&dir, name);
            if deeper {
                found.entry(name.to_string()).or_insert_with(|| Self::synthetic_dir(&child_path));
            } else {
                let e = self.entry(*loc);
                let mut kind = e.kind;
                if kind == FsKind::Symlink {
                    let target = self.resolve(&child_path);
                    let t_key = target.trim_start_matches('/');
                    if let Some(tl) = merged.get(t_key) {
                        if self.entry(*tl).kind == FsKind::Dir {
                            kind = FsKind::Dir;
                        }
                    }
                }
                found.insert(name.to_string(), self.to_fs(e, &child_path, kind, None));
            }
        }
        let mut entries: Vec<FsEntry> = found.into_values().collect();
        util::sort_entries(&mut entries);
        Ok(FsListing { path: dir, entries, truncated: false, can_write: false, can_manage: false, notice: None })
    }

    fn list_layer(&self, li: usize, path: &str) -> Result<FsListing> {
        let layer = self.layers.get(li).ok_or_else(|| anyhow!("no such layer"))?;
        let dir = util::normalize(path);
        let key = dir.trim_start_matches('/').to_string();
        let prefix = if key.is_empty() { String::new() } else { format!("{key}/") };
        let mut found: BTreeMap<String, FsEntry> = BTreeMap::new();
        for e in &layer.entries {
            if e.opaque {
                continue;
            }
            let Some(rest) = e.path.strip_prefix(&prefix) else { continue };
            if rest.is_empty() {
                continue;
            }
            let (name, deeper) = match rest.split_once('/') {
                Some((first, _)) => (first, true),
                None => (rest, false),
            };
            let child_path = util::join(&dir, name);
            if deeper {
                found.entry(name.to_string()).or_insert_with(|| Self::synthetic_dir(&child_path));
                continue;
            }
            let earlier = self.layers[..li].iter().any(|l| l.paths.contains_key(&e.path));
            let change = if e.deleted {
                FsChange::Deleted
            } else if earlier && e.kind != FsKind::Dir {
                FsChange::Modified
            } else if earlier {
                FsChange::Modified
            } else {
                FsChange::Added
            };
            let kind = if e.deleted { FsKind::File } else { e.kind };
            let mut entry = self.to_fs(e, &child_path, kind, Some(change));
            if e.deleted {
                entry.size = 0;
            }
            found.insert(name.to_string(), entry);
        }
        if found.is_empty() && !key.is_empty() && !layer.paths.keys().any(|p| p.starts_with(&prefix) || *p == key) {
            return Err(anyhow!("No such directory in this layer: {path}"));
        }
        let mut entries: Vec<FsEntry> = found.into_values().collect();
        util::sort_entries(&mut entries);
        Ok(FsListing {
            path: dir,
            entries,
            truncated: false,
            can_write: false,
            can_manage: false,
            notice: Some("Showing only what this layer adds, changes or deletes.".to_string()),
        })
    }

    // ---- reading content ----

    fn locate(&self, layer: Option<u32>, path: &str) -> Result<(usize, usize)> {
        match layer {
            None => {
                let resolved = self.resolve(path);
                let key = resolved.trim_start_matches('/');
                self.merged().get(key).copied().ok_or_else(|| anyhow!("No such file: {path}"))
            }
            Some(l) => {
                let li = l as usize;
                let key = util::normalize(path).trim_start_matches('/').to_string();
                let layer = self.layers.get(li).ok_or_else(|| anyhow!("no such layer"))?;
                let idx = layer.paths.get(&key).copied().ok_or_else(|| anyhow!("No such file in this layer: {path}"))?;
                Ok((li, idx))
            }
        }
    }

    /// Resolves hard links to the entry that actually carries the data.
    fn data_entry(&self, loc: (usize, usize)) -> (usize, usize) {
        let e = self.entry(loc);
        if e.hardlink {
            if let Some(target) = &e.link {
                let key = clean_path(target);
                for li in (0..=loc.0).rev() {
                    if let Some(idx) = self.layers[li].paths.get(&key) {
                        return (li, *idx);
                    }
                }
            }
        }
        loc
    }

    fn read_range(&self, loc: (usize, usize), max: u64) -> Result<Vec<u8>> {
        let loc = self.data_entry(loc);
        let layer = &self.layers[loc.0];
        let entry = &layer.entries[loc.1];
        let want = entry.size.min(max);
        let mut file = File::open(&self.tar)?;
        match (layer.compression, entry.offset) {
            (Compression::None, Some(offset)) => {
                file.seek(SeekFrom::Start(layer.blob_offset + offset))?;
                let mut data = vec![0u8; want as usize];
                file.read_exact(&mut data)?;
                Ok(data)
            }
            _ => {
                let slice = Slice::new(&file, layer.blob_offset, layer.blob_size)?;
                let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(slice));
                for item in archive.entries()? {
                    let mut item = item?;
                    if clean_path(&item.path()?.to_string_lossy()) == entry.path {
                        let mut data = Vec::new();
                        (&mut item).take(want).read_to_end(&mut data)?;
                        return Ok(data);
                    }
                }
                Err(anyhow!("the file was not found in its layer"))
            }
        }
    }

    pub fn read(&self, layer: Option<u32>, path: &str, max: u64) -> Result<FsFile> {
        let loc = self.locate(layer, path)?;
        let e = self.entry(loc);
        let meta = FileMeta { mode: util::mode_string(e.mode), mtime: e.mtime, owner: util::owner_name(e.uid, e.gid) };
        if e.kind == FsKind::Dir {
            return Err(anyhow!("{path} is a directory"));
        }
        if e.deleted {
            return Err(anyhow!("{path} is deleted in this layer"));
        }
        if e.kind != FsKind::File {
            return Ok(FsFile {
                path: path.to_string(),
                size: 0,
                mode: meta.mode,
                mtime: meta.mtime,
                owner: meta.owner,
                content: FsContent::Text,
                text: Some(match &e.link {
                    Some(t) => format!("→ {t}"),
                    None => "(special file)".to_string(),
                }),
                ..Default::default()
            });
        }
        let data_loc = self.data_entry(loc);
        let size = self.entry(data_loc).size;
        let data = self.read_range(loc, max)?;
        Ok(util::classify(path, size, &data, meta, false))
    }

    pub fn save_file(&self, layer: Option<u32>, path: &str, dest: &Path) -> Result<()> {
        let loc = self.data_entry(self.locate(layer, path)?);
        let entry = self.entry(loc);
        if entry.kind != FsKind::File {
            return Err(anyhow!("only regular files can be downloaded from an image"));
        }
        let data = self.read_range(loc, u64::MAX)?;
        std::fs::write(dest, data)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tar_with(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (name, data) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_entry_type(tar::EntryType::Regular);
            b.append_data(&mut h, name, *data).unwrap();
        }
        b.into_inner().unwrap()
    }

    fn export(layers: Vec<Vec<u8>>, history: &[(&str, bool)]) -> PathBuf {
        let mut outer = tar::Builder::new(Vec::new());
        let mut add = |name: &str, data: &[u8]| {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_entry_type(tar::EntryType::Regular);
            outer.append_data(&mut h, name, data).unwrap();
        };
        let names: Vec<String> = (0..layers.len()).map(|i| format!("blobs/sha256/layer{i}")).collect();
        for (n, l) in names.iter().zip(&layers) {
            add(n, l);
        }
        let hist: Vec<serde_json::Value> = history
            .iter()
            .map(|(c, e)| serde_json::json!({"created_by": c, "created": "2026-01-01T00:00:00Z", "empty_layer": e}))
            .collect();
        let config = serde_json::json!({"architecture": "amd64", "os": "linux", "rootfs": {"diff_ids": names}, "history": hist});
        add("blobs/sha256/config", config.to_string().as_bytes());
        let manifest = serde_json::json!([{"Config": "blobs/sha256/config", "Layers": names}]);
        add("manifest.json", manifest.to_string().as_bytes());
        let path = std::env::temp_dir().join(format!("cd-layer-test-{}-{:?}.tar", std::process::id(), std::thread::current().id()));
        std::fs::write(&path, outer.into_inner().unwrap()).unwrap();
        path
    }

    #[test]
    fn merges_layers_with_whiteouts() {
        let base = tar_with(&[("etc/a.conf", b"one"), ("etc/b.conf", b"two"), ("app/x", b"x")]);
        let top = tar_with(&[("etc/a.conf", b"changed"), ("etc/.wh.b.conf", b""), ("new.txt", b"n")]);
        let path = export(vec![base, top], &[("/bin/sh -c #(nop) ADD base", false), ("RUN change", false), ("CMD [x]", true)]);
        let index = ImageIndex::build(&path, "x86_64").unwrap();

        let summary = index.summary("img");
        assert_eq!(summary.layers.len(), 3);
        assert_eq!(summary.layers[2].index, None);
        assert_eq!(summary.platform, "linux/amd64");
        assert_eq!(index.visible_bytes(), 9);
        assert_eq!(summary.total_size - index.visible_bytes(), 6);

        let etc = index.list(None, "/etc").unwrap();
        let names: Vec<&str> = etc.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["a.conf"]);
        let file = index.read(None, "/etc/a.conf", 1024).unwrap();
        assert_eq!(file.text.as_deref(), Some("changed"));

        let layer = index.list(Some(1), "/etc").unwrap();
        let changes: Vec<(String, Option<FsChange>)> = layer.entries.iter().map(|e| (e.name.clone(), e.change)).collect();
        assert!(changes.contains(&("a.conf".to_string(), Some(FsChange::Modified))));
        assert!(changes.contains(&("b.conf".to_string(), Some(FsChange::Deleted))));
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn history_and_text_respect_whiteouts_recreation_and_metadata_only_steps() {
        let path = export(vec![
            tar_with(&[("etc/a", b"one\n"), ("etc2/a", b"other"), ("bin/b", b"\0abc")]),
            tar_with(&[("etc/a", b"two\n"), ("etc/.wh..wh..opq", b"")]),
            tar_with(&[(".wh.etc", b"")]),
            tar_with(&[("etc/a", b"")]),
            tar_with(&[(".wh..wh..opq", b"")]),
        ], &[("COPY", false), ("ENV", true), ("RUN", false)]);
        let index = ImageIndex::build(&path, "amd64").unwrap();
        use FsChange::*;
        let changes = |p| index.history(p).into_iter().map(|e| (e.layer, e.change)).collect::<Vec<_>>();
        assert_eq!(changes("/etc/a"), [(0, Added), (1, Modified), (2, Deleted), (3, Added), (4, Deleted)]);
        assert_eq!(changes("/etc2/a"), [(0, Added), (4, Deleted)]);
        assert!(index.text(Some(0), "/bin/b").is_err());
        assert_eq!(index.text(Some(1), "/etc/a").unwrap().as_deref(), Some("two\n"));
        assert_eq!(index.text(Some(3), "/etc/a").unwrap().as_deref(), Some(""));
        assert_eq!(index.text(None, "/etc/a").unwrap(), None);
        assert_eq!(index.visible_bytes(), 0);
        std::fs::remove_file(path).unwrap();
    }
}
