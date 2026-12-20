//! Browsing and editing the file system of a container (or a volume through its helper).

use super::util::{self, FileMeta};
use crate::client::Engine;
use anyhow::{anyhow, Result};
use bollard::query_parameters as qp;
use cd_models::{FsEntry, FsFile, FsKind, FsListing};
use futures_util::StreamExt;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};

const LIST_CAP: usize = 20_000;
const ARCHIVE_LIST_CAP: usize = 24 * 1024 * 1024;

/// A running or stopped container, optionally with a prefix (volume helpers mount at `/vol`).
#[derive(Clone)]
pub struct Root {
    pub container: String,
    pub prefix: String,
    pub running: bool,
}

impl Root {
    fn real(&self, path: &str) -> String {
        if self.prefix.is_empty() {
            path.to_string()
        } else if path == "/" {
            self.prefix.clone()
        } else {
            format!("{}{}", self.prefix, path)
        }
    }
}

// The script receives the directory as $1. Fields are separated by the ASCII unit separator so
// names with spaces or pipes survive; symlink targets come from a second pass.
const LIST_SCRIPT: &str = r#"command -v stat >/dev/null 2>&1 || exit 127
cd -- "$1" 2>/dev/null || exit 3
S=$(printf '\037')
{
  stat -c "%F${S}%s${S}%Y${S}%A${S}%U:%G${S}%n" -- .[!.]* ..?* * 2>/dev/null
  for f in .[!.]* ..?* *; do
    if [ -L "$f" ]; then
      d=f
      [ -d "$f" ] && d=d
      printf 'L%s%s%s%s%s%s\n' "$S" "$f" "$S" "$(readlink -- "$f")" "$S" "$d"
    fi
  done
} | head -n 40001
"#;

pub async fn list(engine: &Engine, root: &Root, path: &str) -> Result<FsListing> {
    let real = root.real(path);
    if root.running {
        match list_exec(engine, root, path, &real).await {
            Ok(listing) => return Ok(listing),
            Err(e) if e.to_string().starts_with("No such") => return Err(e),
            Err(_) => {}
        }
    }
    let mut listing = list_archive(engine, root, path, &real).await?;
    listing.can_manage = false;
    listing.notice = Some(if root.running {
        "This container has no shell or stat, so the listing is read through the archive API (slower, no sizes for folders).".to_string()
    } else {
        "The container is stopped. You can read and edit files; start it to create or delete entries.".to_string()
    });
    Ok(listing)
}

async fn list_exec(engine: &Engine, root: &Root, path: &str, real: &str) -> Result<FsListing> {
    let result = engine
        .exec_capture(&root.container, &["sh", "-c", LIST_SCRIPT, "sh", real], None)
        .await?;
    match result.code {
        0 => {}
        3 => return Err(anyhow!("No such directory: {path}")),
        code => return Err(anyhow!("listing failed with exit code {code}")),
    }
    let text = result.stdout_text();
    let mut stats: Vec<Vec<&str>> = Vec::new();
    let mut links: std::collections::HashMap<&str, (&str, bool)> = std::collections::HashMap::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split('\u{1f}').collect();
        if parts[0] == "L" && parts.len() >= 4 {
            links.insert(parts[1], (parts[2], parts[3] == "d"));
        } else if parts.len() >= 6 {
            stats.push(parts);
        }
    }
    let truncated = stats.len() > LIST_CAP;
    let mut entries: Vec<FsEntry> = stats
        .into_iter()
        .take(LIST_CAP)
        .map(|p| {
            let name = p[5].to_string();
            let link = links.get(name.as_str());
            let kind = if p[0].contains("directory") {
                FsKind::Dir
            } else if p[0].contains("symbolic") {
                if link.map(|l| l.1).unwrap_or(false) { FsKind::Dir } else { FsKind::Symlink }
            } else if p[0].contains("regular") {
                FsKind::File
            } else {
                FsKind::Other
            };
            FsEntry {
                path: util::join(path, &name),
                name,
                kind,
                size: p[1].parse().unwrap_or(0),
                mtime: p[2].parse().unwrap_or(0),
                mode: p[3].chars().rev().take(9).collect::<Vec<_>>().into_iter().rev().collect(),
                owner: p[4].to_string(),
                link_target: link.map(|l| l.0.to_string()),
                change: None,
            }
        })
        .collect();
    util::sort_entries(&mut entries);
    Ok(FsListing { path: path.to_string(), entries, truncated, can_write: true, can_manage: true, notice: None })
}

fn archive_error(path: &str, e: bollard::errors::Error) -> anyhow::Error {
    let text = e.to_string();
    if text.contains("404") || text.contains("Could not find the file") || text.contains("No such") {
        anyhow!("No such file or directory: {path}")
    } else {
        anyhow!("{text}")
    }
}

async fn list_archive(engine: &Engine, root: &Root, path: &str, real: &str) -> Result<FsListing> {
    let opts = qp::DownloadFromContainerOptionsBuilder::default().path(real).build();
    let mut stream = Box::pin(engine.docker().download_from_container(&root.container, Some(opts)));
    let mut buf: Vec<u8> = Vec::new();
    let mut cut = false;
    while let Some(chunk) = stream.next().await {
        buf.extend_from_slice(&chunk.map_err(|e| archive_error(path, e))?);
        if buf.len() >= ARCHIVE_LIST_CAP {
            cut = true;
            break;
        }
    }
    drop(stream);

    let base = if real == "/" { "" } else { util::file_name(real) };
    let mut found: std::collections::BTreeMap<String, FsEntry> = std::collections::BTreeMap::new();
    let mut archive = tar::Archive::new(Cursor::new(buf));
    if let Ok(entries) = archive.entries() {
        for entry in entries {
            let Ok(entry) = entry else { break };
            let Ok(raw) = entry.path() else { continue };
            let raw = raw.to_string_lossy().replace('\\', "/");
            let trimmed = raw.trim_start_matches("./").trim_start_matches('/').to_string();
            let rest = if base.is_empty() {
                trimmed.as_str()
            } else if trimmed == base {
                ""
            } else if let Some(r) = trimmed.strip_prefix(&format!("{base}/")) {
                r
            } else {
                continue;
            };
            let rest = rest.trim_end_matches('/');
            if rest.is_empty() || rest == "." {
                continue;
            }
            let (name, deeper) = match rest.split_once('/') {
                Some((first, _)) => (first, true),
                None => (rest, false),
            };
            let header = entry.header();
            let kind = if deeper {
                FsKind::Dir
            } else {
                match header.entry_type() {
                    t if t.is_dir() => FsKind::Dir,
                    t if t.is_symlink() => FsKind::Symlink,
                    t if t.is_file() => FsKind::File,
                    _ => FsKind::Other,
                }
            };
            let slot = found.entry(name.to_string()).or_insert_with(|| FsEntry {
                name: name.to_string(),
                path: util::join(path, name),
                kind,
                ..Default::default()
            });
            if !deeper {
                slot.kind = kind;
                slot.size = if kind == FsKind::Dir { 0 } else { header.size().unwrap_or(0) };
                slot.mtime = header.mtime().unwrap_or(0) as i64;
                slot.mode = util::mode_string(header.mode().unwrap_or(0));
                slot.owner = util::owner_name(header.uid().unwrap_or(0), header.gid().unwrap_or(0));
                slot.link_target = entry.link_name().ok().flatten().map(|l| l.to_string_lossy().to_string());
            }
        }
    }
    let mut entries: Vec<FsEntry> = found.into_values().collect();
    let truncated = cut || entries.len() > LIST_CAP;
    entries.truncate(LIST_CAP);
    util::sort_entries(&mut entries);
    Ok(FsListing { path: path.to_string(), entries, truncated, can_write: true, can_manage: false, notice: None })
}

// ---- reading ----

pub struct FirstEntry {
    pub kind: tar::EntryType,
    pub size: u64,
    pub mode: u32,
    pub uid: u64,
    pub gid: u64,
    pub mtime: i64,
    pub link: Option<String>,
    pub data: Vec<u8>,
}

fn parse_first(buf: &[u8], max: u64) -> Result<(FirstEntry, usize)> {
    let mut archive = tar::Archive::new(Cursor::new(buf));
    let mut entries = archive.entries()?;
    let mut entry = entries.next().ok_or_else(|| anyhow!("empty archive"))??;
    let header = entry.header().clone();
    let start = entry.raw_file_position() as usize;
    let size = header.size().unwrap_or(0);
    let mut data = Vec::new();
    let link = entry.link_name().ok().flatten().map(|l| l.to_string_lossy().to_string());
    (&mut entry).take(max).read_to_end(&mut data)?;
    Ok((
        FirstEntry {
            kind: header.entry_type(),
            size,
            mode: header.mode().unwrap_or(0o644),
            uid: header.uid().unwrap_or(0),
            gid: header.gid().unwrap_or(0),
            mtime: header.mtime().unwrap_or(0) as i64,
            link,
            data,
        },
        start,
    ))
}

/// Reads the first tar entry of an archive request, at most `max` bytes of its content.
async fn first_entry(engine: &Engine, container: &str, real: &str, max: u64) -> Result<FirstEntry> {
    let opts = qp::DownloadFromContainerOptionsBuilder::default().path(real).build();
    let mut stream = Box::pin(engine.docker().download_from_container(container, Some(opts)));
    let mut buf: Vec<u8> = Vec::new();
    let mut target: Option<usize> = None;
    while let Some(chunk) = stream.next().await {
        buf.extend_from_slice(&chunk.map_err(|e| archive_error(real, e))?);
        if target.is_none() && buf.len() >= 1536 {
            if let Ok((first, start)) = parse_first(&buf, 0) {
                target = Some(start + first.size.min(max) as usize);
            }
        }
        if let Some(t) = target {
            if buf.len() >= t {
                break;
            }
        }
    }
    drop(stream);
    parse_first(&buf, max).map(|(e, _)| e)
}

pub async fn read(engine: &Engine, root: &Root, path: &str) -> Result<FsFile> {
    let mut current = path.to_string();
    for _ in 0..8 {
        let limit = util::read_limit(&current);
        let entry = first_entry(engine, &root.container, &root.real(&current), limit).await?;
        if entry.kind.is_symlink() {
            if let Some(target) = &entry.link {
                current = util::resolve_link(&current, target);
                continue;
            }
        }
        if entry.kind.is_dir() {
            return Err(anyhow!("{path} is a directory"));
        }
        let meta = FileMeta {
            mode: util::mode_string(entry.mode),
            mtime: entry.mtime,
            owner: util::owner_name(entry.uid, entry.gid),
        };
        let mut file = util::classify(&current, entry.size, &entry.data, meta, true);
        file.path = path.to_string();
        return Ok(file);
    }
    Err(anyhow!("too many levels of symbolic links"))
}

// ---- writing ----

fn tar_with_file(name: &str, data: &[u8], mode: u32, uid: u64, gid: u64) -> Result<Vec<u8>> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(mode);
    header.set_uid(uid);
    header.set_gid(gid);
    header.set_entry_type(tar::EntryType::Regular);
    header.set_mtime(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0));
    builder.append_data(&mut header, name, data)?;
    Ok(builder.into_inner()?)
}

async fn put(engine: &Engine, container: &str, real_dir: &str, tar: Vec<u8>) -> Result<()> {
    let opts = qp::UploadToContainerOptionsBuilder::default().path(real_dir).build();
    engine
        .docker()
        .upload_to_container(container, Some(opts), bollard::body_full(bytes::Bytes::from(tar)))
        .await
        .map_err(|e| anyhow!("{e}"))
}

pub async fn write(engine: &Engine, root: &Root, path: &str, text: &str) -> Result<()> {
    let mut target = path.to_string();
    let mut meta = (0o644u32, 0u64, 0u64);
    for _ in 0..8 {
        match first_entry(engine, &root.container, &root.real(&target), 0).await {
            Ok(entry) if entry.kind.is_symlink() => match entry.link {
                Some(link) => target = util::resolve_link(&target, &link),
                None => break,
            },
            Ok(entry) if entry.kind.is_dir() => return Err(anyhow!("{path} is a directory")),
            Ok(entry) => {
                meta = (entry.mode & 0o7777, entry.uid, entry.gid);
                break;
            }
            Err(_) => break,
        }
    }
    let tar = tar_with_file(util::file_name(&target), text.as_bytes(), meta.0, meta.1, meta.2)?;
    put(engine, &root.container, &root.real(&util::parent(&target)), tar).await
}

pub async fn upload(engine: &Engine, root: &Root, dir: &str, name: &str, data: &[u8]) -> Result<()> {
    if name.is_empty() || name.contains('/') || name.contains('\\') {
        return Err(anyhow!("invalid file name"));
    }
    let tar = tar_with_file(name, data, 0o644, 0, 0)?;
    put(engine, &root.container, &root.real(dir), tar).await
}

fn guard(path: &str) -> Result<()> {
    if path == "/" {
        return Err(anyhow!("refusing to touch the root directory"));
    }
    Ok(())
}

fn need_running(root: &Root) -> Result<()> {
    if root.running {
        Ok(())
    } else {
        Err(anyhow!("Start the container to create, rename or delete files"))
    }
}

pub async fn mkdir(engine: &Engine, root: &Root, path: &str) -> Result<()> {
    need_running(root)?;
    guard(path)?;
    engine.exec_capture(&root.container, &["mkdir", "-p", "--", &root.real(path)], None).await?.ok()?;
    Ok(())
}

pub async fn delete(engine: &Engine, root: &Root, path: &str) -> Result<()> {
    need_running(root)?;
    guard(path)?;
    engine.exec_capture(&root.container, &["rm", "-rf", "--", &root.real(path)], None).await?.ok()?;
    Ok(())
}

pub async fn rename(engine: &Engine, root: &Root, from: &str, to: &str) -> Result<()> {
    need_running(root)?;
    guard(from)?;
    guard(to)?;
    engine.exec_capture(&root.container, &["mv", "--", &root.real(from), &root.real(to)], None).await?.ok()?;
    Ok(())
}

// ---- download ----

fn unique_path(dir: &Path, name: &str) -> PathBuf {
    let mut candidate = dir.join(name);
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s.to_string(), format!(".{e}")),
        _ => (name.to_string(), String::new()),
    };
    let mut n = 1;
    while candidate.exists() {
        candidate = dir.join(format!("{stem} ({n}){ext}"));
        n += 1;
    }
    candidate
}

/// Saves a file (or a folder as `.tar`) next to the user's downloads and returns where it went.
pub async fn download(engine: &Engine, root: &Root, path: &str, dest_dir: &Path) -> Result<PathBuf> {
    use tokio::io::AsyncWriteExt;
    tokio::fs::create_dir_all(dest_dir).await?;
    let name = if path == "/" { "root" } else { util::file_name(path) };
    let tmp = unique_path(dest_dir, &format!("{name}.download.tar"));

    let opts = qp::DownloadFromContainerOptionsBuilder::default().path(&root.real(path)).build();
    let mut stream = Box::pin(engine.docker().download_from_container(&root.container, Some(opts)));
    let mut file = tokio::fs::File::create(&tmp).await?;
    while let Some(chunk) = stream.next().await {
        match chunk {
            Ok(bytes) => file.write_all(&bytes).await?,
            Err(e) => {
                drop(file);
                let _ = tokio::fs::remove_file(&tmp).await;
                return Err(archive_error(path, e));
            }
        }
    }
    file.flush().await?;
    drop(file);

    let tmp_clone = tmp.clone();
    let dest = dest_dir.to_path_buf();
    let name = name.to_string();
    tokio::task::spawn_blocking(move || -> Result<PathBuf> {
        let mut archive = tar::Archive::new(std::fs::File::open(&tmp_clone)?);
        let single_file = {
            let mut entries = archive.entries()?;
            match entries.next() {
                Some(Ok(mut e)) if e.header().entry_type().is_file() => {
                    let target = unique_path(&dest, &name);
                    let mut out = std::fs::File::create(&target)?;
                    std::io::copy(&mut e, &mut out)?;
                    Some(target)
                }
                _ => None,
            }
        };
        if let Some(target) = single_file {
            let _ = std::fs::remove_file(&tmp_clone);
            return Ok(target);
        }
        let target = unique_path(&dest, &format!("{name}.tar"));
        std::fs::rename(&tmp_clone, &target)?;
        Ok(target)
    })
    .await?
}
