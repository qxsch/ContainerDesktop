use crate::{hash, Config, Host, Mount, Streams};
use anyhow::{ensure, Context, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, BufRead, Read, Seek, Write},
    path::Path,
    process::{Command, Stdio},
};

const LIMIT: u64 = 1024 * 1024 * 1024;
const FILES: usize = 50_000;
type Index = BTreeMap<String, String>;

fn relative(name: &str) -> Result<&str> {
    let name = name.strip_prefix("./").unwrap_or(name);
    for part in name.split('/') {
        let key = part
            .split('.')
            .next()
            .unwrap_or_default()
            .trim_end()
            .to_uppercase();
        let device = key.strip_prefix("COM").or_else(|| key.strip_prefix("LPT"));
        ensure!(
            !part.is_empty()
                && !part.ends_with([' ', '.'])
                && !part.eq_ignore_ascii_case(".git")
                && !part.contains(['\\', ':', '?', '*', '"', '<', '>', '|'])
                && !part.chars().any(char::is_control)
                && !matches!(
                    key.as_str(),
                    "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
                )
                && !device.is_some_and(|s| matches!(s, "\u{b9}" | "\u{b2}" | "\u{b3}")
                    || (s.len() == 1 && s.as_bytes()[0].is_ascii_digit())),
            "unsafe workspace name {name:?}"
        );
    }
    Ok(name)
}

pub(crate) fn stage(config: &Config, dir: &Path) -> Result<()> {
    let Some(src) = &config.workspace else {
        return Ok(());
    };
    let source = src.canonicalize()?;
    let listing = Command::new("git")
        .args([
            "-c",
            "core.fsmonitor=false",
            "ls-files",
            "--cached",
            "-z",
            "--",
            ".",
        ])
        .current_dir(&source)
        .output()?;
    ensure!(
        listing.status.success(),
        "copy mode requires a Git worktree: {}",
        String::from_utf8_lossy(&listing.stderr)
    );
    let import = dir.join("import");
    fs::create_dir(&import)?;
    let mut baseline = Index::new();
    let mut total = 0u64;
    if config.git_clone {
        let prefix = Command::new("git")
            .args(["rev-parse", "--show-prefix"])
            .current_dir(&source)
            .output()?;
        ensure!(
            prefix.status.success() && prefix.stdout.iter().all(u8::is_ascii_whitespace),
            "clone requires the repository root"
        );
        let bundle = import.join(".cdsbx-history.bundle");
        let result = Command::new("git")
            .args(["-c", "core.fsmonitor=false", "bundle", "create"])
            .arg(&bundle)
            .arg("HEAD")
            .current_dir(&source)
            .output()?;
        ensure!(
            result.status.success(),
            "cannot bundle HEAD: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        total = bundle.metadata()?.len();
        ensure!(total <= LIMIT, "Git history exceeds 1 GiB");
    }

    for path in listing.stdout.split(|&b| b == 0).filter(|p| !p.is_empty()) {
        let name = relative(std::str::from_utf8(path)?)?;
        let from = source.join(name);
        if !from.try_exists()? {
            continue;
        }
        ensure!(
            from.symlink_metadata()?.is_file() && from.canonicalize()? == from,
            "copy refuses links and special files: {name}"
        );
        let input = File::open(&from)?;
        ensure!(
            input.metadata()?.len() <= LIMIT - total && baseline.len() < FILES,
            "workspace exceeds 1 GiB or 50000 files"
        );
        let to = import.join(name);
        fs::create_dir_all(to.parent().context("invalid workspace path")?)?;
        let mut out = File::create_new(&to)?;
        total += io::copy(&mut io::Read::take(input, LIMIT - total + 1), &mut out)?;
        ensure!(total <= LIMIT, "workspace grew beyond 1 GiB");
        drop(out);
        baseline.insert(name.to_owned(), hash(&mut File::open(to)?)?);
    }
    fs::write(dir.join("baseline.json"), serde_json::to_vec(&baseline)?)?;
    Ok(())
}

pub(crate) fn stage_head(config: &Config, dir: &Path) -> Result<()> {
    let root = config.workspace.as_ref().context("missing workspace")?;
    let git = || {
        let mut cmd = Command::new("git");
        cmd.current_dir(root)
            .args(["-c", "core.fsmonitor=false"])
            .env("GIT_NO_LAZY_FETCH", "1");
        cmd
    };
    let listing = git().args(["ls-tree", "-rz", "HEAD"]).output()?;
    ensure!(listing.status.success(), "cannot read Git HEAD");
    let import = dir.join("import");
    fs::create_dir(&import)?;
    let mut batch = git()
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let result = (|| -> Result<()> {
        let mut stdin = batch.stdin.take().unwrap();
        let mut stdout = io::BufReader::new(batch.stdout.take().unwrap());
        let mut baseline = Index::new();
        let mut total = 0;
        for record in listing.stdout.split(|&b| b == 0).filter(|r| !r.is_empty()) {
            let (meta, name) = std::str::from_utf8(record)?
                .split_once('\t')
                .context("invalid Git entry")?;
            let name = relative(name)?;
            let mut fields = meta.split_whitespace();
            ensure!(
                matches!(fields.next(), Some("100644" | "100755")) && fields.next() == Some("blob"),
                "HEAD contains a link or submodule: {name}"
            );
            let oid = fields.next().context("missing Git object")?;
            writeln!(stdin, "{oid}")?;
            let mut header = String::new();
            stdout.read_line(&mut header)?;
            let size = header
                .trim()
                .strip_prefix(&format!("{oid} blob "))
                .context("missing Git blob")?
                .parse::<u64>()?;
            ensure!(
                size <= LIMIT - total && baseline.len() < FILES,
                "workspace exceeds 1 GiB or 50000 files"
            );
            let to = import.join(name);
            fs::create_dir_all(to.parent().unwrap())?;
            let mut file = File::create_new(&to)?;
            ensure!(
                io::copy(&mut stdout.by_ref().take(size), &mut file)? == size,
                "short Git blob"
            );
            let mut lf = [0];
            stdout.read_exact(&mut lf)?;
            ensure!(lf == [b'\n'], "invalid Git blob framing");
            total += size;
            baseline.insert(name.into(), hash(&mut File::open(to)?)?);
        }
        fs::write(dir.join("baseline.json"), serde_json::to_vec(&baseline)?)?;
        Ok(())
    })();
    let status = batch.wait()?;
    result?;
    ensure!(status.success(), "Git object read failed");
    Ok(())
}

pub(crate) fn with_import(config: &Config, dir: &Path) -> Result<Config> {
    let mut launch = config.clone();
    if config.workspace.is_some() {
        launch.mounts.push(Mount {
            host: super::store::local_dir(&dir.join("import"))?,
            guest: "/mnt/cdsbx-input".into(),
            writable: false,
        });
        super::store::sort_mounts(&mut launch.mounts);
    }
    Ok(launch)
}

struct Archive {
    file: File,
    written: u64,
    error: Vec<u8>,
}
impl Streams for Archive {
    fn output(&mut self, stderr: bool, bytes: &[u8]) -> Result<()> {
        self.written += bytes.len() as u64;
        ensure!(
            self.written <= LIMIT + 128 * 1024 * 1024,
            "workspace archive too large"
        );
        if stderr {
            ensure!(
                self.error.len() + bytes.len() < 65536,
                "too many archive errors"
            );
            self.error.extend(bytes);
        } else {
            self.file.write_all(bytes)?;
        }
        Ok(())
    }
}

impl Host {
    pub fn export_commits(&self, name: &str, to: &Path) -> Result<()> {
        ensure!(
            self.inspect(name)?.config.git_clone,
            "use clone mode for Git history"
        );
        let path = std::path::absolute(to)?;
        let mut output =
            tempfile::NamedTempFile::new_in(path.parent().context("invalid bundle path")?)?;
        let mut bundle = Archive {
            file: output.as_file().try_clone()?,
            written: 0,
            error: Vec::new(),
        };
        let status = self.exec(
            name,
            &["git", "-C", "/workspace", "bundle", "create", "-", "HEAD"].map(String::from),
            &mut bundle,
        )?;
        ensure!(
            status == 0 && bundle.file.metadata()?.len() > 0,
            "Git export failed: {}",
            String::from_utf8_lossy(&bundle.error)
        );
        drop(bundle);
        output.flush()?;
        output.persist_noclobber(path)?;
        Ok(())
    }
    pub fn workspace_fingerprint(&self, name: &str) -> Result<String> {
        hash(File::open(self.resolve(name)?.join("baseline.json"))?)
    }
    fn collect(&self, name: &str, to: Option<&Path>, paths: &[String]) -> Result<Index> {
        let config = self.inspect(name)?.config;
        ensure!(
            !config.mounts.iter().any(|m| m.guest == "/workspace"),
            "a mounted workspace is already on the host"
        );
        let mut archive = Archive {
            file: tempfile::tempfile_in(&self.root)?,
            written: 0,
            error: Vec::new(),
        };
        let mut args = vec!["/bin/tar", "-C", "/workspace", "-cf", "-"];
        if config.git_clone {
            args.extend(["--exclude", "./.git"]);
        }
        let mut args = args.into_iter().map(String::from).collect::<Vec<_>>();
        if paths.is_empty() {
            args.push(".".into());
        } else {
            for path in paths {
                args.push(format!("./{}", relative(path.trim_end_matches('/'))?));
            }
        }
        let status = self.exec(name, &args, &mut archive)?;
        ensure!(
            status == 0,
            "workspace archive: {}",
            String::from_utf8_lossy(&archive.error)
        );
        archive.file.rewind()?;
        let mut tree = Index::new();
        let mut seen = BTreeSet::new();
        let mut total = 0u64;
        for item in tar::Archive::new(archive.file).entries()? {
            let mut entry = item?;
            let raw = entry.path_bytes().into_owned();
            let name = std::str::from_utf8(&raw)?;
            if matches!(name, "." | "./") {
                continue;
            }
            let name = relative(name.trim_end_matches('/'))?;
            ensure!(
                paths.is_empty()
                    || paths
                        .iter()
                        .any(|p| Path::new(name).starts_with(p.trim_end_matches('/'))),
                "unexpected artifact path"
            );
            ensure!(
                seen.len() < FILES && seen.insert(name.to_uppercase()),
                "too many entries or a Windows path collision"
            );
            let kind = entry.header().entry_type();
            ensure!(
                kind.is_file() || kind.is_dir(),
                "workspace contains a link or special file: {name}"
            );
            if kind.is_dir() {
                continue;
            }
            total = total.checked_add(entry.size()).context("invalid size")?;
            ensure!(total <= LIMIT, "workspace exceeds 1 GiB");
            if let Some(path) = to {
                let path = path.join(name);
                fs::create_dir_all(path.parent().context("invalid workspace entry")?)?;
                io::copy(&mut entry, &mut File::create_new(path)?)?;
            } else {
                tree.insert(name.into(), hash(&mut entry)?);
            }
        }
        Ok(tree)
    }
    pub fn diff(&self, name: &str) -> Result<Vec<String>> {
        let baseline = self.resolve(name)?.join("baseline.json");
        let mut before: Index = if baseline.try_exists()? {
            serde_json::from_slice(&fs::read(baseline)?)?
        } else {
            Index::new()
        };
        let mut changes = vec![];
        for (file, after) in self.collect(name, None, &[])? {
            match before.remove(&file) {
                None => changes.push(format!("A {file}")),
                Some(old) if old != after => changes.push(format!("M {file}")),
                _ => {}
            }
        }
        changes.extend(before.into_keys().map(|name| format!("D {name}")));
        Ok(changes)
    }
    pub fn export(&self, name: &str, to: &Path) -> Result<()> {
        self.export_paths(name, to, &[])
    }
    pub fn export_paths(&self, name: &str, to: &Path, paths: &[String]) -> Result<()> {
        let to = std::path::absolute(to)?;
        ensure!(!to.try_exists()?, "export requires a new directory");
        let parent = to.parent().context("missing export parent")?;
        let tmp = tempfile::tempdir_in(parent)?;
        self.collect(name, Some(tmp.path()), paths)?;
        fs::rename(tmp.path(), to)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_unsafe_guest_file_names() {
        for path in [
            "../x",
            "/abs",
            "./../x",
            "a\\b",
            "C:/x",
            "x:ads",
            "src/.git/config",
            "aux.txt",
            "d./x",
            "./a//b",
            "LPT\u{b9}.txt",
            "CON .log",
        ] {
            assert!(relative(path).is_err(), "{path}");
        }
        assert_eq!(relative("./src/lib.rs").unwrap(), "src/lib.rs");
    }
}
