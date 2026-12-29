//! Resolve transfers relative to the pinned folder. After a restart, verify its
//! filesystem identity before trusting a new handle at the same path.
use super::*;
use cap_std::fs::{Dir, Metadata, OpenOptions};
use std::path::Component;

pub(super) struct BaseDir {
    name: PathBuf,
    dir: Dir,
}

fn ordinary(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use cap_std::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_REPARSE_POINT,
        };
        meta.file_attributes() & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE) == 0
    }
    #[cfg(not(windows))]
    {
        !meta.file_type().is_symlink()
    }
}

fn valid_component(name: &str) -> bool {
    if name.chars().any(char::is_control)
        || name.contains([':', '\\'])
        || name.ends_with([' ', '.'])
    {
        return false;
    }
    #[cfg(windows)]
    {
        let stem = name
            .split('.')
            .next()
            .unwrap_or("")
            .trim_end()
            .to_uppercase();
        if matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) || stem
            .strip_prefix("COM")
            .or_else(|| stem.strip_prefix("LPT"))
            .is_some_and(|n| n.chars().count() == 1 && n.chars().all(char::is_numeric))
        {
            return false;
        }
    }
    true
}

#[cfg(windows)]
fn file_info(
    file: &impl std::os::windows::io::AsRawHandle,
) -> Result<windows_sys::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // The file handle stays open for the entire query; the output is a writable structure.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(info)
}

fn single_link(file: &fs::File) -> Result<()> {
    #[cfg(windows)]
    let links = file_info(file)?.nNumberOfLinks;
    #[cfg(unix)]
    let links = {
        use std::os::unix::fs::MetadataExt;
        file.metadata()?.nlink()
    };
    ensure!(links == 1, "Hard-linked files are not supported");
    Ok(())
}

impl Folder {
    pub(super) fn grant(root: &str) -> Result<Self> {
        let dir = BaseDir::open(root)?;
        Ok(Self {
            identity: dir.identity()?,
            handle: Arc::new(dir.into()),
        })
    }

    pub(super) fn open(&self, root: &str) -> Result<&BaseDir> {
        if let Some(dir) = self.handle.get() {
            return Ok(dir);
        }
        let dir = BaseDir::open(root).context("Cannot reopen the granted host folder")?;
        ensure!(
            dir.identity()? == self.identity,
            "Host folder changed; select the folder again and replace the agent file"
        );
        Ok(self.handle.get_or_init(|| dir))
    }
}

impl BaseDir {
    #[cfg(windows)]
    fn identity(&self) -> Result<String> {
        let info = file_info(&self.dir)?;
        let created = info.ftCreationTime;
        Ok(format!(
            "{}:{}:{}:{}:{}",
            info.dwVolumeSerialNumber,
            info.nFileIndexHigh,
            info.nFileIndexLow,
            created.dwHighDateTime,
            created.dwLowDateTime
        ))
    }

    #[cfg(unix)]
    fn identity(&self) -> Result<String> {
        use cap_std::fs::MetadataExt;
        let meta = self.dir.dir_metadata()?;
        Ok(format!("{}:{}", meta.dev(), meta.ino()))
    }

    fn open(root: &str) -> Result<Self> {
        let name = PathBuf::from(root);
        ensure!(
            name.is_absolute()
                && name.file_name().is_some()
                && !name.components().any(|c| c == Component::ParentDir),
            "Choose an absolute host folder, not a drive root"
        );
        #[cfg(windows)]
        ensure!(
            matches!(name.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), std::path::Prefix::Disk(_))),
            "Choose a folder on a local drive"
        );
        ensure!(
            name.symlink_metadata()?.is_dir(),
            "Base must be an existing host directory, not a link"
        );
        let dir = Dir::open_ambient_dir(&name, cap_std::ambient_authority())?;
        ensure!(
            ordinary(&dir.dir_metadata()?),
            "Choose a local folder without reparse points"
        );
        Ok(Self { name, dir })
    }

    fn parent(&self, local: &str) -> Result<(Dir, String)> {
        ensure!(
            !local.is_empty() && !local.ends_with(['/', '\\']),
            "Specify a local file name"
        );
        let path = Path::new(local);
        let relative = if path.is_absolute() {
            path.strip_prefix(&self.name)
                .context("Path outside the granted host directory")?
        } else {
            path
        };
        let mut parts = relative
            .components()
            .filter(|c| *c != Component::CurDir)
            .peekable();
        let mut dir = self.dir.try_clone()?;
        while let Some(part) = parts.next() {
            let Component::Normal(part) = part else {
                bail!("Path outside the granted host directory")
            };
            let name = part.to_str().context("Invalid file name")?;
            ensure!(valid_component(name), "Invalid local path component");
            if parts.peek().is_none() {
                return Ok((dir, name.into()));
            }
            let meta = dir.symlink_metadata(part)?;
            ensure!(
                ordinary(&meta) && meta.is_dir(),
                "Parent must be an existing directory, not a link"
            );
            dir = dir.open_dir(part)?;
        }
        bail!("Specify a file below the base directory")
    }

    pub(super) fn source(&self, local: &str) -> Result<(fs::File, String)> {
        let (dir, name) = self.parent(local)?;
        let meta = dir.symlink_metadata(&name)?;
        ensure!(
            ordinary(&meta) && meta.is_file(),
            "Upload requires a regular local file"
        );
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(target_os = "macos")]
        {
            use cap_std::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
        }
        let file = dir.open_with(&name, &options)?;
        let meta = file.metadata()?;
        ensure!(
            ordinary(&meta) && meta.is_file(),
            "Upload requires a regular local file"
        );
        let file = file.into_std();
        single_link(&file)?;
        Ok((file, name))
    }

    pub(super) fn write(
        &self,
        local: &str,
        transfer: impl FnOnce(&mut fs::File) -> Result<()>,
        authorized: impl Fn() -> bool,
    ) -> Result<u64> {
        let (dir, name) = self.parent(local)?;
        match dir.symlink_metadata(&name) {
            Ok(meta) => ensure!(
                ordinary(&meta) && meta.is_file(),
                "Destination must be a regular file"
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let tmp = format!(".cdsbx-{}.part", random::<16>()?);
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = dir.open_with(&tmp, &options)?.into_std();
        let result = (|| {
            transfer(&mut file)?;
            file.sync_all()?;
            let size = file.metadata()?.len();
            single_link(&file)?;
            drop(file);
            ensure!(authorized(), "Transfer permission revoked");
            dir.rename(&tmp, &dir, name)?;
            Ok(size)
        })();
        if result.is_err() {
            dir.remove_file(&tmp)
                .context("Cannot remove incomplete download")?;
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn restored_grant_rejects_a_replacement_directory() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("incoming");
        fs::create_dir(&root)?;
        let path = root.to_str().unwrap();
        let saved = serde_json::to_vec(&Folder::grant(path)?)?;
        let restored: Folder = serde_json::from_slice(&saved)?;
        fs::rename(&root, tmp.path().join("original"))?;
        assert!(restored.open(path).is_err());
        fs::create_dir(&root)?;
        assert!(restored.open(path).is_err());
        fs::remove_dir(&root)?;
        fs::rename(tmp.path().join("original"), &root)?;
        restored.open(path)?;
        Ok(())
    }

    #[test]
    fn relative_and_absolute_files_stay_in_the_direction_specific_root() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let input = tmp.path().join("incoming");
        let output = tmp.path().join("incoming-other");
        fs::create_dir_all(input.join("child"))?;
        fs::create_dir(&output)?;
        let src = input.join("child").join("data");
        let dst = output.join("result");
        fs::write(&src, b"data")?;
        fs::write(&dst, b"old")?;
        let uploads = BaseDir::open(input.to_str().unwrap())?;
        let downloads = BaseDir::open(output.to_str().unwrap())?;
        for path in ["child/data", src.to_str().unwrap()] {
            let (mut file, name) = uploads.source(path)?;
            let mut value = String::new();
            file.read_to_string(&mut value)?;
            assert_eq!(value, "data");
            assert_eq!(name, "data");
        }
        for path in [
            "../incoming-other/result",
            "child/../../incoming-other/result",
            dst.to_str().unwrap(),
            "child",
            "child/data:alternate",
            "",
        ] {
            assert!(uploads.source(path).is_err(), "{path}");
        }
        for path in ["../incoming/child/data", src.to_str().unwrap()] {
            assert!(downloads
                .write(path, |_| panic!("outside write"), || true)
                .is_err());
        }
        assert!(downloads
            .write(
                "result",
                |file| {
                    file.write_all(b"partial")?;
                    bail!("interrupted")
                },
                || true
            )
            .is_err());
        assert!(downloads.write("result", |_| Ok(()), || false).is_err());
        assert_eq!(fs::read(&dst)?, b"old");
        for path in ["result", dst.to_str().unwrap()] {
            assert_eq!(
                downloads.write(path, |file| Ok(file.write_all(b"new")?), || true)?,
                3
            );
            assert_eq!(fs::read(&dst)?, b"new");
        }
        assert_eq!(fs::read_dir(output)?.count(), 1);
        Ok(())
    }

    #[test]
    fn linked_files_cannot_import_outside_data() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("base");
        fs::create_dir(&path)?;
        let outside = tmp.path().join("outside");
        fs::write(&outside, b"private")?;
        fs::hard_link(&outside, path.join("linked"))?;
        let base = BaseDir::open(path.to_str().unwrap())?;
        assert!(base.source("linked").is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(tmp.path(), path.join("alias"))?;
            assert!(base.source("alias/outside").is_err());
            assert!(base
                .write("alias/outside", |_| panic!("link followed"), || true)
                .is_err());
        }
        Ok(())
    }
}
