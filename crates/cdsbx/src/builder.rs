use crate::{
    hash,
    machine::{Channel, Purpose, TIMEOUT},
    policy::Gateway,
    ports::Ports,
    store, Config, Host, Input, Launch, Profile, Streams,
};
use anyhow::{bail, ensure, Context, Result};
use cdsbx_protocol::{Exec, Message};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime},
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    profile: Profile,
    recipe: String,
    sha256: String,
}

fn valid_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn verify(path: &Path, expected: &str) -> Result<()> {
    let meta = path.symlink_metadata()?;
    ensure!(meta.is_file() && meta.len() > 0, "invalid image file");
    ensure!(
        hash(File::open(path)?)? == expected,
        "managed image integrity check failed"
    );
    Ok(())
}

struct BuildOutput {
    reset: PathBuf,
    deadline: Instant,
    tail: Vec<u8>,
}

impl BuildOutput {
    fn check(&self) -> Result<()> {
        ensure!(!self.reset.try_exists()?, "image build cancelled by reset");
        ensure!(Instant::now() < self.deadline, "image build timed out");
        Ok(())
    }

    fn seal(&self, channel: &mut Channel, path: &Path, limit: u64) -> Result<String> {
        let mut file = File::create_new(path)?;
        let mut size = 0;
        channel.send(Message::Seal, Instant::now() + TIMEOUT)?;
        loop {
            self.check()?;
            match channel.read(Instant::now() + Duration::from_secs(1))? {
                None => continue,
                Some(Message::ImageChunk(bytes)) => {
                    size += bytes.len() as u64;
                    ensure!(!bytes.is_empty() && size <= limit, "invalid image size");
                    file.write_all(&bytes)?;
                }
                Some(Message::Sealed(digest)) => {
                    file.sync_all()?;
                    drop(file);
                    verify(path, &digest)?;
                    return Ok(digest);
                }
                _ => bail!("unexpected image builder response"),
            }
        }
    }
}

impl Streams for BuildOutput {
    fn poll(&mut self) -> Result<Option<Input>> {
        self.check()?;
        Ok(None)
    }

    fn output(&mut self, _: bool, bytes: &[u8]) -> Result<()> {
        self.tail.extend_from_slice(bytes);
        self.tail.drain(..self.tail.len().saturating_sub(8192));
        Ok(())
    }
}

impl Host {
    fn image_dir(&self, id: &str) -> Result<PathBuf> {
        ensure!(
            valid_id(id),
            "invalid image ID: expected 64 lowercase hex digits"
        );
        let dir = self.root.join("images").join(id);
        let meta = dir
            .symlink_metadata()
            .with_context(|| format!("cannot open managed image {id}"))?;
        ensure!(meta.is_dir(), "not a managed image directory: {id}");
        Ok(dir)
    }

    fn manifest(&self, id: &str) -> Result<(Manifest, PathBuf)> {
        let dir = self.image_dir(id)?;
        let path = dir.join("manifest.json");
        let meta = path.symlink_metadata()?;
        ensure!(
            meta.is_file() && meta.len() <= 1024,
            "invalid image manifest"
        );
        let bytes = fs::read(path)?;
        ensure!(
            hash(&bytes[..])? == id,
            "image manifest integrity check failed: {id}"
        );
        Ok((serde_json::from_slice(&bytes)?, dir.join("root.erofs")))
    }

    pub(crate) fn root_image(&self, config: &Config) -> Result<PathBuf> {
        let Some(id) = &config.image else {
            return Ok(self.image(config.profile));
        };
        let (meta, path) = self.manifest(id)?;
        ensure!(
            meta.profile == config.profile,
            "image {id} requires the {} profile",
            meta.profile.name()
        );
        verify(&path, &meta.sha256).with_context(|| format!("checking image {id}"))?;
        Ok(path)
    }

    pub fn list_images(&self) -> Result<Vec<String>> {
        let mut ids = Vec::new();
        for entry in fs::read_dir(self.root.join("images"))? {
            let entry = entry?;
            let id = entry.file_name().to_string_lossy().into_owned();
            if valid_id(&id) && entry.file_type()?.is_dir() {
                ids.push(id);
            }
        }
        ids.sort_unstable();
        Ok(ids)
    }

    pub fn image_modified(&self, id: &str) -> Result<SystemTime> {
        Ok(self
            .image_dir(id)?
            .join("root.erofs")
            .symlink_metadata()?
            .modified()?)
    }

    /// Callers must hold their registry lock and check references before removing an image.
    pub fn remove_image(&self, id: &str) -> Result<()> {
        let _lock = self.lock("image-build")?;
        fs::remove_dir_all(self.image_dir(id)?)?;
        Ok(())
    }

    /// Run explicitly approved argv steps in one disposable VM. The caller supplies the build
    /// network policy, not the future sandbox's grants. The default build user is guest root.
    pub fn build_image(&self, config: &Config, commands: &[Vec<String>]) -> Result<String> {
        config.network.check_build()?;
        ensure!(
            config.mounts.is_empty() && config.workspace.is_none(),
            "image builds cannot use host mounts or a workspace"
        );
        ensure!(!commands.is_empty(), "missing image build commands");
        for argv in commands {
            ensure!(
                argv.first().is_some_and(|arg| !arg.is_empty())
                    && !argv.iter().any(|arg| arg.contains('\0')),
                "invalid image build command"
            );
            Message::Exec(
                0,
                Exec::Start {
                    argv: argv.clone(),
                    terminal: None,
                    stdin: false,
                },
            )
            .encode()?;
        }

        let _lock = self.lock("image-build")?;
        let mut config = config.clone();
        config.user.get_or_insert_with(|| "root".into());
        self.validate(&mut config)?;
        let runtime = self.runtime(config.profile, true)?;
        let recipe = hash(
            &serde_json::to_vec(&("cdsbx-image-v1", runtime.identity, &config, commands))?[..],
        )?;
        for id in self.list_images()? {
            let (meta, path) = self.manifest(&id)?;
            if meta.recipe == recipe && meta.profile == config.profile {
                // Check both the requested parent and the cached result, just as on a fresh build.
                self.root_image(&config)?;
                verify(&path, &meta.sha256)
                    .with_context(|| format!("checking cached image {id}"))?;
                return Ok(id);
            }
        }

        let images = self.root.join("images");
        let stage = tempfile::tempdir_in(&images)?;
        let scratch = stage.path().join("build.ext4");
        let limit = config.disk_bytes();
        store::disk(&scratch, limit)?;
        let gateway = Gateway::for_config(self, &config, None)?;
        let (mut vm, _) = self.launch(
            &config,
            Launch::Cold,
            Some((&scratch, true)),
            gateway.as_ref().map(Gateway::attachment),
            Purpose::Build,
        )?;
        let mut output = BuildOutput {
            reset: self.root.join("reset.requested"),
            deadline: Instant::now() + Duration::from_secs(30 * 60),
            tail: Vec::new(),
        };
        for (index, argv) in commands.iter().enumerate() {
            output.check()?;
            output.tail.clear();
            let status = vm
                .channel()?
                .execute(argv, &mut output, &mut Ports::default())
                .with_context(|| format!("image build step {}", index + 1))?;
            ensure!(
                status == 0,
                "image build step {} exited with status {status}: {}",
                index + 1,
                String::from_utf8_lossy(&output.tail)
            );
        }
        let sha256 = output.seal(vm.channel()?, &stage.path().join("root.erofs"), limit)?;
        vm.shutdown()?;
        drop(vm);
        drop(gateway);
        fs::remove_file(scratch)?;

        // Publish the image and its recipe together, only after clean guest shutdown.
        let bytes = serde_json::to_vec(&Manifest {
            profile: config.profile,
            recipe,
            sha256,
        })?;
        let id = hash(&bytes[..])?;
        let mut file = File::create_new(stage.path().join("manifest.json"))?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        output.check()?;
        fs::rename(stage.path(), images.join(&id))?;
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_unapproved_build_inputs_before_boot() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let host = Host::open(&dir.path().join("state"), dir.path())?;
        let commands = [vec!["true".into()]];
        let mut config: Config =
            serde_json::from_str(r#"{"profile":"base","mounts":[],"network":"none"}"#)?;
        assert!(config.image.is_none() && config.default_command());
        for invalid in [vec![], vec![vec![]], vec![vec!["bad\0arg".into()]]] {
            let err = host.build_image(&config, &invalid).unwrap_err();
            assert!(err.to_string().contains("command"));
        }
        config.workspace = Some(dir.path().into());
        assert!(host
            .build_image(&config, &commands)
            .unwrap_err()
            .to_string()
            .contains("workspace"));
        config.workspace = None;
        config.mounts.push(crate::Mount {
            host: dir.path().into(),
            guest: "/workspace".into(),
            writable: false,
        });
        assert!(host
            .build_image(&config, &commands)
            .unwrap_err()
            .to_string()
            .contains("mounts"));
        assert!(host.list_images()?.is_empty());
        Ok(())
    }

    #[test]
    fn image_ids_bind_the_profile_and_payload_and_are_not_paths() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let host = Host::open(&dir.path().join("state"), dir.path())?;
        let payload = b"test data";
        let manifest = serde_json::to_vec(&Manifest {
            profile: Profile::Dev,
            recipe: hash(&b"recipe"[..])?,
            sha256: hash(&payload[..])?,
        })?;
        let id = hash(&manifest[..])?;
        let image = host.root.join("images").join(&id);
        fs::create_dir(&image)?;
        fs::write(image.join("manifest.json"), &manifest)?;
        fs::write(image.join("root.erofs"), payload)?;
        let mut config = Config {
            image: Some(id.clone()),
            ..Default::default()
        };
        assert!(host.root_image(&config).is_err());
        config.profile = Profile::Dev;
        assert_eq!(host.root_image(&config)?, image.join("root.erofs"));
        assert!(host.remove_image("..").is_err());
        assert!(host.remove_image(&id.to_uppercase()).is_err());
        fs::write(image.join("root.erofs"), b"corrupted")?;
        assert!(host.root_image(&config).is_err());
        fs::write(image.join("root.erofs"), payload)?;
        fs::write(
            image.join("manifest.json"),
            [manifest, b" ".to_vec()].concat(),
        )?;
        assert!(host.root_image(&config).is_err());
        host.remove_image(&id)?;
        assert!(host.list_images()?.is_empty());
        Ok(())
    }
}
