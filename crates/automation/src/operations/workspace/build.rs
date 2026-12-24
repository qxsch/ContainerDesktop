use super::*;

struct Snapshot {
    dockerfile: String,
    fingerprint: String,
    count: usize,
    bytes: u64,
}

fn relative(name: &str) -> Result<PathBuf> {
    ensure!(
        name.split('/').all(|part| {
            !part.is_empty()
                && !part.ends_with(['.', ' '])
                && !part.eq_ignore_ascii_case(".git")
                && !part.contains([':', '\\'])
                && !part.chars().any(char::is_control)
        }),
        "Unsupported Git path"
    );
    Ok(name.split('/').collect())
}

// Hash before asking and reproduce exactly that tree in private staging after
// approval. The CLI never walks the original checkout (even with COPY .).
fn snapshot(root: &Path, stage: Option<&Path>) -> Result<Snapshot> {
    const MAX: u64 = 64 * 1024 * 1024;
    let mut git = std::process::Command::new("git");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        git.creation_flags(0x0800_0000);
    }
    let listing = git
        .arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "ls-files",
            "--cached",
            "--stage",
            "-z",
        ])
        .env("GIT_NO_LAZY_FETCH", "1")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()?;
    ensure!(
        listing.status.success(),
        "Cannot list tracked workspace files"
    );
    let mut digest = Sha256::new();
    let mut bytes = 0;
    let mut names = BTreeSet::new();
    let mut dockerfile = None;
    let listing = std::str::from_utf8(&listing.stdout)?;
    for line in listing.split_terminator('\0') {
        let (metadata, name) = line.split_once('\t').context("Invalid Git entry")?;
        let mode = metadata
            .split_whitespace()
            .next()
            .context("Missing file mode")?;
        ensure!(
            matches!(mode, "100644" | "100755")
                && metadata.ends_with(" 0")
                && names.len() < 10_000
                && names.insert(name),
            "Build requires up to 10,000 ordinary tracked files and no conflicts"
        );
        let path = relative(name)?;
        let data = read_file(&root.join(&path), MAX - bytes)?;
        bytes += data.len() as u64;
        digest.update(mode);
        digest.update(name);
        digest.update([0]);
        digest.update((data.len() as u64).to_be_bytes());
        digest.update(&data);
        if let Some(stage) = stage {
            let to = stage.join(path);
            fs::create_dir_all(to.parent().context("Invalid path")?)?;
            std::io::Write::write_all(&mut fs::File::create_new(&to)?, &data)?;
            #[cfg(unix)]
            if mode == "100755" {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(to, fs::Permissions::from_mode(0o755))?;
            }
        }
        if name == "Dockerfile" {
            ensure!(data.len() <= 256 * 1024, "Dockerfile exceeds 256 KiB");
            dockerfile = Some(String::from_utf8(data)?);
        }
    }
    for ignore in [".dockerignore", "Dockerfile.dockerignore"] {
        ensure!(
            !root.join(ignore).try_exists()? || names.contains(ignore),
            "Track your Docker ignore files"
        );
    }
    Ok(Snapshot {
        dockerfile: dockerfile.context("Track Dockerfile in the shared Git root")?,
        fingerprint: format!("{:x}", digest.finalize()),
        count: names.len(),
        bytes,
    })
}

async fn inputs(share: &Share, stage: Option<PathBuf>) -> Result<Snapshot> {
    let source = root(share)?.to_owned();
    tokio::task::spawn_blocking(move || snapshot(&source, stage.as_deref()))
        .await?.context("Use a tracked root Dockerfile and ordinary tracked files (up to 64 MiB), including any Docker ignore files")
}

// A single literal FROM is the only possible registry destination. Refuse
// alternate frontends, inherited instructions, remote ADD, cross-image COPY,
// mount/network overrides and syntax that could hide an extra instruction.
fn base(dockerfile: &str) -> Result<&str> {
    let mut base = None;
    for raw in dockerfile.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') {
            ensure!(
                !line.contains('='),
                "Dockerfile parser directives are disabled"
            );
            continue;
        }
        ensure!(
            !line.ends_with(['\\', '`']) && !line.contains("<<") && !line.contains(['\r', '\0']),
            "Use single-line Dockerfile instructions"
        );
        let mut words = line.split_whitespace();
        let instruction = words.next().unwrap().to_ascii_uppercase();
        let first = words.next().context("Empty Dockerfile instruction")?;
        match instruction.as_str() {
            "FROM" => {
                ensure!(
                    base.is_none() && words.next().is_none(),
                    "Use one literal FROM image"
                );
                registry(first)?;
                base = Some(first);
            }
            "COPY" | "RUN" if !first.starts_with("--") => {}
            "CMD" | "ENTRYPOINT" | "ENV" | "EXPOSE" | "LABEL" | "SHELL" | "STOPSIGNAL" | "USER"
            | "WORKDIR" | "HEALTHCHECK" => {}
            _ => bail!("Unsupported Dockerfile instruction or build options"),
        }
    }
    base.context("Expected FROM")
}

fn repository(reference: &str) -> String {
    let (repo, _) = cd_models::split_image(reference);
    let short = repo.strip_prefix("docker.io/").unwrap_or(&repo);
    if short.contains('/') {
        short.to_string()
    } else {
        format!("library/{short}")
    }
}

impl Request<'_> {
    async fn pinned_base(&self, reference: &str) -> Result<String> {
        if reference == "scratch" {
            return Ok(reference.to_string());
        }
        let info = self
            .engine
            .docker()
            .inspect_image(reference)
            .await
            .context("Pull the Dockerfile base image separately first")?;
        ensure!(
            info.config
                .is_some_and(|c| c.on_build.is_none_or(|hooks| hooks.is_empty())),
            "Expected a local base image without ONBUILD instructions"
        );
        let digest = info
            .repo_digests
            .unwrap_or_default()
            .into_iter()
            .find(|d| {
                d.contains("@sha256:")
                    && repository(d) == repository(reference)
                    && (!reference.contains('@')
                        || cd_models::split_image(reference).1 == cd_models::split_image(d).1)
            })
            .context("Expected a local base with a registry digest")?;
        ensure!(
            registry(&digest)? == registry(reference)?,
            "Base registry changed"
        );
        Ok(digest)
    }

    pub(in crate::operations) async fn build(
        &self,
        image: &str,
        id: &str,
        targets: Vec<Target>,
    ) -> Result<Value> {
        ensure!(
            !image.contains('@'),
            "Build output must be a tag, not a digest"
        );
        let before = inputs(self.share, None).await?;
        let reference = base(&before.dockerfile)?;
        let pinned = self.pinned_base(reference).await?;
        let network = if pinned == "scratch" {
            "FROM scratch; no registry request.".to_owned()
        } else {
            format!(
                "Allow Docker to contact {} and download this base only: {pinned} (FROM {reference}). Its mirrors, authentication and redirects may be used.",
                registry(&pinned)?
            )
        };
        let effects = format!(
            "Build and replace engine-wide tag {image} (currently {id}). No push or container restart.\n\
             Send a copy of tracked working files, potentially including secrets, to the engine, subject to Docker ignore rules. Execute the root Dockerfile with RUN network disabled.\n\
             Git root: {:?}\n{} files, {} bytes before exclusions\nFingerprint: {}\n{network}",
            self.share.root, before.count, before.bytes, before.fingerprint
        );
        self.approve("image_build", &effects, false).await?;
        self.check()?;
        let dir = tempfile::tempdir_in(&self.broker.dir).context("Cannot stage build")?;
        let stage = dir.path().join("context");
        let after = inputs(self.share, Some(stage.clone())).await?;
        ensure!(
            before.fingerprint == after.fingerprint && self.pinned_base(reference).await? == pinned,
            "Build inputs changed during approval"
        );
        let mut dockerfile = String::new();
        for line in after.dockerfile.lines() {
            if line
                .split_whitespace()
                .next()
                .is_some_and(|word| word.eq_ignore_ascii_case("FROM"))
            {
                dockerfile.push_str(&format!("FROM {pinned}"));
            } else {
                dockerfile.push_str(line);
            }
            dockerfile.push('\n');
        }
        fs::write(stage.join("Dockerfile"), dockerfile).context("Cannot pin build base")?;
        self.recheck_image(image, id, &targets).await?;
        let status = self
            .cli(dir.path())?
            .args([
                "buildx",
                "build",
                "--builder",
                "default",
                "--network=none",
                "--pull=false",
                "--load",
                "--tag",
                image,
                "context",
            ])
            .status()
            .await
            .context("Cannot start Docker build")?;
        ensure!(status.success(), "Docker build failed");
        let built = self
            .engine
            .inspect_image(image)
            .await
            .context("Cannot verify build")?;
        Ok(json!({"image":image,"id":built.id,"fingerprint":before.fingerprint}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_disallows_hidden_or_extra_registry_destinations() {
        assert_eq!(
            base("FROM alpine:3\nCOPY . /app\nRUN true").unwrap(),
            "alpine:3"
        );
        for text in [
            "# syntax=other/repo\nFROM scratch",
            "FROM ${BASE}",
            "FROM scratch\nFROM another",
            "FROM scratch\nCOPY --from=another / /",
            "FROM scratch\nADD https://example.com /",
            "FROM scratch\nRUN --mount=from=other true",
            "FROM scratch\nRUN --network=host cmd",
            "FROM scratch\nCOPY \\\n--from=other / /",
        ] {
            assert!(base(text).is_err(), "{text}");
        }
    }

    #[test]
    fn staged_paths_stay_in_the_git_tree() {
        for name in [
            "../escape",
            ".git/config",
            "a/../../b",
            "c:\\other",
            "/abs",
            "a/./b",
        ] {
            assert!(relative(name).is_err());
        }
        assert!(relative("web/src/app.ts").is_ok());
    }
}
