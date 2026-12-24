use super::*;
use std::{io::Read, process::Stdio};
use tokio::process::Command;

mod build;
mod compose;

fn root(share: &Share) -> Result<&Path> {
    let path = Path::new(&share.root);
    ensure!(
        path.is_absolute()
            && path.canonicalize().ok().as_deref() == Some(path)
            && path.join(".git").exists(),
        "Register a local Git root for this project"
    );
    Ok(path)
}

fn read_file(path: &Path, limit: u64) -> Result<Vec<u8>> {
    ensure!(
        path.symlink_metadata()?.is_file() && path.canonicalize()? == path,
        "Workspace links and special files are not supported"
    );
    let mut data = Vec::new();
    fs::File::open(path)?
        .take(limit + 1)
        .read_to_end(&mut data)?;
    ensure!(data.len() as u64 <= limit, "Workspace input too large");
    Ok(data)
}

impl Request<'_> {
    // Run only after approval, in a private directory, never in the checkout.
    // Do not let a changed context, selected remote builder, .env, proxy build
    // arguments, or CLI credentials override the approved inputs.
    fn cli(&self, dir: &Path) -> Result<Command> {
        let mut cmd = cd_engine::builders::docker_cmd(&self.engine.context);
        cmd.env_clear();
        for key in [
            "PATH",
            "HOME",
            "USERPROFILE",
            "SystemRoot",
            "ProgramFiles",
            "ProgramData",
            "LOCALAPPDATA",
            "TEMP",
            "TMP",
            "TMPDIR",
        ] {
            if let Some(value) = std::env::var_os(key) {
                cmd.env(key, value);
            }
        }
        let plugins = cd_engine::backend::plugins_dir()
            .into_iter()
            .collect::<Vec<_>>();
        fs::write(
            dir.join("config.json"),
            serde_json::to_vec(&json!({"cliPluginsExtraDirs":plugins}))?,
        )?;
        cmd.current_dir(dir)
            .env("DOCKER_CONFIG", dir)
            .env("DOCKER_HOST", &self.engine.endpoint)
            .env("COMPOSE_DISABLE_ENV_FILE", "1")
            .args(["--host", &self.engine.endpoint])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        Ok(cmd)
    }
}
