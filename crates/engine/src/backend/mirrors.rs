//! Docker Hub mirrors belong to the bundled guest, never to an arbitrary Docker context.

use super::{imp, DISTRO, OPERATION};
use anyhow::{ensure, Context, Result};
use cd_models::registry::valid_host;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{process::Stdio, time::Duration};
use tokio::io::AsyncWriteExt;

fn owned(endpoint: &str, bundled: bool, alive: bool) -> bool {
    #[cfg(target_os = "macos")]
    let matches = endpoint == imp::endpoint();
    #[cfg(not(target_os = "macos"))]
    let matches = endpoint == super::relay::PIPE_ENDPOINT;
    bundled && alive && matches
}

fn update(data: &mut Value, save: Option<Vec<String>>) -> Result<Vec<String>> {
    let object = data.as_object_mut().context("Invalid daemon configuration")?;
    let current: Vec<String> = object
        .get("registry-mirrors")
        .cloned()
        .map(serde_json::from_value)
        .transpose()?
        .unwrap_or_default();
    for url in current.iter().chain(save.iter().flatten()) {
        let host = url.strip_prefix("https://").context("Only HTTPS mirror origins are supported")?;
        ensure!(
            valid_host(host.strip_suffix('/').unwrap_or(host)),
            "Use HTTPS mirror origins without credentials, paths or queries"
        );
    }
    if let Some(save) = save {
        if save.is_empty() {
            object.remove("registry-mirrors");
        } else {
            object.insert("registry-mirrors".into(), serde_json::to_value(&save)?);
        }
        Ok(save)
    } else {
        Ok(current)
    }
}

async fn guest(script: &str, input: Option<Vec<u8>>) -> Result<Vec<u8>> {
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut cmd = imp::lima_command(&imp::limactl().context("Lima unavailable")?);
        cmd.args(["shell", "--workdir", "/", DISTRO, "--", "sudo", "-n"]);
        cmd
    };
    #[cfg(not(target_os = "macos"))]
    let mut cmd = {
        let mut cmd = super::distro::wsl();
        cmd.args(["-d", DISTRO, "--user", "root", "--exec"]);
        cmd
    };
    let mut child = cmd
        .args(["sh", "-ec", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdin = child.stdin.take().unwrap();
    if let Some(data) = input {
        stdin.write_all(&data).await?;
    }
    drop(stdin);
    let output = child.wait_with_output().await?;
    ensure!(
        output.status.success(),
        "Cannot read or validate the built-in daemon configuration. Check the running backend and reload."
    );
    Ok(output.stdout)
}

pub async fn configure(endpoint: &str, save: Option<Vec<String>>) -> Result<Vec<String>> {
    let _guard = OPERATION.try_lock().context("The built-in engine is busy")?;
    ensure!(
        owned(endpoint, imp::is_bundled(), imp::is_alive()),
        "Mirror editing requires the running built-in engine. Configure external engines in their own settings."
    );
    tokio::time::timeout(Duration::from_secs(30), async {
        let bytes = guest("cat /etc/docker/daemon.json", None).await?;
        let mut config = serde_json::from_slice(&bytes).context("Invalid built-in daemon configuration")?;
        let write = save.is_some();
        let mirrors = update(&mut config, save)?;
        if write {
            // Keep unrelated daemon settings off the command line. Replace atomically
            // only after dockerd accepts the file and the source is still unchanged.
            let script = format!(
                r#"
                cd /etc/docker
                tmp=$(mktemp .daemon.XXXXXX)
                trap 'rm -f "$tmp"' EXIT
                cat > "$tmp"
                dockerd --validate --config-file "$tmp" >/dev/null
                test "$(sha256sum daemon.json | cut -d' ' -f1)" = "{:x}"
                mv -f "$tmp" daemon.json
            "#,
                Sha256::digest(&bytes)
            );
            guest(&script, Some(serde_json::to_vec_pretty(&config)?)).await?;
        }
        Ok(mirrors)
    })
    .await
    .context("Mirror configuration timed out")?
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rejects_external_engines_and_preserves_other_settings() {
        assert!(!owned("tcp://example.org", true, true));
        assert!(!owned(super::super::relay::PIPE_ENDPOINT, false, true));
        assert!(!owned(super::super::relay::PIPE_ENDPOINT, true, false));
        let mut data = json!({"builder":{"gc":{"enabled":true}}});
        let original = data.clone();
        for bad in [
            "http://mirror.example",
            "https://user:pass@mirror.example",
            "https://mirror.example/?token=x",
        ] {
            assert!(update(&mut data, Some(vec![bad.into()])).is_err());
            assert_eq!(data, original);
        }
        update(&mut data, Some(vec!["https://mirror.example".into()])).unwrap();
        assert_eq!(update(&mut data, None).unwrap(), ["https://mirror.example"]);
        update(&mut data, Some(vec![])).unwrap();
        assert_eq!(data, original);
    }
}
