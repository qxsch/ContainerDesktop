//! Read-only Docker credential resolution. Session overrides (including explicit logout)
//! never modify the CLI config, keychain or cloud provider session.

use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use bollard::auth::DockerCredentials;
use cd_models::registry::HUB;
use serde_json::Value;
use std::collections::HashMap;
use std::process::Stdio;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;
use tokio::{io::AsyncWriteExt, process::Command};

const INDEX: &str = "https://index.docker.io/v1/";
static SESSION: LazyLock<Mutex<HashMap<String, Option<DockerCredentials>>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

pub(super) fn basic(host: &str, user: &str, secret: &str) -> Result<DockerCredentials> {
    ensure!(
        !user.trim().is_empty() && !user.contains(':') && !secret.is_empty(),
        "Enter a username and password or token"
    );
    Ok(DockerCredentials {
        username: Some(user.into()),
        password: Some(secret.into()),
        serveraddress: Some(if host == HUB { INDEX } else { host }.into()),
        ..Default::default()
    })
}

pub(super) fn set(host: &str, value: Option<DockerCredentials>) {
    SESSION.lock().unwrap().insert(host.into(), value);
}

pub(super) fn reset(host: &str) {
    SESSION.lock().unwrap().remove(host);
}

fn keys(host: &str) -> Vec<String> {
    if host == HUB {
        vec![INDEX.into(), HUB.into(), "index.docker.io".into(), "registry-1.docker.io".into()]
    } else {
        vec![host.into(), format!("https://{host}")]
    }
}

fn helper<'a>(config: &'a Value, host: &str) -> Option<&'a str> {
    keys(host)
        .iter()
        .find_map(|key| config["credHelpers"][key].as_str())
        .or_else(|| config["credsStore"].as_str())
        .filter(|name| !name.is_empty())
}

fn configured(config: &Value, host: &str) -> Result<Option<DockerCredentials>> {
    let Some(entry) = keys(host).iter().find_map(|key| config["auths"].get(key)) else {
        return Ok(None);
    };
    if let Some(token) = entry["identitytoken"].as_str().filter(|v| !v.is_empty()) {
        return Ok(Some(DockerCredentials {
            identitytoken: Some(token.into()),
            serveraddress: Some(host.into()),
            ..Default::default()
        }));
    }
    let Some(auth) = entry["auth"].as_str().filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let decoded = STANDARD.decode(auth).ok().and_then(|data| String::from_utf8(data).ok());
    let (user, secret) = decoded
        .as_deref()
        .and_then(|s| s.split_once(':'))
        .context("Invalid Docker credential entry")?;
    basic(host, user, secret).map(Some)
}

async fn read_helper(name: &str, host: &str) -> Result<Option<DockerCredentials>> {
    ensure!(
        name.len() <= 100 && name.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')),
        "Invalid Docker credential helper name"
    );
    let exe = format!("docker-credential-{name}{}", std::env::consts::EXE_SUFFIX);
    let path = crate::backend::cli_dir()
        .into_iter()
        .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()))
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(&exe))
        .find(|path| path.is_file())
        .context("Configured Docker credential helper not found. Install it or choose anonymous access.")?;
    let mut cmd = Command::new(path);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000);
    let mut child = cmd
        .arg("get")
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("Cannot start Docker credential helper")?;
    let key = if host == HUB { INDEX } else { host };
    child.stdin.take().unwrap().write_all(format!("{key}\n").as_bytes()).await?;
    let output = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
        .await
        .context("Docker credential helper timed out")??;
    if !output.status.success() {
        if String::from_utf8_lossy(&output.stdout).contains("credentials not found") {
            return Ok(None);
        }
        bail!("Docker helper failed. Sign in with your provider, use session login or choose anonymous access.");
    }
    let entry: Value = serde_json::from_slice(&output.stdout).map_err(|_| anyhow!("Invalid Docker helper output"))?;
    let secret = entry["Secret"]
        .as_str()
        .filter(|s| !s.is_empty())
        .context("Docker helper returned no secret")?;
    match entry["Username"].as_str() {
        Some("<token>") => Ok(Some(DockerCredentials {
            identitytoken: Some(secret.into()),
            serveraddress: Some(key.into()),
            ..Default::default()
        })),
        Some(user) => basic(host, user, secret).map(Some),
        None => bail!("Docker helper returned no username"),
    }
}

pub(super) async fn get(host: &str, resolve: bool) -> Result<(String, Option<DockerCredentials>)> {
    if let Some(value) = SESSION.lock().unwrap().get(host).cloned() {
        let label = if value.is_some() { "Session login" } else { "Anonymous" };
        return Ok((label.into(), value));
    }
    let config = match tokio::fs::read_to_string(crate::contexts::config_dir().join("config.json")).await {
        Ok(text) if !text.trim().is_empty() => {
            serde_json::from_str(text.trim_start_matches('\u{feff}')).map_err(|_| anyhow!("Invalid Docker configuration"))?
        }
        Ok(_) => Value::Null,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Value::Null,
        Err(_) => bail!("Cannot read Docker configuration"),
    };
    if let Some(name) = helper(&config, host) {
        let value = if resolve { read_helper(name, host).await? } else { None };
        return Ok(("Docker credential helper".into(), value));
    }
    let value = configured(&config, host)?;
    Ok((if value.is_some() { "Docker configuration" } else { "Anonymous" }.into(), value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn docker_config_is_host_scoped_and_helper_overrides_store() {
        let fixture = json!({
            "auths": { "https://index.docker.io/v1/": { "auth":STANDARD.encode("user:token:with:colons") } },
            "credsStore":"desktop", "credHelpers":{"cloud.example:5000":"ecr-login"}
        });
        assert_eq!(helper(&fixture, "cloud.example:5000"), Some("ecr-login"));
        assert_eq!(helper(&fixture, "cloud.example"), Some("desktop"));
        assert!(configured(&fixture, "docker.io.example").unwrap().is_none());
        assert_eq!(
            configured(&fixture, HUB).unwrap().unwrap().password.as_deref(),
            Some("token:with:colons")
        );
    }
}
