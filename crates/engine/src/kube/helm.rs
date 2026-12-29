//! Host Helm, with private repository indexes and the app's explicit k3s context.

use super::{kube_dir, own_kubeconfig_path, resources::dns_label, resources::validate_target, Engine, CONTEXT_NAME};
use anyhow::{anyhow, bail, ensure, Result};
use cd_models::*;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

fn command() -> Command {
    let mut cmd = Command::new("helm");
    let config = own_kubeconfig_path();
    let repo = kube_dir().join("container-desktop-helm");
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().to_ascii_uppercase().starts_with("HELM_") {
            cmd.env_remove(key);
        }
    }
    cmd.env("KUBECONFIG", &config)
        .env("HELM_REPOSITORY_CONFIG", repo.join("repositories.yaml"))
        .env("HELM_REPOSITORY_CACHE", repo.join("cache"))
        .arg("--kubeconfig")
        .arg(config)
        .args(["--kube-context", CONTEXT_NAME])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000);
    cmd
}

async fn run(mut cmd: Command, values: Option<&str>, mutation: bool) -> Result<Vec<u8>> {
    if values.is_some() {
        cmd.stdin(Stdio::piped());
    }
    if mutation {
        // Chart notes and rendered templates may include credentials.
        cmd.stdout(Stdio::null());
    }
    let mut child = cmd.spawn().map_err(|e| anyhow!("Could not start Helm. Install helm on PATH: {e}"))?;
    let mut stdin = child.stdin.take();
    let write = async move {
        if let (Some(mut input), Some(values)) = (stdin.take(), values) {
            input.write_all(values.as_bytes()).await?;
        }
        Ok::<_, std::io::Error>(())
    };
    let (out, written) = tokio::time::timeout(Duration::from_secs(if mutation { 330 } else { 60 }), async {
        tokio::join!(child.wait_with_output(), write)
    })
    .await
    .map_err(|_| anyhow!("Helm timed out. Refresh the release list to check its state."))?;
    let out = out?;
    if !out.status.success() {
        let message = String::from_utf8_lossy(&out.stderr);
        if mutation {
            let reason = [
                "cannot re-use a name",
                "not found",
                "has no deployed releases",
                "another operation",
                "failed to download",
                "failed to fetch",
                "timed out",
                "context deadline exceeded",
                "Kubernetes cluster unreachable",
                "forbidden",
                "values don't meet",
                "YAML parse error",
                "template:",
                "cannot patch",
                "invalid ownership metadata",
                "already exists",
            ]
            .into_iter()
            .find(|part| message.contains(part))
            .unwrap_or("check the release, chart version and values");
            bail!("Helm failed ({}): {reason}. Chart output withheld to protect values.", out.status);
        }
        bail!("Helm failed ({}): {}", out.status, message.trim());
    }
    written?;
    Ok(out.stdout)
}

async fn read<T: serde::de::DeserializeOwned>(args: &[&str]) -> Result<Vec<T>> {
    let mut cmd = command();
    cmd.args(args).args(["--output", "json"]);
    Ok(serde_json::from_slice(&run(cmd, None, false).await?)?)
}

pub async fn status() -> HelmToolStatus {
    let mut cmd = command();
    cmd.args(["version", "--short"]);
    match run(cmd, None, false).await {
        Ok(output) => {
            HelmToolStatus { installed: true, version: String::from_utf8_lossy(&output).trim().to_string(), error: String::new() }
        }
        Err(e) => HelmToolStatus { installed: false, version: String::new(), error: e.to_string() },
    }
}

pub async fn repos() -> Result<Vec<HelmRepo>> {
    match read(&["repo", "list"]).await {
        Err(e) if e.to_string().contains("no repositories to show") => Ok(Vec::new()),
        result => result,
    }
}

pub async fn search(query: &str) -> Result<Vec<HelmChart>> {
    ensure!(query.len() <= 200 && !query.chars().any(char::is_control), "Invalid search term.");
    if repos().await?.is_empty() {
        return Ok(Vec::new());
    }
    let mut args = vec!["search", "repo", "--output", "json"];
    if !query.trim().is_empty() {
        args.extend(["--", query.trim()]);
    }
    let mut cmd = command();
    cmd.args(args);
    Ok(serde_json::from_slice(&run(cmd, None, false).await?)?)
}

fn repo_command(change: &HelmRepoChange) -> Result<Command> {
    let mut cmd = command();
    cmd.arg("repo");
    match change {
        HelmRepoChange::Add { name, url } => {
            ensure!(dns_label(name), "Use a lowercase repository name with letters, digits or hyphens.");
            let parsed = reqwest::Url::parse(url)?;
            ensure!(
                parsed.scheme() == "https"
                    && parsed.has_host()
                    && parsed.username().is_empty()
                    && parsed.password().is_none()
                    && parsed.query().is_none()
                    && parsed.fragment().is_none(),
                "Use a public HTTPS repository URL without credentials, query or fragment."
            );
            cmd.args(["add", name, parsed.as_str()]);
        }
        HelmRepoChange::Remove { name } => {
            ensure!(dns_label(name), "Invalid repository name.");
            cmd.args(["remove", name]);
        }
        HelmRepoChange::Update => {
            cmd.args(["update", "--fail-on-repo-update-fail"]);
        }
    }
    Ok(cmd)
}

pub async fn change_repo(change: &HelmRepoChange) -> Result<()> {
    let cmd = repo_command(change)?;
    tokio::fs::create_dir_all(kube_dir().join("container-desktop-helm").join("cache")).await?;
    run(cmd, None, false).await?;
    Ok(())
}

fn release_command(name: &str, namespace: &str, change: &HelmChange) -> Result<Command> {
    validate_target(namespace, name)?;
    ensure!(name.len() <= 53, "Helm release names are limited to 53 characters.");
    let mut cmd = command();
    cmd.args(["--namespace", namespace]);
    match change {
        HelmChange::Install { chart, version, values } | HelmChange::Upgrade { chart, version, values } => {
            let (repo, chart_name) = chart.split_once('/').ok_or_else(|| anyhow!("Select a repository/chart."))?;
            ensure!(dns_label(repo) && dns_label(chart_name), "Select a valid repository/chart, not a path or URL.");
            ensure!(
                version.len() <= 128
                    && version.starts_with(|c: char| c.is_ascii_digit() || c == 'v')
                    && version.bytes().all(|c| c.is_ascii_alphanumeric() || b".-+".contains(&c)),
                "Specify a chart version."
            );
            ensure!(values.len() <= 1024 * 1024, "Helm values exceed 1 MiB.");
            if matches!(change, HelmChange::Install { .. }) {
                cmd.args(["install", name, chart, "--create-namespace"]);
            } else {
                cmd.args(["upgrade", name, chart, "--reuse-values"]);
            }
            cmd.args(["--version", version, "--wait"]);
            if !values.trim().is_empty() {
                ensure!(
                    serde_yaml::from_str::<serde_yaml::Value>(values).is_ok_and(|doc| doc.is_mapping()),
                    "Values must be a YAML mapping."
                );
                cmd.args(["--values", "-"]);
            }
        }
        HelmChange::Rollback { revision } => {
            ensure!(*revision > 0, "Select a positive revision.");
            cmd.args(["rollback", name, &revision.to_string(), "--wait"]);
        }
        HelmChange::Uninstall => {
            cmd.args(["uninstall", name, "--wait"]);
        }
    }
    Ok(cmd)
}

impl Engine {
    pub async fn helm_list(&self, namespace: Option<&str>) -> Result<Vec<HelmRelease>> {
        let mut args = vec!["list", "--max", "1000"];
        if let Some(ns) = namespace.filter(|s| !s.is_empty()) {
            ensure!(dns_label(ns), "Invalid namespace.");
            args.extend(["--namespace", ns]);
        } else {
            args.push("--all-namespaces");
        }
        self.check_host_config().await?;
        read(&args).await
    }

    pub async fn helm_history(&self, name: &str, namespace: &str) -> Result<Vec<HelmReleaseRevision>> {
        validate_target(namespace, name)?;
        self.check_host_config().await?;
        let mut revisions: Vec<HelmReleaseRevision> = read(&["history", name, "--namespace", namespace, "--max", "1000"]).await?;
        for revision in &mut revisions {
            if revision.status == "failed" {
                revision.description = "Failed · details withheld to protect chart values".into();
            }
        }
        Ok(revisions)
    }

    pub async fn helm_change(&self, name: &str, namespace: &str, change: &HelmChange) -> Result<()> {
        let mut cmd = release_command(name, namespace, change)?;
        let values = match change {
            HelmChange::Install { values, .. } | HelmChange::Upgrade { values, .. } => {
                // Helm otherwise prefers a matching local directory over the named repository.
                let cwd = kube_dir().join("container-desktop-helm").join("work");
                tokio::fs::create_dir_all(&cwd).await?;
                cmd.current_dir(cwd);
                (!values.trim().is_empty()).then_some(values.as_str())
            }
            _ => None,
        };
        self.check_host_config().await?;
        run(cmd, values, true).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn install(chart: &str) -> HelmChange {
        HelmChange::Install { chart: chart.into(), version: "1.0.0".into(), values: "password: confidential".into() }
    }

    #[test]
    fn helm_targets_app_context_and_keeps_values_out_of_argv() {
        let cmd = release_command("demo", "dev", &install("demo/web")).unwrap();
        let args: Vec<_> = cmd.as_std().get_args().map(|arg| arg.to_str().unwrap()).collect();
        assert_eq!(
            &args[..6],
            &["--kubeconfig", own_kubeconfig_path().to_str().unwrap(), "--kube-context", CONTEXT_NAME, "--namespace", "dev"]
        );
        assert_eq!(
            &args[6..],
            &["install", "demo", "demo/web", "--create-namespace", "--version", "1.0.0", "--wait", "--values", "-"]
        );
    }

    #[test]
    fn rejects_paths_flags_credentials_and_implicit_rollbacks() {
        for chart in ["../file", "c:/file", "/tmp/chart", "http://host/chart", "--help", "repo/../file"] {
            assert!(release_command("test", "dev", &install(chart)).is_err());
        }
        assert!(release_command("--help", "dev", &HelmChange::Uninstall).is_err());
        assert!(release_command("test", "dev", &HelmChange::Rollback { revision: 0 }).is_err());
        for url in ["https://user:pass@example.org/", "file:///tmp", "https://example.org/?token=key"] {
            assert!(repo_command(&HelmRepoChange::Add { name: "dev".into(), url: url.into() }).is_err());
        }
    }

    #[test]
    fn parses_helm_list_when_revision_is_a_string() {
        let release: HelmRelease = serde_json::from_str(r#"{"name":"x","namespace":"default","revision":"3","updated":"now","status":"deployed","chart":"demo-1","app_version":"2"}"#).unwrap();
        assert_eq!(release.revision, 3);
    }
}
