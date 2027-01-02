//! Desktop registry actions. Only explicit transfers use the selected engine.

mod auth;
mod browse;
mod cosign;
mod files;
mod http;

pub use cosign::{public_key, PublicKey};

use crate::Engine;
use anyhow::{anyhow, bail, ensure, Context, Result};
use bollard::{auth::DockerCredentials, errors::Error, query_parameters as qp};
use cd_models::{registry::*, PullProgress, SignatureCheck, SignatureState, TrustedSigner};
use futures_util::StreamExt;
use http::Registry;
use std::collections::HashMap;
use std::sync::Arc;

/// Where an image reference lives: the registry host, the repository on it, and the tag or digest.
fn locate(reference: &str) -> Result<(String, String, String)> {
    let host = target(reference)?;
    let (name, tag) = cd_models::split_image(reference);
    let repo = match name.split_once('/') {
        Some((first, rest)) if first.contains(['.', ':']) || first == "localhost" => rest.to_string(),
        _ => name.clone(),
    };
    let repo = if host == HUB && !repo.contains('/') { format!("library/{repo}") } else { repo };
    Ok((host, repo, tag))
}

/// A registry client with the desktop's access settings. Docker identity tokens only work for engine transfers, so
/// reads fall back to anonymous access with them.
async fn reader(host: &str) -> Result<Registry> {
    let auth = auth::get(host, true).await.ok().and_then(|(_, auth)| auth).filter(|a| a.identitytoken.is_none());
    Registry::new(host, auth)
}

/// What each tag points at in its registry now, asked a few at a time and once per registry for credentials.
pub async fn tag_digests(references: &[String]) -> Vec<Result<String>> {
    let mut readers: HashMap<String, Arc<Registry>> = HashMap::new();
    let mut work = Vec::new();
    for reference in references {
        let located = locate(reference).and_then(|(host, repo, tag)| {
            ensure!(valid_tag(&tag), "Pinned to a digest, so it cannot move");
            Ok((host, repo, tag))
        });
        let job = match located {
            Ok((host, repo, tag)) => {
                let registry = match readers.get(&host) {
                    Some(registry) => Ok(registry.clone()),
                    None => reader(&host).await.map(|r| {
                        let r = Arc::new(r);
                        readers.insert(host.clone(), r.clone());
                        r
                    }),
                };
                registry.map(|registry| (registry, repo, tag))
            }
            Err(e) => Err(e),
        };
        work.push(job);
    }
    futures_util::stream::iter(work.into_iter().map(|job| async move {
        let (registry, repo, tag) = job?;
        tokio::time::timeout(std::time::Duration::from_secs(45), registry.manifest_digest(&repo, &tag))
            .await
            .context("The registry did not answer in time")?
    }))
    .buffered(4)
    .collect()
    .await
}

/// Verifies the Cosign signatures of the image `digest` in the repository of `reference`.
pub async fn verify_signature(reference: &str, digest: &str, signers: &[TrustedSigner], now: i64) -> SignatureCheck {
    let mut check = SignatureCheck { reference: reference.into(), digest: digest.into(), checked: now, ..Default::default() };
    let outcome = async {
        ensure!(valid_digest(digest), "Only images pulled from a registry have a digest to verify");
        let (host, repo, _) = locate(reference)?;
        let qualified = cd_models::qualified_repository(reference);
        let registry = reader(&host).await?;
        tokio::time::timeout(std::time::Duration::from_secs(60), registry.verify(&repo, &qualified, digest, signers))
            .await
            .context("The registry did not answer in time")?
    }
    .await;
    match outcome {
        Ok((state, finding)) => {
            check.state = state;
            match finding {
                cosign::Finding::Verified { signer, issuer, method, logged } => {
                    check.signer = signer;
                    check.issuer = issuer;
                    check.method = method.into();
                    check.logged = logged;
                    check.detail = match method {
                        "keyless" => "Keyless signature from a trusted identity, with a valid Fulcio certificate and Rekor entry.".into(),
                        _ => "Signature verified with a trusted signer's public key.".into(),
                    };
                }
                cosign::Finding::Signed { signer, issuer, method, logged, detail } => {
                    check.signer = signer;
                    check.issuer = issuer;
                    check.method = method.into();
                    check.logged = logged;
                    check.detail = detail;
                }
                cosign::Finding::Invalid(detail) => check.detail = detail,
            }
        }
        Err(e) => {
            check.state = SignatureState::Failed;
            check.detail = e.to_string();
        }
    }
    check
}

fn target(reference: &str) -> Result<String> {
    let (name, tag) = cd_models::split_image(reference);
    ensure!(valid_tag(&tag) || valid_digest(&tag), "Invalid image tag or digest");
    let (host, repo) = match name.split_once('/') {
        Some((host, repo)) if host.contains(['.', ':']) || host == "localhost" => (host, repo),
        _ => (HUB, name.as_str()),
    };
    http::origin(host)?;
    ensure!(valid_repository(repo), "Invalid repository");
    Ok(host.into())
}

fn local(endpoint: &str) -> bool {
    endpoint.starts_with("unix:///") || endpoint.starts_with("npipe:////./pipe/")
}

async fn credentials(engine: &Engine, host: &str) -> Result<Option<DockerCredentials>> {
    let (_, auth) = auth::get(host, true).await?;
    ensure!(
        auth.is_none() || local(&engine.endpoint),
        "Registry credentials can only be passed to a local engine. Select anonymous access or use a local engine."
    );
    Ok(auth)
}

impl Engine {
    /// Explicit desktop pulls only. Automation's `pull_image` never uses desktop credentials.
    pub async fn registry_pull(&self, reference: &str, report: &(impl Fn(PullProgress) + Send + Sync)) -> Result<()> {
        let host = target(reference)?;
        let auth = credentials(self, &host).await?;
        let authenticated = auth.is_some();
        let result = self.pull_with_auth(reference, auth, report).await;
        if authenticated && result.is_err() {
            bail!("Authenticated pull failed. Check the repository, tag and access permissions.");
        }
        result
    }

    /// Publish exactly one image and tag through this engine, using the desktop's registry access mode.
    pub(crate) async fn registry_push(&self, name: &str, tag: &str, id: &str) -> Result<()> {
        ensure!(
            valid_digest(id) && valid_tag(tag),
            "Select a local image and enter a valid destination tag"
        );
        let destination = format!("{name}:{tag}");
        let auth = credentials(self, &target(&destination)?).await?;
        let docker = self.docker();
        match docker.inspect_image(&destination).await {
            Ok(info) => ensure!(
                info.id.as_deref() == Some(id),
                "A different local image already has this tag. Choose another tag."
            ),
            Err(Error::DockerResponseServerError { status_code: 404, .. }) => {
                let options = qp::TagImageOptionsBuilder::default().repo(name).tag(tag).build();
                docker
                    .tag_image(id, Some(options))
                    .await
                    .context("Cannot tag the selected local image")?;
            }
            Err(_) => bail!("Cannot check the destination tag on this engine"),
        }
        let options = qp::PushImageOptionsBuilder::default().tag(tag).build();
        let mut stream = docker.push_image(name, Some(options), auth);
        let mut received = false;
        while let Some(item) = stream.next().await {
            // Never echo registry error bodies; some contain signed upload URLs.
            if !matches!(item, Ok(ref item) if item.error.is_none() && item.error_detail.is_none()) {
                bail!("Push failed. Check login and write access in Images > Registries.");
            }
            received = true;
        }
        ensure!(received, "The engine closed the push stream without a response");
        Ok(())
    }
}

pub async fn execute(engine: Option<Engine>, host: &str, request: Request) -> Result<Response> {
    let engine = || engine.as_ref().context("Connect a container engine first");
    if let Request::Mirrors { save } = request {
        return Ok(Response::Mirrors(
            crate::backend::mirrors::configure(&engine()?.endpoint, save).await?,
        ));
    }
    http::origin(host)?;
    if let Request::Tags { repository, .. }
    | Request::Inspect { repository, .. }
    | Request::Referrers { repository, .. }
    | Request::Files { repository, .. }
    | Request::Filesystem { repository, .. }
    | Request::Push { repository, .. } = &request
    {
        ensure!(
            valid_repository(repository),
            "Enter a repository such as team/image, without the host or tag"
        );
    }
    match request {
        Request::Status => {}
        Request::Login { username, secret } => {
            let credentials = auth::basic(host, &username, &secret)?;
            // Public /v2/ endpoints may defer authentication until repository access.
            Registry::new(host, Some(credentials.clone()))?.probe().await?;
            auth::set(host, Some(credentials));
        }
        Request::Logout => auth::set(host, None),
        Request::UseDocker => auth::reset(host),
        Request::Push { id, repository, tag } => {
            let name = format!("{host}/{repository}");
            engine()?.registry_push(&name, &tag, &id).await?;
            return Ok(Response::Message(format!("Pushed {name}:{tag}")));
        }
        other => {
            let public = matches!(other, Request::Repositories { .. }) && matches!(host, HUB | "ghcr.io" | "quay.io");
            let auth = if public { None } else { auth::get(host, true).await?.1 };
            let registry = Registry::new(host, auth)?;
            return match other {
                Request::Health => {
                    registry.probe().await?;
                    Ok(Response::Message(format!("{host} · Registry API reachable over HTTPS")))
                }
                Request::Repositories { namespace, cursor } => {
                    registry.repositories(host, &namespace, &cursor).await.map(Response::Repositories)
                }
                Request::Tags { repository, after } => registry.tags(&repository, &after).await.map(Response::Tags),
                Request::Inspect { repository, reference } => registry.inspect(&repository, &reference).await.map(Response::Inspect),
                Request::Referrers { repository, digest } => registry.referrers(&repository, &digest).await,
                Request::Files { repository, digest, path } => registry.files(&repository, &digest, path).await,
                Request::Filesystem { repository, layers } => registry.filesystem(&repository, layers).await,
                _ => Err(anyhow!("Unsupported registry action")),
            };
        }
    }
    Ok(Response::Status(auth::get(host, false).await?.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_follow_docker_name_resolution_and_local_endpoints_only() {
        assert_eq!(target("nginx:stable").unwrap(), HUB);
        assert_eq!(target("team/app").unwrap(), HUB);
        assert_eq!(target("localhost:5000/team/app:stable").unwrap(), "localhost:5000");
        assert_eq!(target("ghcr.io/org/app").unwrap(), "ghcr.io");
        assert!(target("https://evil.example/app").is_err());
        assert!(target("bad.example/../app").is_err());
        assert!(!local("tcp://localhost:2375"));
        assert!(!local("npipe:////other/pipe/docker_engine"));
        assert!(local("unix:///var/run/docker.sock"));
    }

    #[test]
    fn references_are_located_like_docker_does() {
        let located = |r: &str| locate(r).unwrap();
        assert_eq!(located("nginx:1.27"), (HUB.into(), "library/nginx".into(), "1.27".into()));
        assert_eq!(located("docker.io/library/nginx"), (HUB.into(), "library/nginx".into(), "latest".into()));
        assert_eq!(located("grafana/grafana:11"), (HUB.into(), "grafana/grafana".into(), "11".into()));
        assert_eq!(located("ghcr.io/acme/web:2"), ("ghcr.io".into(), "acme/web".into(), "2".into()));
        assert_eq!(located("localhost:5000/app:dev"), ("localhost:5000".into(), "app".into(), "dev".into()));
    }

    /// Asks real registries; run with `cargo test -p cd-engine -- --ignored live_`.
    #[tokio::test]
    #[ignore]
    async fn live_distroless_is_signed_keyless_by_google() {
        let reference = "gcr.io/distroless/static-debian12:nonroot";
        let digest = tag_digests(&[reference.to_string()]).await.remove(0).unwrap();
        assert!(valid_digest(&digest), "{digest}");
        let check = verify_signature(reference, &digest, &[], 0).await;
        println!("{check:?}");
        assert_eq!(check.state, SignatureState::Signed, "{}", check.detail);
        assert_eq!(check.signer, "keyless@distroless.iam.gserviceaccount.com");
        assert_eq!(check.issuer, "https://accounts.google.com");
        let trusted = TrustedSigner {
            name: "Distroless".into(),
            scope: "gcr.io/distroless/".into(),
            identity: check.signer.clone(),
            issuer: check.issuer.clone(),
            ..Default::default()
        };
        let check = verify_signature(reference, &digest, &[trusted], 0).await;
        assert_eq!(check.state, SignatureState::Verified, "{}", check.detail);
        let hub = tag_digests(&["alpine:3".to_string()]).await.remove(0).unwrap();
        assert_eq!(verify_signature("alpine:3", &hub, &[], 0).await.state, SignatureState::Unsigned);
    }

    #[tokio::test]
    async fn login_and_anonymous_mode_never_return_credentials() {
        let host = "session.example";
        auth::set(host, Some(auth::basic(host, "fixture", "fixture-only").unwrap()));
        let response = execute(None, host, Request::Status).await.unwrap();
        assert_eq!(serde_json::to_string(&response).unwrap(), r#"{"Status":"Session login"}"#);
        assert!(auth::get(host, true).await.unwrap().1.is_some());
        execute(None, host, Request::Logout).await.unwrap();
        assert!(auth::get(host, true).await.unwrap().1.is_none());
        auth::reset(host);
    }

    #[tokio::test]
    async fn transfers_use_only_the_selected_image_and_tag() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let mut requests = Vec::new();
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                let (status, body) = if line.contains("/version") {
                    ("200 OK", r#"{"ApiVersion":"1.49"}"#)
                } else if line.contains("/_ping") {
                    ("200 OK", "OK")
                } else if line.contains("/json") {
                    ("404 Not Found", r#"{"message":"not found"}"#)
                } else if line.contains("/tag?") {
                    ("201 Created", "")
                } else {
                    ("200 OK", "{\"status\":\"done\"}\n")
                };
                let done = line.contains("/push?");
                requests.push(line);
                let mut header = String::new();
                while stream.read_line(&mut header).await.unwrap() > 0 && header != "\r\n" {
                    header.clear();
                }
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
                if done {
                    return requests;
                }
            }
        });
        let host = "transfers.example";
        let engine = Engine::connect("fixture", &endpoint).await.unwrap();
        // A create may use a desktop login, never over this TCP connection. The automation path stays anonymous.
        auth::set(host, Some(auth::basic(host, "fixture", "fixture-only").unwrap()));
        let request = cd_models::ContainerCreate { image: "transfers.example/team/app:stable".into(), ..Default::default() };
        let error = engine.container_create(&request, |_| {}).await.unwrap_err();
        assert!(error.to_string().contains("local engine"));
        engine.pull_image(&request.image, &|_| {}).await.unwrap();
        auth::set(host, None);
        engine.registry_pull("transfers.example/team/app:stable", &|_| {}).await.unwrap();
        let id = format!("sha256:{}", "1".repeat(64));
        engine.registry_push("transfers.example/team/app", "v2", &id).await.unwrap();
        auth::reset(host);
        let lines = tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(lines.iter().filter(|l| l.contains("/images/create?") && l.contains("tag=stable")).count(), 2);
        assert!(lines
            .iter()
            .any(|l| l.contains(&format!("/images/{id}/tag?")) && l.contains("tag=v2")));
        assert!(lines.iter().any(|l| l.contains("/images/transfers.example/team/app/push?tag=v2")));
    }
}
