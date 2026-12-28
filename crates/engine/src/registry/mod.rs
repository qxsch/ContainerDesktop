//! Desktop registry actions. Only explicit transfers use the selected engine.

mod auth;
mod browse;
mod files;
mod http;

use crate::Engine;
use anyhow::{anyhow, bail, ensure, Context, Result};
use bollard::{auth::DockerCredentials, errors::Error, query_parameters as qp};
use cd_models::{registry::*, PullProgress};
use futures_util::StreamExt;
use http::Registry;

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

    async fn push(&self, host: &str, repo: &str, tag: &str, id: &str) -> Result<Response> {
        ensure!(
            valid_digest(id) && valid_tag(tag),
            "Select a local image and enter a valid destination tag"
        );
        let auth = credentials(self, host).await?;
        let name = format!("{host}/{repo}");
        let destination = format!("{name}:{tag}");
        let docker = self.docker();
        match docker.inspect_image(&destination).await {
            Ok(info) => ensure!(
                info.id.as_deref() == Some(id),
                "A different local image already has this tag. Choose another tag."
            ),
            Err(Error::DockerResponseServerError { status_code: 404, .. }) => {
                let options = qp::TagImageOptionsBuilder::default().repo(&name).tag(tag).build();
                docker
                    .tag_image(id, Some(options))
                    .await
                    .context("Cannot tag the selected local image")?;
            }
            Err(_) => bail!("Cannot check the destination tag on this engine"),
        }
        let options = qp::PushImageOptionsBuilder::default().tag(tag).build();
        let mut stream = docker.push_image(&name, Some(options), auth);
        let mut received = false;
        while let Some(item) = stream.next().await {
            // Never echo registry error bodies; some contain signed upload URLs.
            if !matches!(item, Ok(ref item) if item.error.is_none() && item.error_detail.is_none()) {
                bail!("Push failed. Check login and write access. The destination tag remains on the local image.");
            }
            received = true;
        }
        ensure!(received, "The engine closed the push stream without a response");
        Ok(Response::Message(format!("Pushed {destination}")))
    }
}

pub async fn execute(
    engine: Option<Engine>,
    host: &str,
    request: Request,
    report: impl Fn(PullProgress) + Send + Sync,
) -> Result<Response> {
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
    | Request::Push { repository, .. }
    | Request::Pull { repository, .. } = &request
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
        Request::Pull { repository, tag } => {
            ensure!(valid_tag(&tag), "Invalid image tag");
            let reference = format!("{host}/{repository}:{tag}");
            engine()?.registry_pull(&reference, &report).await?;
            return Ok(Response::Message(format!("Pulled {reference}")));
        }
        Request::Push { id, repository, tag } => return engine()?.push(host, &repository, &tag, &id).await,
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

    #[tokio::test]
    async fn login_and_anonymous_mode_never_return_credentials() {
        let host = "session.example";
        auth::set(host, Some(auth::basic(host, "fixture", "fixture-only").unwrap()));
        let response = execute(None, host, Request::Status, |_| {}).await.unwrap();
        assert_eq!(serde_json::to_string(&response).unwrap(), r#"{"Status":"Session login"}"#);
        assert!(auth::get(host, true).await.unwrap().1.is_some());
        execute(None, host, Request::Logout, |_| {}).await.unwrap();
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
        engine.push(host, "team/app", "v2", &id).await.unwrap();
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
