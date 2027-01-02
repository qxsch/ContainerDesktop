use anyhow::{anyhow, bail, ensure, Context, Result};
use bollard::auth::DockerCredentials;
use cd_models::registry::{valid_host, HUB};
use reqwest::{header, Client, RequestBuilder, Response, StatusCode, Url};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::time::Duration;

const ACCEPT: &str = "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json, application/json";
pub(super) const METADATA: usize = 8 << 20;

pub(super) struct Registry {
    client: Client,
    origin: Url,
    auth: Option<DockerCredentials>,
}

pub(super) fn origin(host: &str) -> Result<Url> {
    ensure!(
        valid_host(host),
        "Enter a registry hostname, optionally with a port, without a scheme or path"
    );
    let host = if host == HUB { "registry-1.docker.io" } else { host };
    let url = Url::parse(&format!("https://{host}/"))?;
    ensure!(url.host_str() == host.split(':').next(), "Use a canonical registry hostname");
    Ok(url)
}

fn secure(url: &Url) -> bool {
    url.scheme() == "https" && url.username().is_empty() && url.password().is_none() && url.fragment().is_none()
}

fn token_url(origin: &Url, params: &str, scope: &str) -> Result<Url> {
    let field = |key: &str| {
        params
            .split(',')
            .filter_map(|p| p.trim().split_once('='))
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.trim_matches('"'))
    };
    let mut url = field("realm")
        .and_then(|s| Url::parse(s).ok())
        .context("Missing registry token endpoint")?;
    let hub = origin.as_str() == "https://registry-1.docker.io/" && url.as_str() == "https://auth.docker.io/token";
    ensure!(
        secure(&url) && (url.origin() == origin.origin() || hub),
        "External registry sign-in service is not supported"
    );
    if let Some(service) = field("service") {
        url.query_pairs_mut().append_pair("service", service);
    }
    if !scope.is_empty() {
        url.query_pairs_mut().append_pair("scope", scope);
    }
    Ok(url)
}

async fn send(request: RequestBuilder) -> Result<Response> {
    request.send().await.map_err(|e| anyhow!(e.without_url()))
}

pub(super) async fn body(mut response: Response, limit: usize) -> Result<Vec<u8>> {
    match response.status().as_u16() {
        200 => {}
        401 | 403 => bail!("Access denied. Check your registry login and repository permissions."),
        404 => bail!("Not found or unsupported by this registry"),
        429 => bail!("Registry rate limit reached. Sign in or try again later."),
        code => bail!("Registry request failed (HTTP {code})"),
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| anyhow!(e.without_url()))? {
        ensure!(
            bytes.len() + chunk.len() <= limit,
            "Response exceeds the {} MiB browsing limit",
            limit >> 20
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

pub(super) async fn json(response: Response) -> Result<Value> {
    serde_json::from_slice(&body(response, METADATA).await?).map_err(|_| anyhow!("Invalid JSON from registry"))
}

pub(super) fn digest(data: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(data))
}

impl Registry {
    pub(super) fn new(host: &str, auth: Option<DockerCredentials>) -> Result<Self> {
        Ok(Self {
            client: Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .https_only(true)
                .user_agent("ContainerDesktop")
                .connect_timeout(Duration::from_secs(10))
                .timeout(Duration::from_secs(90))
                .build()?,
            origin: origin(host)?,
            auth,
        })
    }

    fn basic(&self, request: RequestBuilder) -> Result<RequestBuilder> {
        match &self.auth {
            None => Ok(request),
            Some(auth) => {
                ensure!(
                    auth.identitytoken.is_none(),
                    "This Docker identity token supports engine transfers only. Use a session login or anonymous access for browsing."
                );
                Ok(request.basic_auth(auth.username.as_deref().context("No username")?, auth.password.as_deref()))
            }
        }
    }

    /// Provider catalogs are public APIs, not the registry origin. Never send auth here.
    pub(super) async fn public(&self, url: &str) -> Result<Response> {
        send(self.client.get(url)).await
    }

    pub(super) async fn probe(&self) -> Result<()> {
        let response = self.get("v2/", "").await?;
        let api = response.headers().contains_key("docker-distribution-api-version");
        let data = body(response, METADATA).await?;
        ensure!(
            api || serde_json::from_slice::<Value>(&data).is_ok_and(|value| value.is_object()),
            "This host did not respond as a Docker Registry v2 endpoint"
        );
        Ok(())
    }

    pub(super) async fn get(&self, path: &str, scope: &str) -> Result<Response> {
        self.authorized(reqwest::Method::GET, path, scope).await
    }

    /// A request to the registry origin, signing in when the registry asks for it.
    pub(super) async fn authorized(&self, method: reqwest::Method, path: &str, scope: &str) -> Result<Response> {
        let url = self.origin.join(path)?;
        ensure!(url.origin() == self.origin.origin() && secure(&url), "Invalid registry path");
        let request = || self.client.request(method.clone(), url.clone()).header(header::ACCEPT, ACCEPT);
        let response = send(request()).await?;
        if response.status() != StatusCode::UNAUTHORIZED {
            return Ok(response);
        }
        let (kind, params) = response
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split_once(' '))
            .context("Registry requires authentication")?;
        if kind.eq_ignore_ascii_case("basic") {
            ensure!(self.auth.is_some(), "This registry requires a login");
            return send(self.basic(request())?).await;
        }
        ensure!(kind.eq_ignore_ascii_case("bearer"), "Unsupported registry authentication method");
        let url = token_url(&self.origin, params, scope)?;
        let token = json(send(self.basic(self.client.get(url))?).await?).await?;
        let token = token["token"]
            .as_str()
            .or_else(|| token["access_token"].as_str())
            .context("Registry returned no access token")?;
        send(request().bearer_auth(token)).await
    }

    /// The digest a tag points at now. HEAD first, which Docker Hub does not count against its pull limit; a GET of
    /// the manifest when the registry does not answer HEAD with the digest.
    pub(super) async fn manifest_digest(&self, repo: &str, reference: &str) -> Result<String> {
        let path = format!("v2/{repo}/manifests/{reference}");
        let scope = format!("repository:{repo}:pull");
        let header_digest = |response: &Response| {
            response
                .headers()
                .get("docker-content-digest")
                .and_then(|v| v.to_str().ok())
                .filter(|d| cd_models::registry::valid_digest(d))
                .map(str::to_string)
        };
        let head = self.authorized(reqwest::Method::HEAD, &path, &scope).await?;
        match head.status().as_u16() {
            200 => {
                if let Some(found) = header_digest(&head) {
                    return Ok(found);
                }
            }
            404 => bail!("The registry has no {reference} tag in {repo}"),
            _ => {}
        }
        let response = self.get(&path, &scope).await?;
        Ok(digest(&body(response, METADATA).await?))
    }

    pub(super) async fn blob(&self, repo: &str, id: &str, limit: usize) -> Result<Vec<u8>> {
        ensure!(cd_models::registry::valid_digest(id), "Unsupported blob digest");
        let mut response = self
            .get(&format!("v2/{repo}/blobs/{id}"), &format!("repository:{repo}:pull"))
            .await?;
        // Registries commonly redirect blobs to a signed object-store URL. Start a
        // fresh, unauthenticated request, and never return signed URLs in errors.
        for _ in 0..4 {
            if !response.status().is_redirection() {
                break;
            }
            let url = response
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| response.url().join(s).ok())
                .filter(secure)
                .context("Invalid or insecure blob redirect")?;
            response = send(self.client.get(url)).await?;
        }
        let data = body(response, limit).await?;
        ensure!(digest(&data) == id, "Registry blob digest mismatch");
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_never_delegates_credentials_to_an_arbitrary_realm() {
        let hub = origin(HUB).unwrap();
        let private = origin("example.org:5000").unwrap();
        let params = r#"realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:other:push""#;
        let url = token_url(&hub, params, "repository:library/test:pull").unwrap();
        assert_eq!(
            url.as_str(),
            "https://auth.docker.io/token?service=registry.docker.io&scope=repository%3Alibrary%2Ftest%3Apull"
        );
        assert!(token_url(&private, params, "").is_err());
        for realm in [
            "http://example.org:5000",
            "https://example.org",
            "https://example.org.evil.com:5000",
            "https://user@example.org:5000",
        ] {
            assert!(token_url(&private, &format!("realm={realm}"), "").is_err());
        }
    }
}
