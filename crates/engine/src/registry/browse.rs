use super::http::{body, digest, json, Registry, METADATA};
use anyhow::{ensure, Context, Result};
use cd_models::registry::*;
use reqwest::header::LINK;
use serde_json::Value;

fn list(value: &Value, key: &str, field: Option<&str>) -> Result<Vec<String>> {
    let values = if key.is_empty() {
        value
    } else {
        value.get(key).context("Registry does not provide this listing")?
    };
    if values.is_null() {
        return Ok(Vec::new());
    }
    values
        .as_array()
        .context("Unexpected registry listing")?
        .iter()
        .map(|item| {
            field
                .map_or(item, |name| &item[name])
                .as_str()
                .map(str::to_owned)
                .context("Invalid registry listing entry")
        })
        .collect()
}

fn descriptors(value: &Value) -> Result<Vec<Descriptor>> {
    if value.is_null() {
        return Ok(Vec::new());
    }
    value
        .as_array()
        .context("Invalid manifest descriptors")?
        .iter()
        .map(|d| {
            let digest = d["digest"]
                .as_str()
                .filter(|id| valid_digest(id))
                .context("Unsupported descriptor digest")?;
            let p = &d["platform"];
            let platform = ["os", "architecture", "variant"]
                .iter()
                .filter_map(|key| p[*key].as_str())
                .collect::<Vec<_>>()
                .join("/");
            let label = d["artifactType"]
                .as_str()
                .or_else(|| d["annotations"]["vnd.docker.reference.type"].as_str())
                .or_else(|| (!platform.is_empty()).then_some(platform.as_str()))
                .or_else(|| d["mediaType"].as_str())
                .unwrap_or("OCI artifact");
            Ok(Descriptor {
                digest: digest.into(),
                label: label.into(),
                size: d["size"].as_u64().unwrap_or_default(),
            })
        })
        .collect()
}

fn parse_manifest(bytes: &[u8], reference: &str) -> Result<(Manifest, Option<String>)> {
    let id = digest(bytes);
    ensure!(!valid_digest(reference) || id == reference, "Registry manifest digest mismatch");
    let data: Value = serde_json::from_slice(bytes).context("Invalid registry manifest")?;
    ensure!(data["schemaVersion"] == 2, "Only OCI and Docker schema 2 manifests are supported");
    let config = data["config"]["digest"].as_str().map(str::to_owned);
    Ok((
        Manifest {
            digest: id,
            manifest: serde_json::to_string_pretty(&data)?,
            config: None,
            platforms: descriptors(&data["manifests"])?,
            layers: descriptors(&data["layers"])?,
        },
        config,
    ))
}

impl Registry {
    pub(super) async fn repositories(&self, host: &str, namespace: &str, cursor: &str) -> Result<Listing> {
        let page = if matches!(host, HUB | "ghcr.io") && !cursor.is_empty() {
            cursor
                .parse::<u32>()
                .ok()
                .filter(|p| (1..10000).contains(p))
                .context("Invalid page")?
        } else {
            1
        };
        let mut result = Listing::default();
        if matches!(host, HUB | "ghcr.io" | "quay.io") {
            ensure!(
                valid_repository(namespace) && !namespace.contains('/'),
                "Enter one organization or namespace"
            );
            result.note = "Public namespace listing. For private images enter the repository directly.".into();
        }
        match host {
            HUB => {
                let data = json(
                    self.public(&format!(
                        "https://hub.docker.com/v2/namespaces/{namespace}/repositories?page_size=100&page={page}"
                    ))
                    .await?,
                )
                .await?;
                result.next = data["next"].is_string().then(|| (page + 1).to_string());
                result.items = list(&data, "results", Some("name"))?
                    .into_iter()
                    .map(|s| format!("{namespace}/{s}"))
                    .collect();
            }
            "ghcr.io" => {
                let url = format!(
                    "https://api.github.com/orgs/{namespace}/packages?package_type=container&visibility=public&per_page=100&page={page}"
                );
                let mut response = self.public(&url).await?;
                if response.status().as_u16() == 404 {
                    response = self.public(&url.replace("/orgs/", "/users/")).await?;
                }
                result.next = next(&response).then(|| (page + 1).to_string());
                result.items = list(&json(response).await?, "", Some("name"))?
                    .into_iter()
                    .map(|s| format!("{namespace}/{s}"))
                    .collect();
            }
            "quay.io" => {
                let mut url = reqwest::Url::parse("https://quay.io/api/v1/repository")?;
                url.query_pairs_mut()
                    .append_pair("namespace", namespace)
                    .append_pair("public", "true");
                if !cursor.is_empty() {
                    ensure!(cursor.len() <= 4096, "Invalid page token");
                    url.query_pairs_mut().append_pair("next_page", cursor);
                }
                let data = json(self.public(url.as_str()).await?).await?;
                result.items = list(&data, "repositories", Some("name"))?
                    .into_iter()
                    .map(|s| format!("{namespace}/{s}"))
                    .collect();
                result.next = data["next_page"].as_str().filter(|s| !s.is_empty()).map(str::to_owned);
            }
            _ => {
                ensure!(cursor.is_empty() || valid_repository(cursor), "Invalid catalog cursor");
                let suffix = if cursor.is_empty() {
                    String::new()
                } else {
                    format!("&last={cursor}")
                };
                let response = self.get(&format!("v2/_catalog?n=1000{suffix}"), "registry:catalog:*").await?;
                let more = next(&response);
                result.items = list(&json(response).await?, "repositories", None)?;
                if more {
                    result.next = result.items.last().cloned();
                }
            }
        }
        result.items.retain(|s| valid_repository(s));
        ensure!(
            result.next.as_deref() != Some(cursor),
            "This registry does not support catalog pagination"
        );
        Ok(result)
    }

    pub(super) async fn tags(&self, repo: &str, after: &str) -> Result<Listing> {
        ensure!(after.is_empty() || valid_tag(after), "Invalid tag cursor");
        let suffix = if after.is_empty() {
            String::new()
        } else {
            format!("&last={after}")
        };
        let response = self
            .get(&format!("v2/{repo}/tags/list?n=100{suffix}"), &format!("repository:{repo}:pull"))
            .await?;
        let more = next(&response);
        let items = list(&json(response).await?, "tags", None)?;
        ensure!(items.iter().all(|t| valid_tag(t)), "Invalid registry tag");
        ensure!(
            after.is_empty() || !items.iter().any(|t| t == after),
            "Registry does not support tag pagination"
        );
        Ok(Listing {
            next: if more { items.last().cloned() } else { None },
            items,
            note: String::new(),
        })
    }

    pub(super) async fn inspect(&self, repo: &str, reference: &str) -> Result<Manifest> {
        ensure!(valid_digest(reference) || valid_tag(reference), "Enter a tag or sha256 digest");
        let response = self
            .get(&format!("v2/{repo}/manifests/{reference}"), &format!("repository:{repo}:pull"))
            .await?;
        let (mut manifest, config) = parse_manifest(&body(response, METADATA).await?, reference)?;
        if let Some(id) = config {
            let bytes = self.blob(repo, &id, METADATA).await?;
            manifest.config = Some(serde_json::to_string_pretty(
                &serde_json::from_slice::<Value>(&bytes).context("Unsupported non-JSON config")?,
            )?);
        }
        Ok(manifest)
    }

    pub(super) async fn referrers(&self, repo: &str, id: &str) -> Result<Response> {
        ensure!(valid_digest(id), "Invalid subject digest");
        let scope = format!("repository:{repo}:pull");
        let response = self.get(&format!("v2/{repo}/referrers/{id}"), &scope).await?;
        let mut items = Vec::new();
        let mut note = String::new();
        if matches!(response.status().as_u16(), 404 | 405 | 501) {
            note.push_str("Referrers API unavailable; checked the OCI fallback index and legacy Cosign tags.");
            let fallback = id.replace(':', "-");
            let response = self.get(&format!("v2/{repo}/manifests/{fallback}"), &scope).await?;
            if response.status().as_u16() != 404 {
                items = descriptors(&json(response).await?["manifests"])?;
            }
        } else {
            if next(&response) {
                note.push_str("Showing first page of referrers.");
            }
            let data = json(response).await?;
            items = descriptors(data.get("manifests").context("Unsupported referrers response")?)?;
        }
        for (suffix, label) in [("sig", "Cosign signature"), ("att", "Cosign attestation")] {
            let tag = format!("{}.{suffix}", id.replace(':', "-"));
            let response = self.get(&format!("v2/{repo}/manifests/{tag}"), &scope).await?;
            if response.status().as_u16() == 404 {
                continue;
            }
            if !response.status().is_success() {
                note.push_str(&format!(
                    " Legacy {suffix} lookup unavailable (HTTP {}).",
                    response.status().as_u16()
                ));
                continue;
            }
            let bytes = body(response, METADATA).await?;
            let digest = digest(&bytes);
            if !items.iter().any(|d| d.digest == digest) {
                items.push(Descriptor {
                    label: label.into(),
                    digest,
                    size: bytes.len() as u64,
                });
            }
        }
        Ok(Response::Referrers(items, note))
    }
}

fn next(response: &reqwest::Response) -> bool {
    response
        .headers()
        .get(LINK)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("rel=\"next\"") || v.contains("rel=next"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn index_exposes_platforms_and_attestations_and_pins_child_content() {
        let image = br#"{"schemaVersion":2,"config":{},"layers":[]}"#;
        let id = digest(image);
        let index = json!({"schemaVersion":2,"manifests":[
            {"digest":id,"platform":{"os":"linux","architecture":"arm64","variant":"v8"}},
            {"digest":digest(b"attestation"),"annotations":{"vnd.docker.reference.type":"attestation-manifest"}}
        ]});
        let (manifest, config) = parse_manifest(&serde_json::to_vec(&index).unwrap(), "latest").unwrap();
        assert_eq!(manifest.platforms[0].label, "linux/arm64/v8");
        assert_eq!(manifest.platforms[1].label, "attestation-manifest");
        assert!(config.is_none());
        assert!(parse_manifest(image, &manifest.platforms[0].digest).is_ok());
        assert!(parse_manifest(image, &manifest.platforms[1].digest).is_err());
    }
}
