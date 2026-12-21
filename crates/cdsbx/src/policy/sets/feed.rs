use super::{label, parse_net, take_string};
use anyhow::{bail, ensure, Context, Result};
use ipnet::IpNet;
use serde::Deserialize;
use serde_yaml::{Mapping, Value};
use std::collections::BTreeSet;

const MAX_SELECTED: usize = 8192;

enum Provider {
    Github(Option<String>),
    Azure(String),
    Microsoft365(Option<String>),
    ThreatIntel,
}

pub(super) struct Feed {
    provider: Provider,
    pub pin: String,
    pub snapshot: Option<String>,
}

impl Feed {
    pub(super) fn endpoint(&self) -> Result<(&'static str, &'static str)> {
        match self.provider {
            Provider::Github(_) => Ok(("api.github.com", "/meta")),
            Provider::Microsoft365(_) => Ok((
                "endpoints.office.com",
                "/endpoints/worldwide?clientrequestid=b89a2995-1283-43e0-86e8-68606c68c1ad",
            )),
            _ => bail!("this feed needs a pinned local snapshot"),
        }
    }

    fn select(&self, bytes: &[u8], field: &str) -> Result<Vec<String>> {
        match &self.provider {
            Provider::Github(group) => github(bytes, group.as_deref()),
            Provider::Azure(tag) => azure(bytes, tag),
            Provider::Microsoft365(service) => microsoft365(bytes, service.as_deref(), field),
            Provider::ThreatIntel => Ok(std::str::from_utf8(bytes)?
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with('#'))
                .take(MAX_SELECTED + 1)
                .map(String::from)
                .collect()),
        }
    }
}

pub(super) fn resolve(
    field: &str,
    mut map: Mapping,
    load: &mut impl FnMut(&Feed) -> Result<Vec<u8>>,
) -> Result<(Vec<Value>, bool)> {
    let name = take_string(&mut map, "feed")?.context("missing feed")?;
    ensure!(field != "ports", "feeds cannot grant ports");
    let provider = match name.as_str() {
        "github-meta" => {
            ensure!(field == "domains", "github-meta needs domains: true");
            if map.is_empty() {
                // Deliberately not a copy of upstream metadata or an unpinned fetch.
                return Ok((vec!["github.com".into(), "api.github.com".into()], false));
            }
            let group = take_string(&mut map, "group")?;
            if let Some(group) = &group {
                label(group)?;
            }
            Provider::Github(group)
        }
        "azure-service-tags" => {
            ensure!(field == "destinations", "Azure needs destinations: true");
            let tag = take_string(&mut map, "tag")?.context("missing Azure service tag")?;
            label(&tag)?;
            Provider::Azure(tag)
        }
        "microsoft-365" => {
            let service = take_string(&mut map, "service")?;
            if let Some(service) = &service {
                label(service)?;
            }
            Provider::Microsoft365(service)
        }
        "threat-intel" => Provider::ThreatIntel,
        _ => bail!("unknown set feed"),
    };
    let pin = take_string(&mut map, "sha256")?.context("feed requires sha256")?;
    ensure!(
        pin.len() == 64 && pin.bytes().all(|b| b.is_ascii_hexdigit()),
        "sha256 must contain exactly 64 hexadecimal digits"
    );
    let snapshot = take_string(&mut map, "snapshot")?;
    ensure!(map.is_empty(), "unexpected feed set key");
    let feed = Feed {
        provider,
        pin: pin.to_ascii_lowercase(),
        snapshot,
    };
    if let Some(name) = &feed.snapshot {
        super::cache::check_filename(name)?;
    } else {
        feed.endpoint()?;
    }
    let bytes = load(&feed)?;
    ensure!(
        crate::hash(&bytes[..])? == feed.pin,
        "feed SHA-256 mismatch"
    );
    let selected = feed
        .select(&bytes, field)
        .map_err(|_| anyhow::anyhow!("invalid feed or selector"))?;
    ensure!(
        selected.len() <= MAX_SELECTED,
        "too many selected feed entries"
    );
    let values = if field == "destinations" {
        let nets = selected
            .iter()
            .map(|s| parse_net(s))
            .collect::<Result<Vec<_>>>()
            .map_err(|_| anyhow::anyhow!("invalid feed address or network"))?;
        // Exact union only; don't truncate large service tags or broaden them to fit.
        IpNet::aggregate(&nets)
            .into_iter()
            .map(|n| Value::String(n.to_string()))
            .collect()
    } else {
        let mut names = BTreeSet::new();
        for s in selected {
            ensure!(super::check_domain_rule(&s).is_ok(), "invalid feed domain");
            names.insert(s.to_ascii_lowercase());
        }
        names.into_iter().map(Value::String).collect()
    };
    Ok((values, matches!(feed.provider, Provider::ThreatIntel)))
}

fn github(bytes: &[u8], group: Option<&str>) -> Result<Vec<String>> {
    use serde_json::Value as Json;
    fn collect(value: &Json, names: &mut Vec<String>) -> Result<()> {
        match value {
            Json::Object(groups) => {
                for group in groups.values() {
                    collect(group, names)?;
                }
            }
            Json::Array(items) => {
                for item in items {
                    names.push(item.as_str().context("expected domain")?.to_owned());
                }
            }
            _ => bail!("expected domain groups"),
        }
        Ok(())
    }
    let root: Json = serde_json::from_slice(bytes)?;
    let domains = root.get("domains").context("missing GitHub domains")?;
    let selected = match group {
        Some(key) => domains.get(key).context("missing GitHub group")?,
        None => domains,
    };
    let mut names = Vec::new();
    collect(selected, &mut names)?;
    Ok(names)
}

fn azure(bytes: &[u8], tag: &str) -> Result<Vec<String>> {
    #[derive(Deserialize)]
    struct Tags {
        values: Vec<Tag>,
    }
    #[derive(Deserialize)]
    struct Tag {
        name: String,
        properties: Properties,
    }
    #[derive(Deserialize)]
    struct Properties {
        #[serde(rename = "addressPrefixes")]
        addresses: Vec<String>,
    }
    let tags: Tags = serde_json::from_slice(bytes)?;
    let mut selected = tags.values.into_iter().filter(|t| t.name == tag);
    let found = selected.next().context("unknown Azure tag")?;
    ensure!(selected.next().is_none(), "duplicate Azure tag");
    Ok(found.properties.addresses)
}

fn microsoft365(bytes: &[u8], service: Option<&str>, field: &str) -> Result<Vec<String>> {
    #[derive(Deserialize)]
    struct Endpoint {
        #[serde(rename = "serviceArea")]
        service: String,
        #[serde(default)]
        urls: Vec<String>,
        #[serde(default)]
        ips: Vec<String>,
    }
    let endpoints: Vec<Endpoint> = serde_json::from_slice(bytes)?;
    Ok(endpoints
        .into_iter()
        .filter(|e| service.is_none_or(|s| e.service == s))
        .flat_map(|e| if field == "domains" { e.urls } else { e.ips })
        .collect())
}
