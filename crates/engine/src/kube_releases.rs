//! Which k3s versions can be installed. The list comes from the k3s release channel feed (the
//! feed k3s' own upgrade tooling reads), is cached on disk for a day, and falls back to a list
//! compiled into the app when the feed is unreachable.

use anyhow::{anyhow, Context as _, Result};
use cd_models::{K3sVersion, KubeReleaseSource, KubeReleases};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CHANNELS_URL: &str = "https://update.k3s.io/v1-release/channels";
/// A downloaded list is reused for this long before the feed is asked again.
const CACHE_TTL_SECS: i64 = 24 * 3600;
/// After a failed download, reopening the page does not retry for this long.
const RETRY_AFTER_SECS: i64 = 10 * 60;
/// How many minor versions are offered for new clusters.
const OFFERED_MINORS: usize = 3;
const CACHE_FILE: &str = "k3s-releases.json";

/// Used when the feed was never reachable. Newest first; the first entry is the recommended one.
pub const BUILT_IN: [&str; 3] = ["v1.37.4-k3s1", "v1.36.8-k3s1", "v1.35.12-k3s1"];

#[derive(Default)]
struct Memory {
    releases: Option<KubeReleases>,
    last_attempt: i64,
}

fn memory() -> &'static Mutex<Memory> {
    static MEM: OnceLock<Mutex<Memory>> = OnceLock::new();
    MEM.get_or_init(|| Mutex::new(Memory::default()))
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

pub fn built_in() -> KubeReleases {
    let tags: Vec<String> = BUILT_IN.iter().map(|t| t.to_string()).collect();
    KubeReleases {
        recommended: tags[0].clone(),
        offered: tags.clone(),
        latest_per_minor: tags,
        source: KubeReleaseSource::BuiltIn,
        fetched_at: None,
        error: None,
    }
}

/// Turns the channel feed into release lists. Every minor version has its own channel (`v1.37`)
/// whose `latest` is that minor's newest release; the `stable` channel names the recommended one.
pub fn parse_channels(json: &str) -> Result<KubeReleases> {
    let doc: Value = serde_json::from_str(json).context("the release feed did not return JSON")?;
    let channels = doc["data"].as_array().ok_or_else(|| anyhow!("the release feed lists no channels"))?;
    let mut stable = None;
    let mut per_minor: Vec<K3sVersion> = Vec::new();
    for channel in channels {
        let name = channel["name"].as_str().unwrap_or_default();
        let Some(latest) = channel["latest"].as_str().and_then(K3sVersion::parse) else { continue };
        if name == "stable" {
            stable = Some(latest);
        } else if name == format!("v{}.{}", latest.major, latest.minor) {
            per_minor.push(latest);
        }
    }
    per_minor.sort_by(|a, b| b.cmp(a));
    per_minor.dedup_by_key(|v| (v.major, v.minor));
    let newest = *per_minor.first().ok_or_else(|| anyhow!("the release feed lists no k3s versions"))?;
    let recommended = stable.unwrap_or(newest);

    let mut offered: Vec<K3sVersion> = per_minor.iter().take(OFFERED_MINORS).copied().collect();
    if !offered.contains(&recommended) {
        offered.push(recommended);
        offered.sort_by(|a, b| b.cmp(a));
    }
    let tags = |list: &[K3sVersion]| list.iter().map(|v| v.tag()).collect::<Vec<_>>();
    Ok(KubeReleases {
        recommended: recommended.tag(),
        offered: tags(&offered),
        latest_per_minor: tags(&per_minor),
        ..Default::default()
    })
}

fn cache_path(dir: Option<&Path>) -> Option<PathBuf> {
    dir.map(|d| d.join(CACHE_FILE))
}

fn read_cache(dir: Option<&Path>) -> Option<KubeReleases> {
    let text = std::fs::read_to_string(cache_path(dir)?).ok()?;
    let mut releases: KubeReleases = serde_json::from_str(&text).ok()?;
    if releases.offered.is_empty() || releases.latest_per_minor.is_empty() || releases.fetched_at.is_none() {
        return None;
    }
    releases.source = KubeReleaseSource::Cached;
    releases.error = None;
    Some(releases)
}

fn write_cache(dir: Option<&Path>, releases: &KubeReleases) {
    let (Some(dir), Some(path)) = (dir, cache_path(dir)) else { return };
    if std::fs::create_dir_all(dir).is_ok() {
        if let Ok(text) = serde_json::to_string_pretty(releases) {
            let _ = std::fs::write(path, text);
        }
    }
}

/// The innermost cause of an HTTP error, which is the part that tells people what went wrong.
fn describe(err: &reqwest::Error) -> String {
    let mut cause: &dyn std::error::Error = err;
    while let Some(next) = cause.source() {
        cause = next;
    }
    if err.is_timeout() {
        "the request timed out".to_string()
    } else if let Some(status) = err.status() {
        format!("the server answered {status}")
    } else {
        cause.to_string()
    }
}

/// Downloads the feed. Uses the Windows certificate store (schannel) so TLS-inspecting company
/// proxies work, and the proxy from `HTTPS_PROXY` or the Windows internet settings.
async fn download() -> Result<String> {
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .user_agent(concat!("ContainerDesktop/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| anyhow!("could not set up HTTPS: {}", describe(&e)))?;
    let fail = |e: reqwest::Error| anyhow!("update.k3s.io is not reachable: {}", describe(&e));
    let response = client
        .get(CHANNELS_URL)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(fail)?;
    let body = response.bytes().await.map_err(fail)?;
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// The installable k3s versions. Reuses the last result for a day unless `refresh` is set;
/// `cache_dir` keeps the last download so the list survives restarts and offline periods.
pub async fn kube_releases(cache_dir: Option<&Path>, refresh: bool) -> KubeReleases {
    let started = now();
    if !refresh {
        {
            let mem = memory().lock().unwrap();
            if let Some(known) = &mem.releases {
                let fresh = known.error.is_none() && known.fetched_at.is_some_and(|t| started - t < CACHE_TTL_SECS);
                let failed_recently = known.error.is_some() && started - mem.last_attempt < RETRY_AFTER_SECS;
                if fresh || failed_recently {
                    return known.clone();
                }
            }
        }
        if let Some(cached) = read_cache(cache_dir).filter(|c| c.fetched_at.is_some_and(|t| started - t < CACHE_TTL_SECS)) {
            memory().lock().unwrap().releases = Some(cached.clone());
            return cached;
        }
    }

    let releases = match download().await.and_then(|text| parse_channels(&text)) {
        Ok(mut online) => {
            online.source = KubeReleaseSource::Online;
            online.fetched_at = Some(started);
            write_cache(cache_dir, &online);
            online
        }
        Err(e) => {
            let mut fallback = read_cache(cache_dir).unwrap_or_else(built_in);
            fallback.error = Some(e.to_string());
            fallback
        }
    };
    let mut mem = memory().lock().unwrap();
    mem.last_attempt = started;
    mem.releases = Some(releases.clone());
    releases
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Trimmed copy of the real feed: per-minor channels, `stable`/`latest`, and testing channels.
    const FEED: &str = r#"{"type":"collection","data":[
        {"id":"stable","name":"stable","latest":"v1.37.4+k3s1"},
        {"id":"latest","name":"latest","latest":"v1.38.0+k3s1","latestRegexp":".*"},
        {"id":"testing","name":"testing","latest":"v1.18.2-rc3+k3s1","latestRegexp":"-(alpha|beta|rc)"},
        {"id":"v1.16-testing","name":"v1.16-testing","latest":""},
        {"id":"v1.30","name":"v1.30","latest":"v1.30.14+k3s2"},
        {"id":"v1.35","name":"v1.35","latest":"v1.35.12+k3s1"},
        {"id":"v1.36","name":"v1.36","latest":"v1.36.8+k3s1"},
        {"id":"v1.37","name":"v1.37","latest":"v1.37.4+k3s1"},
        {"id":"v1.38","name":"v1.38","latest":"v1.38.0+k3s1"}
    ]}"#;

    #[test]
    fn offers_the_newest_minors_and_recommends_stable() {
        let r = parse_channels(FEED).unwrap();
        assert_eq!(r.recommended, "v1.37.4-k3s1");
        assert_eq!(r.offered, ["v1.38.0-k3s1", "v1.37.4-k3s1", "v1.36.8-k3s1"]);
        assert_eq!(r.latest_per_minor, ["v1.38.0-k3s1", "v1.37.4-k3s1", "v1.36.8-k3s1", "v1.35.12-k3s1", "v1.30.14-k3s2"]);
    }

    #[test]
    fn keeps_stable_on_offer_even_when_it_is_older_than_the_newest_minors() {
        let feed = FEED.replace(r#""stable","latest":"v1.37.4+k3s1""#, r#""stable","latest":"v1.35.12+k3s1""#);
        let r = parse_channels(&feed).unwrap();
        assert_eq!(r.recommended, "v1.35.12-k3s1");
        assert_eq!(r.offered, ["v1.38.0-k3s1", "v1.37.4-k3s1", "v1.36.8-k3s1", "v1.35.12-k3s1"]);
    }

    #[test]
    fn rejects_html_and_empty_feeds() {
        assert!(parse_channels("<!DOCTYPE html>").is_err());
        assert!(parse_channels(r#"{"data":[{"name":"testing","latest":"v1.18.2-rc3+k3s1"}]}"#).is_err());
    }
}
