//! Browser-only fixtures. Never keep a login secret or contact a real registry.

use crate::demo::{emit, ok, with};
use cd_models::{events, registry::*, ImageSummary};
use serde_json::{json, Value};
use std::{cell::RefCell, collections::HashMap};

#[derive(Default)]
struct Demo {
    mode: HashMap<String, String>,
    mirrors: Vec<String>,
    pushed: HashMap<(String, String), Vec<String>>,
}

thread_local! {
    static REGISTRIES: RefCell<Demo> = RefCell::new(Demo::default());
}

fn digest(n: u8) -> String {
    format!("sha256:{}", format!("{n:02x}").repeat(32))
}

fn descriptor(n: u8, label: &str) -> Descriptor {
    Descriptor {
        digest: digest(n),
        label: label.into(),
        size: if n == 4 { 1_884_160 } else { 1320 },
    }
}

fn inspect(reference: &str) -> Manifest {
    let mut manifest = Manifest {
        digest: digest(1),
        manifest: String::new(),
        config: None,
        layers: Vec::new(),
        platforms: Vec::new(),
    };
    if reference == digest(2) || reference == digest(3) {
        manifest.digest = reference.into();
        let arch = if reference == digest(2) { "amd64" } else { "arm64" };
        manifest.config = Some(json!({"architecture":arch,"os":"linux","config":{"Cmd":["/app/server"]}}).to_string());
        manifest.layers.push(descriptor(4, "application/vnd.oci.image.layer.v1.tar+gzip"));
    } else if reference == digest(5) || reference == digest(6) {
        manifest.digest = reference.into();
        manifest.layers.push(descriptor(7, "application/vnd.in-toto+json"));
    } else {
        manifest.platforms = vec![descriptor(2, "linux/amd64"), descriptor(3, "linux/arm64")];
    }
    manifest.manifest =
        serde_json::to_string_pretty(&json!({"schemaVersion":2,"manifests":manifest.platforms,"layers":manifest.layers})).unwrap();
    manifest
}

impl Demo {
    fn action(&mut self, host: String, request: Request) -> Result<Response, String> {
        if !valid_host(&host) {
            return Err("Enter a registry hostname".into());
        }
        match request {
            Request::Status => {}
            Request::Login { .. } => {
                self.mode.insert(host.clone(), "Session login (demo)".into());
            }
            Request::Logout => {
                self.mode.insert(host.clone(), "Anonymous".into());
            }
            Request::UseDocker => {
                self.mode.remove(&host);
            }
            Request::Health => return Ok(Response::Message(format!("{host} · Registry API reachable (demo)"))),
            Request::Repositories { namespace, .. } => {
                let mut items: Vec<String> = match host.as_str() {
                    HUB => vec!["nginx", "alpine", "redis", "postgres"],
                    "ghcr.io" => vec!["base", "rust", "typescript-node"],
                    "quay.io" => vec!["prometheus", "alertmanager"],
                    "mcr.microsoft.com" => vec!["dotnet/runtime", "dotnet/sdk", "azure-cli"],
                    _ => vec!["team/web", "team/api"],
                }
                .into_iter()
                .map(|name| {
                    if namespace.is_empty() {
                        name.into()
                    } else {
                        format!("{namespace}/{name}")
                    }
                })
                .collect();
                items.extend(self.pushed.keys().filter(|(h, _)| h == &host).map(|(_, r)| r.clone()));
                items.sort();
                items.dedup();
                return Ok(Response::Repositories(Listing {
                    items,
                    ..Default::default()
                }));
            }
            Request::Tags { repository, .. } => {
                let mut items = self.pushed.get(&(host, repository)).cloned().unwrap_or_default();
                for value in ["latest", "stable", "1.4.0"] {
                    if !items.iter().any(|s| s == value) {
                        items.push(value.into());
                    }
                }
                return Ok(Response::Tags(Listing {
                    items,
                    ..Default::default()
                }));
            }
            Request::Inspect { reference, .. } => return Ok(Response::Inspect(inspect(&reference))),
            Request::Referrers { .. } => {
                return Ok(Response::Referrers(
                    vec![descriptor(5, "Cosign signature"), descriptor(6, "Build provenance")],
                    "Demo artifacts".into(),
                ))
            }
            Request::Files { path: None, .. } | Request::Filesystem { .. } => {
                return Ok(Response::Files(vec![
                    File {
                        path: "etc/os-release".into(),
                        size: 16,
                        kind: "file".into(),
                        readable: true,
                        layer: 0,
                    },
                    File {
                        path: "app/server".into(),
                        size: 3_000_000,
                        kind: "file".into(),
                        readable: false,
                        layer: 0,
                    },
                ]))
            }
            Request::Files { path: Some(path), .. } => {
                return Ok(if path.is_empty() {
                    Response::Preview(r#"{"predicateType":"https://slsa.dev/provenance/v1","demo":true}"#.into())
                } else {
                    Response::Preview("NAME=Demo Linux\n".into())
                })
            }
            Request::Mirrors { save } => {
                if !crate::demo_extra::demo_full() || crate::demo::DemoEngine::current() != crate::demo::DemoEngine::Default {
                    return Err("Mirror editing requires the running built-in engine".into());
                }
                if let Some(values) = save {
                    if !values
                        .iter()
                        .all(|url| url.strip_prefix("https://").is_some_and(|h| valid_host(h.trim_end_matches('/'))))
                    {
                        return Err("Use HTTPS mirror origins only".into());
                    }
                    self.mirrors = values;
                }
                return Ok(Response::Mirrors(self.mirrors.clone()));
            }
            Request::Push { id, repository, tag } => {
                let name = format!("{host}/{repository}:{tag}");
                with(|d| {
                    if d.images.iter().any(|i| i.id != id && i.repo_tags.contains(&name)) {
                        return Err("Another image already uses this tag");
                    }
                    let image = d.images.iter_mut().find(|i| i.id == id).ok_or("Image no longer available")?;
                    if !image.repo_tags.contains(&name) {
                        image.repo_tags.push(name.clone());
                    }
                    image.dangling = false;
                    Ok(())
                })?;
                let tags = self.pushed.entry((host, repository)).or_default();
                if !tags.contains(&tag) {
                    tags.push(tag);
                }
                emit(events::CHANGED, &());
                return Ok(Response::Message(format!("Pushed {name} (demo)")));
            }
            Request::Pull { repository, tag } => {
                let name = format!("{host}/{repository}:{tag}");
                with(|d| {
                    if !d.images.iter().any(|i| i.repo_tags.contains(&name)) {
                        d.images.insert(
                            0,
                            ImageSummary {
                                id: format!("sha256:{:064x}", d.images.len() + 100),
                                repo_tags: vec![name.clone()],
                                size: 12_000_000,
                                created: (js_sys::Date::now() / 1000.) as i64,
                                ..Default::default()
                            },
                        );
                    }
                });
                emit(events::CHANGED, &());
                return Ok(Response::Message(format!("Pulled {name} (demo)")));
            }
        }
        Ok(Response::Status(
            self.mode
                .get(&host)
                .cloned()
                .unwrap_or_else(|| "Docker configuration (demo)".into()),
        ))
    }
}

pub fn handle(mut args: Value) -> Result<String, String> {
    let host = args["host"].as_str().ok_or("Missing host")?.to_owned();
    let request = serde_json::from_value(args["request"].take()).map_err(|e| e.to_string())?;
    REGISTRIES.with(|state| state.borrow_mut().action(host, request)).and_then(ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anonymous_mode_is_host_specific_and_inspection_loads_layers_only_after_selecting_a_platform() {
        let mut demo = Demo::default();
        demo.action(HUB.into(), Request::Logout).unwrap();
        assert!(matches!(demo.action(HUB.into(), Request::Status), Ok(Response::Status(s)) if s=="Anonymous"));
        assert!(matches!(demo.action("ghcr.io".into(), Request::Status), Ok(Response::Status(s)) if s.contains("Docker")));
        let index = inspect("latest");
        assert!(index.layers.is_empty());
        let image = inspect(&index.platforms[0].digest);
        assert!(image.config.unwrap().contains("amd64"));
        assert_eq!(image.layers.len(), 1);
    }
}
