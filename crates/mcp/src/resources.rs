use crate::{apps, Adapter};
use cd_models::mcp::Call;
use rmcp::{model::*, ErrorData, Peer, RoleServer, ServerHandler};
use std::{collections::BTreeMap, fmt::Write, time::Duration};

const SANDBOX: &str = "sandbox://assigned/status";
const STATUS_MIME: &str = "application/json";
const MAX_SUBSCRIPTIONS: usize = 8;
pub type Subscriptions = BTreeMap<String, (Call, String)>;

fn project_uri(project: &str) -> String {
    let mut uri = String::from("project://");
    for byte in project.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            uri.push(byte as char);
        } else {
            write!(uri, "%{byte:02X}").unwrap();
        }
    }
    uri.push_str("/status");
    uri
}

fn unavailable() -> ErrorData {
    ErrorData::resource_not_found("Status unavailable or not shared", None)
}

impl Adapter {
    pub fn templates(&self) -> Vec<ResourceTemplate> {
        if self.get_tool("verify_status").is_none() {
            return Vec::new();
        }
        vec![RawResourceTemplate::new("job://{id}/status", "Owned job status")
            .with_description("Subscribe, then read for current status. Updates stop when your verification, sandbox or command job finishes.")
            .with_mime_type(STATUS_MIME)
            .no_annotation()]
    }

    async fn shared_projects(&self) -> Result<Vec<String>, ErrorData> {
        let list = self
            .forward(Call::ProjectList {})
            .await
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
        let projects = list["projects"]
            .as_array()
            .ok_or_else(|| ErrorData::internal_error("Invalid project list", None))?;
        Ok(projects
            .iter()
            .filter(|p| p["access"]["jobs_only"] != true)
            .filter_map(|p| p["project"].as_str().map(str::to_owned))
            .collect())
    }

    pub async fn resources(&self) -> Result<Vec<Resource>, ErrorData> {
        let mut resources = Vec::new();
        if self.projects() {
            resources.extend(apps::list());
            for project in self.shared_projects().await? {
                resources.push(
                    RawResource::new(project_uri(&project), format!("{project} status"))
                        .with_mime_type(STATUS_MIME)
                        .no_annotation(),
                );
            }
        } else if self.get_tool("sandbox_status").is_some() {
            resources.push(
                RawResource::new(SANDBOX, "Assigned sandbox status")
                    .with_mime_type(STATUS_MIME)
                    .no_annotation(),
            );
        }
        Ok(resources)
    }

    async fn status_call(&self, uri: &str) -> Result<Call, ErrorData> {
        if uri == SANDBOX && self.get_tool("sandbox_status").is_some() {
            let sandbox = self.sandbox.clone().ok_or_else(unavailable)?;
            return Ok(Call::SandboxStatus { sandbox });
        }
        if let Some(id) = uri
            .strip_prefix("job://")
            .and_then(|s| s.strip_suffix("/status"))
        {
            if self.get_tool("verify_status").is_some()
                && (1..=128).contains(&id.len())
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Ok(Call::VerifyStatus { job: id.into() });
            }
            return Err(unavailable());
        }
        if self.projects() && uri.starts_with("project://") && uri.ends_with("/status") {
            // Match a canonical URI rather than decoding an arbitrary client-supplied target.
            let project = self
                .shared_projects()
                .await?
                .into_iter()
                .find(|name| project_uri(name) == uri)
                .ok_or_else(unavailable)?;
            return Ok(Call::ProjectInspect { project });
        }
        Err(unavailable())
    }

    pub async fn read(&self, uri: &str) -> Result<ResourceContents, ErrorData> {
        if self.projects() {
            if let Some(view) = apps::read(uri) {
                return Ok(view);
            }
        }
        let call = self.status_call(uri).await?;
        let data = self.forward(call).await.map_err(|_| unavailable())?;
        Ok(ResourceContents::text(data.to_string(), uri).with_mime_type(STATUS_MIME))
    }

    pub async fn watch(&self, uri: String) -> Result<(), ErrorData> {
        let call = self.status_call(&uri).await?;
        let initial = self
            .forward(call.clone())
            .await
            .map_err(|_| unavailable())?;
        let mut watches = self.subscriptions.lock().await;
        if watches.len() >= MAX_SUBSCRIPTIONS && !watches.contains_key(&uri) {
            return Err(ErrorData::invalid_params(
                "At most eight status subscriptions",
                None,
            ));
        }
        watches
            .entry(uri)
            .or_insert_with(|| (call, initial.to_string()));
        Ok(())
    }

    pub async fn poll(&self, peer: Peer<RoleServer>) {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            if self.poll_once(&peer).await.is_err() {
                return;
            }
        }
    }

    pub async fn poll_once(&self, peer: &Peer<RoleServer>) -> Result<(), rmcp::ServiceError> {
        let pending: Vec<_> = self
            .subscriptions
            .lock()
            .await
            .iter()
            .map(|(uri, (call, _))| (uri.clone(), call.clone()))
            .collect();
        for (uri, call) in pending {
            // The broker rechecks access on every sample. Do not abort a pipe frame on unsubscribe.
            let sample = self.forward(call).await;
            let mut watches = self.subscriptions.lock().await;
            let Some((target, last)) = watches.get_mut(&uri) else {
                continue;
            };
            match sample {
                Ok(value) => {
                    let terminal = matches!(target, Call::VerifyStatus { .. })
                        && matches!(
                            value["status"].as_str(),
                            Some("passed" | "failed" | "cancelled" | "error" | "denied" | "stale")
                        );
                    let current = value.to_string();
                    let changed = *last != current;
                    if terminal {
                        watches.remove(&uri);
                    } else if changed {
                        *last = current;
                    }
                    if !changed {
                        continue;
                    }
                }
                Err(_) => {
                    // Invalidate once, then stop polling an unavailable or revoked share.
                    watches.remove(&uri);
                }
            }
            drop(watches);
            peer.notify_resource_updated(ResourceUpdatedNotificationParam::new(uri))
                .await?;
        }
        Ok(())
    }
}
