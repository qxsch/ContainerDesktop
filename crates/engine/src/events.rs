//! Docker event stream → UI activity feed and "something changed" hints.

use crate::client::Engine;
use crate::manager::Emitter;
use bollard::models::EventMessage;
use bollard::query_parameters as qp;
use cd_models::EngineEvent;
use futures_util::StreamExt;
use std::sync::Arc;
use tokio::task::JoinHandle;

fn map(msg: EventMessage) -> Option<EngineEvent> {
    let kind = msg.typ.map(|t| t.to_string()).unwrap_or_default();
    if !matches!(kind.as_str(), "container" | "image" | "volume" | "network") {
        return None;
    }
    let action = msg.action.unwrap_or_default();
    if action.starts_with("exec_") || matches!(action.as_str(), "attach" | "resize" | "top") {
        return None;
    }
    let actor = msg.actor.unwrap_or_default();
    let attrs = actor.attributes.unwrap_or_default();
    let id = actor.id.unwrap_or_default();
    // The GPU meter's hidden helper comes and goes on its own; it is no activity.
    if attrs.get(crate::fs::HELPER_LABEL).is_some_and(|kind| kind == crate::gpu::HELPER_KIND) {
        return None;
    }
    let name = attrs.get("name").cloned().unwrap_or_else(|| id.clone());
    let detail = match (kind.as_str(), action.as_str()) {
        ("container", "die") => attrs
            .get("exitCode")
            .map(|c| format!("exit code {c}"))
            .unwrap_or_default(),
        ("container", _) => attrs.get("image").cloned().unwrap_or_default(),
        _ => String::new(),
    };
    Some(EngineEvent { ts: msg.time.unwrap_or_default(), kind, action, id, name, detail })
}

pub fn spawn(engine: Engine, emitter: Arc<dyn Emitter>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let docker = engine.docker().clone();
        let opts = qp::EventsOptionsBuilder::default().build();
        let mut stream = Box::pin(docker.events(Some(opts)));
        engine.refresh_s2s_dns().await;
        while let Some(Ok(msg)) = stream.next().await {
            let gateway = msg.actor.as_ref().and_then(|a| a.attributes.as_ref()).is_some_and(|a| a.contains_key("dev.containerdesktop.s2s"));
            if let Some(event) = map(msg) {
                emitter.event(&event);
                emitter.changed();
                if (gateway || event.kind == "network") && matches!(event.action.as_str(), "start" | "destroy" | "create" | "rename") {
                    engine.refresh_s2s_dns().await;
                }
            }
        }
    })
}
