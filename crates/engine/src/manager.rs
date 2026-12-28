//! Keeps one live connection to the selected engine: connects, follows stats and events,
//! notices when the engine goes away (Docker Desktop quit, Rancher Desktop restarting)
//! and reconnects on its own.

use crate::client::Engine;
use crate::{connections, contexts, events, stats};
use cd_models::{ConnectionsSnapshot, EngineEvent, EngineStatus, StatsSnapshot};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::watch;

pub trait Emitter: Send + Sync + 'static {
    fn status(&self, status: &EngineStatus);
    fn stats(&self, snapshot: &StatsSnapshot);
    fn connections(&self, _snapshot: &ConnectionsSnapshot) {}
    fn event(&self, event: &EngineEvent);
    fn changed(&self);
}

pub struct EngineManager {
    engine: RwLock<Option<Engine>>,
    status: RwLock<EngineStatus>,
    selected: watch::Sender<String>,
    stats_active: watch::Sender<bool>,
    connections: Arc<connections::Tracker>,
}

impl EngineManager {
    pub fn new(initial_context: String) -> Arc<Self> {
        let (selected, _) = watch::channel(initial_context);
        let (stats_active, _) = watch::channel(true);
        Arc::new(Self {
            engine: RwLock::new(None),
            status: RwLock::new(EngineStatus::default()),
            selected,
            stats_active,
            connections: connections::Tracker::new(),
        })
    }

    /// The TCP connections seen in the containers; sampled together with the live statistics.
    pub fn connections(&self) -> &Arc<connections::Tracker> {
        &self.connections
    }

    pub fn engine(&self) -> Option<Engine> {
        self.engine.read().unwrap().clone()
    }

    pub fn status(&self) -> EngineStatus {
        self.status.read().unwrap().clone()
    }

    pub fn context(&self) -> String {
        self.selected.borrow().clone()
    }

    pub fn select(&self, context: String) {
        self.selected.send_if_modified(|current| {
            if *current == context {
                false
            } else {
                *current = context;
                true
            }
        });
    }

    /// Pauses or resumes the live statistics. While paused no stats streams are open.
    /// Returns whether the state changed.
    pub fn set_stats_active(&self, active: bool) -> bool {
        self.stats_active.send_if_modified(|current| std::mem::replace(current, active) != active)
    }

    pub fn stats_active(&self) -> bool {
        *self.stats_active.borrow()
    }

    fn publish(&self, emitter: &Arc<dyn Emitter>, status: EngineStatus) {
        *self.status.write().unwrap() = status.clone();
        emitter.status(&status);
    }

    /// In automatic mode: the CLI's current context first, then the default endpoint, then the rest.
    fn candidates(selection: &str) -> Vec<(String, String)> {
        if selection != contexts::AUTO {
            let endpoint = contexts::endpoint_for(selection).unwrap_or_else(contexts::default_endpoint);
            return vec![(selection.to_string(), endpoint)];
        }
        let all = contexts::list_contexts();
        let current = contexts::current_context();
        let mut ordered: Vec<(String, String)> = Vec::new();
        let mut push = |name: &str, endpoint: &str| {
            if !ordered.iter().any(|(_, e)| e == endpoint) {
                ordered.push((name.to_string(), endpoint.to_string()));
            }
        };
        if let Some(c) = all.iter().find(|c| c.name == current) {
            push(&c.name, &c.endpoint);
        }
        if let Some(c) = all.iter().find(|c| c.name == contexts::DEFAULT_CONTEXT) {
            push(&c.name, &c.endpoint);
        }
        for c in &all {
            push(&c.name, &c.endpoint);
        }
        ordered
    }

    async fn connect_first(selection: &str) -> (String, String, Result<Engine, String>) {
        let candidates = Self::candidates(selection);
        let (first_name, first_endpoint) = candidates
            .first()
            .cloned()
            .unwrap_or_else(|| (contexts::DEFAULT_CONTEXT.to_string(), contexts::default_endpoint()));
        let mut first_error = None;
        for (name, endpoint) in &candidates {
            match Engine::connect(name, endpoint).await {
                Ok(engine) => return (name.clone(), endpoint.clone(), Ok(engine)),
                Err(e) => {
                    first_error.get_or_insert_with(|| e.to_string());
                }
            }
        }
        let tried: Vec<&str> = candidates.iter().map(|(n, _)| n.as_str()).collect();
        let reason = first_error.unwrap_or_else(|| "no engine endpoint found".to_string());
        (
            first_name,
            first_endpoint,
            Err(format!("No engine is reachable (tried: {}). {reason}", tried.join(", "))),
        )
    }

    pub async fn run(self: Arc<Self>, emitter: Arc<dyn Emitter>) {
        let mut selection = self.selected.subscribe();
        loop {
            let wanted = selection.borrow_and_update().clone();
            let (context, endpoint, connected) = Self::connect_first(&wanted).await;

            match connected {
                Ok(engine) => {
                    let info = engine.info().await.ok();
                    *self.engine.write().unwrap() = Some(engine.clone());
                    self.publish(
                        &emitter,
                        EngineStatus {
                            connected: true,
                            context: context.clone(),
                            endpoint: endpoint.clone(),
                            error: None,
                            info,
                        },
                    );
                    emitter.changed();

                    let stats_emitter = emitter.clone();
                    let stats_task = stats::spawn(
                        engine.clone(),
                        self.stats_active.subscribe(),
                        Arc::new(move |s| stats_emitter.stats(&s)),
                    );
                    let connections_emitter = emitter.clone();
                    let connections_task = connections::spawn(
                        engine.clone(),
                        self.stats_active.subscribe(),
                        self.connections.clone(),
                        Arc::new(move |s| connections_emitter.connections(&s)),
                    );
                    let events_task = events::spawn(engine.clone(), emitter.clone());

                    let context_changed = loop {
                        tokio::select! {
                            changed = selection.changed() => break changed.is_ok(),
                            _ = tokio::time::sleep(Duration::from_secs(3)) => {
                                if engine.ping().await.is_err() || events_task.is_finished() {
                                    break false;
                                }
                            }
                        }
                    };
                    stats_task.abort();
                    connections_task.abort();
                    events_task.abort();
                    *self.engine.write().unwrap() = None;
                    if !context_changed {
                        self.publish(
                            &emitter,
                            EngineStatus {
                                connected: false,
                                context,
                                endpoint,
                                error: Some("Lost the connection to the engine".to_string()),
                                info: None,
                            },
                        );
                    }
                }
                Err(err) => {
                    self.publish(
                        &emitter,
                        EngineStatus {
                            connected: false,
                            context,
                            endpoint,
                            error: Some(err),
                            info: None,
                        },
                    );
                }
            }

            tokio::select! {
                _ = selection.changed() => {}
                _ = tokio::time::sleep(Duration::from_secs(2)) => {}
            }
        }
    }
}
