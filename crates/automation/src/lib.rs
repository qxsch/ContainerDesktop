mod consent;
mod diagnostics;
mod guest;
mod handover;
#[cfg(feature = "sandbox")]
mod credentials;
#[cfg(feature = "sandbox")]
mod inventory;
#[cfg(feature = "sandbox")]
mod logs;
mod operations;
#[cfg(feature = "sandbox")]
mod terminal;
#[cfg(feature = "sandbox")]
pub use cdsbx::Input as AgentInput;
#[cfg(feature = "sandbox")]
mod jobs;
#[cfg(any(windows, target_os = "macos"))]
mod pipe;
#[cfg(feature = "sandbox")]
mod recipe;
#[cfg(test)]
mod tests;

use anyhow::{bail, ensure, Context, Result};
use cd_engine::EngineManager;
use cd_models::{mcp::*, EngineEvent};
use consent::operations_call;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;

#[derive(Clone, Default, Serialize, Deserialize)]
struct Settings {
    enabled: bool,
    clients: BTreeMap<String, String>,
    projects: Vec<Share>,
    approvals: BTreeMap<String, BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    handovers: BTreeMap<String, handover::Access>,
    /// Guest MCP opt-outs, manual servers and tool caches, by sandbox name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    guest_mcp: BTreeMap<String, guest::GuestMcp>,
}

#[derive(Default)]
struct State {
    settings: Settings,
    sessions: BTreeMap<String, String>,
    grants: BTreeMap<String, BTreeSet<String>>,
    activity: VecDeque<Activity>,
    events: VecDeque<EngineEvent>,
    event_endpoint: String,
    error: Option<String>,
    reviews: BTreeMap<String, consent::Review>,
    pending: watch::Sender<usize>,
    #[cfg(feature = "sandbox")]
    jobs: VecDeque<jobs::Entry>,
}

pub struct Broker {
    dir: PathBuf,
    manager: Arc<EngineManager>,
    state: Mutex<State>,
    changed: watch::Sender<bool>,
    navigation: tokio::sync::broadcast::Sender<String>,
    #[cfg(feature = "sandbox")]
    runtime: PathBuf,
    #[cfg(feature = "sandbox")]
    sandbox_home: PathBuf,
    #[cfg(feature = "sandbox")]
    guards: Mutex<BTreeMap<String, cdsbx::Guard>>,
    #[cfg(feature = "sandbox")]
    guests: Arc<guest::Guests>,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn random<const N: usize>() -> Result<String> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("System randomness: {e}"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn hash(bytes: impl AsRef<[u8]>) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn valid_name(name: &str) -> bool {
    !name.trim().is_empty() && name.len() <= 100 && !name.chars().any(char::is_control)
}

impl State {
    fn log(&mut self, client: &str, action: &str, outcome: &str) {
        let client = self
            .settings
            .clients
            .get(client)
            .cloned()
            .unwrap_or_else(|| client.to_string());
        self.activity.push_front(Activity {
            time: now(),
            client,
            action: action.into(),
            outcome: outcome.into(),
        });
        self.activity.truncate(200);
    }

    fn share(&self, client: &str, project: &str) -> Result<Share> {
        self.settings
            .projects
            .iter()
            .find(|p| p.client == client && p.project == project)
            .cloned()
            .context("Project is not shared with this client")
    }

    fn connected(&self, client: &str, session: &str) -> bool {
        self.settings.enabled
            && self.client_mode(client).is_some()
            && self.sessions.get(session).is_some_and(|id| id == client)
    }

    fn client_mode(&self, client: &str) -> Option<u8> {
        #[cfg(feature = "sandbox")]
        if self
            .settings
            .handovers
            .get(client)
            .is_some_and(handover::Access::active)
        {
            return Some(3);
        }
        self.settings
            .clients
            .contains_key(client)
            .then_some(if cfg!(feature = "sandbox") { 2 } else { 1 })
    }

    fn revoke(&mut self, client: Option<&str>, project: Option<&str>) {
        self.grants.retain(|session, _| {
            client.is_some_and(|c| {
                if session == LOCAL {
                    c != LOCAL
                } else {
                    self.sessions.get(session).is_some_and(|id| c != id)
                }
            })
        });
        #[cfg(feature = "sandbox")]
        for entry in &mut self.jobs {
            if client.is_none_or(|c| c == entry.job.client)
                && project.is_none_or(|p| p == entry.job.project)
            {
                entry.stop();
            }
        }
        self.reviews.retain(|_, r| {
            !(client.is_none_or(|c| c == r.job.client)
                && project.is_none_or(|p| p == r.job.project))
        });
        self.notify();
    }
}

/// The state directory of the cdsbx CLI, which the desktop shares.
#[cfg(all(feature = "sandbox", not(test)))]
fn sandbox_home() -> Result<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("CDSBX_HOME") {
            return Ok(home.into());
        }
        let home = std::env::var_os("HOME").context("HOME missing")?;
        Ok(PathBuf::from(home).join("Library/Application Support/cdsbx"))
    }
    #[cfg(not(target_os = "macos"))]
    Ok(
        PathBuf::from(std::env::var_os("LOCALAPPDATA").context("LOCALAPPDATA missing")?)
            .join("cdsbx"),
    )
}

impl Broker {
    pub fn open(dir: PathBuf, manager: Arc<EngineManager>, _runtime: PathBuf) -> Result<Arc<Self>> {
        fs::create_dir_all(&dir)?;
        let path = dir.join("permissions.json");
        let settings: Settings = if path.try_exists()? {
            serde_json::from_slice(&fs::read(&path)?).context("Cannot read MCP permissions")?
        } else {
            Settings::default()
        };
        let (changed, _) = watch::channel(settings.enabled);
        #[cfg(all(feature = "sandbox", not(test)))]
        let sandbox_home = sandbox_home()?;
        #[cfg(all(feature = "sandbox", test))]
        let sandbox_home = dir.join("test-vms");
        Ok(Arc::new(Self {
            dir,
            manager,
            changed,
            navigation: tokio::sync::broadcast::channel(16).0,
            state: Mutex::new(State {
                settings,
                ..State::default()
            }),
            #[cfg(feature = "sandbox")]
            guards: Mutex::new(BTreeMap::new()),
            #[cfg(feature = "sandbox")]
            guests: guest::Guests::new(Arc::new(guest::HostTransport {
                home: sandbox_home.clone(),
                runtime: _runtime.clone(),
            })),
            #[cfg(feature = "sandbox")]
            runtime: _runtime,
            #[cfg(feature = "sandbox")]
            sandbox_home,
        }))
    }

    pub async fn serve(self: Arc<Self>) {
        #[cfg(any(windows, target_os = "macos"))]
        pipe::listen(self).await;
    }

    pub fn event(&self, event: &EngineEvent) {
        if event.kind == "container"
            && matches!(
                event.action.as_str(),
                "oom"
                    | "die"
                    | "health_status: unhealthy"
                    | "health_status: healthy"
                    | "start"
                    | "stop"
                    | "restart"
                    | "kill"
                    | "pause"
                    | "unpause"
                    | "create"
                    | "destroy"
            )
        {
            let Some(engine) = self.manager.engine() else {
                return;
            };
            let mut s = self.state.lock().unwrap();
            if s.event_endpoint != engine.endpoint {
                s.events.clear();
                s.event_endpoint = engine.endpoint;
            }
            s.events.push_front(event.clone());
            s.events.truncate(500);
        }
    }

    pub fn navigation(&self) -> tokio::sync::broadcast::Receiver<String> {
        self.navigation.subscribe()
    }

    fn save(&self, s: &mut State, settings: Settings) -> Result<()> {
        let mut tmp = tempfile::NamedTempFile::new_in(&self.dir)?;
        serde_json::to_writer(&mut tmp, &settings)?;
        tmp.as_file().sync_all()?;
        tmp.persist(self.dir.join("permissions.json"))?;
        #[cfg(feature = "sandbox")]
        s.retire_handovers(&settings.handovers);
        s.settings = settings;
        Ok(())
    }

    pub fn dashboard(&self) -> Dashboard {
        let s = self.state.lock().unwrap();
        let mut jobs: Vec<_> = s.reviews.values().map(|r| r.job.clone()).collect();
        jobs.sort_by_key(|j| j.started);
        #[cfg(feature = "sandbox")]
        jobs.extend(s.jobs.iter().map(|x| x.job.clone()));
        Dashboard {
            adapter: std::env::current_exe()
                .map(|p| p.with_file_name(ADAPTER).to_string_lossy().into_owned())
                .unwrap_or_default(),
            enabled: s.settings.enabled,
            full: cfg!(feature = "sandbox"),
            error: s.error.clone(),
            clients: s
                .settings
                .clients
                .iter()
                .map(|(id, name)| Client {
                    id: id.clone(),
                    name: name.clone(),
                    connections: s.sessions.values().filter(|v| *v == id).count(),
                })
                .collect(),
            projects: s.settings.projects.clone(),
            activity: s.activity.iter().cloned().collect(),
            jobs,
        }
    }

    pub fn recipes(&self, project: &str) -> Result<Vec<String>> {
        #[cfg(feature = "sandbox")]
        {
            let p = self.state.lock().unwrap().share(LOCAL, project)?;
            recipe::names(&p.root)
        }
        #[cfg(not(feature = "sandbox"))]
        bail!("Verification for {project} requires the full edition")
    }

    pub fn admin(self: &Arc<Self>, cmd: Admin) -> Result<Option<String>> {
        if let Admin::Decide { job, decision } = &cmd {
            if job.starts_with("review-") {
                return self.review_decision(job, *decision).map(|_| None);
            }
        }
        #[cfg(feature = "sandbox")]
        match cmd {
            Admin::Decide { job, decision } => return self.decide(&job, decision).map(|_| None),
            Admin::Cancel { job } => return self.cancel(None, &job).map(|_| None),
            Admin::Run {
                project,
                recipe,
                source,
            } => {
                self.request(
                    LOCAL,
                    LOCAL,
                    Call::VerifyRun {
                        project,
                        recipe,
                        source: Some(source),
                    },
                )?;
                return Ok(None);
            }
            _ => {}
        }
        let mut s = self.state.lock().unwrap();
        let mut settings = s.settings.clone();
        let mut output = None;
        let mut revoke = None;
        let message = match cmd {
            Admin::Enable { enabled } => {
                settings.enabled = enabled;
                if !enabled {
                    settings.handovers.clear();
                    revoke = Some((None, None));
                }
                if enabled {
                    "Enabled MCP".into()
                } else {
                    "Disabled MCP".into()
                }
            }
            Admin::Pair { name } => {
                ensure!(
                    settings.enabled && valid_name(&name),
                    "Enable MCP and enter a client name"
                );
                ensure!(
                    settings.clients.len() < 32 && !settings.clients.values().any(|n| n == &name),
                    "Client name already used or limit reached"
                );
                let token = random::<32>()?;
                settings.clients.insert(hash(&token), name.clone());
                let command = std::env::current_exe()?.with_file_name(ADAPTER);
                ensure!(
                    command.is_file(),
                    "{ADAPTER} is missing next to Container Desktop"
                );
                output = Some(serde_json::to_string_pretty(&json!({
                    "command":command, "args":[], "env":{"CD_MCP_TOKEN":token}
                }))?);
                format!("Paired {name}")
            }
            Admin::Forget { client } => {
                let name = settings.clients.remove(&client).context("Unknown client")?;
                settings.projects.retain(|p| p.client != client);
                settings.approvals.remove(&client);
                revoke = Some((Some(client), None));
                format!("Removed {name}")
            }
            Admin::Share {
                client,
                project,
                root,
                logs,
                access,
            } => {
                ensure!(
                    client == LOCAL || settings.clients.contains_key(&client),
                    "Unknown client"
                );
                ensure!(valid_name(&project), "Enter a project name");
                access.validate(&root).map_err(anyhow::Error::msg)?;
                if !access.job_profiles.is_empty() {
                    ensure!(
                        client != LOCAL && (!access.jobs_only || !logs),
                        "Select a paired client for disposable jobs"
                    );
                    #[cfg(not(feature = "sandbox"))]
                    bail!("Disposable jobs require the full edition");
                    #[cfg(feature = "sandbox")]
                    {
                        let host = self.host()?;
                        let runtime_id = hash(
                            fs::read(self.runtime.join("runtime.json"))
                                .context("Missing cdsbx runtime")?,
                        );
                        for (name, id) in &access.job_profiles {
                            let config = host.profile(name)?;
                            ensure!(
                                !config.disposable_jobs_off,
                                "Disposable jobs are turned off in {name}"
                            );
                            ensure!(
                                recipe::job_eligible(&config)
                                    && recipe::profile_id(&config, &runtime_id)? == *id,
                                "Profile changed or unavailable. Refresh and review {name} again"
                            );
                        }
                    }
                }
                ensure!(settings.projects.len() < 128, "Project limit reached");
                ensure!(
                    !settings
                        .projects
                        .iter()
                        .any(|p| p.project == project && p.client == client),
                    "Remove the existing share before changing permissions"
                );
                let endpoint = self
                    .manager
                    .engine()
                    .filter(|_| !access.jobs_only)
                    .map(|e| e.endpoint)
                    .unwrap_or_default();
                let root = if !root.trim().is_empty() {
                    ensure!(
                        cfg!(feature = "sandbox"),
                        "Workspaces require the full edition"
                    );
                    let path = Path::new(root.trim());
                    ensure!(
                        path.is_absolute() && path.is_dir() && path.join(".git").exists(),
                        "Select the absolute path of a local Git root"
                    );
                    let path = path.canonicalize()?;
                    #[cfg(windows)]
                    ensure!(
                        matches!(path.components().next(), Some(std::path::Component::Prefix(p)) if matches!(p.kind(), std::path::Prefix::VerbatimDisk(_) | std::path::Prefix::Disk(_))),
                        "Use a local drive"
                    );
                    path.to_str().context("Invalid workspace path")?.to_string()
                } else {
                    ensure!(
                        access.jobs_only || (!endpoint.is_empty() && client != LOCAL),
                        "Connect an engine or specify a Git root"
                    );
                    String::new()
                };
                settings.projects.push(Share {
                    client,
                    project: project.clone(),
                    root,
                    endpoint,
                    logs,
                    access,
                });
                format!("Shared {project}")
            }
            Admin::Unshare { client, project } => {
                s.share(&client, &project)?;
                settings
                    .projects
                    .retain(|p| p.project != project || p.client != client);
                settings.approvals.remove(&client);
                revoke = Some((Some(client), Some(project.clone())));
                format!("Unshared {project}")
            }
            Admin::ClearApprovals { client } => {
                settings.approvals.remove(&client);
                revoke = Some((Some(client), None));
                "Cleared execution grants".into()
            }
            #[cfg(not(feature = "sandbox"))]
            _ => bail!("Requires the full edition"),
            #[cfg(feature = "sandbox")]
            _ => unreachable!(),
        };
        self.save(&mut s, settings)?;
        if let Some((client, project)) = revoke {
            s.revoke(client.as_deref(), project.as_deref());
        }
        s.log(LOCAL, &message, "ok");
        self.changed.send_replace(s.settings.enabled);
        Ok(output)
    }

    async fn dispatch(self: &Arc<Self>, client: &str, session: &str, call: Call) -> Result<Value> {
        #[cfg(feature = "sandbox")]
        {
            let access = {
                let s = self.state.lock().unwrap();
                ensure!(s.connected(client, session), "Client permission revoked");
                s.settings.handovers.get(client).cloned()
            };
            if let Some(access) = access {
                return self.agent_call(client, session, access, call).await;
            }
        }
        let (key, project) = {
            let data = serde_json::to_value(&call)?;
            (
                data["tool"].as_str().unwrap().to_owned(),
                data["arguments"]["project"].as_str().map(str::to_string),
            )
        };
        ensure!(
            self.state.lock().unwrap().connected(client, session),
            "Client permission revoked"
        );
        let call_timeout = if matches!(
            &call,
            Call::ImageBuild { .. } | Call::ImagePull { .. } | Call::ComposeApply { .. }
        ) {
            1800
        } else if operations_call(&call) {
            240
        } else {
            60
        };
        let result = tokio::time::timeout(Duration::from_secs(call_timeout), async {
            match &call {
                Call::EnvironmentStatus {} => diagnostics::environment(&self.manager, cfg!(feature = "sandbox")).await,
                Call::ProjectList {} => {
                    let shares: Vec<_> = self.state.lock().unwrap().settings.projects.iter()
                        .filter(|p| p.client == client).cloned().collect();
                    let projects = shares.iter().map(|p| {
                        let info = json!({"project":p.project,"logs":p.logs,"access":{
                            "reports":p.access.reports,"operations":p.access.operations,"registry":p.access.registry,
                            "run_recipes":p.access.run_recipes,"jobs_only":p.access.jobs_only,
                            "job_profiles":p.access.job_profiles.keys().collect::<Vec<_>>(),"idle_minutes":p.access.idle_minutes
                        },"workspace":!p.root.is_empty()});
                        #[cfg(feature = "sandbox")]
                        let mut info = info;
                        if !p.root.is_empty() && p.access.run_recipes {
                            #[cfg(feature = "sandbox")]
                            match recipe::names(&p.root) {
                                Ok(names) => info["recipes"] = json!(names),
                                Err(e) => info["recipeError"] = json!(format!("{e:#}")),
                            }
                        }
                        info
                    }).collect::<Vec<_>>();
                    Ok(json!({"projects": projects}))
                }
                Call::SandboxCreateFromProfile { project, profile } => {
                    #[cfg(feature = "sandbox")]
                    {
                        let (broker, owner, session) = (self.clone(), client.to_string(), session.to_string());
                        let create = Call::SandboxCreate { project: project.clone(), profile: profile.clone() };
                        tokio::task::spawn_blocking(move || broker.request(&owner, &session, create)).await?
                    }
                    #[cfg(not(feature = "sandbox"))]
                    bail!("Creating {profile} for {project} requires the full edition")
                }
                Call::ProjectInspect { project } | Call::ProjectDiagnose { project } |
                Call::ProjectLogs { project, .. } | Call::ImageAnalyze { project, .. } |
                Call::ProjectStats { project } | Call::ProjectEvents { project, .. } |
                Call::ProjectPreflight { project } | Call::ProjectTopology { project } |
                Call::ProjectNetworkFindings { project } | Call::ProjectStorage { project } |
                Call::ProjectBuilds { project } | Call::BuildInspect { project, .. } |
                Call::ShowInDesktop { project, .. } | Call::StorageReport { project } |
                Call::ImagePackages { project, .. } | Call::ImageSbom { project, .. } |
                Call::ImageScanReport { project, .. } | Call::ImageCompare { project, .. } |
                Call::ImageEfficiency { project, .. } | Call::ContainerStart { project, .. } |
                Call::ContainerStop { project, .. } | Call::ContainerRestart { project, .. } |
                Call::ServiceRestart { project, .. } | Call::ComposePreview { project } |
                Call::ComposeApply { project, .. } | Call::ImagePull { project, .. } |
                Call::ImageBuild { project, .. } | Call::RegistryManifest { project, .. } => {
                    let (share, events) = {
                        let s = self.state.lock().unwrap();
                        let share = s.share(client, project)?;
                        let events = if s.event_endpoint == share.endpoint {
                            s.events.iter().cloned().collect()
                        } else { vec![] };
                        (share, events)
                    };
                    let engine = self.manager.engine().context("Engine disconnected")?;
                    ensure!(!share.endpoint.is_empty() && share.endpoint == engine.endpoint, "Project not shared on this engine");
                    consent::check_scope(&share, &call)?;
                    let output = if let Call::ShowInDesktop { page, .. } = &call {
                        ensure!(matches!(page.as_str(), "containers" | "images" | "builds" | "networks" | "volumes" | "mcp"), "Unknown desktop view");
                        self.navigation.send(page.clone()).context("Desktop not available")?;
                        json!({"page":page})
                    } else if operations_call(&call) {
                        operations::run(self, client, session, &share, engine, call).await?
                    } else {
                        diagnostics::project(engine, &share, call, events, self.dir.parent().context("Missing app directory")?).await?
                    };
                    ensure!(self.state.lock().unwrap().share(client, &share.project)? == share, "Project permission changed");
                    Ok(output)
                }
                #[cfg(feature = "sandbox")]
                _ => {
                    let (broker, owner, session) = (self.clone(), client.to_string(), session.to_string());
                    tokio::task::spawn_blocking(move || broker.request(&owner, &session, call)).await?
                }
                #[cfg(not(feature = "sandbox"))]
                _ => bail!("Requires the full edition"),
            }
        }).await.unwrap_or_else(|_| Err(anyhow::anyhow!("Operation timed out; check the dashboard before retrying")));
        let mut s = self.state.lock().unwrap();
        let action = if let Some(p) = project {
            format!("{key} · {}", p.chars().take(100).collect::<String>())
        } else {
            key
        };
        s.log(client, &action, if result.is_ok() { "ok" } else { "error" });
        ensure!(s.connected(client, session), "Client permission revoked");
        result
    }

    pub fn shutdown(&self) {
        let mut s = self.state.lock().unwrap();
        s.settings.enabled = false;
        #[cfg(feature = "sandbox")]
        s.retire_handovers(&BTreeMap::new());
        s.revoke(None, None);
        self.changed.send_replace(false);
        #[cfg(feature = "sandbox")]
        {
            drop(s);
            self.guest_shutdown();
            self.wait_for_cleanup();
            self.guards.lock().unwrap().clear();
        }
    }
}
