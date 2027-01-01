//! Managed identities for containers. A small helper on the engine's VM redirects
//! 169.254.169.254:80 to itself and hands every request to the app, which finds the calling
//! container by its address and answers with a token of the service principal assigned to it.
//! Client secrets never leave this computer.

mod credentials;
mod imds;

use crate::connections::write_atomically;
use crate::{Engine, EngineManager};
use anyhow::{anyhow, bail, ensure, Context as _, Result};
use bollard::models as bm;
use bollard::query_parameters as qp;
use cd_models::*;
use credentials::SpSecret;
use futures_util::{Stream, StreamExt};
use imds::{Answer, Token, TokenRequest};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

const DOCKERFILE: &str = include_str!("Dockerfile");
const AGENT: &str = include_str!("agent.py");
const HELPER_KIND: &str = "identity";
const HELPER_NAME: &str = "container-desktop-identity";
const LOG_LIMIT: usize = 100;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
struct Assignment {
    /// The Docker context, so another engine with a same-named container gets nothing.
    engine: String,
    /// The name rather than the ID, so a recreated container keeps its identity.
    container: String,
    identity: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Store {
    #[serde(default)]
    identities: Vec<Identity>,
    #[serde(default)]
    assignments: Vec<Assignment>,
}

impl Store {
    fn identity(&self, id: &str) -> Option<&Identity> {
        self.identities.iter().find(|i| i.id == id)
    }

    fn assigned(&self, engine: &str, container: &str) -> Option<&Identity> {
        let a = self.assignments.iter().find(|a| a.engine == engine && a.container == container)?;
        self.identity(&a.identity)
    }

    fn assign(&mut self, engine: &str, container: &str, identity: Option<&str>) {
        self.assignments.retain(|a| !(a.engine == engine && a.container == container));
        if let Some(identity) = identity {
            self.assignments.push(Assignment { engine: engine.into(), container: container.into(), identity: identity.into() });
        }
    }
}

struct Session {
    engine: Engine,
    container: String,
    task: JoinHandle<()>,
}

impl Session {
    async fn stop(self) {
        // SIGTERM lets the agent remove its redirect rules; the container then removes itself.
        let docker = self.engine.docker();
        let _ = docker.stop_container(&self.container, Some(qp::StopContainerOptionsBuilder::default().t(3).build())).await;
        let _ = docker.remove_container(&self.container, Some(qp::RemoveContainerOptionsBuilder::default().force(true).build())).await;
        self.task.abort();
    }
}

/// A request as the agent reports it.
#[derive(Debug, Deserialize)]
struct AgentRequest {
    id: u64,
    ip: String,
    method: String,
    path: String,
    query: String,
    metadata: String,
    forwarded: bool,
}

pub struct Identities {
    file: Option<PathBuf>,
    store: Mutex<Store>,
    log: Mutex<VecDeque<TokenRequestEntry>>,
    tokens: Mutex<HashMap<(String, String), Token>>,
    endpoint: Mutex<EndpointState>,
    session: tokio::sync::Mutex<Option<Session>>,
    wake: Notify,
    /// Secret renewals that ran or failed recently, by identity.
    renewals: Mutex<HashMap<String, Instant>>,
    renewing: tokio::sync::Mutex<()>,
    changed: Box<dyn Fn() + Send + Sync>,
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or_default()
}

fn random_id() -> String {
    let mut bytes = [0u8; 8];
    if getrandom::fill(&mut bytes).is_err() {
        bytes = (SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos() as u64).to_le_bytes();
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn container_name(c: &bm::ContainerSummary) -> String {
    c.names.iter().flatten().next().map(|n| n.trim_start_matches('/').to_string()).unwrap_or_default()
}

fn addresses(c: &bm::ContainerSummary) -> Vec<String> {
    let mut ips: Vec<String> = c
        .network_settings
        .iter()
        .flat_map(|s| s.networks.iter().flatten())
        .filter_map(|(_, e)| e.ip_address.clone().filter(|ip| !ip.is_empty()))
        .collect();
    ips.sort();
    ips.dedup();
    ips
}

fn network_mode(c: &bm::ContainerSummary) -> &str {
    c.host_config.as_ref().and_then(|h| h.network_mode.as_deref()).unwrap_or_default()
}

fn is_helper(c: &bm::ContainerSummary) -> bool {
    c.labels.as_ref().is_some_and(|l| l.contains_key(crate::fs::HELPER_LABEL))
}

/// The one running container with this address.
fn caller(containers: &[bm::ContainerSummary], ip: &str) -> Option<String> {
    let mut found = containers.iter().filter(|c| addresses(c).iter().any(|a| a == ip));
    let first = found.next()?;
    found.next().is_none().then(|| container_name(first))
}

/// A system-assigned identity answers without a selector; one naming another identity finds nothing.
fn selected(identity: &Identity, request: &TokenRequest) -> bool {
    let matches = |wanted: &Option<String>, have: &str| wanted.as_deref().is_none_or(|w| w.eq_ignore_ascii_case(have));
    request.msi_res_id.is_none() && matches(&request.client_id, &identity.client_id) && matches(&request.object_id, &identity.object_id)
}

fn not_found() -> Answer {
    Answer::error(400, "invalid_request", "Identity not found")
}

async fn build_image(engine: &Engine) -> Result<String> {
    let hash = Sha256::digest(format!("{DOCKERFILE}{AGENT}").replace('\r', "").as_bytes());
    let tag = format!("container-desktop-identity:{}", hash[..6].iter().map(|b| format!("{b:02x}")).collect::<String>());
    let docker = engine.docker();
    if docker.inspect_image(&tag).await.is_ok() {
        return Ok(tag);
    }
    let mut tar = tar::Builder::new(Vec::new());
    for (name, text) in [("Dockerfile", DOCKERFILE), ("agent.py", AGENT)] {
        let data = text.replace("\r\n", "\n").into_bytes();
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append_data(&mut header, name, data.as_slice())?;
    }
    let context = bytes::Bytes::from(tar.into_inner()?);
    let opts = qp::BuildImageOptionsBuilder::default().dockerfile("Dockerfile").t(&tag).rm(true).forcerm(true).build();
    let mut stream = docker.build_image(opts, None, Some(bollard::body_full(context)));
    let mut last = String::new();
    while let Some(item) = stream.next().await {
        let info = item.map_err(|e| anyhow!("could not build the identity endpoint image: {e}"))?;
        if let Some(err) = info.error.or(info.error_detail.and_then(|d| d.message)) {
            bail!("could not build the identity endpoint image: {}", err.trim());
        }
        if let Some(line) = info.stream.filter(|l| !l.trim().is_empty()) {
            last = line.trim().to_string();
        }
    }
    docker.inspect_image(&tag).await.map_err(|_| anyhow!("the identity endpoint image was not built ({last})"))?;
    Ok(tag)
}

async fn remove_helpers(engine: &Engine) {
    let docker = engine.docker();
    let filters = HashMap::from([("label".to_string(), vec![format!("{}={HELPER_KIND}", crate::fs::HELPER_LABEL)])]);
    let opts = qp::ListContainersOptionsBuilder::default().all(true).filters(&filters).build();
    for c in docker.list_containers(Some(opts)).await.unwrap_or_default() {
        if let Some(id) = c.id {
            let _ = docker.stop_container(&id, Some(qp::StopContainerOptionsBuilder::default().t(3).build())).await;
            let _ = docker.remove_container(&id, Some(qp::RemoveContainerOptionsBuilder::default().force(true).build())).await;
        }
    }
}

/// The agent's output, split into lines whatever the frame boundaries.
struct Lines {
    output: Pin<Box<dyn Stream<Item = Result<bollard::container::LogOutput, bollard::errors::Error>> + Send>>,
    buffer: Vec<u8>,
    stderr: String,
}

impl Lines {
    /// Cancel safe: nothing is lost when dropped between frames.
    async fn next(&mut self) -> Option<Value> {
        loop {
            if let Some(end) = self.buffer.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = self.buffer.drain(..=end).collect();
                match serde_json::from_slice(&line) {
                    Ok(v) => return Some(v),
                    Err(_) => continue,
                }
            }
            match self.output.next().await? {
                Ok(bollard::container::LogOutput::StdOut { message }) => self.buffer.extend_from_slice(&message),
                Ok(bollard::container::LogOutput::StdErr { message }) => {
                    if self.stderr.len() < 2000 {
                        self.stderr.push_str(&String::from_utf8_lossy(&message));
                    }
                }
                Ok(_) => {}
                Err(_) => return None,
            }
        }
    }
}

impl Identities {
    /// `dir` holds `identities.json`; `changed` runs whenever the status differs.
    pub fn new(dir: Option<PathBuf>, changed: impl Fn() + Send + Sync + 'static) -> Arc<Self> {
        let file = dir.map(|d| d.join("identities.json"));
        let store = file.as_ref().and_then(|f| std::fs::read(f).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        Arc::new(Self {
            file,
            store: Mutex::new(store),
            log: Mutex::new(VecDeque::new()),
            tokens: Mutex::new(HashMap::new()),
            endpoint: Mutex::new(EndpointState::Off),
            session: tokio::sync::Mutex::new(None),
            wake: Notify::new(),
            renewals: Mutex::new(HashMap::new()),
            renewing: tokio::sync::Mutex::new(()),
            changed: Box::new(changed),
        })
    }

    fn save(&self, store: &Store) -> Result<()> {
        let file = self.file.as_ref().ok_or_else(|| anyhow!("no app data folder"))?;
        write_atomically(file, &serde_json::to_vec_pretty(store)?).context("could not save the identities")
    }

    fn update<T>(&self, change: impl FnOnce(&mut Store) -> T) -> Result<T> {
        let mut store = self.store.lock().unwrap();
        let out = change(&mut store);
        self.save(&store)?;
        drop(store);
        (self.changed)();
        Ok(out)
    }

    fn set_endpoint(&self, state: EndpointState) {
        let mut endpoint = self.endpoint.lock().unwrap();
        if *endpoint != state {
            *endpoint = state;
            drop(endpoint);
            (self.changed)();
        }
    }

    pub async fn status(&self, engine: Option<&Engine>) -> Result<IdentitiesStatus> {
        let list = match engine {
            Some(engine) => {
                let opts = qp::ListContainersOptionsBuilder::default().all(true).build();
                engine.docker().list_containers(Some(opts)).await?
            }
            None => Vec::new(),
        };
        let store = self.store.lock().unwrap();
        let context = engine.map(|e| e.context.as_str()).unwrap_or_default();
        let mut seen = HashSet::new();
        let mut containers: Vec<IdentityContainer> = list
            .iter()
            .filter(|c| !is_helper(c))
            .filter_map(|c| {
                let name = container_name(c);
                let identity = store.assigned(context, &name).map(|i| i.id.clone());
                let running = matches!(c.state, Some(bm::ContainerSummaryStateEnum::RUNNING));
                seen.insert(name.clone());
                if !running && identity.is_none() {
                    return None;
                }
                let mode = network_mode(c);
                Some(IdentityContainer {
                    id: c.id.clone().unwrap_or_default(),
                    image: c.image.clone().unwrap_or_default(),
                    running,
                    ips: addresses(c),
                    assignable: mode != "host" && mode != "none",
                    identity,
                    name,
                })
            })
            .collect();
        // Removed containers stay listed until their identity is taken away.
        for a in store.assignments.iter().filter(|a| a.engine == context && !seen.contains(&a.container)) {
            containers.push(IdentityContainer { name: a.container.clone(), assignable: true, identity: Some(a.identity.clone()), ..Default::default() });
        }
        containers.sort_by(|a, b| b.running.cmp(&a.running).then_with(|| a.name.cmp(&b.name)));
        Ok(IdentitiesStatus {
            identities: store.identities.clone(),
            containers,
            endpoint: self.endpoint.lock().unwrap().clone(),
            requests: self.log.lock().unwrap().iter().cloned().collect(),
        })
    }

    pub async fn applications(&self, context: &str, search: &str) -> Result<Vec<AzApplication>> {
        credentials::applications(context, search.trim()).await
    }

    pub async fn create(&self, new: NewIdentity) -> Result<Identity> {
        let (name, context) = match &new {
            NewIdentity::NewServicePrincipal { name, context, .. } | NewIdentity::ExistingServicePrincipal { name, context, .. } => {
                (name.trim().to_string(), context.clone())
            }
        };
        ensure!(!name.is_empty(), "Give the identity a name");
        ensure!(!context.is_empty(), "Choose an Az PowerShell context");
        ensure!(!self.store.lock().unwrap().identities.iter().any(|i| i.name.eq_ignore_ascii_case(&name)), "There is already an identity called {name}");
        let (sp, app_created) = match &new {
            NewIdentity::NewServicePrincipal { display_name, .. } => {
                ensure!(!display_name.trim().is_empty(), "Give the application a display name");
                (credentials::new_sp(&context, display_name.trim()).await?, true)
            }
            NewIdentity::ExistingServicePrincipal { client_id, .. } => {
                ensure!(!client_id.trim().is_empty(), "Choose an application");
                (credentials::add_secret(&context, client_id.trim()).await?, false)
            }
        };
        let id = random_id();
        let SpSecret { tenant, client_id, object_id, secret, key_id, expires } = sp;
        let identity = Identity { id: id.clone(), name, tenant, client_id, object_id, app_created, context, key_id, expires, problem: None };
        if let Err(e) = credentials::store_secret(&id, &secret).and_then(|_| self.update(|s| s.identities.push(identity.clone()))) {
            let _ = if app_created {
                credentials::delete_app(&identity.context, &identity.client_id).await
            } else {
                credentials::remove_secret(&identity.context, &identity.client_id, &identity.key_id).await
            };
            return Err(e);
        }
        Ok(identity)
    }

    /// Deletes the app registration too when asked and the app registered it; otherwise only
    /// the secret the app added.
    pub async fn delete(&self, id: &str, delete_app: bool) -> Result<()> {
        let identity = self.store.lock().unwrap().identity(id).cloned().ok_or_else(|| anyhow!("The identity no longer exists"))?;
        if delete_app && identity.app_created {
            credentials::delete_app(&identity.context, &identity.client_id).await?;
        } else if let Err(e) = credentials::remove_secret(&identity.context, &identity.client_id, &identity.key_id).await {
            // The secret expires on its own within 30 days.
            eprintln!("identity: could not remove the secret of {}: {e}", identity.name);
        }
        credentials::delete_secret(id);
        self.tokens.lock().unwrap().retain(|(i, _), _| i != id);
        self.update(|s| {
            s.identities.retain(|i| i.id != id);
            s.assignments.retain(|a| a.identity != id);
        })?;
        self.wake.notify_one();
        Ok(())
    }

    /// Adds a new secret, then removes the previous one the app added.
    pub async fn renew(&self, id: &str) -> Result<()> {
        let _one = self.renewing.lock().await;
        self.renewals.lock().unwrap().insert(id.to_string(), Instant::now());
        let identity = self.store.lock().unwrap().identity(id).cloned().ok_or_else(|| anyhow!("The identity no longer exists"))?;
        let result = match credentials::add_secret(&identity.context, &identity.client_id).await {
            Ok(sp) => credentials::store_secret(id, &sp.secret).map(|_| sp),
            Err(e) => Err(e),
        };
        match result {
            Ok(sp) => {
                self.update(|s| {
                    if let Some(i) = s.identities.iter_mut().find(|i| i.id == id) {
                        i.key_id = sp.key_id.clone();
                        i.expires = sp.expires;
                        i.problem = None;
                    }
                })?;
                if let Err(e) = credentials::remove_secret(&identity.context, &identity.client_id, &identity.key_id).await {
                    eprintln!("identity: could not remove the previous secret of {}: {e}", identity.name);
                }
                Ok(())
            }
            Err(e) => {
                self.set_problem(id, Some(format!("Secret renewal failed: {e}")));
                Err(e)
            }
        }
    }

    fn set_problem(&self, id: &str, problem: Option<String>) {
        let same = self.store.lock().unwrap().identity(id).is_none_or(|i| i.problem == problem);
        if !same {
            let _ = self.update(|s| {
                if let Some(i) = s.identities.iter_mut().find(|i| i.id == id) {
                    i.problem = problem;
                }
            });
        }
    }

    pub async fn assign(&self, engine: &Engine, container: &str, identity: Option<&str>) -> Result<()> {
        if let Some(id) = identity {
            ensure!(self.store.lock().unwrap().identity(id).is_some(), "The identity no longer exists");
            let info = engine.docker().inspect_container(container, None::<qp::InspectContainerOptions>).await?;
            let mode = info.host_config.and_then(|h| h.network_mode).unwrap_or_default();
            ensure!(mode != "host" && mode != "none", "A container with {mode} networking has no address of its own to recognize it by");
        }
        self.update(|s| s.assign(&engine.context, container, identity))?;
        self.wake.notify_one();
        Ok(())
    }

    /// Keeps the endpoint running while something is assigned and renews secrets in time.
    pub async fn run(self: Arc<Self>, manager: Arc<EngineManager>) {
        let mut failed: Option<Instant> = None;
        loop {
            self.renew_due();
            let engine = manager.engine();
            self.reconcile(engine, &mut failed).await;
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                _ = self.wake.notified() => failed = None,
            }
        }
    }

    fn renew_due(self: &Arc<Self>) {
        let due: Vec<String> = {
            let store = self.store.lock().unwrap();
            let mut renewals = self.renewals.lock().unwrap();
            let due: Vec<String> = store
                .identities
                .iter()
                .filter(|i| i.renews_at() <= now())
                .filter(|i| renewals.get(&i.id).is_none_or(|t| t.elapsed() >= Duration::from_secs(3600)))
                .map(|i| i.id.clone())
                .collect();
            renewals.extend(due.iter().map(|id| (id.clone(), Instant::now())));
            due
        };
        for id in due {
            let this = self.clone();
            tokio::spawn(async move {
                let _ = this.renew(&id).await;
            });
        }
    }

    async fn reconcile(self: &Arc<Self>, engine: Option<Engine>, failed: &mut Option<Instant>) {
        let wanted = engine.filter(|e| self.store.lock().unwrap().assignments.iter().any(|a| a.engine == e.context));
        let mut session = self.session.lock().await;
        let keep = matches!((&*session, &wanted), (Some(s), Some(e)) if s.engine.endpoint == e.endpoint && s.engine.context == e.context && !s.task.is_finished());
        if !keep {
            if let Some(s) = session.take() {
                s.stop().await;
            }
        }
        let Some(engine) = wanted else {
            *failed = None;
            self.set_endpoint(EndpointState::Off);
            return;
        };
        if session.is_some() || failed.is_some_and(|t| t.elapsed() < Duration::from_secs(30)) {
            return;
        }
        self.set_endpoint(EndpointState::Starting);
        match self.start(engine).await {
            Ok(s) => {
                *session = Some(s);
                *failed = None;
                self.set_endpoint(EndpointState::Listening);
            }
            Err(e) => {
                *failed = Some(Instant::now());
                self.set_endpoint(EndpointState::Failed { message: e.to_string() });
            }
        }
    }

    async fn start(self: &Arc<Self>, engine: Engine) -> Result<Session> {
        remove_helpers(&engine).await;
        let image = build_image(&engine).await?;
        let docker = engine.docker();
        let body = bm::ContainerCreateBody {
            image: Some(image),
            labels: Some(HashMap::from([(crate::fs::HELPER_LABEL.to_string(), HELPER_KIND.to_string())])),
            open_stdin: Some(true),
            stdin_once: Some(true),
            attach_stdin: Some(true),
            attach_stdout: Some(true),
            attach_stderr: Some(true),
            host_config: Some(bm::HostConfig {
                network_mode: Some("host".into()),
                cap_add: Some(vec!["NET_ADMIN".into()]),
                auto_remove: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        };
        let opts = qp::CreateContainerOptionsBuilder::default().name(HELPER_NAME).build();
        let container = docker.create_container(Some(opts), body).await.context("could not create the identity endpoint")?.id;
        let attach = qp::AttachContainerOptionsBuilder::default().stdin(true).stdout(true).stderr(true).stream(true).build();
        let attached = docker.attach_container(&container, Some(attach)).await?;
        docker.start_container(&container, None::<qp::StartContainerOptions>).await.context("could not start the identity endpoint")?;
        let mut lines = Lines { output: attached.output, buffer: Vec::new(), stderr: String::new() };
        let first = tokio::time::timeout(Duration::from_secs(20), lines.next()).await.ok().flatten();
        if first.as_ref().and_then(|v| v.get("ready")).is_none() {
            let reason = first
                .as_ref()
                .and_then(|v| v.get("error"))
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| lines.stderr.trim().to_string());
            let _ = docker.remove_container(&container, Some(qp::RemoveContainerOptionsBuilder::default().force(true).build())).await;
            bail!("the identity endpoint did not start{}{reason}", if reason.is_empty() { "" } else { ": " });
        }
        let task = tokio::spawn(self.clone().serve(engine.clone(), lines, attached.input));
        Ok(Session { engine, container, task })
    }

    async fn serve(self: Arc<Self>, engine: Engine, mut lines: Lines, mut input: Pin<Box<dyn AsyncWrite + Send>>) {
        let (answers, mut outgoing) = tokio::sync::mpsc::unbounded_channel::<String>();
        loop {
            tokio::select! {
                line = lines.next() => {
                    let Some(line) = line else { break };
                    let Ok(request) = serde_json::from_value::<AgentRequest>(line) else { continue };
                    let (this, engine, answers) = (self.clone(), engine.clone(), answers.clone());
                    tokio::spawn(async move {
                        let answer = this.answer(&engine, &request).await;
                        let _ = answers.send(json!({ "id": request.id, "status": answer.status, "body": answer.body }).to_string() + "\n");
                    });
                }
                Some(line) = outgoing.recv() => {
                    if input.write_all(line.as_bytes()).await.is_err() || input.flush().await.is_err() {
                        break;
                    }
                }
            }
        }
        self.wake.notify_one();
    }

    async fn answer(&self, engine: &Engine, request: &AgentRequest) -> Answer {
        let parsed = imds::parse(&request.method, &request.path, &request.query, &request.metadata, request.forwarded);
        let running = engine.docker().list_containers(None::<qp::ListContainersOptions>).await.unwrap_or_default();
        let container = caller(&running, &request.ip).unwrap_or_default();
        let identity = self.store.lock().unwrap().assigned(&engine.context, &container).cloned();
        let resource = parsed.as_ref().map(|p| p.resource.clone()).unwrap_or_default();
        let (answer, detail) = match (parsed, &identity) {
            (Err(a), _) => (a, "Invalid request".to_string()),
            (Ok(_), None) => (not_found(), "No identity assigned".to_string()),
            (Ok(p), Some(i)) if !selected(i, &p) => (not_found(), "The request asked for another identity".to_string()),
            (Ok(p), Some(i)) => match self.token(i, &p.resource).await {
                Ok(token) => {
                    self.set_problem(&i.id, None);
                    (imds::success(&token, &p.resource, now()), "Token issued".to_string())
                }
                Err(e) => {
                    self.set_problem(&i.id, Some(e.to_string()));
                    (Answer::error(400, "unauthorized_client", &e.to_string()), e.to_string())
                }
            },
        };
        // SDKs probe the endpoint without parameters; only token requests are worth showing.
        if request.path.starts_with(imds::TOKEN_PATH) && !resource.is_empty() {
            self.record(TokenRequestEntry {
                time: now(),
                container: if container.is_empty() { request.ip.clone() } else { container },
                identity: identity.map(|i| i.name).unwrap_or_default(),
                resource,
                status: answer.status,
                detail,
            });
        }
        answer
    }

    fn record(&self, entry: TokenRequestEntry) {
        let mut log = self.log.lock().unwrap();
        log.push_front(entry);
        log.truncate(LOG_LIMIT);
        drop(log);
        (self.changed)();
    }

    async fn token(&self, identity: &Identity, resource: &str) -> Result<Token> {
        let key = (identity.id.clone(), resource.to_string());
        if let Some(t) = self.tokens.lock().unwrap().get(&key).filter(|t| t.expires_on > now() + 300) {
            return Ok(t.clone());
        }
        let secret = credentials::read_secret(&identity.id)?;
        let mut attempt = 0;
        let token = loop {
            match credentials::sp_token(&identity.tenant, &identity.client_id, &secret, resource).await {
                // Entra ID takes a few seconds to learn a brand new application or secret.
                Err(e) if attempt < 4 && ["AADSTS7000215", "AADSTS700016"].iter().any(|c| e.to_string().contains(c)) => {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
                other => break other?,
            }
        };
        self.tokens.lock().unwrap().insert(key, token.clone());
        Ok(token)
    }

    /// Removes the endpoint when the app quits.
    pub async fn shutdown(&self) {
        if let Some(s) = self.session.lock().await.take() {
            s.stop().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn container(name: &str, ip: &str) -> bm::ContainerSummary {
        bm::ContainerSummary {
            names: Some(vec![format!("/{name}")]),
            network_settings: Some(bm::ContainerSummaryNetworkSettings {
                networks: Some(HashMap::from([("net".to_string(), bm::EndpointSettings { ip_address: Some(ip.into()), ..Default::default() })])),
            }),
            ..Default::default()
        }
    }

    #[test]
    fn finds_the_caller_by_address() {
        let list = [container("web", "172.18.0.2"), container("db", "172.18.0.3"), container("x", "10.0.0.1"), container("y", "10.0.0.1")];
        assert_eq!(caller(&list, "172.18.0.3").as_deref(), Some("db"));
        assert_eq!(caller(&list, "172.18.0.9"), None);
        assert_eq!(caller(&list, "10.0.0.1"), None, "ambiguous addresses get nothing");
    }

    #[test]
    fn assignments_are_per_engine_and_selectors_must_match() {
        let identity = Identity { id: "1".into(), client_id: "app".into(), object_id: "obj".into(), ..Default::default() };
        let mut store = Store { identities: vec![identity.clone()], ..Default::default() };
        store.assign("default", "web", Some("1"));
        assert!(store.assigned("default", "web").is_some());
        assert!(store.assigned("other", "web").is_none());
        store.assign("default", "web", None);
        assert!(store.assigned("default", "web").is_none());

        let request = TokenRequest { resource: "r".into(), ..Default::default() };
        assert!(selected(&identity, &request));
        assert!(selected(&identity, &TokenRequest { client_id: Some("APP".into()), ..request.clone() }));
        assert!(!selected(&identity, &TokenRequest { client_id: Some("other".into()), ..request.clone() }));
        assert!(!selected(&identity, &TokenRequest { msi_res_id: Some("/subscriptions/x".into()), ..request }));
    }
}
