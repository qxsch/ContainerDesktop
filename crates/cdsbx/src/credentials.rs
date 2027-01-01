//! Named credentials: where a secret comes from, where it may be sent, and how it is put on a request.
//!
//! A rule names a credential (`credential: github`) and never holds one. What the name means is the host's decision,
//! kept in `credentials.yaml` and the provider files beside it (see [`registry`]), plus the credentials that are built
//! in. Every request that a rule sends with a credential goes through [`Book::present`], which checks, for that
//! request, that the credential allows its method, host and path, fetches the secret, and returns the headers to add.
//! The sandbox never sees the secret, and no secret is ever written to a log: only the credential's name.
//!
//! The secret comes from the operating system's credential store (`cdsbx credential set NAME`), an environment
//! variable of the process that runs the sandbox, a provider such as the GitHub CLI, or a command. A store or an
//! environment variable is read on every request, so a rotated secret works at once. A program's answer is reused
//! until it expires, and one request at a time asks for it.
pub mod inventory;
pub mod manage;
pub mod os;
pub mod provider;
pub mod registry;
pub mod status;

use anyhow::Result;
use base64::{engine::general_purpose::STANDARD, Engine};
use cdsbx_spec::{
    credential::{Auth, Format},
    scope::permits,
};
use provider::{Failure, Fetched};
pub use registry::{Origin, Registry, Resolved, Sourced};
pub use status::{Listing, ProviderSummary, State, Summary, Test};
use std::{
    collections::HashMap,
    fmt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant, SystemTime},
};
use zeroize::Zeroizing;

/// A secret from a program is not used in its last minute, so it cannot run out on the way.
const SKEW: Duration = Duration::from_secs(60);
/// How often the files are looked at again.
const RECHECK: Duration = Duration::from_secs(1);

/// The request a credential is asked to sign. The path has no query string.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub path: &'a str,
}

impl fmt::Display for Request<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} https://{}{}", self.method, self.host, self.path)
    }
}

/// The headers a credential adds to a request.
pub struct Presented {
    pub headers: Vec<(String, Zeroizing<String>)>,
}

/// Why a credential was not presented. The text is safe to show and to log: it holds no secret, and nothing that a
/// program printed but its own hint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// `credential: NAME` names nothing the host offers.
    Unknown(String),
    /// The credential exists, but not for this request.
    Scope { name: String, request: String },
    /// There is no secret yet.
    Missing { name: String, how: String },
    /// A store, a provider or a command could not give the secret.
    Failed { name: String, why: String },
    /// The host's files cannot be used.
    Invalid { name: String, why: String },
}

impl Refusal {
    /// The credential the refusal is about.
    pub fn name(&self) -> &str {
        match self {
            Self::Unknown(name) | Self::Scope { name, .. } | Self::Missing { name, .. } | Self::Failed { name, .. } | Self::Invalid { name, .. } => name,
        }
    }

    /// The status a sandbox is given for a request that could not be sent: a credential that cannot be had is the
    /// host's trouble, a refusal is the request's.
    pub fn status(&self) -> &'static str {
        match self {
            Self::Missing { .. } | Self::Failed { .. } => "502 Bad Gateway",
            _ => "403 Forbidden",
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown(name) => write!(
                f,
                "credential `{name}` is not defined; `cdsbx credential ls` lists the ones that are, `cdsbx credential add {name}` defines it"
            ),
            Self::Scope { name, request } => write!(
                f,
                "credential `{name}` does not allow {request}; widen its scopes or narrow the rule"
            ),
            Self::Missing { name, how } => write!(f, "credential `{name}` has no secret: {how}"),
            Self::Failed { name, why } => write!(f, "credential `{name}`: {why}"),
            Self::Invalid { name, why } => write!(f, "credential `{name}` cannot be used: {why}"),
        }
    }
}

impl std::error::Error for Refusal {}

/// What the broker needs from the credentials.
pub trait Present: Send + Sync {
    fn present(&self, credential: &str, request: &Request<'_>) -> Result<Presented, Refusal>;
    /// The service refused what was presented. Gives `true` when a secret that had been kept was dropped, so asking
    /// again can give a new one.
    fn reject(&self, _credential: &str) -> bool {
        false
    }
}

/// Everything outside the process that a credential can ask. Tests replace it.
pub trait Sources: Send + Sync {
    fn stored(&self, name: &str) -> Result<Option<Zeroizing<String>>>;
    fn has_stored(&self, name: &str) -> Result<bool>;
    fn store(&self, name: &str, secret: &str) -> Result<()>;
    fn forget(&self, name: &str) -> Result<bool>;
    fn env(&self, var: &str) -> Option<Zeroizing<String>>;
    fn fetch(&self, command: &[String], format: Format) -> Result<Fetched, Failure>;
    fn check(&self, command: &[String]) -> Result<(), Failure>;
    fn now(&self) -> SystemTime;
}

/// The real thing: the operating system's store, the environment and the programs on the PATH.
pub struct System;

impl Sources for System {
    fn stored(&self, name: &str) -> Result<Option<Zeroizing<String>>> {
        os::read(&os::target(name))
    }
    fn has_stored(&self, name: &str) -> Result<bool> {
        os::exists(&os::target(name))
    }
    fn store(&self, name: &str, secret: &str) -> Result<()> {
        os::write(&os::target(name), secret)
    }
    fn forget(&self, name: &str) -> Result<bool> {
        os::delete(&os::target(name))
    }
    fn env(&self, var: &str) -> Option<Zeroizing<String>> {
        std::env::var(var).ok().map(Zeroizing::new)
    }
    fn fetch(&self, command: &[String], format: Format) -> Result<Fetched, Failure> {
        provider::fetch(command, format, provider::TIMEOUT)
    }
    fn check(&self, command: &[String]) -> Result<(), Failure> {
        provider::check(command, provider::TIMEOUT)
    }
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}

struct Loaded {
    registry: Arc<Registry>,
    stamp: registry::Stamp,
    checked: Instant,
}

struct Cached {
    fingerprint: String,
    fetched: Fetched,
    until: SystemTime,
}

/// The credentials of a host: its files, its cache and the way to ask for a secret.
pub struct Book {
    root: Option<PathBuf>,
    sources: Arc<dyn Sources>,
    recheck: Duration,
    loaded: Mutex<Option<Loaded>>,
    cache: Mutex<HashMap<String, Cached>>,
    flights: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl Book {
    /// The credentials of the host whose state is in `root`. Without one, only what is built in.
    pub fn new(root: Option<&Path>) -> Self {
        Self::with(root, Arc::new(System), RECHECK)
    }

    pub fn with(root: Option<&Path>, sources: Arc<dyn Sources>, recheck: Duration) -> Self {
        Self {
            root: root.map(Path::to_owned),
            sources,
            recheck,
            loaded: Mutex::new(None),
            cache: Mutex::new(HashMap::new()),
            flights: Mutex::new(HashMap::new()),
        }
    }

    /// The folder of `credentials.yaml` and `providers/`.
    pub fn root(&self) -> Option<&Path> {
        self.root.as_deref()
    }

    /// What the host offers now. A file that changed is read again, at most once a second.
    pub fn registry(&self) -> Arc<Registry> {
        let mut loaded = lock(&self.loaded);
        let due = loaded.as_ref().is_none_or(|l| l.checked.elapsed() >= self.recheck);
        if due {
            let stamp = self.root.as_deref().map(registry::stamp).unwrap_or_default();
            match loaded.as_mut() {
                Some(l) if l.stamp == stamp => l.checked = Instant::now(),
                _ => {
                    *loaded = Some(Loaded {
                        registry: Arc::new(Registry::load(self.root.as_deref())),
                        stamp,
                        checked: Instant::now(),
                    })
                }
            }
        }
        loaded.as_ref().map(|l| l.registry.clone()).unwrap_or_default()
    }

    /// Forget what was read and what was fetched.
    pub fn reload(&self) {
        *lock(&self.loaded) = None;
        lock(&self.cache).clear();
    }

    fn cached(&self, name: &str, fingerprint: &str) -> Option<Fetched> {
        let now = self.sources.now();
        let mut cache = lock(&self.cache);
        match cache.get(name) {
            Some(hit) if hit.fingerprint == fingerprint && hit.until > now => Some(hit.fetched.clone()),
            Some(_) => {
                cache.remove(name);
                None
            }
            None => None,
        }
    }

    /// Ask the program, unless another request is already asking: then wait for its answer.
    fn program(&self, resolved: &Resolved, program: &registry::Program) -> Result<Fetched, Refusal> {
        let (name, fingerprint) = (resolved.name.as_str(), resolved.fingerprint());
        if let Some(hit) = self.cached(name, &fingerprint) {
            return Ok(hit);
        }
        let flight = lock(&self.flights).entry(name.to_owned()).or_default().clone();
        let _turn = lock(&flight);
        if let Some(hit) = self.cached(name, &fingerprint) {
            return Ok(hit);
        }
        let fetched = self.sources.fetch(&program.command, program.format).map_err(|failure| Refusal::Failed {
            name: name.to_owned(),
            why: match (&failure, &program.setup) {
                (Failure::Missing(_) | Failure::Failed { .. }, Some(setup)) => format!("{failure}; {setup}"),
                _ => failure.to_string(),
            },
        })?;
        let now = self.sources.now();
        let until = match fetched.expires {
            Some(expires) => expires.checked_sub(SKEW),
            None => Some(now + program.ttl),
        }
        .map(|until| until.min(now + program.max_ttl));
        if let Some(until) = until.filter(|until| *until > now) {
            lock(&self.cache).insert(
                name.to_owned(),
                Cached {
                    fingerprint,
                    fetched: fetched.clone(),
                    until,
                },
            );
        }
        Ok(fetched)
    }

    /// The secret of a credential, from wherever it comes.
    fn secret(&self, resolved: &Resolved) -> Result<Fetched, Refusal> {
        let name = resolved.name.clone();
        let failed = |why: String| Refusal::Failed { name: name.clone(), why };
        let only = |token: Zeroizing<String>| Fetched {
            token: Some(token),
            headers: Vec::new(),
            expires: None,
        };
        match &resolved.source {
            Sourced::Stored => self
                .sources
                .stored(&name)
                .map_err(|e| failed(format!("the credential store failed: {e:#}")))?
                .map(only)
                .ok_or_else(|| Refusal::Missing {
                    name: name.clone(),
                    how: format!("store it with `cdsbx credential set {name}`"),
                }),
            Sourced::Env(var) => self.sources.env(var).map(only).ok_or_else(|| Refusal::Missing {
                name: name.clone(),
                how: format!("set the environment variable {var} for the process that runs the sandbox"),
            }),
            Sourced::Program(program) => self.program(resolved, program),
        }
    }

    /// The headers for a secret, the way the credential says.
    fn headers(&self, resolved: &Resolved, fetched: &Fetched) -> Result<Presented, Refusal> {
        let failed = |why: String| Refusal::Failed {
            name: resolved.name.clone(),
            why,
        };
        let token = |printable: fn(&u8) -> bool| -> Result<&Zeroizing<String>, Refusal> {
            let token = fetched.token.as_ref().ok_or_else(|| {
                failed("the provider gave headers but no token; use `auth: provider` to send its headers".into())
            })?;
            if token.is_empty() || !token.bytes().all(|b| printable(&b)) {
                return Err(failed("the secret is not usable as a token: expected one word of printable characters".into()));
            }
            Ok(token)
        };
        let graphic = |b: &u8| b.is_ascii_graphic();
        let headers = match &resolved.auth {
            Auth::Bearer => vec![("Authorization".to_owned(), Zeroizing::new(format!("Bearer {}", token(graphic)?.as_str())))],
            Auth::Header { name, prefix } => vec![(name.clone(), Zeroizing::new(format!("{prefix}{}", token(graphic)?.as_str())))],
            Auth::Basic(user) => {
                let secret = token(|b| (0x20..0x7f).contains(b))?;
                let encoded = Zeroizing::new(STANDARD.encode(format!("{user}:{}", secret.as_str())));
                vec![("Authorization".to_owned(), Zeroizing::new(format!("Basic {}", encoded.as_str())))]
            }
            Auth::Provider if fetched.headers.is_empty() => {
                vec![("Authorization".to_owned(), Zeroizing::new(format!("Bearer {}", token(graphic)?.as_str())))]
            }
            Auth::Provider => {
                for (name, _) in &fetched.headers {
                    if !resolved.allow_headers.contains(&name.to_ascii_lowercase()) {
                        return Err(failed(format!(
                            "the provider set `{name}`, which the credential does not allow; list it in `allowHeaders`"
                        )));
                    }
                }
                fetched.headers.clone()
            }
        };
        Ok(Presented { headers })
    }

    /// The headers that carry `credential` on `request`, or why not.
    pub fn present(&self, credential: &str, request: &Request<'_>) -> Result<Presented, Refusal> {
        let registry = self.registry();
        let resolved = registry.resolve(credential)?;
        if !permits(&resolved.scopes, request.method, request.host, request.path) {
            return Err(Refusal::Scope {
                name: credential.to_owned(),
                request: request.to_string(),
            });
        }
        let fetched = self.secret(&resolved)?;
        self.headers(&resolved, &fetched)
    }
}

impl Present for Book {
    fn present(&self, credential: &str, request: &Request<'_>) -> Result<Presented, Refusal> {
        Book::present(self, credential, request)
    }

    fn reject(&self, credential: &str) -> bool {
        lock(&self.cache).remove(credential).is_some()
    }
}

#[cfg(test)]
mod tests;
