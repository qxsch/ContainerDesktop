//! What the host offers: the built-in credentials and providers, and the host's own `credentials.yaml` and
//! `providers/*.yaml`. The sandbox has no say in any of it.
//!
//! A broken `credentials.yaml` fails closed: nothing is presented until it is fixed, because a half-read file could
//! bring back a built-in credential the user had narrowed. A broken provider file only takes away the credentials
//! that use it.
use super::Refusal;
use anyhow::{bail, ensure, Context, Result};
use cdsbx_spec::{
    credential::{self, Auth, Format, Grant, Grants, Provider, Source},
    diag::Report,
    scope::Scope,
};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

pub const FILE: &str = "credentials.yaml";
pub const PROVIDERS: &str = "providers";
const MAX_FILE: u64 = 256 * 1024;
const MAX_PROVIDER_FILE: u64 = 64 * 1024;
const MAX_PROVIDERS: usize = 64;
/// How long a secret from a program is reused when nothing says otherwise.
pub const DEFAULT_TTL: Duration = Duration::from_secs(5 * 60);
/// The longest a secret from a program is reused, even if it says it lasts longer.
pub const DEFAULT_MAX_TTL: Duration = Duration::from_secs(60 * 60);

const GH: &str = include_str!("builtin/gh.yaml");

/// Where an entry comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
    /// Part of cdsbx; there on every update.
    Builtin,
    /// The host's own file.
    File,
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub grant: Grant,
    pub origin: Origin,
}

#[derive(Clone, Debug)]
pub struct ProviderEntry {
    pub provider: Provider,
    pub origin: Origin,
}

/// Everything the host offers, read once and reread when a file changes.
#[derive(Clone, Debug, Default)]
pub struct Registry {
    /// Why nothing can be presented, when `credentials.yaml` is unusable.
    pub broken: Option<String>,
    pub credentials: BTreeMap<String, Entry>,
    pub providers: BTreeMap<String, ProviderEntry>,
    /// Provider files that cannot be used, by file name, with the first problem.
    pub problems: BTreeMap<String, String>,
}

/// A program as the book runs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program {
    pub provider: Option<String>,
    /// The program and its arguments with the settings filled in.
    pub command: Vec<String>,
    pub format: Format,
    pub ttl: Duration,
    pub max_ttl: Duration,
    pub check: Vec<String>,
    pub setup: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Sourced {
    Stored,
    Env(String),
    Program(Program),
}

/// A credential with everything a request needs to know: where the secret comes from, where it may go, and how it is
/// put on the request.
#[derive(Clone, Debug)]
pub struct Resolved {
    pub name: String,
    pub origin: Origin,
    pub description: String,
    /// Where the secret may go. Empty means anywhere, with any method: see [`cdsbx_spec::scope::permits`].
    pub scopes: Vec<Scope>,
    pub source: Sourced,
    pub auth: Auth,
    /// Lowercase names of the headers a provider may set.
    pub allow_headers: Vec<String>,
    pub expires: Option<String>,
}

impl Resolved {
    /// Changes when a grant or its provider changes, so a secret fetched under the old one is not reused.
    pub fn fingerprint(&self) -> String {
        format!("{:?}|{:?}|{:?}", self.source, self.auth, self.allow_headers)
    }
}

fn first_problem(report: &Report) -> String {
    report
        .first_error()
        .map_or_else(|| "it is not valid".to_owned(), |d| d.text())
}

fn read_limited(path: &Path, limit: u64) -> Result<Option<String>> {
    let meta = match fs::metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    };
    ensure!(meta.is_file(), "{} is not a file", path.display());
    ensure!(meta.len() <= limit, "{} is larger than {} KiB", path.display(), limit / 1024);
    let text = fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    Ok(Some(text))
}

/// A YAML document as the checks read it, with the problem in words.
fn parse(text: &str) -> Result<serde_yaml::Value> {
    serde_yaml::from_str(text).map_err(|e| anyhow::anyhow!("not valid YAML: {e}"))
}

fn builtin_provider() -> Provider {
    let provider: Provider = serde_yaml::from_str(GH).expect("the built-in gh provider is valid");
    provider
}

/// Whether a provider of this name is built in, so that a file of that name replaces it.
pub fn is_builtin_provider(name: &str) -> bool {
    name == builtin_provider().name
}

fn builtin_grants() -> BTreeMap<String, Entry> {
    let github = Grant {
        description: Some("GitHub, through the GitHub CLI login (`gh auth login`).".into()),
        provider: Some("gh".into()),
        ..Grant::default()
    };
    BTreeMap::from([(
        "github".to_owned(),
        Entry {
            grant: github,
            origin: Origin::Builtin,
        },
    )])
}

impl Registry {
    /// The built-ins alone.
    pub fn builtin() -> Self {
        let provider = builtin_provider();
        Self {
            broken: None,
            credentials: builtin_grants(),
            providers: BTreeMap::from([(
                provider.name.clone(),
                ProviderEntry {
                    provider,
                    origin: Origin::Builtin,
                },
            )]),
            problems: BTreeMap::new(),
        }
    }

    /// The built-ins, then what the host's files add and replace. Never fails: what cannot be read is recorded.
    pub fn load(root: Option<&Path>) -> Self {
        let mut registry = Self::builtin();
        let Some(root) = root else {
            return registry;
        };
        registry.read_providers(&root.join(PROVIDERS));
        match Self::read_grants(&root.join(FILE)) {
            Ok(Some(grants)) => {
                for (name, grant) in grants.credentials {
                    registry.credentials.insert(
                        name,
                        Entry {
                            grant,
                            origin: Origin::File,
                        },
                    );
                }
            }
            Ok(None) => {}
            Err(e) => registry.broken = Some(format!("{FILE} is not usable: {e:#}")),
        }
        registry
    }

    fn read_grants(path: &Path) -> Result<Option<Grants>> {
        let Some(text) = read_limited(path, MAX_FILE)? else {
            return Ok(None);
        };
        let doc = parse(&text)?;
        let report = credential::check_grants(&doc);
        ensure!(!report.has_errors(), "{}", first_problem(&report));
        Ok(Some(serde_yaml::from_value(doc)?))
    }

    fn read_providers(&mut self, dir: &Path) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        let mut files: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|e| e == "yaml"))
            .collect();
        files.sort();
        for (i, path) in files.iter().enumerate() {
            let file = path.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned());
            if i >= MAX_PROVIDERS {
                self.problems.insert(file, format!("at most {MAX_PROVIDERS} provider files"));
                continue;
            }
            match Self::read_provider(path) {
                Ok(provider) => {
                    self.providers.insert(
                        provider.name.clone(),
                        ProviderEntry {
                            provider,
                            origin: Origin::File,
                        },
                    );
                }
                Err(e) => {
                    self.problems.insert(file, format!("{e:#}"));
                }
            }
        }
    }

    fn read_provider(path: &Path) -> Result<Provider> {
        let Some(text) = read_limited(path, MAX_PROVIDER_FILE)? else {
            bail!("the file is gone");
        };
        let doc = parse(&text)?;
        let report = credential::check_provider(&doc);
        ensure!(!report.has_errors(), "{}", first_problem(&report));
        let provider: Provider = serde_yaml::from_value(doc)?;
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or_default();
        ensure!(
            provider.name == stem,
            "the file is named {stem}.yaml, so the provider is `name: {stem}`, not `{}`",
            provider.name
        );
        Ok(provider)
    }

    /// Turn the name a rule wrote into what a request needs.
    pub fn resolve(&self, name: &str) -> Result<Resolved, Refusal> {
        let invalid = |why: String| Refusal::Invalid {
            name: name.to_owned(),
            why,
        };
        if let Some(why) = &self.broken {
            return Err(invalid(why.clone()));
        }
        let entry = self.credentials.get(name).ok_or_else(|| Refusal::Unknown(name.to_owned()))?;
        let grant = &entry.grant;
        let mut scopes = grant.parsed_scopes().map_err(&invalid)?;
        let timing = |text: &Option<String>| text.as_deref().map(credential::parse_duration).transpose().map_err(&invalid);
        let ttl = timing(&grant.ttl)?.map(Duration::from_secs);
        let mut auth = grant.auth.clone();
        let mut allow = grant.allow_headers.clone();
        let source = match grant.source().map_err(&invalid)? {
            Source::Stored => Sourced::Stored,
            Source::Env(var) => Sourced::Env(var.to_owned()),
            Source::Command(command) => Sourced::Program(Program {
                provider: None,
                command: command.to_vec(),
                format: grant.format.unwrap_or_default(),
                ttl: ttl.unwrap_or(DEFAULT_TTL).min(DEFAULT_MAX_TTL),
                max_ttl: DEFAULT_MAX_TTL,
                check: Vec::new(),
                setup: None,
            }),
            Source::Provider(provider_name) => {
                let provider = match self.providers.get(provider_name) {
                    Some(found) => &found.provider,
                    None => {
                        let broken = self.problems.iter().find(|(file, _)| file.strip_suffix(".yaml") == Some(provider_name));
                        return Err(invalid(match broken {
                            Some((file, why)) => format!("provider `{provider_name}` cannot be used: {file}: {why}"),
                            None => format!("there is no provider `{provider_name}`; `cdsbx provider ls` lists them"),
                        }));
                    }
                };
                let mut settings = provider.parameters.clone();
                for (key, value) in &grant.with {
                    ensure_setting(&settings, key).map_err(&invalid)?;
                    settings.insert(key.clone(), value.clone());
                }
                let fill_all = |words: &[String]| -> Result<Vec<String>, Refusal> {
                    words.iter().map(|w| credential::fill(w, &settings)).collect::<Result<_, _>>().map_err(&invalid)
                };
                let max_ttl = timing(&provider.max_ttl)?.map_or(DEFAULT_MAX_TTL, Duration::from_secs);
                let provider_ttl = timing(&provider.ttl)?.map(Duration::from_secs);
                if scopes.is_empty() {
                    scopes = provider.scopes.iter().map(|s| Scope::parse(s)).collect::<Result<_, _>>().map_err(&invalid)?;
                }
                auth = auth.or_else(|| provider.auth.clone());
                if allow.is_empty() {
                    allow = provider.allow_headers.clone();
                }
                Sourced::Program(Program {
                    provider: Some(provider.name.clone()),
                    command: fill_all(&provider.command)?,
                    format: provider.format.unwrap_or_default(),
                    ttl: ttl.or(provider_ttl).unwrap_or(DEFAULT_TTL).min(max_ttl),
                    max_ttl,
                    check: fill_all(&provider.check)?,
                    setup: provider.setup.clone(),
                })
            }
        };
        if allow.is_empty() {
            allow = vec!["Authorization".into()];
        }
        Ok(Resolved {
            name: name.to_owned(),
            origin: entry.origin,
            description: grant.description.clone().unwrap_or_default(),
            scopes,
            source,
            auth: auth.unwrap_or_default(),
            allow_headers: allow.iter().map(|h| h.to_ascii_lowercase()).collect(),
            expires: grant.expires.clone(),
        })
    }
}

fn ensure_setting(known: &BTreeMap<String, String>, key: &str) -> Result<(), String> {
    if known.contains_key(key) {
        return Ok(());
    }
    let names: Vec<&str> = known.keys().map(String::as_str).collect();
    Err(if names.is_empty() {
        format!("the provider takes no settings, not `{key}`")
    } else {
        format!("the provider has no setting `{key}`; it takes {}", names.join(", "))
    })
}

// The host's files, as text and as a document, for the commands and the desktop app that edit them.

/// The files the book watches: their names, sizes and times.
pub type Stamp = Vec<(OsString, u64, Option<SystemTime>)>;

pub fn stamp(root: &Path) -> Stamp {
    let mut found = Stamp::new();
    let mut note = |path: &Path| {
        if let Ok(meta) = fs::metadata(path) {
            found.push((path.as_os_str().to_owned(), meta.len(), meta.modified().ok()));
        }
    };
    note(&root.join(FILE));
    if let Ok(entries) = fs::read_dir(root.join(PROVIDERS)) {
        let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
        paths.sort();
        for path in &paths {
            note(path);
        }
    }
    found
}

/// The line that gives an editor the JSON Schema of a kind of file: `credentials` or `provider`.
fn header(kind: &str) -> String {
    format!("# yaml-language-server: $schema={}\n", cdsbx_spec::schema::schema_url(kind))
}

/// What a new `credentials.yaml` starts as.
pub fn skeleton() -> String {
    format!("{}version: 1\nkind: Credentials\ncredentials: {{}}\n", header("credentials"))
}

/// The text of `credentials.yaml`, or the skeleton when there is none yet.
pub fn read_text(root: &Path) -> Result<String> {
    Ok(read_limited(&root.join(FILE), MAX_FILE)?.unwrap_or_else(skeleton))
}

/// Hold the lock that keeps two editors from writing `credentials.yaml` at once.
fn lock(root: &Path) -> Result<fs::File> {
    let dir = root.join("locks");
    fs::create_dir_all(&dir)?;
    let file = fs::File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("credentials"))?;
    file.lock().context("cannot lock credentials.yaml")?;
    Ok(file)
}

fn write_atomic(path: &Path, text: &str) -> Result<()> {
    let dir = path.parent().context("missing folder")?;
    fs::create_dir_all(dir)?;
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(text.as_bytes())?;
    // A reader can hold the file for a moment, and Windows then refuses the replacement.
    for attempt in 0.. {
        match file.persist(path) {
            Ok(_) => return Ok(()),
            Err(e) if attempt < 20 => {
                file = e.file;
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(e.error.into()),
        }
    }
    unreachable!()
}

/// Check the text of a `credentials.yaml`. Errors and warnings, each with where and what to write.
pub fn check_text(text: &str) -> Report {
    match parse(text) {
        Ok(doc) => credential::check_grants(&doc),
        Err(e) => {
            let mut report = Report::default();
            report.error("bad-yaml", "", e.to_string());
            report
        }
    }
}

/// Replace `credentials.yaml` with `text`, which must have no errors. The previous file is kept as
/// `credentials.yaml.bak` so a mistake can be undone.
pub fn write_text(root: &Path, text: &str) -> Result<Report> {
    ensure!(text.len() as u64 <= MAX_FILE, "credentials.yaml is larger than {} KiB", MAX_FILE / 1024);
    let report = check_text(text);
    if let Some(error) = report.first_error() {
        bail!("{}", error.text());
    }
    let _lock = lock(root)?;
    let path = root.join(FILE);
    if path.is_file() {
        let _ = fs::copy(&path, root.join(format!("{FILE}.bak")));
    }
    write_atomic(&path, text)?;
    Ok(report)
}

/// Change the grants and write them back. The file is written as canonical YAML: comments are not kept, except the
/// line that gives an editor the schema.
pub fn edit(root: &Path, change: impl FnOnce(&mut Grants) -> Result<()>) -> Result<Report> {
    let _lock = lock(root)?;
    let path = root.join(FILE);
    let mut grants = match Registry::read_grants(&path)? {
        Some(grants) => grants,
        None => Grants::default(),
    };
    change(&mut grants)?;
    let text = format!("{}{}", header("credentials"), serde_yaml::to_string(&grants)?);
    let report = check_text(&text);
    if let Some(error) = report.first_error() {
        bail!("{}", error.text());
    }
    if path.is_file() {
        let _ = fs::copy(&path, root.join(format!("{FILE}.bak")));
    }
    write_atomic(&path, &text)?;
    Ok(report)
}

// Provider files: `providers/NAME.yaml`, one provider each. They are written as they are given, comments and all.

fn provider_path(root: &Path, name: &str) -> Result<PathBuf> {
    credential::check_name(name).map_err(anyhow::Error::msg)?;
    Ok(root.join(PROVIDERS).join(format!("{name}.yaml")))
}

/// The YAML a built-in provider is defined by, so that a change to it starts from what it is.
fn builtin_provider_text(name: &str) -> Option<String> {
    is_builtin_provider(name).then(|| format!("{}{GH}", header("provider")))
}

/// Whether `providers/NAME.yaml` exists, usable or not.
pub fn has_provider_file(root: &Path, name: &str) -> bool {
    provider_path(root, name).is_ok_and(|path| path.is_file())
}

/// The text of a provider's file, whether it is usable or not. A built-in provider without a file of its own gives the
/// YAML it is defined by: saving that is how a built-in provider is replaced.
pub fn provider_text(root: &Path, name: &str) -> Result<String> {
    if let Some(text) = read_limited(&provider_path(root, name)?, MAX_PROVIDER_FILE)? {
        return Ok(text);
    }
    builtin_provider_text(name).with_context(|| format!("no provider is named `{name}`"))
}

/// Check the text of the file `providers/NAME.yaml`: what a provider file asks for, and that it says `name: NAME`. Errors
/// and warnings, each with where and what to write.
pub fn check_provider_text(name: &str, text: &str) -> Report {
    match parse(text) {
        Ok(doc) => {
            let mut report = credential::check_provider(&doc);
            report.extend(credential::check_provider_name(name, &doc));
            report
        }
        Err(e) => {
            let mut report = Report::default();
            report.error("bad-yaml", "", e.to_string());
            report
        }
    }
}

/// The `name:` that the text of a provider gives itself, which is also the name of its file.
pub fn provider_named(text: &str) -> Result<String> {
    let doc = parse(text)?;
    match doc.get("name") {
        Some(serde_yaml::Value::String(name)) => Ok(name.clone()),
        _ => bail!("the provider has no `name:`"),
    }
}

/// Write `providers/NAME.yaml`. The text must have no errors and say `name: NAME`. With `create`, a provider file that
/// exists is refused. The file it replaces is kept as `NAME.yaml.bak`.
pub fn write_provider(root: &Path, name: &str, text: &str, create: bool) -> Result<Report> {
    let path = provider_path(root, name)?;
    ensure!(
        text.len() as u64 <= MAX_PROVIDER_FILE,
        "a provider file is larger than {} KiB",
        MAX_PROVIDER_FILE / 1024
    );
    let mut report = check_provider_text(name, text);
    if let Some(error) = report.first_error() {
        bail!("{}", error.text());
    }
    let _lock = lock(root)?;
    let exists = path.is_file();
    ensure!(!(create && exists), "{PROVIDERS}/{name}.yaml exists already; edit it instead");
    if exists {
        let _ = fs::copy(&path, path.with_extension("yaml.bak"));
    } else {
        let files = fs::read_dir(root.join(PROVIDERS)).map_or(0, |dir| {
            dir.filter_map(|e| e.ok())
                .filter(|e| e.path().extension().is_some_and(|x| x == "yaml"))
                .count()
        });
        ensure!(files < MAX_PROVIDERS, "at most {MAX_PROVIDERS} provider files");
        if is_builtin_provider(name) {
            report.warning(
                "replaces-builtin",
                "name",
                format!("`{name}` takes the place of the built-in provider of that name; removing the file brings the built-in one back"),
            );
        }
    }
    write_atomic(&path, text)?;
    Ok(report)
}

/// Take `providers/NAME.yaml` away, keeping it as `NAME.yaml.bak`. A built-in provider has no file of its own to remove,
/// unless a file replaced it.
pub fn remove_provider(root: &Path, name: &str) -> Result<()> {
    let path = provider_path(root, name)?;
    let _lock = lock(root)?;
    match fs::rename(&path, path.with_extension("yaml.bak")) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if is_builtin_provider(name) {
                bail!("provider `{name}` is built in; there is no {PROVIDERS}/{name}.yaml to remove");
            }
            bail!("there is no {PROVIDERS}/{name}.yaml")
        }
        Err(e) => Err(e).with_context(|| format!("cannot remove {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn the_github_credential_is_built_in_and_needs_nothing_else() {
        let registry = Registry::load(None);
        let github = registry.resolve("github").unwrap();
        assert_eq!(github.origin, Origin::Builtin);
        assert_eq!(github.auth, Auth::Bearer);
        let Sourced::Program(program) = &github.source else {
            panic!("{github:?}")
        };
        assert_eq!(program.command, ["gh", "auth", "token", "--hostname", "github.com"]);
        assert_eq!(program.ttl, Duration::from_secs(300));
        assert_eq!(program.check, ["gh", "auth", "status", "--hostname", "github.com"]);
        assert!(github.scopes.iter().any(|s| s.matches("POST", "api.github.com", "/repos/a/b/issues")));
        assert!(github.scopes.iter().any(|s| s.matches("GET", "uploads.github.com", "/x")));
        assert!(!github.scopes.iter().any(|s| s.matches("GET", "github.com", "/")));
        assert!(credential::check_provider(&serde_yaml::from_str(GH).unwrap()).first_error().is_none());
    }

    #[test]
    fn the_hosts_files_add_and_replace() {
        let dir = temp();
        fs::write(
            dir.path().join(FILE),
            "version: 1\nkind: Credentials\ncredentials:\n  github:\n    provider: gh\n    with: {hostname: ghe.example.org}\n    scopes: ['https://ghe.example.org/api/v3/**']\n  anthropic:\n    env: ANTHROPIC_API_KEY\n    auth: {header: x-api-key}\n    scopes: ['POST https://api.anthropic.com/v1/messages']\n",
        )
        .unwrap();
        let registry = Registry::load(Some(dir.path()));
        let github = registry.resolve("github").unwrap();
        assert_eq!(github.origin, Origin::File);
        let Sourced::Program(program) = &github.source else { panic!() };
        assert_eq!(program.command[4], "ghe.example.org");
        assert_eq!(github.scopes.len(), 1);
        let anthropic = registry.resolve("anthropic").unwrap();
        assert_eq!(anthropic.source, Sourced::Env("ANTHROPIC_API_KEY".into()));
        assert_eq!(anthropic.auth, Auth::Header { name: "x-api-key".into(), prefix: String::new() });
        assert_eq!(registry.resolve("nope").unwrap_err(), Refusal::Unknown("nope".into()));
    }

    #[test]
    fn a_broken_file_fails_closed_even_for_built_ins() {
        let dir = temp();
        for text in ["credentials: [", "version: 1\nkind: Credentials\ncredentials:\n  github:\n    env: 1BAD\n    scopes: []"] {
            fs::write(dir.path().join(FILE), text).unwrap();
            let registry = Registry::load(Some(dir.path()));
            assert!(registry.broken.as_deref().is_some_and(|b| b.contains(FILE)), "{text}");
            let refusal = registry.resolve("github").unwrap_err();
            assert!(matches!(refusal, Refusal::Invalid { .. }), "{refusal:?}");
        }
    }

    #[test]
    fn a_provider_file_extends_and_a_broken_one_only_costs_its_own_credentials() {
        let dir = temp();
        fs::create_dir(dir.path().join(PROVIDERS)).unwrap();
        fs::write(
            dir.path().join(PROVIDERS).join("acme.yaml"),
            "version: 1\nkind: CredentialProvider\nname: acme\ncommand: [acme, token, '{tenant}']\nparameters: {tenant: main}\nformat: json\nscopes: ['https://api.acme.example/**']\nttl: 2m\nmaxTtl: 90s\n",
        )
        .unwrap();
        fs::write(dir.path().join(PROVIDERS).join("bad.yaml"), "version: 1\nkind: CredentialProvider\nname: other\ncommand: [x]\n").unwrap();
        fs::write(
            dir.path().join(FILE),
            "version: 1\nkind: Credentials\ncredentials:\n  acme-a:\n    provider: acme\n  acme-b:\n    provider: acme\n    with: {tenant: b}\n    scopes: ['GET https://b.acme.example/**']\n  broken:\n    provider: bad\n  wrong:\n    provider: acme\n    with: {nope: x}\n",
        )
        .unwrap();
        let registry = Registry::load(Some(dir.path()));
        let a = registry.resolve("acme-a").unwrap();
        let Sourced::Program(pa) = &a.source else { panic!() };
        assert_eq!((pa.command[2].as_str(), pa.format), ("main", Format::Json));
        assert_eq!((pa.ttl, pa.max_ttl), (Duration::from_secs(90), Duration::from_secs(90)));
        assert!(a.scopes[0].matches("GET", "api.acme.example", "/x"));
        let b = registry.resolve("acme-b").unwrap();
        let Sourced::Program(pb) = &b.source else { panic!() };
        assert_eq!(pb.command[2], "b");
        assert_eq!(b.scopes.len(), 1);
        let Refusal::Invalid { why, .. } = registry.resolve("broken").unwrap_err() else { panic!() };
        assert!(why.contains("bad.yaml") && why.contains("named bad.yaml"), "{why}");
        let Refusal::Invalid { why, .. } = registry.resolve("wrong").unwrap_err() else { panic!() };
        assert!(why.contains("no setting `nope`") && why.contains("tenant"), "{why}");
        assert!(registry.resolve("github").is_ok());
    }

    #[test]
    fn a_credential_without_scopes_is_usable_and_may_go_anywhere() {
        let dir = temp();
        fs::create_dir(dir.path().join(PROVIDERS)).unwrap();
        fs::write(
            dir.path().join(PROVIDERS).join("open.yaml"),
            "version: 1\nkind: CredentialProvider\nname: open\ncommand: [open, token]\n",
        )
        .unwrap();
        fs::write(
            dir.path().join(FILE),
            "version: 1\nkind: Credentials\ncredentials:\n  loose:\n    command: [x]\n  stored: {}\n  fetched:\n    provider: open\n  github-own:\n    provider: gh\n",
        )
        .unwrap();
        let registry = Registry::load(Some(dir.path()));
        assert!(registry.broken.is_none(), "{:?}", registry.broken);
        for name in ["loose", "stored", "fetched"] {
            assert!(registry.resolve(name).unwrap().scopes.is_empty(), "{name} has no scopes, so it may go anywhere");
        }
        // A provider that names scopes still limits the credentials that do not say otherwise.
        assert_eq!(registry.resolve("github-own").unwrap().scopes.len(), 2);
    }

    #[test]
    fn editing_writes_canonical_yaml_keeps_a_backup_and_refuses_errors() {
        let dir = temp();
        let root = dir.path();
        let report = edit(root, |g| {
            g.credentials.insert(
                "work".into(),
                Grant {
                    env: Some("WORK_TOKEN".into()),
                    scopes: vec!["GET https://api.work.example/**".into()],
                    ..Grant::default()
                },
            );
            Ok(())
        })
        .unwrap();
        assert!(!report.has_errors());
        assert!(Registry::load(Some(root)).resolve("work").is_ok());
        edit(root, |g| {
            g.credentials.remove("work");
            Ok(())
        })
        .unwrap();
        assert!(root.join(format!("{FILE}.bak")).is_file());
        assert!(Registry::load(Some(root)).resolve("work").is_err());
        let err = edit(root, |g| {
            g.credentials.insert("Bad Name".into(), Grant::default());
            Ok(())
        })
        .unwrap_err();
        assert!(err.to_string().contains("not a credential name"), "{err}");
        assert!(write_text(root, "version: 1\nkind: Credentials\ncredentials: {x: {env: A B, scopes: [GET https://a.org/**]}}").is_err());
        let canonical = serde_yaml::to_string(&Grants::default()).unwrap();
        assert_eq!(read_text(root).unwrap().trim_end(), format!("{}{canonical}", header("credentials")).trim_end());
    }

    #[test]
    fn a_provider_file_is_written_checked_kept_and_removed() {
        let dir = temp();
        let root = dir.path();
        let text = credential::provider_skeleton("acme");
        assert!(!write_provider(root, "acme", &text, true).unwrap().has_errors());
        assert_eq!(provider_text(root, "acme").unwrap(), text, "the file is kept as it was written, comments and all");
        assert_eq!(Registry::load(Some(root)).providers["acme"].origin, Origin::File);
        assert_eq!(provider_named(&text).unwrap(), "acme");

        assert!(write_provider(root, "acme", &text, true).unwrap_err().to_string().contains("exists already"));
        write_provider(root, "acme", &text.replace("ttl: 5m", "ttl: 9m"), false).unwrap();
        assert!(fs::read_to_string(root.join(PROVIDERS).join("acme.yaml.bak")).unwrap().contains("ttl: 5m"));
        assert_eq!(Registry::load(Some(root)).providers.len(), 2, "gh and acme: a backup is not a provider");

        for (name, body, why) in [
            ("acme", text.replace("command: [my-tool, token]", "command: []"), "command"),
            ("acme", text.replace("name: acme", "name: other"), "not `other`"),
            ("acme", "a: [".to_owned(), "not valid YAML"),
            ("..", text.clone(), "not a credential name"),
            ("a/b", text.clone(), "not a credential name"),
            ("acme", format!("{text}# {}", "x".repeat(70_000)), "larger than 64 KiB"),
        ] {
            let err = write_provider(root, name, &body, false).unwrap_err().to_string();
            assert!(err.contains(why), "{name}: {err}");
        }
        assert!(provider_named("version: 1").is_err());

        // A built-in provider is changed by writing a file of its name: its own text is the starting point.
        let builtin = provider_text(root, "gh").unwrap();
        assert!(builtin.starts_with("# yaml-language-server: $schema=") && builtin.contains("name: gh"), "{builtin}");
        let report = write_provider(root, "gh", &builtin.replace("ttl: 5m", "ttl: 1m"), false).unwrap();
        assert!(report.items.iter().any(|d| d.code == "replaces-builtin"), "{report:?}");
        assert_eq!(Registry::load(Some(root)).providers["gh"].origin, Origin::File);
        remove_provider(root, "gh").unwrap();
        assert_eq!(Registry::load(Some(root)).providers["gh"].origin, Origin::Builtin, "the built-in one is back");
        assert!(remove_provider(root, "gh").unwrap_err().to_string().contains("built in"));

        remove_provider(root, "acme").unwrap();
        let kept = fs::read_to_string(root.join(PROVIDERS).join("acme.yaml.bak")).unwrap();
        assert!(kept.contains("ttl: 9m"), "a removed file is kept aside: {kept}");
        assert!(!root.join(PROVIDERS).join("acme.yaml").exists());
        assert!(remove_provider(root, "acme").unwrap_err().to_string().contains("no providers/acme.yaml"));
        assert!(provider_text(root, "nope").unwrap_err().to_string().contains("no provider is named `nope`"));
    }

    #[test]
    fn a_broken_provider_file_can_still_be_read_to_be_fixed_and_there_are_only_so_many() {
        let dir = temp();
        let root = dir.path();
        fs::create_dir(root.join(PROVIDERS)).unwrap();
        fs::write(root.join(PROVIDERS).join("bad.yaml"), "version: 1\nkind: CredentialProvider\nname: other\ncommand: [x]\n").unwrap();
        let registry = Registry::load(Some(root));
        assert!(registry.problems.contains_key("bad.yaml"));
        let broken = provider_text(root, "bad").unwrap();
        write_provider(root, "bad", &broken.replace("name: other", "name: bad"), false).unwrap();
        assert!(Registry::load(Some(root)).problems.is_empty());
        for i in 1..MAX_PROVIDERS {
            write_provider(root, &format!("p{i}"), &credential::provider_skeleton(&format!("p{i}")), true).unwrap();
        }
        let err = write_provider(root, "one-too-many", &credential::provider_skeleton("one-too-many"), true).unwrap_err();
        assert!(err.to_string().contains("at most 64 provider files"), "{err}");
        write_provider(root, "p1", &credential::provider_skeleton("p1"), false).unwrap();
    }

    #[test]
    fn the_stamp_notices_changes() {
        let dir = temp();
        let before = stamp(dir.path());
        fs::write(dir.path().join(FILE), skeleton()).unwrap();
        let after = stamp(dir.path());
        assert_ne!(before, after);
        fs::create_dir(dir.path().join(PROVIDERS)).unwrap();
        fs::write(dir.path().join(PROVIDERS).join("x.yaml"), "x").unwrap();
        assert_ne!(after, stamp(dir.path()));
    }
}
