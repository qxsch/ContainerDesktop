//! Which credentials the profiles and sandboxes on this host name, and whether they can be used.
//!
//! The index is read from the YAML the host already keeps. It never looks into a credential store and never runs a
//! provider: whether a secret is there is asked one name at a time, when there is a reason to warn.
use super::{
    registry::{Origin, Registry, Resolved, Sourced},
    status::{expired, State},
    Book, Refusal,
};
use crate::{policy::Policy, Host};
use cdsbx_spec::{
    credential::{check_name, Need, Role},
    pathpat::Pattern,
    scope::{uncovered, Scope, METHODS},
    Diagnostic, Report, Severity,
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Profile,
    Sandbox,
}

/// A profile or a sandbox.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Place {
    pub kind: Kind,
    pub name: String,
}

impl Place {
    pub fn profile(name: &str) -> Self {
        Self {
            kind: Kind::Profile,
            name: name.to_owned(),
        }
    }

    pub fn sandbox(name: &str) -> Self {
        Self {
            kind: Kind::Sandbox,
            name: name.to_owned(),
        }
    }
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self.kind {
            Kind::Profile => "profile",
            Kind::Sandbox => "sandbox",
        };
        write!(f, "{kind} {}", self.name)
    }
}

/// One rule in one place that names a credential.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Use {
    pub place: Place,
    pub role: Role,
    /// Where in that place, such as `call GITHUB`.
    pub at: String,
    /// The requests the rule makes with the credential.
    pub scopes: Vec<String>,
}

/// A name to offer where a rule takes a credential.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Suggestion {
    pub name: String,
    /// The document being edited names it already.
    pub here: bool,
    /// The other profiles and sandboxes that name it, such as `profile dev`.
    pub used_by: Vec<String>,
    /// Where it is defined. `None` when nothing defines it, which a rule that names it will find out.
    pub origin: Option<Origin>,
    pub description: String,
}

/// What a policy needs: the credentials its rules name, and the requests each rule makes with them.
pub fn needs_of(policy: &Policy) -> Vec<Need> {
    match policy {
        Policy::Services(calls) => calls
            .services
            .iter()
            .filter_map(|service| {
                let scopes = service
                    .operations
                    .iter()
                    .filter_map(|operation| {
                        Some(Scope {
                            methods: operation.methods.clone(),
                            host: service.domain.clone(),
                            path: Pattern::parse(&operation.path).ok()?,
                        })
                    })
                    .collect();
                Some(Need {
                    name: service.credential.clone()?,
                    at: format!("call {}", service.name),
                    role: Role::Call,
                    scopes,
                })
            })
            .collect(),
        Policy::Hybrid(h) => h
            .broker
            .rules
            .iter()
            .filter_map(|rule| {
                let inject = rule.inspection.as_ref()?.inject.as_ref()?;
                let methods: Vec<String> = rule
                    .methods
                    .iter()
                    .filter(|m| METHODS.contains(&m.as_str()))
                    .cloned()
                    .collect();
                let mut scopes = Vec::new();
                // A rule for HEAD alone sends nothing a credential could ever allow.
                if rule.methods.is_empty() || !methods.is_empty() {
                    let paths = if rule.paths.is_empty() {
                        vec!["/**".to_owned()]
                    } else {
                        rule.paths.clone()
                    };
                    for host in &rule.domains {
                        for path in &paths {
                            if let Ok(path) = Pattern::parse(path) {
                                scopes.push(Scope {
                                    methods: methods.clone(),
                                    host: host.clone(),
                                    path,
                                });
                            }
                        }
                    }
                }
                // An unnamed rule is called `rule N` after its place in the list.
                let at = match rule.name.as_deref() {
                    Some(name) => match name.strip_prefix("rule ").and_then(|n| n.parse::<usize>().ok()) {
                        Some(n) => format!("rules[{n}]"),
                        None => format!("rule {name}"),
                    },
                    None => format!("rule {}", rule.domains.first().map_or("?", String::as_str)),
                };
                Some(Need {
                    name: inject.credential.clone(),
                    at,
                    role: Role::Inject,
                    scopes,
                })
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// The credentials the profiles and sandboxes of a host name, with the rules that name them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Index {
    uses: BTreeMap<String, Vec<Use>>,
}

impl Index {
    /// Record what a place needs.
    pub fn add(&mut self, place: &Place, needs: Vec<Need>) {
        for need in needs {
            self.uses.entry(need.name).or_default().push(Use {
                place: place.clone(),
                role: need.role,
                at: need.at,
                scopes: need.scopes.iter().map(Scope::text).collect(),
            });
        }
    }

    /// The installed profiles and saved sandboxes of a host. One that cannot be read is left out: the index is a
    /// convenience, and a broken file has its own diagnostics.
    pub fn scan(host: &Host) -> Self {
        let mut index = Self::default();
        for name in host.profile_names().unwrap_or_default() {
            if let Ok(config) = host.profile(&name) {
                index.add(&Place::profile(&name), needs_of(&config.network));
            }
        }
        for info in host.list().unwrap_or_default() {
            index.add(&Place::sandbox(&info.name), needs_of(&info.config.network));
        }
        index
    }

    /// Without what `place` names, for a draft of it that is being edited.
    pub fn without(mut self, place: &Place) -> Self {
        for uses in self.uses.values_mut() {
            uses.retain(|u| &u.place != place);
        }
        self.uses.retain(|_, uses| !uses.is_empty());
        self
    }

    /// Every rule that names the credential.
    pub fn uses(&self, name: &str) -> &[Use] {
        self.uses.get(name).map_or(&[], Vec::as_slice)
    }

    /// The names in use anywhere.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.uses.keys().map(String::as_str)
    }

    /// Names to offer where a rule takes a credential. What the document being edited already names comes first, then
    /// what other profiles and sandboxes name, the most used first, then what the host defines and nothing names yet.
    pub fn suggest(&self, book: &Book, here: &[String]) -> Vec<Suggestion> {
        let registry = book.registry();
        let mut names: BTreeSet<&str> = self.names().collect();
        names.extend(registry.credentials.keys().map(String::as_str));
        names.extend(here.iter().map(String::as_str).filter(|n| check_name(n).is_ok()));
        let mut list: Vec<Suggestion> = names
            .into_iter()
            .map(|name| {
                let mut used_by: Vec<String> = self.uses(name).iter().map(|u| u.place.to_string()).collect();
                used_by.sort();
                used_by.dedup();
                let entry = registry.credentials.get(name);
                Suggestion {
                    name: name.to_owned(),
                    here: here.iter().any(|h| h == name),
                    used_by,
                    origin: entry.map(|e| e.origin),
                    description: entry.and_then(|e| e.grant.description.clone()).unwrap_or_default(),
                }
            })
            .collect();
        list.sort_by(|a, b| {
            b.here
                .cmp(&a.here)
                .then(b.used_by.len().cmp(&a.used_by.len()))
                .then(a.name.cmp(&b.name))
        });
        list
    }
}

/// What a rule that names a credential asks beyond what the credential allows. A rule must stay inside the scopes of its
/// credential, so going beyond them is an error, not a warning.
fn check_scopes(need: &Need, resolved: &Resolved, report: &mut Report) {
    for scope in &need.scopes {
        if let Some(refused) = uncovered(&resolved.scopes, scope) {
            report
                .error(
                    "credential-scope",
                    &need.at,
                    format!("credential `{}` does not allow {}, so these requests are refused", need.name, refused.text()),
                )
                .hint("narrow the rule to what the credential allows, or widen the credential's scopes");
        }
    }
}

/// What the definitions alone say about one rule that names a credential: the credential is defined and can be used,
/// and allows everything the rule sends. Gives the credential when it can be used.
fn check_definition(need: &Need, registry: &Registry, report: &mut Report) -> Option<Resolved> {
    let resolved = match registry.resolve(&need.name) {
        Ok(resolved) => resolved,
        Err(Refusal::Unknown(_)) => {
            report
                .error("credential-unknown", &need.at, format!("no credential is named `{}`", need.name))
                .hint(format!(
                    "`cdsbx credential add {}` defines it, `cdsbx credential ls` lists the ones there are",
                    need.name
                ));
            return None;
        }
        Err(other) => {
            report.error("credential-unusable", &need.at, other.to_string());
            return None;
        }
    };
    check_scopes(need, &resolved, report);
    Some(resolved)
}

/// What the definitions say about the credentials that rules name: defined, usable, and allowing what the rules send.
/// Reads no secret and runs no program, so a start can ask it. Every finding is an error.
pub fn check_rules(needs: &[Need], book: &Book) -> Report {
    let registry = book.registry();
    let mut report = Report::default();
    for need in needs {
        check_definition(need, &registry, &mut report);
    }
    report
}

/// Refuses a policy whose rules name a credential this host does not have, or ask more of one than its scopes allow.
/// It runs when a sandbox starts, so a sandbox never runs with a call that its credential would refuse. A missing
/// secret is not refused here: it can be set after the start, and the host answers `502` until then.
pub fn ensure_usable(policy: &Policy, book: &Book) -> anyhow::Result<()> {
    let report = check_rules(&needs_of(policy), book);
    let errors: Vec<String> = report
        .items
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .map(Diagnostic::text)
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        anyhow::bail!("the network rules cannot use their credentials: {}", errors.join("; "))
    }
}

/// Refuses a policy whose rules ask more of a credential than its scopes allow, for the credentials that this host has.
/// It is the gate of saving a profile: the requests would be refused by the host, so the profile is not kept. A
/// credential that is not defined, or cannot be used, is not refused here: a profile may be written before the
/// credential exists, or for another host, and a start and `validate --check-credentials` report it.
pub fn ensure_within_scopes(policy: &Policy, book: &Book) -> anyhow::Result<()> {
    let registry = book.registry();
    let mut report = Report::default();
    for need in needs_of(policy) {
        if let Ok(resolved) = registry.resolve(&need.name) {
            check_scopes(&need, &resolved, &mut report);
        }
    }
    let errors: Vec<String> = report
        .items
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .map(Diagnostic::text)
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        anyhow::bail!("the network rules ask more of a credential than it allows: {}", errors.join("; "))
    }
}

/// Whether the credentials that rules name can be used, as far as can be told without asking a provider: defined,
/// allowing what the rules send, with a secret or a program that is there, and not marked as expired.
pub fn check(needs: &[Need], book: &Book) -> Report {
    let registry = book.registry();
    let mut report = Report::default();
    let mut asked = BTreeSet::new();
    for need in needs {
        let Some(resolved) = check_definition(need, &registry, &mut report) else {
            continue;
        };
        if !asked.insert(need.name.as_str()) {
            continue;
        }
        let Some(summary) = book.summary(&need.name) else {
            continue;
        };
        let note = summary.note.clone().unwrap_or_default();
        match summary.state {
            State::Missing if matches!(summary.source.as_str(), "provider" | "command") => {
                report.warning(
                    "credential-provider-missing",
                    &need.at,
                    format!("credential `{}`: {note}", need.name),
                );
            }
            State::Missing => {
                report
                    .warning(
                        "credential-secret-missing",
                        &need.at,
                        format!("credential `{}` has no secret on this host", need.name),
                    )
                    .hint(note);
            }
            State::Invalid | State::Error => {
                report.error("credential-unusable", &need.at, format!("credential `{}`: {note}", need.name));
            }
            State::Unchecked => {
                // A readiness program, such as `gh auth status`, says in a moment what a token would say in a request.
                if let Sourced::Program(program) = &resolved.source {
                    if !program.check.is_empty() {
                        if let Err(failure) = book.sources.check(&program.check) {
                            let setup = program.setup.as_deref().map(|s| format!("; {s}")).unwrap_or_default();
                            report.warning(
                                "credential-provider-not-ready",
                                &need.at,
                                format!("credential `{}`: the provider is not ready ({failure}){setup}", need.name),
                            );
                        }
                    }
                }
            }
            State::Ready => {}
        }
        if summary.expires.as_deref().is_some_and(|date| expired(date, book.sources.now())) {
            report.warning(
                "credential-expired",
                &need.at,
                format!("credential `{}` is marked as expired ({})", need.name, summary.expires.unwrap_or_default()),
            );
        }
    }
    report
}
