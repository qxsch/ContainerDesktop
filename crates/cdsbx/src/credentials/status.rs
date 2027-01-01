//! What the credentials look like from outside: the list for a command or a page, and the test of one credential.
//! Nothing here returns a secret, and nothing runs a program unless it is asked to test.
use super::{
    registry::{Origin, Program, Resolved, Sourced},
    Book, Refusal,
};
use anyhow::{ensure, Result};
use cdsbx_spec::credential::{self, Auth, Format};
use serde::Serialize;
use std::{collections::BTreeMap, time::SystemTime};

/// Whether a credential can be used now, as far as can be told without asking a program.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// The secret is there.
    Ready,
    /// There is no secret, or the program that gives it is not installed.
    Missing,
    /// A provider or a command: not run, so not known.
    Unchecked,
    /// The files say something that cannot be used.
    Invalid,
    /// The store failed.
    Error,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub name: String,
    pub origin: Origin,
    pub description: String,
    /// `stored`, `env`, `provider` or `command`.
    pub source: String,
    /// Where exactly, such as `env GITHUB_TOKEN` or `provider gh`.
    pub detail: String,
    pub auth: String,
    pub scopes: Vec<String>,
    /// The reminder date of a stored secret.
    pub expires: Option<String>,
    pub state: State,
    /// What to do, or what is wrong.
    pub note: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProviderSummary {
    pub name: String,
    pub origin: Origin,
    pub description: String,
    pub command: Vec<String>,
    pub parameters: BTreeMap<String, String>,
    pub format: String,
    pub auth: String,
    pub ttl: String,
    pub scopes: Vec<String>,
    /// Whether the program is on the PATH.
    pub installed: bool,
    pub setup: Option<String>,
    /// A file of the name of a built-in provider, which it replaces. Removing the file brings the built-in one back.
    pub replaces_builtin: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Listing {
    /// Why nothing can be presented, when `credentials.yaml` is unusable.
    pub broken: Option<String>,
    pub credentials: Vec<Summary>,
    pub providers: Vec<ProviderSummary>,
    /// Provider files that cannot be used, by file name.
    pub problems: BTreeMap<String, String>,
}

/// The outcome of asking a credential for its secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Test {
    pub name: String,
    pub ok: bool,
    pub message: String,
    /// Seconds until the secret stops working, when the source says.
    pub expires_in: Option<u64>,
    /// The names of the headers it would set, never their values.
    pub headers: Vec<String>,
}

fn describe(resolved: &Resolved) -> (String, String) {
    match &resolved.source {
        Sourced::Stored => ("stored".into(), format!("credential store {}", super::os::target(&resolved.name))),
        Sourced::Env(var) => ("env".into(), format!("env {var}")),
        Sourced::Program(program) => match &program.provider {
            Some(provider) => ("provider".into(), format!("provider {provider}")),
            None => (
                "command".into(),
                format!("command {}", program.command.first().map_or("", String::as_str)),
            ),
        },
    }
}

/// Days since 1970-01-01 as a calendar date (Howard Hinnant's algorithm).
#[cfg(test)]
fn civil(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = (yoe + era * 400 + i64::from(month <= 2)) as i32;
    (year, month, day)
}

fn days(date: (i32, u32, u32)) -> i64 {
    let (year, month, day) = (i64::from(date.0), i64::from(date.1), i64::from(date.2));
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Whether the reminder date of a stored secret has passed.
pub fn expired(expires: &str, now: SystemTime) -> bool {
    let (Ok(date), Some(today)) = (
        credential::parse_date(expires),
        now.duration_since(SystemTime::UNIX_EPOCH).ok().map(|d| d.as_secs() as i64 / 86_400),
    ) else {
        return false;
    };
    days(date) < today
}

/// What the reminder date of a stored secret says today: nothing, or a warning.
pub fn reminder(expires: &str, now: SystemTime) -> Option<String> {
    let due = days(credential::parse_date(expires).ok()?);
    let today = now.duration_since(SystemTime::UNIX_EPOCH).ok()?.as_secs() as i64 / 86_400;
    match due - today {
        left if left < 0 => Some(format!("marked as expired on {expires}")),
        0 => Some(format!("marked to expire today ({expires})")),
        left if left <= 30 => Some(format!("marked to expire in {left} days ({expires})")),
        _ => None,
    }
}

fn program_installed(program: &Program) -> Option<String> {
    let name = program.command.first()?;
    if super::provider::find(name).is_some() {
        return None;
    }
    let mut note = format!("`{name}` is not installed or not on the PATH");
    if let Some(setup) = &program.setup {
        note.push_str("; ");
        note.push_str(setup);
    }
    Some(note)
}

impl Book {
    fn summarize(&self, name: &str, origin: Origin, resolved: Result<Resolved, Refusal>) -> Summary {
        let now = self.sources.now();
        let resolved = match resolved {
            Ok(resolved) => resolved,
            Err(refusal) => {
                return Summary {
                    name: name.to_owned(),
                    origin,
                    description: String::new(),
                    source: String::new(),
                    detail: String::new(),
                    auth: String::new(),
                    scopes: Vec::new(),
                    expires: None,
                    state: State::Invalid,
                    note: Some(refusal.to_string()),
                }
            }
        };
        let (source, detail) = describe(&resolved);
        let (state, mut note) = match &resolved.source {
            Sourced::Stored => match self.sources.has_stored(name) {
                Ok(true) => (State::Ready, None),
                Ok(false) => (State::Missing, Some(format!("store it with `cdsbx credential set {name}`"))),
                Err(e) => (State::Error, Some(format!("the credential store failed: {e:#}"))),
            },
            Sourced::Env(var) => {
                if self.sources.env(var).is_some() {
                    (State::Ready, None)
                } else {
                    (State::Missing, Some(format!("set the environment variable {var} for the process that runs the sandbox")))
                }
            }
            Sourced::Program(program) => match program_installed(program) {
                Some(why) => (State::Missing, Some(why)),
                None => (State::Unchecked, Some(format!("not asked yet; `cdsbx credential test {name}` asks the program"))),
            },
        };
        if let Some(expires) = &resolved.expires {
            if let Some(reminder) = reminder(expires, now) {
                note = Some(match note {
                    Some(note) => format!("{reminder}; {note}"),
                    None => reminder,
                });
            }
        }
        Summary {
            name: name.to_owned(),
            origin: resolved.origin,
            description: resolved.description.clone(),
            source,
            detail,
            auth: resolved.auth.describe(),
            scopes: resolved.scopes.iter().map(|s| s.text()).collect(),
            expires: resolved.expires.clone(),
            state,
            note,
        }
    }

    /// One credential as a list shows it.
    pub fn summary(&self, name: &str) -> Option<Summary> {
        let registry = self.registry();
        let origin = registry.credentials.get(name)?.origin;
        Some(self.summarize(name, origin, registry.resolve(name)))
    }

    /// Everything the host offers, without running anything.
    pub fn list(&self) -> Listing {
        let registry = self.registry();
        let credentials = registry
            .credentials
            .iter()
            .map(|(name, entry)| self.summarize(name, entry.origin, registry.resolve(name)))
            .collect();
        let providers = registry
            .providers
            .values()
            .map(|entry| {
                let provider = &entry.provider;
                ProviderSummary {
                    name: provider.name.clone(),
                    origin: entry.origin,
                    description: provider.description.clone(),
                    command: provider.command.clone(),
                    parameters: provider.parameters.clone(),
                    format: match provider.format.unwrap_or_default() {
                        Format::Text => "text".into(),
                        Format::Json => "json".into(),
                    },
                    auth: provider.auth.clone().unwrap_or_default().describe(),
                    ttl: provider.ttl.clone().unwrap_or_else(|| "5m".into()),
                    scopes: provider.scopes.clone(),
                    installed: provider.command.first().is_some_and(|p| super::provider::find(p).is_some()),
                    setup: provider.setup.clone(),
                    replaces_builtin: entry.origin == Origin::File && super::registry::is_builtin_provider(&provider.name),
                }
            })
            .collect();
        Listing {
            broken: registry.broken.clone(),
            credentials,
            providers,
            problems: registry.problems.clone(),
        }
    }

    /// Ask for the secret now, the way a request would, and say whether it works and what it would set. A program is
    /// asked again even when its last answer is still kept.
    pub fn test(&self, name: &str) -> Test {
        let failed = |message: String| Test {
            name: name.to_owned(),
            ok: false,
            message,
            expires_in: None,
            headers: Vec::new(),
        };
        let registry = self.registry();
        let resolved = match registry.resolve(name) {
            Ok(resolved) => resolved,
            Err(refusal) => return failed(refusal.to_string()),
        };
        super::Present::reject(self, name);
        let fetched = match self.secret(&resolved) {
            Ok(fetched) => fetched,
            Err(refusal) => return failed(refusal.to_string()),
        };
        let presented = match self.headers(&resolved, &fetched) {
            Ok(presented) => presented,
            Err(refusal) => return failed(refusal.to_string()),
        };
        let now = self.sources.now();
        let expires_in = fetched.expires.and_then(|at| at.duration_since(now).ok()).map(|d| d.as_secs());
        let how = match &resolved.auth {
            Auth::Provider => "the provider's headers".to_owned(),
            other => other.describe(),
        };
        Test {
            name: name.to_owned(),
            ok: true,
            message: format!("a secret was found and would be sent as {how}; it is not checked with the service"),
            expires_in,
            headers: presented.headers.iter().map(|(n, _)| n.clone()).collect(),
        }
    }

    /// Store the secret of a credential that keeps it in the credential store.
    pub fn set_secret(&self, name: &str, secret: &str) -> Result<()> {
        let registry = self.registry();
        let resolved = registry.resolve(name).map_err(|r| anyhow::anyhow!("{r}"))?;
        ensure!(
            resolved.source == Sourced::Stored,
            "credential `{name}` gets its secret from {}; there is nothing to store",
            describe(&resolved).1
        );
        let secret = secret.trim_end_matches(['\r', '\n']);
        ensure!(!secret.is_empty(), "the secret is empty");
        let printable: fn(u8) -> bool = match resolved.auth {
            Auth::Basic(_) => |b| (0x20..0x7f).contains(&b),
            _ => |b| b.is_ascii_graphic(),
        };
        ensure!(
            secret.bytes().all(printable),
            "a secret is printable ASCII on one line{}",
            if matches!(resolved.auth, Auth::Basic(_)) { "" } else { ", without spaces" }
        );
        self.sources.store(name, secret)
    }

    /// Remove the stored secret of a credential. `false` when there was none.
    pub fn clear_secret(&self, name: &str) -> Result<bool> {
        credential::check_name(name).map_err(|e| anyhow::anyhow!(e))?;
        self.sources.forget(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calendar_days_round_trip() {
        for date in [(1970, 1, 1), (2000, 2, 29), (2027, 3, 1), (2099, 12, 31), (1999, 12, 31)] {
            assert_eq!(civil(days(date)), date);
        }
        assert_eq!(days((1970, 1, 2)), 1);
        assert_eq!(days((2001, 1, 1)) - days((2000, 1, 1)), 366);
    }

    #[test]
    fn a_reminder_speaks_a_month_ahead_and_after() {
        let now = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(days((2027, 3, 1)) as u64 * 86_400 + 3600);
        assert_eq!(reminder("2027-02-28", now).unwrap(), "marked as expired on 2027-02-28");
        assert_eq!(reminder("2027-03-01", now).unwrap(), "marked to expire today (2027-03-01)");
        assert_eq!(reminder("2027-03-11", now).unwrap(), "marked to expire in 10 days (2027-03-11)");
        assert_eq!(reminder("2027-05-01", now), None);
        assert_eq!(reminder("soon", now), None);
    }
}
