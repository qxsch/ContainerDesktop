//! Broker events in `network.log`, plus an optional chained OCSF audit journal.
mod audit;
mod learn;

pub use audit::verify;
pub use learn::learn;

use super::BrokerProtocol;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    fs::{self, File},
    io::{ErrorKind, Read, Seek, SeekFrom, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) const LOG: &str = "network.log";
const ROTATED: &str = "network.log.1";
const ROTATE_AT: u64 = 4 << 20;
const MAX_READ: u64 = 4 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventAction {
    Allow,
    Deny,
    /// A live policy change closed a connection that the new policy no longer permits.
    Revoke,
    /// A policy took effect.
    Apply,
    Error,
    Dns,
    #[serde(rename = "would-deny")]
    WouldDeny,
    Close,
}

impl EventAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Revoke => "revoke",
            Self::Apply => "apply",
            Self::Error => "error",
            Self::Dns => "dns",
            Self::WouldDeny => "would-deny",
            Self::Close => "close",
        }
    }
}

/// A broker decision. Paths exclude the query string, which often carries credentials.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkEvent {
    /// Milliseconds since the Unix epoch.
    pub time: u64,
    pub action: EventAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<BrokerProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved: Vec<IpAddr>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub bytes_in: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub bytes_out: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The rule name, `rules[N]`, `default`, `allowlist` or `denylist`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// The name of the credential the request carried. Never the secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl NetworkEvent {
    pub(crate) fn new(action: EventAction) -> Self {
        Self {
            time: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as u64),
            action,
            protocol: None,
            host: None,
            port: None,
            address: None,
            sni: None,
            resolved: Vec::new(),
            bytes_in: 0,
            bytes_out: 0,
            duration_ms: 0,
            method: None,
            path: None,
            rule: None,
            credential: None,
            reason: None,
        }
    }
    pub(crate) fn reason(mut self, reason: impl fmt::Display) -> Self {
        self.reason = Some(reason.to_string());
        self
    }

    // Refused requests can contain arbitrary text even in the authority or SNI.
    fn sanitize(&mut self) {
        if let Some(path) = &mut self.path {
            if let Some(i) = path.find(['?', '#']) {
                path.truncate(i);
            }
        }
        if let Some(host) = &self.host {
            if !super::domain(host) && host.parse::<IpAddr>().is_err() {
                self.host = None;
            }
        }
        if self.sni.as_deref().is_some_and(|s| !super::domain(s)) {
            self.sni = None;
        }
        if self
            .method
            .as_deref()
            .is_some_and(|m| super::broker::check_method(m).is_err())
        {
            self.method = None;
        }
        if self.reason.as_deref().is_some_and(|s| !reason_is_safe(s)) {
            self.reason = None;
        }
        if self
            .credential
            .as_deref()
            .is_some_and(|c| cdsbx_spec::credential::check_name(c).is_err())
        {
            self.credential = None;
        }
    }
}

/// Whether a reason may be kept in the log: no query string, no address, no header line and nothing that looks like a
/// secret. Credential refusals are written to pass.
pub(crate) fn reason_is_safe(reason: &str) -> bool {
    let lower = reason.to_ascii_lowercase();
    !(reason.contains(['?', '@', '\r', '\n'])
        || [
            "authorization:",
            "cookie:",
            "bearer ",
            "password=",
            "token=",
            "api-key:",
        ]
        .iter()
        .any(|key| lower.contains(key)))
}

impl fmt::Display for NetworkEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.action.as_str().to_ascii_uppercase())?;
        if let Some(p) = self.protocol {
            write!(f, " {}", p.as_str())?;
        }
        if let Some(m) = &self.method {
            write!(f, " {m}")?;
        }
        match (&self.host, self.port) {
            (Some(h), Some(p)) => write!(f, " {h}:{p}")?,
            (Some(h), None) => write!(f, " {h}")?,
            _ => {}
        }
        if let Some(path) = &self.path {
            write!(f, "{path}")?;
        }
        if let Some(a) = self.address {
            write!(f, " ({a})")?;
        }
        if let Some(r) = &self.rule {
            write!(f, " [{r}]")?;
        }
        if let Some(c) = &self.credential {
            write!(f, " (credential {c})")?;
        }
        if let Some(r) = &self.reason {
            write!(f, ": {r}")?;
        }
        Ok(())
    }
}

/// Without a sandbox directory, refusals go to stderr as the broker always reported them.
pub(crate) enum Sink {
    Stderr,
    File(Mutex<Writer>),
}

pub(crate) struct Writer {
    dir: PathBuf,
    file: Option<File>,
    size: u64,
    journal: Option<audit::Journal>,
}

fn open(dir: &Path) -> Result<(File, u64)> {
    let file = File::options()
        .create(true)
        .append(true)
        .open(dir.join(LOG))?;
    let size = file.metadata()?.len();
    Ok((file, size))
}

impl Writer {
    fn write(&mut self, line: &[u8]) -> Result<()> {
        if self.size + line.len() as u64 > ROTATE_AT {
            // Close before renaming so that Windows can move the file.
            self.file = None;
            match fs::remove_file(self.dir.join(ROTATED)) {
                Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
            fs::rename(self.dir.join(LOG), self.dir.join(ROTATED))?;
        }
        if self.file.is_none() {
            let (file, size) = open(&self.dir)?;
            self.file = Some(file);
            self.size = size;
        }
        if let Some(file) = &mut self.file {
            file.write_all(line)?;
            self.size += line.len() as u64;
        }
        Ok(())
    }
}

impl Sink {
    pub fn file(dir: &Path) -> Result<Self> {
        Self::open(dir, None)
    }

    pub fn audited(dir: &Path, sandbox: &str, profile: &str, approval_hash: &str) -> Result<Self> {
        let journal = audit::Journal::open(dir, sandbox, profile, approval_hash)?;
        Self::open(dir, Some(journal))
    }

    fn open(dir: &Path, journal: Option<audit::Journal>) -> Result<Self> {
        let (file, size) = open(dir)?;
        Ok(Self::File(Mutex::new(Writer {
            dir: dir.to_owned(),
            file: Some(file),
            size,
            journal,
        })))
    }

    pub fn record(&self, event: &NetworkEvent) {
        let mut event = event.clone();
        event.sanitize();
        match self {
            Self::Stderr => {
                if !matches!(
                    event.action,
                    EventAction::Allow | EventAction::Dns | EventAction::Close
                ) {
                    eprintln!("cdsbx proxy: {event}");
                }
            }
            Self::File(writer) => {
                let Ok(mut line) = serde_json::to_vec(&event) else {
                    return;
                };
                line.push(b'\n');
                let mut writer = writer.lock().unwrap_or_else(|e| e.into_inner());
                if let Err(e) = writer.write(&line) {
                    eprintln!("cdsbx proxy: cannot write network log: {e:#}");
                }
                if let Some(journal) = &mut writer.journal {
                    if let Err(e) = journal.append(&event) {
                        // Never append behind a potentially partial record.
                        writer.journal = None;
                        eprintln!("cdsbx proxy: network audit stopped: {e:#}");
                    }
                }
            }
        }
    }
}

/// Events after byte offset `cursor` of the current log, and the cursor for the next call. A
/// cursor beyond the end of the file means the log rotated, so reading restarts at its beginning.
pub(crate) fn read(dir: &Path, cursor: u64) -> Result<(Vec<NetworkEvent>, u64)> {
    read_file(&dir.join(LOG), cursor)
}

/// Like [`read`], but a cursor of 0 starts with the rotated log, and a cursor beyond the end of the
/// current log, which means it rotated since, first reads the rest of the rotated one.
pub(crate) fn history(dir: &Path, cursor: u64) -> Result<(Vec<NetworkEvent>, u64)> {
    let len = match fs::metadata(dir.join(LOG)) {
        Ok(meta) => meta.len(),
        Err(e) if e.kind() == ErrorKind::NotFound => 0,
        Err(e) => return Err(e.into()),
    };
    let mut events = if cursor == 0 || cursor > len {
        read_file(&dir.join(ROTATED), cursor)?.0
    } else {
        Vec::new()
    };
    let (current, next) = read_file(&dir.join(LOG), cursor)?;
    events.extend(current);
    Ok((events, next))
}

fn read_file(path: &Path, cursor: u64) -> Result<(Vec<NetworkEvent>, u64)> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok((Vec::new(), 0)),
        Err(e) => return Err(e.into()),
    };
    let len = file.metadata()?.len();
    let start = if cursor > len { 0 } else { cursor };
    file.seek(SeekFrom::Start(start))?;
    let mut data = Vec::new();
    file.take(MAX_READ).read_to_end(&mut data)?;
    let complete = data.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
    let events = data[..complete]
        .split(|&b| b == b'\n')
        .filter(|line| !line.is_empty())
        .filter_map(|line| serde_json::from_slice(line).ok())
        .collect();
    Ok((events, start + complete as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_round_trip_and_cursors_survive_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let sink = Sink::file(dir.path()).unwrap();
        let mut event =
            NetworkEvent::new(EventAction::Deny).reason("no rule allows this destination");
        event.protocol = Some(BrokerProtocol::Https);
        event.host = Some("example.org".into());
        event.port = Some(443);
        sink.record(&event);
        let (events, cursor) = read(dir.path(), 0).unwrap();
        assert_eq!(events, [event.clone()]);
        assert_eq!(read(dir.path(), cursor).unwrap().0, []);
        assert_eq!(
            event.to_string(),
            "DENY https example.org:443: no rule allows this destination"
        );
        // A partial trailing line is left for the next read.
        let mut file = File::options()
            .append(true)
            .open(dir.path().join(LOG))
            .unwrap();
        file.write_all(b"{\"time\":1").unwrap();
        assert_eq!(read(dir.path(), cursor).unwrap(), (Vec::new(), cursor));
        drop(file);
        if let Sink::File(writer) = &sink {
            writer.lock().unwrap().size = ROTATE_AT;
        }
        sink.record(&event);
        assert!(dir.path().join(ROTATED).exists());
        let (events, _) = read(dir.path(), cursor + 100).unwrap();
        assert_eq!(events, [event]);
    }

    #[test]
    fn history_starts_with_the_rotated_log_and_follows_a_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let sink = Sink::file(dir.path()).unwrap();
        let record = |host: &str, padding: usize| {
            let mut event = NetworkEvent::new(EventAction::WouldDeny).reason("x".repeat(padding));
            event.host = Some(host.into());
            sink.record(&event);
        };
        let hosts = |events: Vec<NetworkEvent>| {
            events
                .into_iter()
                .filter_map(|e| e.host)
                .collect::<Vec<_>>()
        };
        record("a1.example.org", 200);
        let (events, cursor) = history(dir.path(), 0).unwrap();
        assert_eq!(hosts(events), ["a1.example.org"]);
        record("a2.example.org", 0);
        if let Sink::File(writer) = &sink {
            writer.lock().unwrap().size = ROTATE_AT;
        }
        record("b.example.org", 0);
        // The log rotated after the cursor: the rest of the rotated log, then the new one.
        let (events, next) = history(dir.path(), cursor).unwrap();
        assert_eq!(hosts(events), ["a2.example.org", "b.example.org"]);
        // Without a cursor, everything retained comes in order.
        let (events, _) = history(dir.path(), 0).unwrap();
        assert_eq!(
            hosts(events),
            ["a1.example.org", "a2.example.org", "b.example.org"]
        );
        assert_eq!(history(dir.path(), next).unwrap(), (Vec::new(), next));
    }
}
