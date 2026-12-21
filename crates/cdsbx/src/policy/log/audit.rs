//! The gateway holds the sandbox's single-writer lock; the sink serializes its worker threads.
use super::{EventAction, NetworkEvent};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{BufRead, BufReader, Read, Write},
    path::Path,
};

const JOURNAL: &str = "network.audit.jsonl";
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const MAX_LINE: u64 = 64 * 1024;

pub(super) struct Journal {
    file: File,
    sandbox: String,
    profile: String,
    approval_hash: String,
    count: u64,
    previous: String,
}

/// The previous digest is inside the hashed document. Sort explicitly even when another
/// workspace crate enables serde_json's `preserve_order` feature.
fn seal(mut document: Value) -> Result<(String, String)> {
    document.sort_all_objects();
    let hash = format!("{:x}", Sha256::digest(serde_json::to_vec(&document)?));
    document["unmapped"]["hash"] = json!(hash);
    document.sort_all_objects();
    Ok((serde_json::to_string(&document)?, hash))
}

fn scan(file: &File) -> Result<(u64, String)> {
    let mut reader = BufReader::new(file.take(file.metadata()?.len()));
    let mut count = 0;
    let mut previous = GENESIS.to_owned();
    let mut line = Vec::new();
    loop {
        line.clear();
        if (&mut reader).take(MAX_LINE).read_until(b'\n', &mut line)? == 0 {
            return Ok((count, previous));
        }
        count += 1;
        ensure!(
            line.pop() == Some(b'\n'),
            "incomplete or oversized audit record {count}"
        );
        let mut document: Value = serde_json::from_slice(&line)
            .with_context(|| format!("invalid JSON in audit record {count}"))?;
        ensure!(
            document["class_uid"] == 4001
                && document["metadata"]["sequence"] == count
                && document["unmapped"]["previous_hash"] == previous,
            "broken audit chain at record {count}"
        );
        document["unmapped"]
            .as_object_mut()
            .context("missing audit chain fields")?
            .remove("hash");
        let (expected, hash) = seal(document)?;
        // Compare the whole canonical line, including the digest, to reject duplicate keys
        // and edits that would disappear when parsing and re-serializing JSON.
        ensure!(
            line == expected.as_bytes(),
            "audit digest mismatch at record {count}"
        );
        previous = hash;
    }
}

/// Verify the complete local chain and return its record count. Not an external trust anchor.
pub fn verify(dir: &Path) -> Result<u64> {
    let file = File::open(dir.join(JOURNAL)).context("opening network audit journal")?;
    Ok(scan(&file)?.0)
}

impl Journal {
    pub(super) fn open(
        dir: &Path,
        sandbox: &str,
        profile: &str,
        approval_hash: &str,
    ) -> Result<Self> {
        ensure!(
            approval_hash.len() == 64 && approval_hash.bytes().all(|b| b.is_ascii_hexdigit()),
            "network audit requires a SHA-256 policy approval hash"
        );
        let mut options = File::options();
        options.read(true).create(true).append(true);
        // An old worker may still be finishing a connection during a gateway restart.
        // Keep readers working but never allow two sinks to fork the same journal.
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ);
        }
        let file = options
            .open(dir.join(JOURNAL))
            .context("opening network audit journal")?;
        #[cfg(not(windows))]
        file.try_lock().context("network audit journal is in use")?;
        let (count, previous) = scan(&file)?;
        Ok(Self {
            file,
            sandbox: sandbox.to_owned(),
            profile: profile.to_owned(),
            approval_hash: approval_hash.to_owned(),
            count,
            previous,
        })
    }

    fn document(&self, event: &NetworkEvent) -> Value {
        use EventAction::*;
        // OCSF 1.4 Network Activity and security_control. A hypothetical denial is an
        // observation, not a blocked connection. DNS and apply are not connection opens.
        let (activity, action, severity) = match event.action {
            Allow => (1, 1, 1),
            Deny => (5, 2, 2),
            Revoke => (3, 2, 2),
            Close => (2, 3, 1),
            Error => (4, 0, 3),
            WouldDeny => (99, 3, 2),
            Dns if event.reason.as_deref() == Some("allowed") => (99, 1, 1),
            Dns if event
                .reason
                .as_deref()
                .is_some_and(|s| s.starts_with("NXDOMAIN:")) =>
            {
                (99, 2, 2)
            }
            Dns | Apply => (99, 3, 1),
        };
        let mut doc = json!({
            "category_uid": 4, "class_uid": 4001, "class_name": "Network Activity",
            "activity_id": activity, "type_uid": 400100 + activity, "action_id": action,
            "severity_id": severity, "time": event.time,
            "metadata": {
                "version": "1.4.0", "profiles": ["security_control"], "sequence": self.count + 1,
                "product": {"vendor_name": "ContainerDesktop", "name": "cdsbx",
                            "version": env!("CARGO_PKG_VERSION")}
            },
            "src_endpoint": {"name": self.sandbox},
            "unmapped": {
                "profile": self.profile, "approval_hash": self.approval_hash,
                "verdict": event.action, "previous_hash": self.previous
            }
        });
        if activity == 99 {
            doc["activity_name"] = json!(event.action);
        }
        if event.action == Dns && action == 2 {
            doc["status_code"] = json!("NXDOMAIN");
        }
        if let Some(rule) = &event.rule {
            doc["firewall_rule"] = json!({"name": rule});
        }
        if let Some(protocol) = event.protocol {
            doc["app_name"] = json!(protocol);
            doc["connection_info"] = json!({"direction_id": 2, "protocol_name": "tcp"});
        }
        if event.host.is_some() || event.address.is_some() {
            if let Some(host) = &event.host {
                doc["dst_endpoint"]["hostname"] = json!(host);
            }
            if let Some(ip) = event.address {
                doc["dst_endpoint"]["ip"] = json!(ip);
            }
            if let Some(port) = event.port {
                doc["dst_endpoint"]["port"] = json!(port);
            }
        }
        // The observed ClientHello does not tell us the negotiated tls.version required by OCSF.
        if let Some(sni) = &event.sni {
            doc["unmapped"]["sni"] = json!(sni);
        }
        if !event.resolved.is_empty() {
            // Keep the complete JSON insertion string under the Windows Event Log size limit.
            doc["unmapped"]["resolved"] = json!(&event.resolved[..event.resolved.len().min(512)]);
            if event.resolved.len() > 512 {
                doc["unmapped"]["resolved_count"] = json!(event.resolved.len());
            }
        }
        if event.action == Close || event.bytes_in != 0 || event.bytes_out != 0 {
            doc["traffic"] = json!({"bytes_in": event.bytes_in, "bytes_out": event.bytes_out});
        }
        if event.action == Close || event.duration_ms != 0 {
            doc["duration"] = json!(event.duration_ms);
        }
        // Only Apply carries a host-generated policy summary. Never export request paths,
        // exception messages, headers, or other request-derived free text to collectors.
        if event.action == Apply {
            if let Some(summary) = &event.reason {
                // Large native rule tables can exceed the Event Log insertion string limit.
                // Preserve their fingerprint rather than losing subsequent audit events.
                if summary.len() > 12 * 1024 {
                    let end = summary.floor_char_boundary(12 * 1024);
                    doc["message"] = json!(format!("{}… (see network.log)", &summary[..end]));
                    doc["unmapped"]["summary_hash"] =
                        json!(format!("{:x}", Sha256::digest(summary.as_bytes())));
                } else {
                    doc["message"] = json!(summary);
                }
            }
        }
        doc
    }

    pub(super) fn append(&mut self, event: &NetworkEvent) -> Result<()> {
        let (mut line, hash) = seal(self.document(event))?;
        ensure!(
            line.len() < MAX_LINE as usize,
            "oversized network audit record"
        );
        line.push('\n');
        self.file.write_all(line.as_bytes())?;
        self.file.sync_data()?;
        self.previous = hash;
        self.count += 1;
        #[cfg(windows)]
        if !cfg!(test) {
            if let Err(e) = report(line.trim_end()) {
                eprintln!("cdsbx proxy: cannot mirror network audit to Windows Event Log: {e}");
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
fn report(line: &str) -> std::io::Result<()> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::System::EventLog::{
        DeregisterEventSource, RegisterEventSourceW, ReportEventW, EVENTLOG_INFORMATION_TYPE,
    };

    let message: Vec<_> = line.encode_utf16().chain([0]).collect();
    // The local source handle lives only for this call. The NUL-terminated insertion
    // string stays alive through ReportEventW; no SID or binary payload is supplied.
    unsafe {
        let handle = RegisterEventSourceW(null(), windows_sys::w!("cdsbx"));
        if handle.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let ok = ReportEventW(
            handle,
            EVENTLOG_INFORMATION_TYPE,
            0,
            4001,
            null_mut(),
            1,
            0,
            &message.as_ptr(),
            null(),
        );
        let error = (ok == 0).then(std::io::Error::last_os_error);
        DeregisterEventSource(handle);
        error.map_or(Ok(()), Err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{
        log::{read, Sink},
        BrokerProtocol,
    };
    use std::fs;

    #[test]
    fn opt_in_mirrors_broker_fields_but_not_request_text() {
        let dir = tempfile::tempdir().unwrap();
        let hash = "f".repeat(64);
        let path = dir.path().join(JOURNAL);
        Sink::file(dir.path())
            .unwrap()
            .record(&NetworkEvent::new(EventAction::Apply));
        assert!(!path.exists());
        assert!(verify(dir.path()).is_err());

        let sink = Sink::audited(dir.path(), "sandbox", "dev", &hash).unwrap();
        let mut event =
            NetworkEvent::new(EventAction::Close).reason("Authorization: Bearer secret");
        event.host = Some("example.org".into());
        event.port = Some(443);
        event.protocol = Some(BrokerProtocol::Https);
        event.rule = Some("downloads".into());
        event.sni = event.host.clone();
        event.address = Some("93.184.215.14".parse().unwrap());
        event.resolved = vec![event.address.unwrap(), "2001:db8::5".parse().unwrap()];
        event.bytes_in = 100;
        event.bytes_out = 200;
        event.duration_ms = 300;
        event.path = Some("/private?token=secret".into());
        sink.record(&event);
        let mut invalid = NetworkEvent::new(EventAction::Deny).reason("refused ?token=secret");
        invalid.host = Some("secret@evil.example".into());
        invalid.sni = Some("evil.example?token=secret".into());
        sink.record(&invalid);
        sink.record(&NetworkEvent::new(EventAction::Dns).reason("NXDOMAIN: private diagnostic"));
        assert_eq!(verify(dir.path()).unwrap(), 3);
        let log = fs::read_to_string(path).unwrap();
        assert!(!log.contains("private") && !log.contains("secret"));
        let dns: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
        assert_eq!(dns["action_id"], 2);
        assert_eq!(dns["status_code"], "NXDOMAIN");
        let doc: Value = serde_json::from_str(log.lines().next().unwrap()).unwrap();
        assert_eq!(doc["type_uid"], 400102);
        assert_eq!(doc["src_endpoint"]["name"], "sandbox");
        assert_eq!(doc["unmapped"]["profile"], "dev");
        assert_eq!(doc["unmapped"]["approval_hash"], hash);
        assert_eq!(doc["unmapped"]["verdict"], "close");
        assert_eq!(doc["firewall_rule"]["name"], "downloads");
        assert_eq!(doc["unmapped"]["sni"], "example.org");
        assert_eq!(doc["unmapped"]["resolved"], json!(event.resolved));
        assert_eq!(doc["traffic"], json!({"bytes_in": 100, "bytes_out": 200}));
        assert_eq!(doc["duration"], 300);
        let (legacy, _) = read(dir.path(), 0).unwrap();
        assert_eq!(legacy[1].path.as_deref(), Some("/private"));
        assert!(!serde_json::to_string(&legacy).unwrap().contains("secret"));
    }

    #[test]
    fn resumes_and_refuses_to_extend_an_invalid_journal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(JOURNAL);
        let open = || Sink::audited(dir.path(), "sandbox", "dev", &"a".repeat(64));
        let writer = open().unwrap();
        assert!(open().is_err());
        writer.record(&NetworkEvent::new(EventAction::Apply).reason("native rule ".repeat(6000)));
        drop(writer);
        for action in [EventAction::WouldDeny, EventAction::Dns] {
            open().unwrap().record(&NetworkEvent::new(action));
        }
        assert_eq!(verify(dir.path()).unwrap(), 3);
        let log = fs::read_to_string(&path).unwrap();
        assert!(log.contains("summary_hash"));
        let lines: Vec<_> = log.split_inclusive('\n').collect();
        for invalid in [
            log.replace("sandbox", "another"),
            log.trim_end().to_owned(),
            format!("{}{}", lines[0], lines[2]),
            format!("{}{}{}", lines[0], lines[2], lines[1]),
            format!("{log}{{}}\n"),
        ] {
            fs::write(&path, &invalid).unwrap();
            assert!(verify(dir.path()).is_err());
            assert!(open().is_err());
            assert_eq!(fs::read_to_string(&path).unwrap(), invalid);
        }
    }
}
