use super::*;
use cd_models::sandbox::{LogCursor, Logged, Logs, NetEvent, NetLog};
use cdsbx::policy::NetworkEvent;

/// More events than this in one answer are cut from the oldest end.
const MAX_EVENTS: usize = 2000;
const MAX_SANDBOXES: usize = 64;
const MACHINE_TAIL: u64 = 256 << 10;

fn event(sandbox: &str, e: NetworkEvent) -> NetEvent {
    NetEvent {
        sandbox: sandbox.into(),
        time: e.time,
        action: e.action.as_str().into(),
        protocol: e.protocol.map(|p| p.as_str().into()),
        host: e.host,
        port: e.port,
        address: e.address.map(|a| a.to_string()),
        sni: e.sni,
        resolved: e.resolved.iter().map(|a| a.to_string()).collect(),
        bytes_in: e.bytes_in,
        bytes_out: e.bytes_out,
        duration_ms: e.duration_ms,
        method: e.method,
        path: e.path,
        rule: e.rule,
        credential: e.credential,
        reason: e.reason,
    }
}

impl Broker {
    pub fn logs(&self, cmd: Logs) -> Result<Logged> {
        let host = self.host()?;
        Ok(match cmd {
            Logs::Network { sandboxes } => {
                ensure!(sandboxes.len() <= MAX_SANDBOXES, "Too many sandboxes");
                Logged {
                    network: sandboxes
                        .into_iter()
                        .map(|LogCursor { name, cursor }| match host.network_history(&name, cursor) {
                            Ok((events, cursor)) => {
                                let skipped = events.len().saturating_sub(MAX_EVENTS);
                                NetLog {
                                    events: events.into_iter().skip(skipped).map(|e| event(&name, e)).collect(),
                                    truncated: skipped > 0,
                                    name,
                                    cursor,
                                    error: String::new(),
                                }
                            }
                            Err(e) => NetLog {
                                name,
                                cursor,
                                error: format!("{e:#}"),
                                ..NetLog::default()
                            },
                        })
                        .collect(),
                    ..Logged::default()
                }
            }
            Logs::Machine { name } => Logged {
                text: host.machine_log(&name, MACHINE_TAIL)?,
                ..Logged::default()
            },
            Logs::Verify { name } => Logged {
                text: format!("Verified {} records", host.verify_network_audit(&name)?),
                ..Logged::default()
            },
        })
    }
}
