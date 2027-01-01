//! Demo network and VM logs of the sandboxes: a history for each, and a new event every few seconds for the running ones.

use crate::demo::ok;
use cd_models::sandbox::*;
use serde_json::Value;

const HISTORY: u64 = 90;
const PAST_EVERY: u64 = 41_000;
const LIVE_EVERY: u64 = 5_000;
const STOPPED_AGO: f64 = 3.0 * 3_600_000.0;

thread_local! { static START: f64 = js_sys::Date::now(); }

#[derive(Clone, Copy)]
struct Dest {
    host: &'static str,
    port: u16,
    proto: &'static str,
    rule: &'static str,
    method: &'static str,
    path: &'static str,
    /// The credential the host added, for a call.
    credential: &'static str,
}

const fn dest(host: &'static str, port: u16, proto: &'static str, rule: &'static str, method: &'static str, path: &'static str) -> Dest {
    Dest { host, port, proto, rule, method, path, credential: "" }
}

/// A call of a `call:` rule: named by its `as:`, made with a credential unless it was refused.
const fn call(host: &'static str, rule: &'static str, method: &'static str, path: &'static str, credential: &'static str) -> Dest {
    Dest { host, port: 443, proto: "https", rule, method, path, credential }
}

/// The profile of the demo whose rules are calls.
const CALLS_PROFILE: &str = "model-dev";

const CALLS_ALLOWED: [Dest; 3] = [
    call("api.github.com", "GITHUB", "GET", "/repos/shop/app/issues", "github"),
    call("api.github.com", "GITHUB", "POST", "/repos/shop/app/issues/42/comments", "github"),
    call("api.example.org", "MODEL", "POST", "/v1/chat", "model-api"),
];
const CALLS_REFUSED: [Dest; 3] = [
    call("api.github.com", "GITHUB", "DELETE", "/repos/shop/app", ""),
    call("api.github.com", "GITHUB", "GET", "/user/keys", ""),
    call("api.example.org", "MODEL", "GET", "/v2/models", ""),
];

const RULES_ALLOWED: [Dest; 6] = [
    dest("registry-1.docker.io", 443, "https", "docker-hub", "", ""),
    dest("auth.docker.io", 443, "https", "docker-hub", "", ""),
    dest("production.cloudflare.docker.com", 443, "https", "docker-hub", "", ""),
    dest("github.com", 443, "https", "github-read", "GET", "/shop/app.git/info/refs"),
    dest("codeload.github.com", 443, "https", "github-read", "GET", "/shop/app/tar.gz/main"),
    dest("10.20.0.15", 5432, "tcp", "staging-db", "", ""),
];
const ALLOWLIST_ALLOWED: [Dest; 3] = [
    dest("api.githubcopilot.com", 443, "https", "allowlist", "", ""),
    dest("example.org", 443, "https", "allowlist", "", ""),
    dest("github.com", 443, "https", "allowlist", "", ""),
];
/// Public destinations that no rule of the demo profiles names.
const UNMATCHED: [Dest; 7] = [
    dest("pypi.org", 443, "https", "", "", ""),
    dest("files.pythonhosted.org", 443, "https", "", "", ""),
    dest("registry.npmjs.org", 443, "https", "", "", ""),
    dest("api.openai.com", 443, "https", "", "", ""),
    dest("objects.githubusercontent.com", 443, "https", "", "", ""),
    dest("static.crates.io", 443, "https", "", "", ""),
    dest("cdn.example-assets.net", 80, "http", "", "GET", "/app.js"),
];
const REFUSED: [Dest; 3] = [
    dest("telemetry.example.net", 443, "https", "no-telemetry", "", ""),
    dest("192.168.4.20", 445, "tcp", "no-office-lan", "", ""),
    dest("github.com", 443, "https", "github-read", "POST", "/shop/app.git/git-receive-pack"),
];

fn mix(name: &str, i: u64) -> u64 {
    let h = name.bytes().fold(0xcbf29ce484222325u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x100000001b3));
    ((h ^ i.wrapping_mul(0x9E3779B97F4A7C15)).wrapping_mul(0xff51afd7ed558ccd)) >> 29
}

fn pick(list: &[Dest], h: u64) -> &Dest {
    &list[(h >> 8) as usize % list.len()]
}

fn rules(vm: &Item) -> bool {
    matches!(vm.network.as_str(), "Rules" | "Brokered")
}

fn broker(vm: &Item) -> bool {
    rules(vm) || matches!(vm.network.as_str(), "Allowlist" | "Denylist")
}

fn with(vm: &Item, time: u64, action: &str, d: &Dest, h: u64) -> NetEvent {
    let some = |s: &str| (!s.is_empty()).then(|| s.to_owned());
    let address = format!("104.18.{}.{}", h % 250, (h >> 9) % 250);
    NetEvent {
        sandbox: vm.name.clone(),
        time,
        action: action.into(),
        protocol: some(d.proto),
        host: some(d.host),
        port: Some(d.port),
        address: Some(if d.host.starts_with(char::is_numeric) { d.host.into() } else { address }),
        method: some(d.method),
        path: some(d.path),
        rule: some(d.rule),
        credential: some(d.credential),
        ..NetEvent::default()
    }
}

fn event(vm: &Item, i: u64, time: u64) -> NetEvent {
    let h = mix(&vm.name, i);
    if i == 0 {
        return NetEvent {
            sandbox: vm.name.clone(),
            time,
            action: "apply".into(),
            reason: Some(format!("{} policy applied{}", vm.network.to_lowercase(), if vm.audit_traffic { "; unmatched traffic is audited" } else { "" })),
            ..NetEvent::default()
        };
    }
    let calls = vm.profile == CALLS_PROFILE;
    let allowed = if calls {
        &CALLS_ALLOWED[..]
    } else if rules(vm) {
        &RULES_ALLOWED[..]
    } else {
        &ALLOWLIST_ALLOWED[..]
    };
    let unmatched = |h: u64| {
        let d = pick(&UNMATCHED, h);
        if vm.audit_traffic {
            NetEvent { reason: Some("no rule allows this destination".into()), ..with(vm, time, "would-deny", &Dest { rule: "default", ..*d }, h) }
        } else {
            let rule = if rules(vm) { "default" } else { "allowlist" };
            NetEvent { reason: Some("no rule allows this destination".into()), ..with(vm, time, "deny", &Dest { rule, ..*d }, h) }
        }
    };
    match h % 100 {
        0..=39 => with(vm, time, "allow", pick(allowed, h), h),
        40..=59 => NetEvent {
            bytes_in: 2_000 + h % 3_000_000,
            bytes_out: 300 + (h >> 4) % 90_000,
            duration_ms: 150 + (h >> 7) % 40_000,
            ..with(vm, time, "close", pick(allowed, h), h)
        },
        60..=69 => {
            let d = pick(if h % 3 == 0 { &UNMATCHED[..] } else { allowed }, h);
            let event = with(vm, time, "dns", &Dest { rule: "", port: 0, credential: "", ..*d }, h);
            NetEvent { port: None, resolved: event.address.clone().into_iter().collect(), ..event }
        }
        70..=91 => unmatched(h),
        _ if rules(vm) => {
            let d = pick(if calls { &CALLS_REFUSED[..] } else { &REFUSED[..] }, h);
            let reason = if calls {
                format!("no call allows {} https://{}{}", d.method, d.host, d.path)
            } else if d.method == "POST" {
                "method POST is not allowed by this rule".into()
            } else {
                "denied by rule".into()
            };
            NetEvent { reason: Some(reason), ..with(vm, time, "deny", d, h) }
        }
        _ => unmatched(h),
    }
}

fn running(vm: &Item) -> bool {
    vm.state == "running"
}

/// How many events the log holds now.
fn total(vm: &Item) -> u64 {
    if !broker(vm) {
        return 0;
    }
    let live = if running(vm) { ((js_sys::Date::now() - START.with(|s| *s)).max(0.0) as u64) / LIVE_EVERY } else { 0 };
    HISTORY + live
}

fn at(vm: &Item, i: u64) -> u64 {
    let start = START.with(|s| *s);
    if i < HISTORY {
        let end = if running(vm) { start } else { start - STOPPED_AGO };
        (end as u64).saturating_sub((HISTORY - i) * PAST_EVERY) + (i * 7919 % 11) * 1000
    } else {
        start as u64 + (i - HISTORY + 1) * LIVE_EVERY
    }
}

fn read(LogCursor { name, cursor }: LogCursor) -> NetLog {
    let Some(vm) = crate::demo_sandboxes::sandbox(&name) else {
        return NetLog { name: name.clone(), cursor, error: format!("cannot read sandbox {name}"), ..NetLog::default() };
    };
    let total = total(&vm);
    NetLog { events: (cursor.min(total)..total).map(|i| event(&vm, i, at(&vm, i))).collect(), cursor: total, name, ..NetLog::default() }
}

fn iso(ms: f64) -> String {
    String::from(js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(ms)).to_iso_string())
}

/// The VM log of a sandbox that was started; a sandbox that never was has none.
fn machine(vm: &Item) -> String {
    if vm.name == "clean-room" {
        return String::new();
    }
    let boot = START.with(|s| *s) - if running(vm) { 25.0 * 60_000.0 } else { STOPPED_AGO + 40.0 * 60_000.0 };
    let line = |s: u64, text: String| format!("{} INFO openvmm: {text}\n", iso(boot + s as f64 * 1000.0));
    let mut log = line(0, format!("starting virtual machine {} ({} CPUs, {} MiB)", vm.name, vm.cpus, vm.memory_mib));
    log += &line(1, "root disk attached, private overlay ready".into());
    if !vm.workspace.is_empty() {
        log += &line(1, format!("virtio-fs: sharing {} as /workspace", vm.workspace));
    }
    if broker(vm) {
        log += &line(2, "network: gateway broker listening on 127.0.0.1:49152".into());
    }
    log += &line(4, "guest agent connected".into());
    log += &line(5, "setup complete, the guest is ready".into());
    if !running(vm) {
        log += &line(40 * 60, "guest powered off, status 0, teardown complete".into());
    }
    log
}

pub fn handle(args: Value) -> Result<String, String> {
    let command: Logs = serde_json::from_value(args["command"].clone()).map_err(|e| e.to_string())?;
    let find = |name: &str| crate::demo_sandboxes::sandbox(name).ok_or_else(|| format!("cannot read sandbox {name}"));
    match command {
        Logs::Network { sandboxes } => ok(Logged { network: sandboxes.into_iter().map(read).collect(), ..Logged::default() }),
        Logs::Machine { name } => ok(Logged { text: machine(&find(&name)?), ..Logged::default() }),
        Logs::Verify { name } => {
            let vm = find(&name)?;
            if !vm.audit_journal {
                return Err("cannot open network.audit.jsonl: The system cannot find the file specified. (os error 2)".into());
            }
            ok(Logged { text: format!("Verified {} records", total(&vm)), ..Logged::default() })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vm(network: &str, audit: bool) -> Item {
        Item { name: "shop".into(), network: network.into(), audit_traffic: audit, ..Item::default() }
    }

    fn actions(vm: &Item) -> Vec<String> {
        (0..300).map(|i| event(vm, i, i).action).collect()
    }

    #[test]
    fn only_audited_profiles_record_would_deny_and_the_others_refuse_it() {
        let audited = actions(&vm("Rules", true));
        assert_eq!(audited[0], "apply");
        assert!(audited.iter().any(|a| a == "would-deny"));
        // Explicit deny rules still refuse; only unmatched traffic is let through.
        assert!((1..300).map(|i| event(&vm("Rules", true), i, i)).filter(|e| e.action == "deny").all(|e| e.rule.as_deref() != Some("default")));
        let enforced = actions(&vm("Rules", false));
        assert!(enforced.iter().any(|a| a == "deny") && !enforced.iter().any(|a| a == "would-deny"));
        let allowlist = actions(&vm("Allowlist", false));
        assert!(allowlist.iter().any(|a| a == "deny") && !allowlist.iter().any(|a| a == "would-deny"));
    }

    #[test]
    fn events_are_stable_and_carry_what_the_table_shows() {
        let vm = vm("Rules", true);
        assert_eq!((0..50).map(|i| event(&vm, i, i)).collect::<Vec<_>>(), (0..50).map(|i| event(&vm, i, i)).collect::<Vec<_>>());
        let audited = (1..300).map(|i| event(&vm, i, i)).find(|e| e.action == "would-deny").unwrap();
        assert_eq!(audited.rule.as_deref(), Some("default"));
        assert!(audited.host.is_some() && audited.reason.is_some());
        let closed = (1..300).map(|i| event(&vm, i, i)).find(|e| e.action == "close").unwrap();
        assert!(closed.bytes_in > 0 && closed.duration_ms > 0);
    }

    #[test]
    fn calls_show_the_credential_the_host_added_and_refusals_show_none() {
        let vm = Item { name: "model-agent".into(), profile: CALLS_PROFILE.into(), network: "Rules".into(), ..Item::default() };
        let events: Vec<_> = (1..300).map(|i| event(&vm, i, i)).collect();
        let allowed: Vec<_> = events.iter().filter(|e| e.action == "allow").collect();
        assert!(!allowed.is_empty() && allowed.iter().all(|e| e.credential.is_some() && e.rule.is_some()), "{allowed:?}");
        let refused: Vec<_> = events.iter().filter(|e| e.action == "deny" && e.rule.as_deref() != Some("default")).collect();
        assert!(!refused.is_empty() && refused.iter().all(|e| e.credential.is_none() && e.reason.as_deref().is_some_and(|r| r.starts_with("no call allows "))), "{refused:?}");
        let shop = Item { name: "shop".into(), profile: "shop-ci".into(), network: "Rules".into(), ..Item::default() };
        assert!((1..300).map(|i| event(&shop, i, i)).all(|e| e.credential.is_none()));
    }
}
