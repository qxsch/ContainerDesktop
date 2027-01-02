//! Sandbox logs: what the network broker decided for each sandbox, including the traffic that
//! `network.enforce: audit` lets through and records, and the VM log of one sandbox.

use crate::{
    api,
    components::*,
    fmt,
    store::{Store, ToastKind},
};
use cd_models::sandbox::{Inventory, Item, LogCursor, Logged, Logs, NetEvent, NetLog};
use leptos::prelude::*;
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    time::Duration,
};

/// Events kept per sandbox, which is also the most that the backend sends at once.
const KEEP: usize = 2000;
/// Rows drawn at once, newest first.
const SHOWN: usize = 1000;
/// Lines of the VM log drawn at once.
const VM_LINES: usize = 2000;
const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// The chips that filter the table. Several actions of the log share one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Allowed,
    Denied,
    Audited,
    Dns,
    Other,
}

impl Kind {
    const ALL: [Kind; 5] = [Kind::Allowed, Kind::Denied, Kind::Audited, Kind::Dns, Kind::Other];

    fn of(action: &str) -> Self {
        match action {
            "allow" => Self::Allowed,
            "deny" => Self::Denied,
            "would-deny" => Self::Audited,
            "dns" => Self::Dns,
            _ => Self::Other,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Allowed => "Allowed",
            Self::Denied => "Denied",
            Self::Audited => "Audited",
            Self::Dns => "DNS",
            Self::Other => "Other",
        }
    }

    fn class(self) -> &'static str {
        match self {
            Self::Allowed => "nl-allowed",
            Self::Denied => "nl-denied",
            Self::Audited => "nl-audited",
            Self::Dns => "nl-dns",
            Self::Other => "nl-other",
        }
    }

    fn hint(self) -> &'static str {
        match self {
            Self::Allowed => "Connections and requests that a rule allowed",
            Self::Denied => "Connections and requests that were refused, and connections that a policy change closed",
            Self::Audited => "Traffic that no rule matched, let through because Unmatched traffic is set to Audit. It would be denied when enforced",
            Self::Dns => "Name lookups through the broker",
            Self::Other => "Policy changes, connection summaries and broker errors",
        }
    }
}

fn action_label(action: &str) -> &'static str {
    match action {
        "allow" => "Allowed",
        "deny" => "Denied",
        "would-deny" => "Audited",
        "dns" => "DNS",
        "apply" => "Policy applied",
        "revoke" => "Revoked",
        "error" => "Error",
        "close" => "Closed",
        _ => "Other",
    }
}

fn action_tone(action: &str) -> &'static str {
    match action {
        "allow" => "badge ok",
        "deny" | "error" => "badge bad",
        "would-deny" | "revoke" => "badge warn",
        _ => "badge",
    }
}

fn action_hint(action: &str) -> &'static str {
    match action {
        "would-deny" => "No rule matched. Allowed through the broker because Unmatched traffic is set to Audit; it would be denied when enforced",
        "revoke" => "A live policy change closed this connection",
        "apply" => "A policy took effect",
        "close" => "The connection ended; the counters are its totals",
        _ => "",
    }
}

/// `host:port`, from the requested name, else the SNI, else the address.
fn destination(e: &NetEvent) -> String {
    let host = [&e.host, &e.sni, &e.address].into_iter().flatten().next().map(String::as_str).unwrap_or_default();
    match (host.is_empty(), e.port) {
        (true, _) => String::new(),
        (false, Some(port)) => format!("{host}:{port}"),
        (false, None) => host.into(),
    }
}

/// `GET /path` of an HTTP request.
fn request(e: &NetEvent) -> String {
    match (&e.method, &e.path) {
        (Some(m), Some(p)) => format!("{m} {p}"),
        (Some(m), None) => m.clone(),
        (None, Some(p)) => p.clone(),
        (None, None) => String::new(),
    }
}

/// One line for copying, like the broker prints a decision.
fn summary(e: &NetEvent) -> String {
    let mut line = e.action.to_uppercase();
    for part in [e.protocol.clone().unwrap_or_default(), destination(e), request(e)] {
        if !part.is_empty() {
            line.push(' ');
            line.push_str(&part);
        }
    }
    if let Some(rule) = &e.rule {
        line.push_str(&format!(" [{rule}]"));
    }
    if let Some(credential) = &e.credential {
        line.push_str(&format!(" with credential {credential}"));
    }
    if let Some(reason) = &e.reason {
        line.push_str(&format!(": {reason}"));
    }
    line
}

/// Whether every word of `query` (lower case) appears in a field of the event.
fn matches(e: &NetEvent, query: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    let mut hay = format!("{} {} {}", e.sandbox, e.action, action_label(&e.action));
    for field in [&e.protocol, &e.host, &e.address, &e.sni, &e.method, &e.path, &e.rule, &e.credential, &e.reason].into_iter().flatten() {
        hay.push(' ');
        hay.push_str(field);
    }
    if let Some(port) = e.port {
        hay.push_str(&format!(" {port}"));
    }
    let hay = hay.to_lowercase();
    query.split_whitespace().all(|word| hay.contains(word))
}

fn tail(text: &str, lines: usize) -> String {
    let all: Vec<&str> = text.lines().collect();
    all[all.len().saturating_sub(lines)..].join("\n")
}

fn sandbox_count(n: usize) -> String {
    if n == 1 { "1 sandbox".into() } else { format!("{n} sandboxes") }
}

#[derive(Clone, PartialEq)]
struct Row {
    seq: u64,
    event: NetEvent,
}

/// What was read of one sandbox's log so far.
#[derive(Clone, Default, PartialEq)]
struct Feed {
    cursor: u64,
    events: Vec<Row>,
    /// Older events are not shown, because they were too many.
    truncated: bool,
    error: String,
}

fn absorb(feed: &mut Feed, log: NetLog, seq: &mut u64) {
    if !log.error.is_empty() {
        feed.error = log.error;
        return;
    }
    feed.error.clear();
    feed.cursor = log.cursor;
    feed.truncated |= log.truncated;
    for event in log.events {
        feed.events.push(Row { seq: *seq, event });
        *seq += 1;
    }
    if feed.events.len() > KEEP {
        let excess = feed.events.len() - KEEP;
        feed.events.drain(..excess);
        feed.truncated = true;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Network,
    Machine,
}

/// The reads and the state they fill.
#[derive(Clone, Copy)]
struct Reads {
    feeds: RwSignal<BTreeMap<String, Feed>>,
    seq: StoredValue<u64>,
    busy: RwSignal<bool>,
    failure: RwSignal<String>,
}

impl Reads {
    fn network(self, names: Vec<String>) {
        if names.is_empty() || self.busy.get_untracked() {
            return;
        }
        let sandboxes = self.feeds.with_untracked(|f| {
            names.into_iter().map(|name| LogCursor { cursor: f.get(&name).map_or(0, |feed| feed.cursor), name }).collect::<Vec<_>>()
        });
        self.busy.set(true);
        leptos::task::spawn_local(async move {
            let reply = api::call::<_, Logged>("sandbox_logs", &serde_json::json!({"command": Logs::Network { sandboxes }})).await;
            if self.busy.is_disposed() {
                return;
            }
            self.busy.set(false);
            match reply {
                Ok(logged) => {
                    self.failure.set(String::new());
                    self.feeds.update(|feeds| {
                        self.seq.update_value(|seq| {
                            for log in logged.network {
                                absorb(feeds.entry(log.name.clone()).or_default(), log, seq);
                            }
                        })
                    });
                }
                Err(e) => self.failure.set(e),
            }
        });
    }
}

/// Local time of an event, with the day when it is not today, and its full form for the tooltip.
fn stamp(ms: u64) -> (String, String, String) {
    let at = js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(ms as f64));
    let now = js_sys::Date::new_0();
    let day = |d: &js_sys::Date| (d.get_full_year(), d.get_month(), d.get_date());
    let date = if day(&at) == day(&now) { String::new() } else { format!("{} {}", MONTHS[at.get_month() as usize % 12], at.get_date()) };
    let time = format!("{:02}:{:02}:{:02}", at.get_hours(), at.get_minutes(), at.get_seconds());
    let full = String::from(at.to_locale_string("default", &wasm_bindgen::JsValue::UNDEFINED));
    (date, time, full)
}

fn iso(ms: u64) -> String {
    String::from(js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(ms as f64)).to_iso_string())
}

fn traffic(e: &NetEvent) -> String {
    let mut parts = Vec::new();
    if e.bytes_in > 0 || e.bytes_out > 0 {
        parts.push(format!("↓ {} ↑ {}", fmt::bytes_iec(e.bytes_in as f64), fmt::bytes_iec(e.bytes_out as f64)));
    }
    if e.duration_ms > 0 {
        parts.push(fmt::duration_ms(e.duration_ms));
    }
    parts.join(" · ")
}

#[derive(Clone, Copy)]
struct Ctx {
    expanded: RwSignal<HashSet<u64>>,
    profile_of: Memo<BTreeMap<String, String>>,
}

fn detail(row: &Row, profile: &str) -> impl IntoView {
    let e = &row.event;
    let list = |v: &[String]| v.join(", ");
    let mut items: Vec<(&'static str, String)> = vec![
        ("Time", iso(e.time)),
        ("Sandbox", if profile.is_empty() { e.sandbox.clone() } else { format!("{} · profile {profile}", e.sandbox) }),
        ("Action", format!("{} ({})", action_label(&e.action), e.action)),
        ("Protocol", e.protocol.clone().unwrap_or_default()),
        ("Destination", destination(e)),
        ("Request", request(e)),
        ("Address", e.address.clone().unwrap_or_default()),
        ("SNI", e.sni.clone().unwrap_or_default()),
        ("Resolved", list(&e.resolved)),
        ("Rule", e.rule.clone().unwrap_or_default()),
        ("Credential", e.credential.clone().unwrap_or_default()),
        ("Reason", e.reason.clone().unwrap_or_default()),
        ("Traffic", traffic(e)),
    ];
    items.retain(|(_, v)| !v.is_empty());
    let hint = action_hint(&e.action);
    view! {
        <tr class="nl-detail"><td colspan="6">
            <dl class="kv narrow nl-kv">
                {items.into_iter().map(|(k, v)| view! { <dt>{k}</dt><dd class="mono selectable">{v}</dd> }).collect_view()}
            </dl>
            {(!hint.is_empty()).then(|| view! { <p class="field-hint">{hint}</p> })}
        </td></tr>
    }
}

fn event_row(row: Row, cx: Ctx) -> impl IntoView {
    let seq = row.seq;
    let e = row.event.clone();
    let (date, time, full) = stamp(e.time);
    let profile = cx.profile_of.with_untracked(|m| m.get(&e.sandbox).cloned().unwrap_or_default());
    let kind = Kind::of(&e.action);
    let dest = destination(&e);
    let req = request(&e);
    let sub = e.reason.clone().unwrap_or_default();
    let main = if dest.is_empty() { sub.clone() } else { dest.clone() };
    let sub = if dest.is_empty() { String::new() } else { sub };
    let open = move || cx.expanded.with(|x| x.contains(&seq));
    let class = move || format!("row clickable nl-row {}{}", kind.class(), if open() { " open" } else { "" });
    let toggle = move |_| {
        cx.expanded.update(|x| {
            if !x.remove(&seq) {
                x.insert(seq);
            }
        })
    };
    let tip = summary(&e);
    let more = row.clone();
    let traffic = traffic(&e);
    view! {
        <tr class=class tabindex="0" title=tip on:click=toggle>
            <td><span class="nl-time" title=full><span class="num mono">{time}</span>{(!date.is_empty()).then(|| view! { <span class="faint">{date}</span> })}</span></td>
            <td><span class=action_tone(&e.action) title=action_hint(&e.action)>{action_label(&e.action)}</span></td>
            <td><div class="nl-dest">
                <span class="nl-main">
                    {e.protocol.clone().map(|p| view! { <span class="nl-proto">{p}</span> })}
                    <span class="mono">{main}</span>
                    {(!req.is_empty()).then(|| view! { <span class="faint mono">{req}</span> })}
                </span>
                {(!sub.is_empty()).then(|| view! { <span class="nl-sub">{sub}</span> })}
            </div></td>
            <td><div class="nl-rule">
                <span class="mono">{e.rule.clone().unwrap_or_default()}</span>
                {e.credential.clone().map(|c| view! { <span class="nl-credential" title="The credential the host added to this request"><Icon name="credential" size=11/>{c}</span> })}
            </div></td>
            <td><div class="names"><strong>{e.sandbox.clone()}</strong>{(!profile.is_empty()).then(|| view! { <span>{profile.clone()}</span> })}</div></td>
            <td class="faint num">{traffic}</td>
        </tr>
        {move || open().then(|| detail(&more, &profile_name(cx, &more.event.sandbox)))}
    }
}

fn profile_name(cx: Ctx, sandbox: &str) -> String {
    cx.profile_of.with_untracked(|m| m.get(sandbox).cloned().unwrap_or_default())
}

#[component]
pub fn SandboxLogs() -> impl IntoView {
    let store = expect_context::<Store>();
    let inventory = RwSignal::new(None::<Inventory>);
    let error = RwSignal::new(String::new());
    let profile = RwSignal::new(String::new());
    let sandbox = RwSignal::new(String::new());
    let tab = RwSignal::new(Tab::Network);
    let live = RwSignal::new(true);
    let query = RwSignal::new(String::new());
    let hidden = RwSignal::new(HashSet::<u8>::new());
    let expanded = RwSignal::new(HashSet::<u64>::new());
    let reads = Reads { feeds: RwSignal::new(BTreeMap::new()), seq: StoredValue::new(0), busy: RwSignal::new(false), failure: RwSignal::new(String::new()) };

    let refresh = move || {
        leptos::task::spawn_local(async move {
            let reply = api::call::<_, Inventory>("sandbox_inventory", &api::NoArgs {}).await;
            if inventory.is_disposed() {
                return;
            }
            match reply {
                Ok(inv) => {
                    error.set(String::new());
                    if inventory.with_untracked(|old| old.as_ref() != Some(&inv)) {
                        let names: BTreeSet<_> = inv.sandboxes.iter().map(|s| s.name.clone()).collect();
                        reads.feeds.update(|f| f.retain(|name, _| names.contains(name)));
                        inventory.set(Some(inv));
                    }
                }
                Err(e) => error.set(e),
            }
        });
    };
    refresh();
    if let Ok(handle) = set_interval_with_handle(
        move || {
            if !store.stats_paused.get_untracked() {
                refresh();
            }
        },
        Duration::from_secs(5),
    ) {
        on_cleanup(move || handle.clear());
    }

    let available = move || inventory.with(|d| d.as_ref().is_some_and(|i| i.available));
    let sandboxes = Memo::new(move |_| inventory.with(|d| d.as_ref().map(|i| i.sandboxes.clone()).unwrap_or_default()));
    let profile_of = Memo::new(move |_| sandboxes.with(|all| all.iter().map(|s| (s.name.clone(), s.profile.clone())).collect::<BTreeMap<_, _>>()));
    // Profiles that have sandboxes, with how many, and whether one of them audits unmatched traffic.
    let profiles = Memo::new(move |_| {
        sandboxes.with(|all| {
            let mut found: BTreeMap<String, (usize, bool)> = BTreeMap::new();
            for s in all {
                let entry = found.entry(s.profile.clone()).or_default();
                entry.0 += 1;
                entry.1 |= s.audit_traffic;
            }
            found.into_iter().collect::<Vec<_>>()
        })
    });
    let scope = Memo::new(move |_| {
        let (p, s) = (profile.get(), sandbox.get());
        sandboxes.with(|all| all.iter().filter(|i| (p.is_empty() || i.profile == p) && (s.is_empty() || i.name == s)).cloned().collect::<Vec<Item>>())
    });
    let names = Memo::new(move |_| scope.with(|s| s.iter().map(|i| i.name.clone()).collect::<Vec<_>>()));
    let audited = Memo::new(move |_| scope.with(|s| s.iter().filter(|i| i.audit_traffic).map(|i| i.name.clone()).collect::<Vec<_>>()));
    let journals = Memo::new(move |_| scope.with(|s| s.iter().filter(|i| i.audit_journal).map(|i| i.name.clone()).collect::<Vec<_>>()));
    let single = Memo::new(move |_| scope.with(|s| (s.len() == 1).then(|| s[0].clone())));

    let pick_profile = move |value: String| {
        let keep = sandboxes.with_untracked(|all| {
            let current = sandbox.get_untracked();
            current.is_empty() || all.iter().any(|i| i.name == current && (value.is_empty() || i.profile == value))
        });
        profile.set(value);
        if !keep {
            sandbox.set(String::new());
        }
    };
    let pick_sandbox = move |value: String| {
        if let Some(owner) = sandboxes.with_untracked(|all| all.iter().find(|i| i.name == value).map(|i| i.profile.clone())) {
            profile.set(owner);
        }
        sandbox.set(value);
    };

    // The network log: everything in scope that was never read, and with Live also what is running.
    let tick = move |all: bool| {
        let due = scope.with_untracked(|s| {
            s.iter()
                .filter(|i| {
                    all || !reads.feeds.with_untracked(|f| f.contains_key(&i.name)) || (live.get_untracked() && i.state != "stopped")
                })
                .map(|i| i.name.clone())
                .collect::<Vec<_>>()
        });
        reads.network(due);
    };
    Effect::new(move |_| {
        scope.track();
        if tab.get() == Tab::Network {
            tick(false);
        }
    });
    if let Ok(handle) = set_interval_with_handle(
        move || {
            if tab.get_untracked() == Tab::Network && !store.stats_paused.get_untracked() {
                tick(false);
            }
        },
        Duration::from_secs(2),
    ) {
        on_cleanup(move || handle.clear());
    }

    let counts = Memo::new(move |_| {
        names.with(|names| {
            reads.feeds.with(|feeds| {
                let mut counts = [0usize; 5];
                for feed in names.iter().filter_map(|n| feeds.get(n)) {
                    for row in &feed.events {
                        counts[Kind::ALL.iter().position(|k| *k == Kind::of(&row.event.action)).unwrap_or(4)] += 1;
                    }
                }
                counts
            })
        })
    });
    let visible = Memo::new(move |_| {
        let words = query.get().to_lowercase();
        let hidden = hidden.get();
        names.with(|names| {
            reads.feeds.with(|feeds| {
                let mut rows: Vec<&Row> = names
                    .iter()
                    .filter_map(|n| feeds.get(n))
                    .flat_map(|f| f.events.iter())
                    .filter(|r| !hidden.contains(&(Kind::ALL.iter().position(|k| *k == Kind::of(&r.event.action)).unwrap_or(4) as u8)))
                    .filter(|r| matches(&r.event, &words))
                    .collect();
                rows.sort_by(|a, b| b.event.time.cmp(&a.event.time).then(b.seq.cmp(&a.seq)));
                let total = rows.len();
                (rows.into_iter().take(SHOWN).cloned().collect::<Vec<_>>(), total)
            })
        })
    });
    let loaded = move || names.with(|n| reads.feeds.with(|f| n.iter().all(|name| f.contains_key(name))));
    let feed_errors = Memo::new(move |_| {
        names.with(|names| {
            reads.feeds.with(|feeds| names.iter().filter_map(|n| feeds.get(n).filter(|f| !f.error.is_empty()).map(|f| format!("{n}: {}", f.error))).collect::<Vec<_>>())
        })
    });
    let truncated = Memo::new(move |_| names.with(|names| reads.feeds.with(|feeds| names.iter().filter_map(|n| feeds.get(n)).any(|f| f.truncated))));
    let ctx = Ctx { expanded, profile_of };
    let filtered = move || !query.with(String::is_empty) || hidden.with(|h| !h.is_empty());
    let clear_filters = move |_| {
        query.set(String::new());
        hidden.set(HashSet::new());
    };
    let audited_only = move |_| hidden.set((0u8..5).filter(|i| Kind::ALL[*i as usize] != Kind::Audited).collect());
    let showing_audited_only = move || hidden.with(|h| h.len() == 4 && !h.contains(&2));

    // The VM log of the one sandbox in scope.
    let machine = RwSignal::new(String::new());
    let machine_error = RwSignal::new(String::new());
    let machine_busy = RwSignal::new(false);
    let machine_for = RwSignal::new(String::new());
    let follow = RwSignal::new(true);
    let view_ref = NodeRef::<leptos::html::Div>::new();
    let single_name = Memo::new(move |_| single.with(|s| s.as_ref().map(|i| i.name.clone())));
    let load_machine = move || {
        let Some(name) = single_name.get_untracked() else { return };
        if machine_busy.get_untracked() {
            return;
        }
        machine_busy.set(true);
        leptos::task::spawn_local(async move {
            let reply = api::call::<_, Logged>("sandbox_logs", &serde_json::json!({"command": Logs::Machine { name: name.clone() }})).await;
            if machine_busy.is_disposed() {
                return;
            }
            machine_busy.set(false);
            if single_name.get_untracked().as_deref() != Some(name.as_str()) {
                return;
            }
            match reply {
                Ok(logged) => {
                    machine_error.set(String::new());
                    let text = tail(&logged.text, VM_LINES);
                    if machine.with_untracked(|old| *old != text) || machine_for.get_untracked() != name {
                        machine.set(text);
                    }
                    machine_for.set(name);
                }
                Err(e) => machine_error.set(e),
            }
        });
    };
    Effect::new(move |_| {
        let name = single_name.get();
        if tab.get() == Tab::Machine {
            machine.set(String::new());
            machine_for.set(String::new());
            machine_error.set(String::new());
            if name.is_some() {
                load_machine();
            }
        }
    });
    if let Ok(handle) = set_interval_with_handle(
        move || {
            if tab.get_untracked() == Tab::Machine
                && live.get_untracked()
                && !store.stats_paused.get_untracked()
                && single.with_untracked(|s| s.as_ref().is_some_and(|i| i.state != "stopped"))
            {
                load_machine();
            }
        },
        Duration::from_secs(4),
    ) {
        on_cleanup(move || handle.clear());
    }
    Effect::new(move |_| {
        machine.track();
        if follow.get_untracked() {
            request_animation_frame(move || {
                if let Some(el) = view_ref.get_untracked() {
                    el.set_scroll_top(el.scroll_height());
                }
            });
        }
    });

    let verify = move |_| {
        let targets = journals.get_untracked();
        leptos::task::spawn_local(async move {
            let (mut good, mut bad) = (Vec::new(), Vec::new());
            for name in targets {
                match api::call::<_, Logged>("sandbox_logs", &serde_json::json!({"command": Logs::Verify { name: name.clone() }})).await {
                    Ok(l) => good.push(format!("{name}: {}", l.text)),
                    Err(e) => bad.push(format!("{name}: {e}")),
                }
            }
            if bad.is_empty() {
                store.toast(ToastKind::Ok, good.join("\n"));
            } else {
                bad.extend(good);
                store.toast(ToastKind::Bad, bad.join("\n"));
            }
        });
    };
    let copy = move |_| {
        let text = match tab.get_untracked() {
            Tab::Network => visible.with_untracked(|(rows, _)| rows.iter().map(|r| format!("{} {} {}", iso(r.event.time), r.event.sandbox, summary(&r.event))).collect::<Vec<_>>().join("\n")),
            Tab::Machine => machine.get_untracked(),
        };
        api::copy_text(&text);
        store.toast(ToastKind::Info, "Copied");
    };
    let manual = move |_| match tab.get_untracked() {
        Tab::Network => {
            refresh();
            tick(true);
        }
        Tab::Machine => load_machine(),
    };

    let subtitle = move || {
        let n = names.with(Vec::len);
        let events: usize = counts.with(|c| c.iter().sum());
        match tab.get() {
            Tab::Network => format!("{} from {} · {}", fmt::count(events as u64, "event"), sandbox_count(n), if live.get() { "following live" } else { "not following" }),
            Tab::Machine => single.with(|s| s.as_ref().map_or("Pick one sandbox to read its VM log".to_string(), |i| format!("{} · {}", i.name, i.state))),
        }
    };

    view! {
        <div class="page fill">
            {page_head("Sandbox logs", subtitle,
                view! {
                    <button class="btn" title="Read the logs again" on:click=manual><Icon name="refresh" size=15/>"Refresh"</button>
                })}
            <div class="row-between vm-toolbar">
                <div class="nl-picks">
                    <label class="nl-pick"><span>"Profile"</span>
                        <select class="input" aria-label="Profile" on:change=move |ev| pick_profile(event_target_value(&ev))>
                            <option value="" selected=move || profile.get().is_empty()>"All profiles"</option>
                            {move || profiles.get().into_iter().map(|(name, (count, audit))| {
                                let label = format!("{name} · {}{}", sandbox_count(count), if audit { " · audit" } else { "" });
                                let value = name.clone();
                                view! { <option value=name selected=move || profile.get() == value>{label}</option> }
                            }).collect_view()}
                        </select>
                    </label>
                    <label class="nl-pick"><span>"Sandbox"</span>
                        <select class="input" aria-label="Sandbox" on:change=move |ev| pick_sandbox(event_target_value(&ev))>
                            <option value="" selected=move || sandbox.get().is_empty()>"All sandboxes"</option>
                            {move || {
                                let p = profile.get();
                                sandboxes.get().into_iter().filter(|i| p.is_empty() || i.profile == p).map(|i| {
                                    let label = format!("{} · {}{}", i.name, i.state, if i.audit_traffic { " · audit" } else { "" });
                                    let value = i.name.clone();
                                    view! { <option value=i.name selected=move || sandbox.get() == value>{label}</option> }
                                }).collect_view()
                            }}
                        </select>
                    </label>
                </div>
                <div class="seg">
                    <button class:on=move || tab.get() == Tab::Network on:click=move |_| tab.set(Tab::Network)><Icon name="network" size=14/>"Network"</button>
                    <button class:on=move || tab.get() == Tab::Machine on:click=move |_| tab.set(Tab::Machine)><Icon name="terminal" size=14/>"VM log"</button>
                </div>
            </div>
            {move || (!error.get().is_empty()).then(|| view! { <div class="form-error">{error.get()}</div> })}
            {move || {
                if inventory.with(Option::is_none) {
                    return view! { <div class="table-wrap">{skeleton_rows(4)}</div> }.into_any();
                }
                if !available() {
                    return view! { <div class="table-wrap">{empty_state("list", "Full edition required", "The UI-only installer does not include the microVM runtime.")}</div> }.into_any();
                }
                if sandboxes.with(Vec::is_empty) {
                    return view! { <div class="table-wrap">{empty_state("list", "No sandboxes yet", "Create a sandbox from a profile. Its network decisions and VM log show up here.")}</div> }.into_any();
                }
                if names.with(Vec::is_empty) {
                    return view! { <div class="table-wrap">{empty_state("search", "No sandboxes in this selection", "Pick another profile or sandbox.")}</div> }.into_any();
                }
                match tab.get() {
                    Tab::Network => network_view(NetView { audited, journals, counts, visible, loaded: Signal::derive(loaded), feed_errors, truncated, failure: reads.failure, query, hidden, live, ctx, filtered: Signal::derive(filtered), clear_filters: Callback::new(clear_filters), audited_only: Callback::new(audited_only), showing_audited_only: Signal::derive(showing_audited_only), verify: Callback::new(verify), copy: Callback::new(copy) }).into_any(),
                    Tab::Machine => machine_view(MachineView { single, machine, machine_error, machine_for, follow, view_ref, live, copy: Callback::new(copy) }).into_any(),
                }
            }}
        </div>
    }
}

#[derive(Clone, Copy)]
struct NetView {
    audited: Memo<Vec<String>>,
    journals: Memo<Vec<String>>,
    counts: Memo<[usize; 5]>,
    visible: Memo<(Vec<Row>, usize)>,
    loaded: Signal<bool>,
    feed_errors: Memo<Vec<String>>,
    truncated: Memo<bool>,
    failure: RwSignal<String>,
    query: RwSignal<String>,
    hidden: RwSignal<HashSet<u8>>,
    live: RwSignal<bool>,
    ctx: Ctx,
    filtered: Signal<bool>,
    clear_filters: Callback<leptos::ev::MouseEvent>,
    audited_only: Callback<leptos::ev::MouseEvent>,
    showing_audited_only: Signal<bool>,
    verify: Callback<leptos::ev::MouseEvent>,
    copy: Callback<leptos::ev::MouseEvent>,
}

fn network_view(v: NetView) -> impl IntoView {
    let NetView { audited, journals, counts, visible, loaded, feed_errors, truncated, failure, query, hidden, live, ctx, filtered, clear_filters, audited_only, showing_audited_only, verify, copy } = v;
    let total = move || counts.with(|c| c.iter().sum::<usize>());
    view! {
        {move || (!audited.with(Vec::is_empty)).then(|| view! {
            <div class="nl-note">
                <Icon name="alert" size=16/>
                <div>
                    <strong>"Unmatched traffic is audited"</strong>
                    <span>{move || format!(" for {}. ", audited.get().join(", "))}
                        "Public HTTP and HTTPS that no rule matches is let through and shows up here as Audited, so you can see what a rule set would have denied. Add rules for what you need, then set Unmatched traffic back to Enforce."</span>
                </div>
                <button class="btn sm" on:click=move |ev| if showing_audited_only.get() { clear_filters.run(ev) } else { audited_only.run(ev) }>
                    {move || if showing_audited_only.get() { "Show everything" } else { "Show audited only" }}
                </button>
            </div>
        })}
        <div class="nl-filters">
            <div class="input-wrap nl-search">
                <Icon name="search" size=15/>
                <input class="input" placeholder="Search host, rule, path, reason, sandbox…" spellcheck="false"
                    prop:value=move || query.get() on:input=move |ev| query.set(event_target_value(&ev))/>
                {move || (!query.with(String::is_empty)).then(|| view! {
                    <button class="input-clear" title="Clear search" on:click=move |_| query.set(String::new())><Icon name="x" size=13/></button>
                })}
            </div>
            <div class="nl-kinds">
                {Kind::ALL.iter().enumerate().map(|(i, kind)| {
                    let (kind, bit) = (*kind, i as u8);
                    let off = move || hidden.with(|h| h.contains(&bit));
                    view! {
                        <button class=move || format!("lv-chip {}{}", kind.class(), if off() { " off" } else { "" })
                            title=format!("{}. Click to hide or show, double-click to show only these", kind.hint())
                            on:click=move |_| hidden.update(|h| if !h.remove(&bit) { h.insert(bit); })
                            on:dblclick=move |_| hidden.set((0u8..5).filter(|b| *b != bit).collect())>
                            <span class="lv-dot"></span>{kind.label()}<span class="num">{move || counts.with(|c| c[i])}</span>
                        </button>
                    }
                }).collect_view()}
            </div>
            <span style="flex:1"></span>
            <span class="faint num nl-count">{move || {
                let (shown, matching) = visible.with(|(rows, matching)| (rows.len(), *matching));
                if filtered.get() || shown < matching { format!("{shown} of {matching}") } else { fmt::count(matching as u64, "event") }
            }}</span>
            {move || (!journals.with(Vec::is_empty)).then(|| view! {
                <button class="btn sm" title="Check the hash chain of the audit journal (auditLog) of the sandboxes shown" on:click=move |ev| verify.run(ev)>
                    <Icon name="shield" size=14/>"Verify journal"</button>
            })}
            <button class=move || if live.get() { "btn sm primary" } else { "btn sm" } title="Follow the logs of running sandboxes" on:click=move |_| live.update(|l| *l = !*l)>
                <Icon name="activity" size=14/>"Live"</button>
            <button class="btn sm ghost icon-only" title="Copy the events shown" on:click=move |ev| copy.run(ev)><Icon name="copy" size=14/></button>
        </div>
        {move || (!failure.get().is_empty()).then(|| view! { <div class="form-error">{failure.get()}</div> })}
        {move || feed_errors.get().into_iter().map(|e| view! { <div class="form-error">{e}</div> }).collect_view()}
        {move || truncated.get().then(|| view! {
            <p class="field-hint nl-hint">{format!("Only the newest {KEEP} events of a sandbox are shown. Older ones stay in its network.log.")}</p>
        })}
        <div class="table-wrap">
            {move || {
                if !loaded.get() && feed_errors.with(Vec::is_empty) && failure.with(String::is_empty) {
                    return skeleton_rows(4).into_any();
                }
                if total() == 0 {
                    return empty_state("list", "No network events yet", "The broker has not recorded anything for these sandboxes. It logs sandboxes whose network goes through it (allowlist, denylist, brokered and rules). Offline sandboxes and native firewall rules are not logged.").into_any();
                }
                if visible.with(|(rows, _)| rows.is_empty()) {
                    return view! {
                        <div class="nl-nomatch">
                            <span class="faint">"No events match the filters."</span>
                            <button class="btn sm" on:click=move |ev| clear_filters.run(ev)>"Clear filters"</button>
                        </div>
                    }.into_any();
                }
                view! {
                    <table class="table nl-table">
                        <colgroup>
                            <col style="width:100px"/><col style="width:92px"/><col/><col style="width:118px"/><col style="width:170px"/><col style="width:140px"/>
                        </colgroup>
                        <thead><tr>
                            <th>"Time"</th><th>"Result"</th><th>"Destination"</th><th>"Rule"</th><th>"Sandbox"</th><th>"Traffic"</th>
                        </tr></thead>
                        <tbody>
                            <For each=move || visible.get().0 key=|r| r.seq let:row>{event_row(row, ctx)}</For>
                        </tbody>
                    </table>
                }.into_any()
            }}
        </div>
    }
}

#[derive(Clone, Copy)]
struct MachineView {
    single: Memo<Option<Item>>,
    machine: RwSignal<String>,
    machine_error: RwSignal<String>,
    machine_for: RwSignal<String>,
    follow: RwSignal<bool>,
    view_ref: NodeRef<leptos::html::Div>,
    live: RwSignal<bool>,
    copy: Callback<leptos::ev::MouseEvent>,
}

fn machine_view(v: MachineView) -> impl IntoView {
    let MachineView { single, machine, machine_error, machine_for, follow, view_ref, live, copy } = v;
    if single.with(Option::is_none) {
        return view! { <div class="table-wrap">{empty_state("terminal", "Choose a sandbox", "The VM log belongs to one sandbox. Pick it in the Sandbox list above.")}</div> }.into_any();
    }
    view! {
        <div class="nl-filters">
            <span class="faint">"The log of the virtual machine monitor, newest lines last."</span>
            <span style="flex:1"></span>
            <button class=move || if follow.get() { "btn sm primary" } else { "btn sm" } title="Keep the newest lines in view" on:click=move |_| {
                let next = !follow.get_untracked();
                follow.set(next);
                if next {
                    if let Some(el) = view_ref.get_untracked() {
                        el.set_scroll_top(el.scroll_height());
                    }
                }
            }><Icon name="arrow-down" size=14/>"Follow"</button>
            <button class=move || if live.get() { "btn sm primary" } else { "btn sm" } title="Read the log again every few seconds while the sandbox runs" on:click=move |_| live.update(|l| *l = !*l)>
                <Icon name="activity" size=14/>"Live"</button>
            <button class="btn sm ghost icon-only" title="Copy the log" on:click=move |ev| copy.run(ev)><Icon name="copy" size=14/></button>
        </div>
        {move || (!machine_error.get().is_empty()).then(|| view! { <div class="form-error">{machine_error.get()}</div> })}
        <div class="table-wrap nl-vm-wrap">
            {move || {
                if machine_for.with(String::is_empty) && machine_error.with(String::is_empty) {
                    return skeleton_rows(4).into_any();
                }
                if machine.with(String::is_empty) {
                    return empty_state("terminal", "No VM log yet", "The sandbox has not been started, so its virtual machine has not written a log.").into_any();
                }
                view! {
                    <div class="log-view raw wrap" node_ref=view_ref on:scroll=move |_| {
                        if let Some(el) = view_ref.get_untracked() {
                            let at_bottom = el.scroll_height() - el.scroll_top() - el.client_height() < 36;
                            if follow.get_untracked() != at_bottom {
                                follow.set(at_bottom);
                            }
                        }
                    }>
                        <pre class="nl-vm selectable">{move || machine.get()}</pre>
                    </div>
                }.into_any()
            }}
        </div>
    }
    .into_any()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(action: &str) -> NetEvent {
        NetEvent { sandbox: "shop".into(), action: action.into(), protocol: Some("https".into()), host: Some("pypi.org".into()), port: Some(443), ..NetEvent::default() }
    }

    #[test]
    fn sandboxes_are_counted_in_proper_english() {
        assert_eq!((sandbox_count(0), sandbox_count(1), sandbox_count(10)), ("0 sandboxes".to_string(), "1 sandbox".to_string(), "10 sandboxes".to_string()));
    }

    #[test]
    fn actions_fall_into_the_chips_and_audited_traffic_is_its_own() {
        let kinds: Vec<_> = ["allow", "deny", "would-deny", "dns", "apply", "revoke", "error", "close"].into_iter().map(Kind::of).collect();
        assert_eq!(kinds, [Kind::Allowed, Kind::Denied, Kind::Audited, Kind::Dns, Kind::Other, Kind::Other, Kind::Other, Kind::Other]);
        assert_eq!(action_label("would-deny"), "Audited");
    }

    #[test]
    fn events_read_like_the_brokers_own_lines() {
        let mut e = event("would-deny");
        e.method = Some("GET".into());
        e.path = Some("/simple/".into());
        e.rule = Some("default".into());
        e.reason = Some("no rule allows this destination".into());
        assert_eq!(summary(&e), "WOULD-DENY https pypi.org:443 GET /simple/ [default]: no rule allows this destination");
        e.action = "allow".into();
        e.rule = Some("github".into());
        e.credential = Some("github".into());
        e.reason = None;
        assert_eq!(summary(&e), "ALLOW https pypi.org:443 GET /simple/ [github] with credential github");
        assert_eq!(destination(&NetEvent { sni: Some("a.example.org".into()), address: Some("10.0.0.1".into()), port: Some(80), ..NetEvent::default() }), "a.example.org:80");
        assert_eq!(destination(&NetEvent::default()), "");
    }

    #[test]
    fn search_needs_every_word_in_some_field() {
        let mut e = event("would-deny");
        e.rule = Some("default".into());
        assert!(matches(&e, ""));
        assert!(matches(&e, "pypi audited"));
        assert!(matches(&e, "443 default"));
        assert!(matches(&e, "shop https"));
        assert!(!matches(&e, "pypi github"));
        e.credential = Some("github".into());
        assert!(matches(&e, "pypi github"), "the credential is searchable");
    }

    #[test]
    fn a_feed_follows_its_cursor_and_keeps_the_newest_events() {
        let mut feed = Feed::default();
        let mut seq = 0;
        let log = |n: usize, cursor| NetLog { name: "shop".into(), cursor, events: (0..n).map(|_| event("allow")).collect(), ..NetLog::default() };
        absorb(&mut feed, log(KEEP - 1, 10), &mut seq);
        assert_eq!((feed.cursor, feed.events.len(), feed.truncated), (10, KEEP - 1, false));
        absorb(&mut feed, log(5, 20), &mut seq);
        assert_eq!((feed.cursor, feed.events.len(), feed.truncated), (20, KEEP, true));
        assert_eq!(feed.events.last().map(|r| r.seq), Some(seq - 1));
        absorb(&mut feed, NetLog { error: "gone".into(), ..NetLog::default() }, &mut seq);
        assert_eq!((feed.cursor, feed.error.as_str()), (20, "gone"));
        absorb(&mut feed, log(0, 20), &mut seq);
        assert!(feed.error.is_empty());
    }

    #[test]
    fn the_vm_log_shows_its_last_lines() {
        assert_eq!(tail("a\nb\nc\n", 2), "b\nc");
        assert_eq!(tail("a", 5), "a");
        assert_eq!(tail("", 5), "");
    }
}
