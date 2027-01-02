//! The editor of rules networks (and the retired brokered and firewall ones): options, ordered rules, calls and tests.
//! Every control writes the same YAML that the YAML editor shows, including the one-line `allow:` and `deny:` rules.
use super::*;
use super::pick::credential_picker;
use crate::platform::{host, is_mac};
use cdsbx_spec::network::{MAX_ADDRESSES, MAX_SEND};
use rp::{Kind, Target};

const ENFORCE: [Choice<&str>; 2] = [
    ("", "Enforce", "Traffic that no rule grants is denied"),
    ("audit", "Audit", "A learning run: unmatched public HTTP and HTTPS is allowed and recorded"),
];
const DNS: [Choice<&str>; 3] = [
    ("", "Off", "No resolver in the guest; use the proxy for names"),
    ("policy", "Policy", "Only names that broker grants cover resolve"),
    ("open", "Open", "Unfiltered Windows DNS"),
];
const MAC_DNS: [Choice<&str>; 3] = [DNS[0], DNS[1], ("open", "Open", "The Mac's DNS, unfiltered")];
const UPSTREAM: [Choice<&str>; 3] = [
    ("", "Direct", "The broker connects directly"),
    ("system", "System", "The Windows proxy settings"),
    ("pac", "PAC file", "A specific proxy auto-config file"),
];
const MAC_UPSTREAM: [Choice<&str>; 3] = [UPSTREAM[0], ("system", "System", "The proxy in the Mac's network settings"), UPSTREAM[2]];
const AUTH: [Choice<&str>; 3] = [
    ("", "None", "An unauthenticated proxy"),
    ("negotiate", "Negotiate", "Kerberos via the Windows account; needs a static machine WinHTTP proxy"),
    ("ntlm", "NTLM", "Only over an authenticated, encrypted IPsec connection to the proxy"),
];
/// NTLM needs Windows and IPsec; cdsbx refuses it on macOS.
const MAC_AUTH: [Choice<&str>; 2] =
    [AUTH[0], ("negotiate", "Kerberos", "Your Kerberos ticket; needs a fixed proxy in the Mac's network settings")];
const DEFAULT: [Choice<&str>; 2] = [
    ("deny", "Deny", "Only what the rules grant"),
    ("allow", "Allow", "Everything except what the rules deny"),
];
const VERDICT: [Choice<bool>; 2] = [
    (false, "Allow", "Grant matching traffic"),
    (true, "Deny", "Block matching traffic; denies win over grants"),
];
const BROKER_ALLOW: [Choice<&str>; 3] = [
    ("https", "HTTPS", "TLS, port 443 unless ports say otherwise"),
    ("http", "HTTP", "Plain HTTP; methods and paths can be checked"),
    ("tcp", "TCP", "A raw TCP tunnel to the listed ports"),
];
const BROKER_DENY: [Choice<&str>; 4] = [
    ("", "Any", "Every protocol to these names"),
    ("https", "HTTPS", "HTTPS to these names"),
    ("http", "HTTP", "HTTP to these names"),
    ("tcp", "TCP", "TCP tunnels to these names"),
];
const NATIVE: [Choice<&str>; 4] = [
    ("", "Any", "Every protocol"),
    ("tcp", "TCP", "TCP to the listed ports"),
    ("udp", "UDP", "UDP to the listed ports"),
    ("icmp", "ICMP", "Ping and other ICMP"),
];

/// What a rule connects to; picks the broker or the native firewall.
#[derive(Clone, Copy, PartialEq)]
enum To {
    Domains,
    Addresses,
    Host,
    Peers,
}

const TO: [Choice<To>; 4] = [
    (To::Domains, "Domains", "DNS names, checked by the broker"),
    (To::Addresses, "IP addresses", "Addresses and subnets, enforced by the native firewall"),
    (To::Host, "Windows host", "A TCP service on the Windows loopback"),
    (To::Peers, "Sandbox", "A published port of another sandbox"),
];
const MAC_TO: [Choice<To>; 4] = [TO[0], TO[1], (To::Host, "Mac", "A TCP service on the Mac's loopback"), TO[3]];

fn to_icon(to: To) -> Option<&'static str> {
    Some(match to {
        To::Domains => "globe",
        To::Addresses => "network",
        To::Host => "power",
        To::Peers => "layers",
    })
}

#[derive(Clone, Copy)]
struct Ctx {
    ed: Ed,
    mode: rp::Mode,
    issues: Memo<Vec<rp::Issue>>,
    /// The rule that the backend's last check complained about.
    flagged: Memo<Option<usize>>,
    error: Memo<String>,
    visual: RwSignal<bool>,
}

impl Ctx {
    fn rule(self, i: usize, change: impl FnOnce(&mut rp::Rule)) {
        let mode = self.mode;
        self.ed.set(|r| {
            if let Some(rule) = r.policy.rules.get_mut(i) {
                change(rule);
                rule.settle(mode);
            }
        });
    }

    fn hybrid(self) -> bool {
        self.mode == rp::Mode::Hybrid
    }
}

fn edit_probe(ed: Ed, j: usize, change: impl FnOnce(&mut rp::Probe)) {
    ed.set(|r| {
        if let Some(p) = r.policy.tests.get_mut(j) {
            change(p)
        }
    })
}

/// An issue of rule `i` without the `network.rules[i]` prefix that its card already shows.
fn local(text: &str, i: usize) -> String {
    let rest = text.strip_prefix(&format!("network.rules[{i}]")).unwrap_or(text);
    rest.trim_start_matches(['.', ':', ' ']).to_owned()
}

fn flag(
    ed: Ed,
    icon: &'static str,
    title: &'static str,
    note: &'static str,
    tip: &'static str,
    on: Memo<bool>,
    set: fn(&mut rp::Policy, bool),
) -> impl IntoView {
    view! {
        <label class:allowed=move || on.get() title=tip>
            <Icon name=icon size=16/>
            <span>{title}<small>{note}</small></span>
            <input type="checkbox" prop:checked=move || on.get()
                on:change=move |ev| { let v = event_target_checked(&ev); ed.set(|r| set(&mut r.policy, v)) }/>
        </label>
    }
}

fn rule_flag(
    cx: Ctx,
    i: usize,
    icon: &'static str,
    title: &'static str,
    note: &'static str,
    on: Memo<bool>,
    set: fn(&mut rp::Rule, bool),
) -> impl IntoView {
    view! {
        <label class:allowed=move || on.get()>
            <Icon name=icon size=16/>
            <span>{title}<small>{note}</small></span>
            <input type="checkbox" prop:checked=move || on.get()
                on:change=move |ev| { let v = event_target_checked(&ev); cx.rule(i, |r| set(r, v)) }/>
        </label>
    }
}

fn hybrid_options(cx: Ctx) -> impl IntoView {
    let ed = cx.ed;
    let off = Signal::stored(false);
    let enforce = ed.memo(|r| if r.policy.enforce == "audit" { "audit" } else { "" });
    let dns = ed.memo(|r| match r.policy.dns.as_str() {
        "policy" => "policy",
        "open" => "open",
        _ => "",
    });
    let upstream = ed.memo(|r| match r.policy.upstream.as_str() {
        "system" => "system",
        u if u.starts_with("pac:") => "pac",
        _ => "",
    });
    let auth = ed.memo(|r| match r.policy.auth.as_str() {
        "negotiate" => "negotiate",
        "ntlm" => "ntlm",
        _ => "",
    });
    let pac = ed.memo(|r| r.policy.upstream.strip_prefix("pac:").unwrap_or_default().to_owned());
    let transparent = ed.memo(|r| r.policy.transparent);
    let roots = ed.memo(|r| r.policy.enterprise_roots);
    let audit_log = ed.memo(|r| r.policy.audit_log);
    view! {
        <div class="vpolicy-opts">
            <div class="field"><span class="field-label">"Unmatched traffic"</span>
                <div class="vline">
                    {seg("Unmatched traffic", &ENFORCE, enforce, off, move |v| ed.set(|r| r.policy.enforce = v.into()))}
                    {move || (enforce.get() == "audit").then(|| view! {
                        <span class="chip tone-amber" title="Review what the learning run records, then switch back to Enforce">
                            <Icon name="alert" size=12/>"Widens access"</span>
                    })}
                </div>
            </div>
            <div class="field"><span class="field-label">"Guest DNS"</span>
                <div class="vline">
                    {seg("Guest DNS", if is_mac() { &MAC_DNS } else { &DNS }, dns, off, move |v| ed.set(|r| {
                        r.policy.dns = v.into();
                        if v != "policy" { r.policy.transparent = false }
                    }))}
                    {move || (dns.get() == "open").then(|| view! {
                        <span class="chip tone-amber" title=format!("Queries reach {} DNS unfiltered and can carry data whatever the rules say", host())>
                            <Icon name="alert" size=12/>"Unfiltered"</span>
                    })}
                </div>
            </div>
            <div class="field"><span class="field-label">"Upstream"</span>
                <div class="vline">
                    {seg("Upstream", if is_mac() { &MAC_UPSTREAM } else { &UPSTREAM }, upstream, off, move |v| ed.set(|r| {
                        r.policy.upstream = if v == "pac" { "pac:https://".into() } else { v.into() };
                        if v.is_empty() { r.policy.auth.clear() }
                    }))}
                    {move || (!upstream.get().is_empty()).then(|| view! {
                        <span class="vlabel">"Auth"</span>
                        {seg("Proxy authentication", if is_mac() { &MAC_AUTH[..] } else { &AUTH[..] }, auth, off, move |v| ed.set(|r| r.policy.auth = v.into()))}
                    })}
                </div>
                {move || (upstream.get() == "pac").then(|| view! {
                    <input class="input mono vpac" placeholder="https://config.corp.example/proxy.pac" spellcheck="false"
                        aria-label="PAC file URL" prop:value=move || pac.get()
                        on:input=move |ev| { let v = event_target_value(&ev); ed.set(|r| r.policy.upstream = format!("pac:{}", v.trim())) }/>
                })}
            </div>
        </div>
        <div class="grant-grid three">
            {flag(ed, "zap", "Transparent", "Apps without proxy settings",
                "Apps and Docker containers use ordinary DNS and TCP through the broker; selects Policy DNS",
                transparent, |p, on| { p.transparent = on; if on { p.dns = "policy".into() } })}
            {flag(ed, "shield", "Enterprise roots", "Trust the organization's CAs",
                if is_mac() { "Adds the root certificates that an administrator or device management trusts on this Mac to the guest" }
                else { "Adds the Windows enterprise and group policy root certificates to the guest" },
                roots, |p, on| p.enterprise_roots = on)}
            {flag(ed, "file", "Audit log", "Chained journal of decisions",
                "Records broker and firewall decisions for named sandboxes, readable under Sandboxes › Logs; does not relax enforcement",
                audit_log, |p, on| p.audit_log = on)}
        </div>
    }
}

fn basic_options(cx: Ctx) -> impl IntoView {
    let ed = cx.ed;
    let default = ed.memo(|r| if r.policy.default == "allow" { "allow" } else { "deny" });
    let dns = ed.memo(|r| r.policy.firewall_dns);
    view! {
        <div class="field"><span class="field-label">"Unmatched traffic"</span>
            {seg("Unmatched traffic", &DEFAULT, default, Signal::stored(false), move |v| ed.set(|r| r.policy.default = v.into()))}
        </div>
        {(cx.mode == rp::Mode::Firewall).then(|| view! {
            <div class="grant-grid one">
                {flag(ed, "globe", if is_mac() { "Mac DNS" } else { "Windows DNS" }, "Unfiltered name resolution",
                    if is_mac() { "Opens the Mac's resolver to the guest; queries are not filtered" } else { "Opens the Windows resolver to the guest; queries are not filtered" }, dns, |p, on| p.firewall_dns = on)}
            </div>
        })}
    }
}

/// The named sets, usable as `$name` in rule lists; the sets themselves are edited in YAML.
fn sets(cx: Ctx) -> impl IntoView {
    let sets = cx.ed.memo(|r| r.policy.sets.clone());
    let datalist = move |id: &'static str, kind: rp::SetKind| {
        view! {
            <datalist id=id>
                {move || sets.get().into_iter().filter(|(_, k)| k.is_none() || *k == Some(kind))
                    .map(|(name, _)| view! {<option value=format!("${name}")></option>}).collect_view()}
            </datalist>
        }
    };
    view! {
        {move || (!sets.with(Vec::is_empty)).then(|| view! {
            <div class="field"><span class="field-label">"Sets"</span>
                <div class="vline">
                    {sets.get().into_iter().map(|(name, kind)| {
                        let tip = match kind {
                            Some(kind) => format!("A {} set: use ${name} in rules", kind.label()),
                            None => format!("Use ${name} in rules"),
                        };
                        view! {<span class="chip tone-violet" title=tip>{format!("${name}")}</span>}
                    }).collect_view()}
                    <button type="button" class="btn ghost sm" disabled=move || cx.ed.build_invalid.get() on:click=move |_| cx.visual.set(false)>
                        <Icon name="braces" size=14/>"Edit in YAML"</button>
                </div>
            </div>
        })}
        {datalist("vsets-domain", rp::SetKind::Domains)}
        {datalist("vsets-destination", rp::SetKind::Destinations)}
        {datalist("vsets-port", rp::SetKind::Ports)}
    }
}

/// The credential that the host adds to the requests that an inspected rule lets through.
fn inject_field(cx: Ctx, i: usize, rule: Memo<rp::Rule>) -> impl IntoView {
    let store = expect_context::<Store>();
    let inject = Memo::new(move |_| rule.with(|r| r.inject.clone()));
    let wants = Memo::new(move |_| rule.with(crate::credentials::wants_of_rule));
    let wrong = Memo::new(move |_| rule.with(|r| r.inject_name().err()));
    let notes = Memo::new(move |_| {
        store.credentials.with(|list| list.as_ref().map(|list| rule.with(|r| crate::credentials::rule_notes(r, list))).unwrap_or_default())
    });
    view! {
        {credential_picker(
            cx.ed,
            inject,
            wants,
            "The host adds this credential to each request that the rule lets through. The sandbox never sees the secret.",
            "None: requests go as they are",
            move |name| cx.rule(i, |r| r.inject = name),
        )}
        {move || wrong.get().map(|e| view! {<span class="chip-error" role="alert">{e}</span>})}
        {move || notes.get().into_iter().map(credential_note).collect_view()}
    }
}

fn more(cx: Ctx, i: usize, rule: Memo<rp::Rule>) -> impl IntoView {
    let mode = cx.mode;
    let open = rule.with_untracked(|r| {
        r.private
            || !r.expires.is_empty()
            || r.limits.iter().any(Option::is_some)
            || r.inspect
            || (r.kind(mode) == Kind::Broker && !r.destinations.is_empty())
    });
    let broker = Memo::new(move |_| rule.with(|r| r.kind(mode) == Kind::Broker));
    let private = Memo::new(move |_| rule.with(|r| r.private));
    let inspect = Memo::new(move |_| rule.with(|r| r.inspect));
    let https = Memo::new(move |_| rule.with(|r| r.target() == Target::Domains && r.protocol == "https"));
    let expires = Memo::new(move |_| rule.with(|r| r.expires.clone()));
    let summary = move || {
        rule.with(|r| {
            let mut parts: Vec<String> = Vec::new();
            if r.private {
                parts.push("private".into());
            }
            if r.inspect {
                parts.push("inspected".into());
            }
            if !r.inject.trim().is_empty() {
                parts.push(format!("credential {}", r.inject.trim()));
            }
            if !r.expires.trim().is_empty() {
                parts.push(format!("until {}", r.expires.trim()));
            }
            if r.limits.iter().any(Option::is_some) {
                parts.push("limits".into());
            }
            if r.kind(mode) == Kind::Broker && !r.destinations.is_empty() {
                parts.push("resolved IPs".into());
            }
            parts.join(" · ")
        })
    };
    let limit = move |k: usize, label: &'static str, tip: &'static str| {
        view! {
            <label class="field" title=tip><span class="field-label">{label}</span>
                <input class="input" type="number" min="1" inputmode="numeric" placeholder="No limit"
                    prop:value=move || rule.with(|r| r.limits[k].map(|v| v.to_string()).unwrap_or_default())
                    on:input=move |ev| { let v = event_target_value(&ev).trim().parse::<u64>().ok(); cx.rule(i, |r| r.limits[k] = v) }/>
            </label>
        }
    };
    view! {
        <details class="vrule-more" open=open>
            <summary><Icon name="chevron-right" size=13/>"More"<span class="vsect-sum">{summary}</span></summary>
            <div class="vrule-more-body">
                {cx.hybrid().then(|| view! {
                    <label class="field vexpires" title="Grants end at this time. A direct IP grant that expires stops the sandbox.">
                        <span class="field-label">"Expires"</span>
                        <input class="input mono" placeholder="2027-03-31" spellcheck="false" prop:value=move || expires.get()
                            aria-invalid=move || expires.with(|e| !e.trim().is_empty() && !rp::expiry(e.trim())).to_string()
                            on:input=move |ev| { let v = event_target_value(&ev); cx.rule(i, |r| r.expires = v) }/>
                    </label>
                })}
                {move || (cx.hybrid() && broker.get()).then(|| view! {
                    <div class="vgrid vlimits">
                        {limit(0, "Requests / minute", "Requests the broker relays per minute")}
                        {limit(1, "Bytes / second", "Transfer rate in each direction")}
                        {limit(2, "Upload bytes", "Total bytes sent while the sandbox runs")}
                    </div>
                })}
                <div class="grant-grid">
                    {move || (!broker.get() || rule.with(|r| !r.destinations.is_empty())).then(|| rule_flag(cx, i, "shield",
                        "Private network", "Grant private addresses explicitly", private, |r, on| r.private = on))}
                    {move || (cx.hybrid() && broker.get() && (https.get() || inspect.get())).then(|| rule_flag(cx, i, "search",
                        "Inspect HTTPS", "Check methods, paths and headers", inspect, |r, on| r.inspect = on))}
                </div>
                {move || (cx.hybrid() && broker.get() && rule.with(|r| r.target() == Target::Domains)).then(|| view! {
                    <div class="field" title="Every IPv4 address the names resolve to must match">
                        <span class="field-label">"Resolved addresses"</span>
                        {chips(cx.ed, Field::Rule(i, List::Destinations), "Resolved addresses", "10.20.0.0/16", Signal::stored(false))}
                    </div>
                })}
                {move || (cx.hybrid() && broker.get() && inspect.get()).then(|| inject_field(cx, i, rule))}
            </div>
        </details>
    }
}

fn card(cx: Ctx, i: usize) -> impl IntoView {
    let Ctx { ed, mode, .. } = cx;
    let rule = ed.memo(move |r| r.policy.rules.get(i).cloned().unwrap_or_default());
    let count = ed.memo(|r| r.policy.rules.len());
    // What decides the layout; it changes on clicks, not while typing into a list.
    let shape = Memo::new(move |_| rule.with(|r| (r.kind(mode), r.deny, r.target(), r.protocol == "icmp")));
    let deny = Memo::new(move |_| rule.with(|r| r.deny));
    let to = Memo::new(move |_| match shape.get() {
        (Kind::Native, ..) => To::Addresses,
        (_, _, Target::Host, _) => To::Host,
        (_, _, Target::Peers, _) => To::Peers,
        _ => To::Domains,
    });
    let protocol = Memo::new(move |_| {
        rule.with(|r| match r.protocol.as_str() {
            "https" => "https",
            "http" => "http",
            "tcp" => "tcp",
            "udp" => "udp",
            "icmp" => "icmp",
            _ => "",
        })
    });
    let web = Memo::new(move |_| {
        rule.with(|r| {
            r.kind(mode) == Kind::Broker
                && (r.protocol == "http" || (r.protocol == "https" && r.inspect) || !r.methods.is_empty() || !r.paths.is_empty())
        })
    });
    let locked = Memo::new(move |_| rule.with(|r| r.fixed(mode) && !r.host));
    let mine = Memo::new(move |_| cx.issues.with(|all| all.iter().filter(|x| x.rule == Some(i)).cloned().collect::<Vec<_>>()));
    let backend = Memo::new(move |_| (cx.flagged.get() == Some(i)).then(|| cx.error.get()));
    let field = move |list: List, label: &'static str, placeholder: &'static str| {
        view! {
            <div class="field"><span class="field-label">{label}</span>
                {chips(ed, Field::Rule(i, list), label, placeholder, Signal::stored(false))}
            </div>
        }
    };
    let pick_to = move |to: To| {
        cx.rule(i, |r| {
            r.host = to == To::Host;
            r.hint = Some(match to {
                To::Domains | To::Host => rp::Hint::Broker,
                To::Peers => rp::Hint::Peers,
                To::Addresses => rp::Hint::Native,
            });
            match to {
                To::Host | To::Peers => r.protocol = "tcp".into(),
                To::Domains if !r.deny => r.protocol = "https".into(),
                To::Domains => {}
                To::Addresses => {
                    r.inspect = false;
                    r.limits = [None; 3];
                    r.methods.clear();
                    r.paths.clear();
                }
            }
        })
    };
    let pick_verdict = move |deny: bool| {
        cx.rule(i, |r| {
            r.deny = deny;
            if deny {
                r.private = false;
                r.expires.clear();
                r.limits = [None; 3];
            } else if r.protocol.is_empty() && r.kind(mode) == Kind::Broker {
                r.protocol = "https".into();
            }
        })
    };
    let kind_badge = move || {
        rule.with(|r| match r.kind(mode) {
            Kind::Broker => ("badge info", format!("Broker · {}", r.protocol_label()), "Checked by the broker: names, inspection, limits"),
            Kind::Native => ("badge accent", format!("Direct IP · {}", r.protocol_label()), "Enforced by the native firewall on IP addresses"),
        })
    };
    view! {
        <div class="vrule" role="group" aria-label=format!("Rule {}", i + 1) class:deny=move || deny.get()
            class:invalid=move || backend.with(Option::is_some) || mine.with(|m| m.iter().any(|x| !x.warning))>
            <div class="vrule-head">
                <span class="vrule-num" title="Denies win; otherwise the first matching broker grant applies">{i + 1}</span>
                <input class="input" maxlength="64" placeholder="Rule name" aria-label="Rule name" spellcheck="false"
                    prop:value=move || rule.with(|r| r.name.clone())
                    on:input=move |ev| { let v = event_target_value(&ev); cx.rule(i, |r| r.name = v) }/>
                {move || { let (class, text, tip) = kind_badge(); view! {<span class=class title=tip>{text}</span>} }}
                {seg_with("Verdict", &VERDICT, deny, Signal::stored(false), pick_verdict, Look { class: "seg verdict", ..Look::PLAIN })}
                <div class="vrule-tools">
                    <button type="button" class="btn ghost icon-only sm" title="Move up" aria-label="Move rule up" disabled=i == 0
                        on:click=move |_| ed.set(|r| if i > 0 && i < r.policy.rules.len() { r.policy.rules.swap(i, i - 1) })>
                        <Icon name="arrow-up" size=14/></button>
                    <button type="button" class="btn ghost icon-only sm" title="Move down" aria-label="Move rule down"
                        disabled={move || i + 1 >= count.get()}
                        on:click=move |_| ed.set(|r| if i + 1 < r.policy.rules.len() { r.policy.rules.swap(i, i + 1) })>
                        <Icon name="arrow-down" size=14/></button>
                    <button type="button" class="btn ghost icon-only sm" title="Duplicate" aria-label="Duplicate rule"
                        disabled={move || count.get() >= rp::MAX_RULES}
                        on:click=move |_| ed.set(|r| if let Some(rule) = r.policy.rules.get(i) {
                            let mut copy = rule.clone();
                            if !copy.name.trim().is_empty() && copy.name.len() <= 59 { copy.name += " copy" }
                            r.policy.rules.insert(i + 1, copy);
                        })>
                        <Icon name="copy" size=14/></button>
                    <button type="button" class="btn ghost icon-only sm" title="Remove" aria-label="Remove rule"
                        on:click=move |_| ed.set(|r| if i < r.policy.rules.len() { r.policy.rules.remove(i); })>
                        <Icon name="trash" size=14/></button>
                </div>
            </div>
            <div class="vrule-sum">
                {move || view! {<Icon name=if deny.get() {"x-circle"} else {"check-circle"} size=13/>}}
                <span>{move || rule.with(|r| r.summary(mode))}</span>
            </div>
            {move || cx.hybrid().then(|| rule.with(|r| {
                let line = r.line()?;
                Some(if r.short {
                    view! {<code class="vrule-yaml" title="How this rule reads in YAML">{line}</code>}.into_any()
                } else {
                    view! {
                        <button type="button" class="chip tone-slate suggest vrule-yaml" title="Write this rule as one line in YAML"
                            on:click=move |_| ed.set(|r| if let Some(rule) = r.policy.rules.get_mut(i) { rule.short = true })>
                            <Icon name="code" size=11/>{format!("Write as {line}")}</button>
                    }.into_any()
                })
            })).flatten()}
            <div class="vline">
                {cx.hybrid().then(|| view! {
                    <span class="vrule-to" title=move || if locked.get() {"Remove the entries to connect to something else"} else {""}>
                        {seg_with("Connects to", if is_mac() { &MAC_TO } else { &TO }, to, locked.into(), pick_to, Look { icon: to_icon, ..Look::PLAIN })}
                    </span>
                })}
                {move || {
                    let (kind, deny, target, _) = shape.get();
                    let choices: &'static [Choice<&'static str>] = match (kind, deny) {
                        (Kind::Native, _) => &NATIVE,
                        (Kind::Broker, false) => &BROKER_ALLOW,
                        (Kind::Broker, true) => &BROKER_DENY,
                    };
                    (kind == Kind::Native || target == Target::Domains).then(|| {
                        seg("Protocol", choices, protocol, Signal::stored(false), move |p| cx.rule(i, |r| r.protocol = p.into()))
                    })
                }}
            </div>
            {move || {
                let (kind, _, target, icmp) = shape.get();
                let ports = (!icmp).then(|| field(List::Ports, "Ports", if kind == Kind::Native { "5432, 8000-8100" } else { "443" }));
                match (kind, target) {
                    (Kind::Native, _) => view! {
                        <div class="vgrid">
                            {field(List::Destinations, "Destinations", "10.0.0.5, 10.20.0.0/16")}
                            {field(List::Except, "Except", "10.20.9.0/24")}
                        </div>
                        {ports}
                    }.into_any(),
                    (_, Target::Host) => view! {<div class="vgrid">{ports}</div>}.into_any(),
                    (_, Target::Peers) => view! {
                        <div class="vgrid">{field(List::Peers, "Sandboxes", "webapp")}{ports}</div>
                    }.into_any(),
                    _ => view! {
                        <div class="vgrid">{field(List::Domains, "Domains", "github.com, *.github.com")}{ports}</div>
                    }.into_any(),
                }
            }}
            {move || web.get().then(|| view! {
                <div class="vgrid">
                    {field(List::Methods, "Methods", "GET, POST")}
                    {field(List::Paths, "Paths", "/v1/*")}
                </div>
            })}
            {move || rule.with(rp::Rule::needs_private).then(|| view! {
                <div class="vline">
                    <button type="button" class="chip tone-amber suggest" title="Private networks need an explicit grant"
                        on:click=move |_| cx.rule(i, |r| r.private = true)><Icon name="shield" size=11/>"Grant as private network"</button>
                </div>
            })}
            {move || (!deny.get() && mode != rp::Mode::Brokered).then(|| more(cx, i, rule))}
            {move || { let keys = rule.with(rp::Rule::extras); (!keys.is_empty()).then(|| view! {
                <div class="recipe-note"><Icon name="braces" size=14/>
                    <span>"Kept from YAML: "<code>{keys.join(", ")}</code></span>
                    <button type="button" class="btn ghost sm" disabled=move || cx.ed.build_invalid.get() on:click=move |_| cx.visual.set(false)>"Edit in YAML"</button>
                </div>
            })}}
            {move || mine.get().into_iter().map(|x| if x.warning {
                view! {<div class="recipe-note warn" role="note"><Icon name="alert" size=14/><span>{local(&x.text, i)}</span></div>}.into_any()
            } else {
                view! {<span class="chip-error" role="alert">{local(&x.text, i)}</span>}.into_any()
            }).collect_view()}
            {move || backend.get().filter(|_| mine.with(|m| m.iter().all(|x| x.warning)))
                .map(|e| view! {<span class="chip-error" role="alert">{e}</span>})}
        </div>
    }
}

/// A note about a credential, in the look of the notes of a rule.
fn credential_note(note: crate::credentials::Note) -> impl IntoView {
    view! {<div class="recipe-note warn" role="note"><Icon name="alert" size=14/><span>{note.text}</span></div>}
}

/// `Try a request`: types a request and says whether the call lets it through, and why not when it does not.
fn call_try(call: Memo<rp::Call>) -> impl IntoView {
    let request = RwSignal::new(String::new());
    let verdict = Memo::new(move |_| {
        let text = request.get();
        (!text.trim().is_empty()).then(|| call.with(|c| crate::credentials::tries(c, &text)))
    });
    let example = Memo::new(move |_| {
        call.with(|c| {
            let first = c.addresses.first();
            let method = first.and_then(|a| a.methods().first().copied()).unwrap_or("GET");
            let host = if c.host().is_empty() { "api.example.org" } else { c.host() };
            format!("{method} https://{host}{}", crate::credentials::example_of(first.map_or("/", rp::Address::path)))
        })
    });
    view! {
        <div class="field vcall-try">
            <span class="field-label" title="Type a request to see whether this call lets it through, before the sandbox runs">"Try a request"</span>
            <div class="vline">
                <input class="input mono" spellcheck="false" autocomplete="off" aria-label="Request to try"
                    placeholder=move || example.get() prop:value=move || request.get()
                    on:input=move |ev| request.set(event_target_value(&ev))/>
                {move || verdict.get().map(|v| match v {
                    Ok(()) => view! {<span class="chip tone-green" role="status"><Icon name="check" size=12/>"The call lets it through"</span>}.into_any(),
                    Err(why) => view! {<span class="chip tone-amber vcall-why" role="status"><Icon name="x" size=12/>{why}</span>}.into_any(),
                })}
            </div>
        </div>
    }
}

/// The plain headers that the host adds to the requests of a call.
fn call_headers(ed: Ed, j: usize) -> impl IntoView {
    let count = ed.memo(move |r| r.policy.calls.get(j).map_or(0, |c| c.send.len()));
    let cell = move |i: usize, name: bool| {
        move || {
            ed.recipe.with(|r| {
                let row = r.policy.calls.get(j).and_then(|c| c.send.get(i));
                row.map(|(n, v)| if name { n.clone() } else { v.clone() }).unwrap_or_default()
            })
        }
    };
    let change = move |i: usize, name: bool, text: String| {
        ed.set(|r| {
            if let Some(row) = r.policy.calls.get_mut(j).and_then(|c| c.send.get_mut(i)) {
                if name { row.0 = text } else { row.1 = text }
            }
        })
    };
    let wrong = move |i: usize| {
        ed.recipe.with(|r| {
            r.policy.calls.get(j).and_then(|c| c.send.get(i)).is_some_and(|(n, v)| {
                let (n, v) = (n.trim(), v.trim());
                !(n.is_empty() && v.is_empty()) && cdsbx_spec::credential::check_static_header(n, v).is_err()
            })
        })
    };
    view! {
        <div class="field" title="Headers that the host adds as they are. A secret belongs in a credential, not here.">
            <span class="field-label">"Headers the host adds"</span>
            {move || (count.get() > 0).then(|| view! {
                <div class="rows">
                    <div class="row-grid env row-head"><span>"Name"</span><span>"Value"</span><span></span></div>
                    {(0..count.get()).map(|i| view! {
                        <div class="row-grid env">
                            <input class="input mono" placeholder="Accept" spellcheck="false" aria-label="Header name" prop:value=cell(i, true)
                                aria-invalid=move || wrong(i).to_string()
                                on:input=move |ev| change(i, true, event_target_value(&ev))/>
                            <input class="input mono" placeholder="application/vnd.github+json" spellcheck="false" aria-label="Header value" prop:value=cell(i, false)
                                aria-invalid=move || wrong(i).to_string()
                                on:input=move |ev| change(i, false, event_target_value(&ev))/>
                            <button type="button" class="btn ghost icon-only sm" title="Remove" aria-label="Remove header"
                                on:click=move |_| ed.set(|r| if let Some(c) = r.policy.calls.get_mut(j) { if i < c.send.len() { c.send.remove(i); } })>
                                <Icon name="x" size=14/></button>
                        </div>
                    }).collect_view()}
                </div>
            })}
            <div class="vsect-actions">
                <button type="button" class="btn ghost sm" disabled={move || count.get() >= MAX_SEND}
                    on:click=move |_| ed.set(|r| if let Some(c) = r.policy.calls.get_mut(j) { c.send.push(Default::default()) })>
                    <Icon name="plus" size=14/>"Add header"</button>
            </div>
        </div>
    }
}

/// One address of a call: the methods to pick, and the address. `GET ` typed in front of the address picks the method.
fn call_address(cx: Ctx, j: usize, k: usize, rows: Memo<usize>, calm: RwSignal<bool>, mine: Memo<Vec<rp::Issue>>) -> impl IntoView {
    let ed = cx.ed;
    let address = ed.memo(move |r| r.policy.calls.get(j).and_then(|c| c.addresses.get(k)).cloned().unwrap_or_default());
    let methods = Memo::new(move |_| address.with(rp::Address::methods));
    let problems = Memo::new(move |_| mine.with(|all| all.iter().filter(|x| x.row == Some(k)).map(|x| x.text.clone()).collect::<Vec<_>>()));
    let edit = move |change: &dyn Fn(&mut rp::Address)| {
        ed.set(|r| {
            if let Some(a) = r.policy.calls.get_mut(j).and_then(|c| c.addresses.get_mut(k)) {
                change(a)
            }
        })
    };
    view! {
        <div class="vcall-addr">
            <div class="vcall-addr-row" class:invalid=move || !calm.get() && problems.with(|p| !p.is_empty())>
                <div class="chip-toggles" role="group" aria-label="Methods" title="The methods that the sandbox may use on this address">
                    {rp::CALL_METHODS.into_iter().map(|m| view! {
                        <button type="button" class="chip-toggle" class:on=move || methods.with(|on| on.contains(&m))
                            aria-pressed=move || methods.with(|on| on.contains(&m)).to_string()
                            on:click=move |_| edit(&|a| a.toggle_method(m))>{m}</button>
                    }).collect_view()}
                </div>
                <input class="input mono" placeholder="https://api.example.org/v1/chat/**" spellcheck="false" autocomplete="off" aria-label="Address"
                    prop:value=move || address.with(|a| a.url.clone())
                    on:input=move |ev| { let typed = event_target_value(&ev); edit(&|a| a.type_url(&typed)) }
                    on:blur=move |_| calm.set(false)/>
                <button type="button" class="btn ghost icon-only sm" title="Remove this address" aria-label="Remove address"
                    disabled={move || rows.get() <= 1}
                    on:click=move |_| ed.set(|r| if let Some(c) = r.policy.calls.get_mut(j) { if k < c.addresses.len() { c.addresses.remove(k); } })>
                    <Icon name="x" size=14/></button>
            </div>
            {move || (!calm.get()).then(|| problems.get().into_iter().map(|text| view! {<span class="chip-error" role="alert">{text}</span>}).collect_view())}
        </div>
    }
}

/// A call: requests that the sandbox may make with a credential that it never sees, to one host.
fn call_card(cx: Ctx, j: usize) -> impl IntoView {
    let ed = cx.ed;
    let store = expect_context::<Store>();
    let call = ed.memo(move |r| r.policy.calls.get(j).cloned().unwrap_or_default());
    let calls = ed.memo(|r| r.policy.calls.clone());
    let mine = Memo::new(move |_| cx.issues.with(|all| all.iter().filter(|x| x.call == Some(j)).cloned().collect::<Vec<_>>()));
    let rows = ed.memo(move |r| r.policy.calls.get(j).map_or(0, |c| c.addresses.len()));
    let notes = Memo::new(move |_| {
        store.credentials.with(|list| list.as_ref().map(|list| call.with(|c| crate::credentials::call_notes(c, list))).unwrap_or_default())
    });
    let variables = Memo::new(move |_| {
        call.with(|c| {
            let named = !c.name.trim().is_empty();
            named.then(|| (c.variable(), calls.with(|all| c.exact(all)).then(|| c.url_variable())))
        })
    });
    // A card that was just added says nothing is wrong until an address or the name has been left.
    let calm = RwSignal::new(call.with_untracked(rp::Call::untouched));
    let addressed = Memo::new(move |_| call.with(|c| !c.blank()));
    let credential = Memo::new(move |_| call.with(|c| c.credential.clone()));
    let wants = Memo::new(move |_| call.with(crate::credentials::wants_of));
    // Where the credential may be sent, except the addresses that a call with it has already.
    let starts = Memo::new(move |_| {
        let name = credential.get();
        let used = calls.with(|all| {
            all.iter()
                .filter(|c| c.credential.trim() == name.trim())
                .flat_map(|c| c.addresses.iter().map(|a| a.url.trim().to_owned()))
                .collect::<Vec<_>>()
        });
        let all = store.credentials.with(|list| crate::credentials::starts_of(list.as_ref(), &name));
        all.into_iter().filter(|(_, address)| !used.contains(address)).collect::<Vec<_>>()
    });
    let choose = move |name: String| {
        let starts = store.credentials.with_untracked(|list| crate::credentials::starts_of(list.as_ref(), &name));
        ed.set(|r| r.policy.pick_credential(j, &name, &starts))
    };
    let open = call.with_untracked(|c| !c.query.is_empty() || !c.send.is_empty());
    let summary = move || {
        call.with(|c| {
            let mut parts: Vec<String> = Vec::new();
            if !c.query.is_empty() {
                parts.push(format!("{} query", c.query.len()));
            }
            if !c.send.is_empty() {
                parts.push(if c.send.len() == 1 { "1 header".into() } else { format!("{} headers", c.send.len()) });
            }
            parts.join(" · ")
        })
    };
    let write = move |put: fn(&mut rp::Call, String)| {
        move |ev: leptos::ev::Event| {
            let value = event_target_value(&ev);
            ed.set(|r| {
                if let Some(c) = r.policy.calls.get_mut(j) {
                    put(c, value)
                }
            })
        }
    };
    view! {
        <div class="vrule vcall" role="group" aria-label=format!("Call {}", j + 1) class:invalid=move || !calm.get() && mine.with(|m| !m.is_empty())>
            <div class="vrule-head">
                <span class="vrule-num" title="A call allows fixed HTTPS operations on one host"><Icon name="plug" size=15/></span>
                <span class="badge info" title="The host makes the request for the sandbox and adds the credential, so the sandbox never holds the secret">"Call"</span>
                <div class="vrule-tools">
                    <button type="button" class="btn ghost icon-only sm" title="Remove" aria-label="Remove call"
                        on:click=move |_| ed.set(|r| if j < r.policy.calls.len() { r.policy.calls.remove(j); })>
                        <Icon name="trash" size=14/></button>
                </div>
            </div>
            {credential_picker(ed, credential, wants, "The credential that the host adds to the request. The sandbox never sees the secret.", "None: the request goes as it is", choose)}
            {move || notes.get().into_iter().map(credential_note).collect_view()}
            <div class="field vcall-addrs" role="group" aria-label="Addresses">
                <span class="field-label" title="The requests that the sandbox may make, all to one host. A request has to match one of them.">
                    "Addresses"<span class="count">{move || rows.get()}</span></span>
                {move || (!addressed.get()).then(|| view! {
                    <p class="field-hint vcall-hint">"Write an address, or pick a credential and start from where it may be sent."</p>
                })}
                {move || (0..rows.get()).map(|k| call_address(cx, j, k, rows, calm, mine)).collect_view()}
                <div class="vsect-actions">
                    <button type="button" class="btn ghost sm" title="Another address on the same host"
                        disabled={move || rows.get() >= MAX_ADDRESSES}
                        on:click=move |_| ed.set(|r| if let Some(c) = r.policy.calls.get_mut(j) { c.add_address() })>
                        <Icon name="plus" size=14/>"Add address"</button>
                </div>
                {move || {
                    let list = starts.get();
                    (!list.is_empty()).then(|| view! {
                        <div class="vcall-from" role="group" aria-label="Addresses of the credential">
                            <span class="field-hint" title="The requests that the credential may be used for. Pick one to add it, then narrow it down.">
                                "Add from where the credential may be sent"</span>
                            <div class="vline">
                                {list.into_iter().map(|(methods, address)| {
                                    let text = rp::Address::from_scope(&methods, &address).text();
                                    view! {
                                        <button type="button" class="chip tone-slate" title="Add this address"
                                            on:click=move |_| ed.set(|r| r.policy.add_scope(j, &methods, &address))>
                                            {text}</button>
                                    }
                                }).collect_view()}
                            </div>
                        </div>
                    })
                }}
            </div>
            <label class="field vcall-name" title="The sandbox gets the address of this call as CDSBX_NAME_BASE"><span class="field-label">"Name"</span>
                <input class="input mono" maxlength="48" placeholder="MODEL" spellcheck="false" autocomplete="off"
                    prop:value=move || call.with(|c| c.name.clone())
                    on:input=write(|c, v| c.name = v.trim().to_ascii_uppercase())
                    on:blur=move |_| calm.set(false)/>
            </label>
            {move || addressed.get().then(|| view! {
                <div class="vrule-sum">{move || call.with(|c| c.summary())}</div>
                <code class="vrule-yaml" title="How this call reads in YAML">{move || call.with(|c| c.line())}</code>
            })}
            {move || variables.get().map(|(base, exact)| view! {
                <div class="vrule-sum"><Icon name="info" size=13/>
                    <span>"The sandbox gets "<code>{base}</code>
                        {exact.map(|url| view! {" and "<code>{url}</code>", the exact address"})}"."</span></div>
            })}
            <details class="vrule-more" open=open>
                <summary><Icon name="chevron-right" size=13/>"More"<span class="vsect-sum">{summary}</span></summary>
                <div class="vrule-more-body">
                    <div class="field" title="The query parameters that the sandbox may add to any of the addresses. The host refuses any other.">
                        <span class="field-label">"Query parameters"</span>
                        {chips(ed, Field::CallQuery(j), "Query parameters", "state, per_page", Signal::stored(false))}
                    </div>
                    {call_headers(ed, j)}
                </div>
            </details>
            {call_try(call)}
            {move || (!calm.get()).then(|| mine.with(|all| all.iter().filter(|x| x.row.is_none()).map(|x| x.text.clone()).collect::<Vec<_>>()).into_iter()
                .map(|text| view! {<span class="chip-error" role="alert">{text}</span>}).collect_view())}
        </div>
    }
}

fn tests(cx: Ctx) -> impl IntoView {
    let ed = cx.ed;
    let count = ed.memo(|r| r.policy.tests.len());
    let flagged = Memo::new(move |_| cx.error.with(|e| rp::test_at(e)));
    let row = move |j: usize| {
        let read = move |get: fn(&rp::Probe) -> String| move || ed.recipe.with(|r| r.policy.tests.get(j).map(get).unwrap_or_default());
        let deny = ed.memo(move |r| r.policy.tests.get(j).is_some_and(|p| p.deny));
        view! {
            <div class="row-grid tests" class:invalid=move || flagged.get() == Some(j)>
                <input class="input mono" placeholder="https://github.com/org/repo" spellcheck="false" aria-label="Request"
                    prop:value=read(|p| p.request.clone())
                    on:input=move |ev| { let v = event_target_value(&ev); edit_probe(ed, j, |p| p.request = v) }/>
                <input class="input mono" placeholder="GET" spellcheck="false" aria-label="Method"
                    prop:value=read(|p| p.method.clone())
                    on:input=move |ev| { let v = event_target_value(&ev).trim().to_ascii_uppercase(); edit_probe(ed, j, |p| p.method = v) }/>
                {seg_with("Expected verdict", &VERDICT, deny, Signal::stored(false), move |d| edit_probe(ed, j, |p| p.deny = d),
                    Look { class: "seg verdict", ..Look::PLAIN })}
                <button type="button" class="btn ghost icon-only sm" title="Remove" aria-label="Remove test"
                    on:click=move |_| ed.set(|r| if j < r.policy.tests.len() { r.policy.tests.remove(j); })><Icon name="x" size=14/></button>
            </div>
        }
    };
    view! {
        <div class="field">
            <span class="field-label" title="Expected decisions, checked when the profile is validated">"Tests"</span>
            {move || (count.get() > 0).then(|| view! {
                <div class="rows tests">
                    <div class="row-grid tests row-head"><span>"Request"</span><span>"Method"</span><span>"Expect"</span><span></span></div>
                    {(0..count.get()).map(row).collect_view()}
                </div>
            })}
            <div class="vsect-actions">
                <button type="button" class="btn ghost sm" on:click=move |_| ed.set(|r| r.policy.tests.push(rp::Probe::default()))>
                    <Icon name="plus" size=14/>"Add test"</button>
            </div>
        </div>
    }
}

/// Options, ordered rules and, for hybrid, tests of a policy network.
pub(super) fn editor(ed: Ed, mode: rp::Mode, error: Memo<String>, visual: RwSignal<bool>) -> impl IntoView {
    let store = expect_context::<Store>();
    let issues = ed.memo(move |r| {
        // What a credential allows comes from the host's list, so the checks run again when that list changes.
        store.credentials.with(|_| ());
        r.policy.issues(mode, &r.domains)
    });
    let flagged = Memo::new(move |_| {
        error.with(|e| if e.is_empty() { None } else { ed.recipe.with(|r| r.policy.rule_at(mode, !r.domains.is_empty(), e)) })
    });
    let cx = Ctx { ed, mode, issues, flagged, error, visual };
    let count = ed.memo(|r| r.policy.rules.len());
    let calls = ed.memo(|r| r.policy.calls.len());
    let errors = Memo::new(move |_| {
        issues.with(|all| {
            all.iter().filter(|x| x.rule.is_none() && x.call.is_none() && !x.warning).map(|x| x.text.clone()).collect::<Vec<_>>()
        })
    });
    view! {
        <div class="vpolicy">
            {if cx.hybrid() { hybrid_options(cx).into_any() } else { basic_options(cx).into_any() }}
            {cx.hybrid().then(|| sets(cx))}
            {(mode != rp::Mode::Firewall).then(|| view! {
                <div class="field" title="Shorthand for one HTTPS allow rule">
                    <span class="field-label">"HTTPS domains"</span>
                    {chips(ed, Field::Shorthand, "HTTPS domains", "github.com, *.githubusercontent.com", Signal::stored(false))}
                </div>
            })}
            {move || errors.get().into_iter().map(|e| view! {<span class="chip-error" role="alert">{e}</span>}).collect_view()}
            <div class="field">
                <span class="field-label">"Rules"{move || (count.get() > 0).then(|| view! {<span class="count">{count.get()}</span>})}</span>
                {cx.hybrid().then(|| view! {
                    <p class="field-hint">"Everything that no rule allows is blocked, and a deny always wins."</p>
                })}
                <div class="vrules">{move || (0..count.get()).map(|i| card(cx, i)).collect_view()}</div>
                <div class="vsect-actions vrule-add">
                    {rp::Template::for_mode(mode).iter().map(|&t| { let (label, icon, tip) = t.label(); view! {
                        <button type="button" class="btn ghost sm" title=tip disabled={move || count.get() >= rp::MAX_RULES}
                            on:click=move |_| ed.set(|r| r.policy.rules.push(rp::Template::rule(t)))><Icon name=icon size=14/>{label}</button>
                    }}).collect_view()}
                </div>
            </div>
            {cx.hybrid().then(|| view! {
                <div class="field">
                    <span class="field-label" title="Fixed requests that the sandbox may make to one host, with a credential it never sees">
                        "Calls"{move || (calls.get() > 0).then(|| view! {<span class="count">{calls.get()}</span>})}</span>
                    <div class="vrules">{move || (0..calls.get()).map(|j| call_card(cx, j)).collect_view()}</div>
                    <div class="vsect-actions vrule-add">
                        <button type="button" class="btn ghost sm" title="Let the sandbox make fixed requests to one host, such as POST https://api.example.org/v1/chat/**, without holding the credential"
                            on:click=move |_| ed.set(|r| r.policy.calls.push(rp::Call::new()))><Icon name="plug" size=14/>"Add call"</button>
                    </div>
                </div>
            })}
            {cx.hybrid().then(|| tests(cx))}
        </div>
    }
}
