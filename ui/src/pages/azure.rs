//! Connect Docker bridges to a VNet using VPN Gateway or a WireGuard relay.

use crate::api;
use crate::components::*;
use crate::fmt;
use crate::store::*;
use cd_models::*;
use leptos::prelude::*;
use leptos::task::spawn_local;

fn split_list(text: &str) -> Vec<String> {
    text.split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn duration(secs: u64) -> String {
    match secs {
        s if s < 60 => format!("{s} s"),
        s if s < 3600 => format!("{} min", s / 60),
        s if s < 86_400 => format!("{} h {} min", s / 3600, s % 3600 / 60),
        s => format!("{} d {} h", s / 86_400, s % 86_400 / 3600),
    }
}

/// The dot class and word for the state of a connection.
pub fn tunnel_look(hub: &S2sHub) -> (&'static str, String) {
    match (hub.state, hub.trouble) {
        (TunnelState::Up, _) => ("dot ok", "Connected".to_string()),
        (TunnelState::Connecting, Trouble::NoAnswer) => ("dot warn", format!("Retry {} of {}", hub.retry, hub.retries)),
        (TunnelState::Connecting, Trouble::GaveUp) => ("dot warn", "No answer".to_string()),
        (TunnelState::Connecting, Trouble::Stuck) => ("dot warn", "Not accepted".to_string()),
        (TunnelState::Connecting, Trouble::None) => ("dot restarting", "Connecting".to_string()),
        (TunnelState::Down, _) => ("dot bad", "Down".to_string()),
    }
}

/// A dot and a word for the state of a connection.
pub fn tunnel_state(hub: &S2sHub) -> impl IntoView {
    let (dot, text) = tunnel_look(hub);
    view! { <span class="az-state"><span class=dot></span>{text}</span> }
}

fn command_line(store: Store, text: &'static str) -> impl IntoView {
    view! {
        <div class="az-cmd">
            <code>{text}</code>
            <button class="btn ghost icon-only sm" title="Copy" on:click=move |_| {
                api::copy_text(text);
                store.toast(ToastKind::Info, "Copied");
            }><Icon name="copy" size=14/></button>
        </div>
    }
}

fn snippet(store: Store, title: &'static str, text: String) -> impl IntoView {
    let copy = text.clone();
    view! {
        <div class="az-snippet">
            <div class="az-snippet-head"><span>{title}</span>
                <button class="btn ghost sm" on:click=move |_| {
                    api::copy_text(&copy);
                    store.toast(ToastKind::Info, format!("{title} copied"));
                }><Icon name="copy" size=13/>"Copy"</button>
            </div>
            <pre class="pre">{text}</pre>
        </div>
    }
}

fn open_shell(store: Store, install: bool) {
    spawn_local(async move {
        if let Err(e) = api::az_open_shell(install).await {
            store.toast(ToastKind::Bad, e);
        }
    });
}

/// What to do when Az PowerShell cannot be used yet.
pub(crate) fn problem_view(store: Store, problem: AzProblem, retry: impl Fn() + Copy + Send + Sync + 'static) -> impl IntoView {
    let again = move |_| retry();
    match problem {
        AzProblem::NoPowerShell => view! {
            <div class="az-hint warn">
                <Icon name="alert" size=18/>
                <div class="names">
                    <strong>"PowerShell is not installed"</strong>
                    <span>"Container Desktop signs in to Azure through the Az PowerShell module. Install PowerShell 7, then the module:"</span>
                    {command_line(store, "winget install Microsoft.PowerShell")}
                    {command_line(store, "Install-Module Az -Scope CurrentUser")}
                    <div class="az-actions"><button class="btn" on:click=again><Icon name="refresh" size=14/>"Look again"</button></div>
                </div>
            </div>
        }
        .into_any(),
        AzProblem::NoAzModule => view! {
            <div class="az-hint warn">
                <Icon name="alert" size=18/>
                <div class="names">
                    <strong>"The Az PowerShell module is missing"</strong>
                    <span>"Container Desktop uses Az.Accounts to sign in. WireGuard enrollment through Azure also needs Az.Compute."</span>
                    {command_line(store, "Install-Module Az -Scope CurrentUser")}
                    <div class="az-actions">
                        <button class="btn primary" on:click=move |_| open_shell(store, true)><Icon name="terminal" size=14/>"Install in PowerShell"</button>
                        <button class="btn" on:click=again><Icon name="refresh" size=14/>"Look again"</button>
                    </div>
                </div>
            </div>
        }
        .into_any(),
        AzProblem::NoContexts => view! {
            <div class="az-hint">
                <Icon name="info" size=18/>
                <div class="names">
                    <strong>"Sign in to Azure"</strong>
                    <span>"Az PowerShell has no signed-in account yet. Sign in once; Container Desktop uses that sign-in from then on and never sees your credentials."</span>
                    {command_line(store, "Connect-AzAccount")}
                    <div class="az-actions">
                        <button class="btn primary" on:click=move |_| open_shell(store, false)><Icon name="terminal" size=14/>"Sign in…"</button>
                        <button class="btn" on:click=again><Icon name="refresh" size=14/>"Look again"</button>
                    </div>
                </div>
            </div>
        }
        .into_any(),
        AzProblem::Failed(message) => view! {
            <div class="az-hint warn">
                <Icon name="alert" size=18/>
                <div class="names">
                    <strong>"Az PowerShell did not answer"</strong>
                    <pre class="pre">{message}</pre>
                    <div class="az-actions">
                        <button class="btn" on:click=move |_| open_shell(store, false)><Icon name="terminal" size=14/>"Sign in…"</button>
                        <button class="btn" on:click=again><Icon name="refresh" size=14/>"Look again"</button>
                    </div>
                </div>
            </div>
        }
        .into_any(),
    }
}

fn loading(text: &'static str) -> impl IntoView {
    view! { <div class="az-loading"><span class="az-spin"><Icon name="refresh" size=14/></span>{text}</div> }
}

fn gateway_setup(store: Store, wireguard: bool, refresh: RwSignal<u32>) -> impl IntoView {
    let (title, hint, link, url) = if wireguard {
        (
            "No WireGuard relay available",
            "Choose a subscription with a relay VM tagged containerdesktop=wireguardrelay and a public IPv4 address, or set up a new relay.",
            "WireGuard setup guide",
            "https://github.com/qxsch/ContainerDesktop/blob/main/docs/azure-wireguard-relay.md",
        )
    } else {
        (
            "No VPN gateway available",
            "Choose a subscription with a route-based Azure VPN gateway, or set up a new gateway.",
            "VPN Gateway setup guide",
            "https://github.com/qxsch/ContainerDesktop/blob/main/docs/azure-vpn-gateway.md",
        )
    };
    view! {
        <div class="az-hint">
            <Icon name="info" size=18/>
            <div class="names">
                <strong>{title}</strong>
                <span>{hint}</span>
                <div class="az-actions">
                    <a class="btn sm" href=url target="_blank" rel="noopener noreferrer" on:click=move |ev| {
                        if api::is_tauri() {
                            ev.prevent_default();
                            spawn_local(async move {
                                if let Err(e) = api::open_url(url).await {
                                    store.toast(ToastKind::Bad, e);
                                }
                            });
                        }
                    }>{link}<Icon name="external" size=14/></a>
                    <button class="btn ghost sm" on:click=move |_| refresh.update(|n| *n += 1)><Icon name="refresh" size=14/>"Refresh list"</button>
                </div>
            </div>
        </div>
    }
}

fn progress_card(store: Store, hint: &'static str) -> impl IntoView {
    view! {
        <div class="card az-progress">
            <span class="az-spin"><Icon name="refresh" size=22/></span>
            <div class="names">
                <strong>{move || store.s2s.with(|s| s.progress.clone()).unwrap_or_else(|| "Working…".to_string())}</strong>
                <span>{hint}</span>
            </div>
        </div>
    }
}

/// The public-address field with a detect button and the addresses seen.
fn address_field(public_ip: RwSignal<String>, seen: RwSignal<Vec<String>>, detecting: RwSignal<bool>, detect: impl Fn() + Copy + Send + Sync + 'static) -> impl IntoView {
    view! {
        <div class="field">
            <label class="field-label">"This machine's public address"</label>
            <div class="az-row">
                <input class="input mono" placeholder="203.0.113.10" prop:value=move || public_ip.get() on:input=move |ev| public_ip.set(event_target_value(&ev))/>
                <button class=move || if detecting.get() { "btn spinning" } else { "btn" } disabled=move || detecting.get() on:click=move |_| detect()><Icon name="refresh" size=14/>"Detect"</button>
            </div>
            {move || {
                let list = seen.get();
                (list.len() > 1).then(|| view! {
                    <div class="az-seen">
                        <span class="faint">"Seen:"</span>
                        {list.into_iter().map(|ip| {
                            let (pick, label) = (ip.clone(), ip.clone());
                            view! { <button class=move || if public_ip.get().trim() == pick { "chip tone-violet link" } else { "chip tone-slate link" } on:click=move |_| public_ip.set(ip.clone())>{label}</button> }
                        }).collect_view()}
                    </div>
                })
            }}
            <p class="az-help">"The address Azure sees for this machine. Networks that share several addresses (corporate NAT) can show more than one; Azure only accepts the one it sees."</p>
        </div>
    }
}

fn step(n: u32, title: &'static str, done: Signal<bool>, enabled: Signal<bool>, body: impl IntoView + 'static) -> impl IntoView {
    view! {
        <div class=move || match (enabled.get(), done.get()) { (false, _) => "az-step off", (true, true) => "az-step done", _ => "az-step" }>
            <span class="az-step-num">{move || if done.get() { view! { <Icon name="check" size=13/> }.into_any() } else { view! { <span>{n}</span> }.into_any() }}</span>
            <div class="az-step-body"><h4>{title}</h4>{body}</div>
        </div>
    }
}

#[component]
pub fn AzureDialog(network: String) -> impl IntoView {
    let store = expect_context::<Store>();
    let name = network.clone();
    let connected = Memo::new(move |_| store.s2s.with(|s| s.hub_of(&name).is_some()));
    view! {
        <div class="modal-wrap" on:click=move |_| store.azure_network.set(None)>
            <div class="modal mid az-dialog" on:click=|ev| ev.stop_propagation()>
                {move || {
                    let network = network.clone();
                    if connected.get() {
                        view! { <ManageView network=network/> }.into_any()
                    } else {
                        view! { <ConnectView network=network/> }.into_any()
                    }
                }}
            </div>
        </div>
    }
}

#[component]
fn ConnectView(network: String) -> impl IntoView {
    let store = expect_context::<Store>();
    let summary = store.networks.with_untracked(|l| l.iter().find(|n| n.name == network).cloned());
    let subnet = summary.as_ref().map(|n| n.subnet.clone()).unwrap_or_default();
    let blocked = match &summary {
        Some(n) => s2s_applicable(n).err().map(str::to_string),
        None => Some("the network no longer exists".to_string()),
    };

    let contexts: RwSignal<Option<AzContexts>> = RwSignal::new(None);
    let context = RwSignal::new(String::new());
    let subs: RwSignal<Option<Result<Vec<AzSubscription>, String>>> = RwSignal::new(None);
    let sub = RwSignal::new(String::new());
    let hubs: RwSignal<Option<Result<Vec<AzHub>, String>>> = RwSignal::new(None);
    let refresh_hubs = RwSignal::new(0u32);
    let gateway = RwSignal::new(String::new());
    let wireguard = RwSignal::new(false);
    let manual = RwSignal::new(false);
    let username = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let relay = Memo::new(move |_| {
        let id = gateway.get();
        hubs.with(|s| s.as_ref()?.as_ref().ok()?.iter().find(|h| h.gateway_id == id && h.relay.is_some()).cloned())
    });
    let prefixes = RwSignal::new(String::new());
    let dns = RwSignal::new(String::new());
    let public_ip = RwSignal::new(String::new());
    let seen: RwSignal<Vec<String>> = RwSignal::new(Vec::new());
    let detecting = RwSignal::new(false);
    let submitted = RwSignal::new(false);
    let error: RwSignal<Option<String>> = RwSignal::new(None);

    let load_contexts = move || {
        contexts.set(None);
        spawn_local(async move {
            let found = api::az_contexts().await.unwrap_or_else(|e| AzContexts { contexts: Vec::new(), problem: Some(AzProblem::Failed(e)) });
            let current = context.get_untracked();
            let keep = found.contexts.iter().any(|c| c.name == current);
            let first = found.contexts.first().map(|c| c.name.clone());
            contexts.set(Some(found));
            context.set(if keep { current } else { first.unwrap_or_default() });
        });
    };
    load_contexts();

    let detect = move || {
        detecting.set(true);
        spawn_local(async move {
            if let Ok(found) = api::s2s_public_ip().await {
                if public_ip.with_untracked(|p| p.trim().is_empty()) {
                    public_ip.set(found.address.clone());
                }
                seen.set(found.seen);
            }
            detecting.set(false);
        });
    };
    let choose = move |hub: &AzHub| {
        password.set(String::new());
        username.set(String::new());
        manual.set(hub.relay.as_ref().is_some_and(|r| !r.self_enroll));
        dns.set(hub.relay.as_ref().map(|r| r.dns.clone()).unwrap_or_default());
        gateway.set(hub.gateway_id.clone());
        let existing = store.s2s.with_untracked(|s| s.hubs.iter().find(|h| h.gateway_id.eq_ignore_ascii_case(&hub.gateway_id)).cloned());
        match existing {
            Some(h) => {
                prefixes.set(h.remote_prefixes.join("\n"));
                public_ip.set(h.public_ip.clone());
            }
            None => {
                let mut all = hub.vnet_prefixes.clone();
                all.extend(hub.peered_prefixes.iter().cloned());
                prefixes.set(all.join("\n"));
                if hub.relay.is_none() && public_ip.get_untracked().is_empty() && !detecting.get_untracked() { detect(); }
            }
        }
    };

    Effect::new(move |_| {
        let ctx = context.get();
        sub.set(String::new());
        subs.set(None);
        hubs.set(None);
        gateway.set(String::new());
        if ctx.is_empty() {
            return;
        }
        let preferred = contexts.with_untracked(|c| {
            c.as_ref().and_then(|c| c.contexts.iter().find(|x| x.name == ctx).map(|x| x.subscription_id.clone()))
        });
        spawn_local(async move {
            let result = api::az_subscriptions(&ctx).await;
            if context.get_untracked() != ctx {
                return;
            }
            let pick = result.as_ref().ok().and_then(|list| {
                list.iter().find(|s| Some(&s.id) == preferred.as_ref()).or(list.first()).map(|s| s.id.clone())
            });
            subs.set(Some(result));
            sub.set(pick.unwrap_or_default());
        });
    });

    Effect::new(move |_| {
        refresh_hubs.track();
        let s = sub.get();
        let wg = wireguard.get();
        hubs.set(None);
        gateway.set(String::new());
        password.set(String::new());
        username.set(String::new());
        prefixes.set(String::new());
        dns.set(String::new());
        error.set(None);
        let ctx = context.get();
        if s.is_empty() || ctx.is_empty() {
            return;
        }
        spawn_local(async move {
            let result = if wg { api::az_relays(&ctx, &s).await } else { api::az_hubs(&ctx, &s).await };
            if sub.get_untracked() != s || context.get_untracked() != ctx || wireguard.get_untracked() != wg {
                return;
            }
            if let Ok(list) = &result {
                let usable: Vec<&AzHub> = list.iter().filter(|h| h.unusable.is_none()).collect();
                if usable.len() == 1 {
                    choose(usable[0]);
                }
            }
            hubs.set(Some(result));
        });
    });

    let net_for_problem = network.clone();
    let subnet_for_problem = subnet.clone();
    let problem = Memo::new(move |_| -> Option<String> {
        let gw = gateway.get();
        if gw.is_empty() {
            return Some(String::new());
        }
        let (others, mut subnets) = store.s2s.with(|s| {
            let others: Vec<S2sHub> = s.hubs.iter().filter(|h| !h.gateway_id.eq_ignore_ascii_case(&gw)).cloned().collect();
            let joined: Vec<String> = s
                .hubs
                .iter()
                .filter(|h| h.gateway_id.eq_ignore_ascii_case(&gw))
                .flat_map(|h| h.networks.iter().filter(|n| n.name != net_for_problem).map(|n| n.subnet.clone()))
                .collect();
            (others, joined)
        });
        subnets.push(subnet_for_problem.clone());
        let refs: Vec<&S2sHub> = others.iter().collect();
        let mut ip = public_ip.get();
        if wireguard.get() {
            let Some(chosen) = relay.get() else { return Some(String::new()) };
            let r = chosen.relay?;
            ip = chosen.public_ip;
            if let (Ok(pool), Ok(net)) = (Ipv4Net::parse(&r.pool), Ipv4Net::parse(&subnet_for_problem)) {
                if !pool.overlaps(&net) || net.len < pool.len {
                    return Some(format!("Choose a Docker network within the relay's routed pool ({}).", r.pool));
                }
            }
            if manual.get() && (username.get().trim().is_empty() || password.get().is_empty()) { return Some(String::new()); }
        }
        s2s_validate(&subnets, &split_list(&prefixes.get()), &split_list(&dns.get()), ip.trim(), &refs).err()
    });
    let running = Memo::new(move |_| submitted.get() && store.s2s.with(|s| s.progress.is_some()));

    Effect::new(move |_| {
        let (progress, failure) = store.s2s.with(|s| (s.progress.clone(), s.error.clone()));
        if submitted.get_untracked() && progress.is_none() {
            submitted.set(false);
            if let Some(e) = failure {
                error.set(Some(e));
            }
        }
    });

    let net_for_submit = network.clone();
    let submit = move |_| {
        let subscription_id = sub.get_untracked();
        let subscription_name = subs.with_untracked(|s| {
            s.as_ref().and_then(|r| r.as_ref().ok()).and_then(|l| l.iter().find(|x| x.id == subscription_id).map(|x| x.name.clone()))
        });
        let request = S2sRequest {
            wireguard: relay.get_untracked().and_then(|h| h.relay.map(|r| WireGuardEnrollment {
                vm_id: r.vm_id,
                public_ip: h.public_ip,
                public_key: r.public_key,
                username: username.get_untracked().trim().to_string(),
                password: manual.get_untracked().then(|| password.get_untracked()),
            })),
            network: net_for_submit.clone(),
            context: context.get_untracked(),
            subscription_id: subscription_id.clone(),
            subscription_name: subscription_name.unwrap_or_default(),
            gateway_id: gateway.get_untracked(),
            remote_prefixes: split_list(&prefixes.get_untracked()),
            dns_servers: split_list(&dns.get_untracked()),
            public_ip: public_ip.get_untracked().trim().to_string(),
        };
        password.set(String::new());
        error.set(None);
        submitted.set(true);
        spawn_local(async move {
            match api::s2s_connect(&request).await {
                Ok(()) => store.s2s.update(|s| {
                    s.progress = Some("Signing in to Azure".to_string());
                    s.error = None;
                }),
                Err(e) => {
                    error.set(Some(e));
                    submitted.set(false);
                }
            }
        });
    };

    let account = move || match contexts.get() {
        None => loading("Looking for Azure sign-ins in Az PowerShell…").into_any(),
        Some(AzContexts { problem: Some(p), .. }) => problem_view(store, p, load_contexts).into_any(),
        Some(found) => view! {
            <div class="az-row">
                <select class="input" prop:value=move || context.get() on:change=move |ev| context.set(event_target_value(&ev))>
                    {found.contexts.iter().map(|c| view! {
                        <option value=c.name.clone() title=c.name.clone()>{format!("{} · {}", c.account, if c.subscription_name.is_empty() { c.tenant.clone() } else { c.subscription_name.clone() })}</option>
                    }).collect_view()}
                </select>
                <button class="btn ghost icon-only" title="Look again" on:click=move |_| load_contexts()><Icon name="refresh" size=15/></button>
                <button class="btn" title="Sign in with another account (Connect-AzAccount)" on:click=move |_| open_shell(store, false)><Icon name="plus" size=14/>"Account"</button>
            </div>
        }
        .into_any(),
    };

    let subscription = move || match subs.get() {
        None if context.get().is_empty() => view! { <span class="faint">"Choose an account first."</span> }.into_any(),
        None => loading("Loading subscriptions…").into_any(),
        Some(Err(e)) => view! { <div class="form-error">{e}</div> }.into_any(),
        Some(Ok(list)) if list.is_empty() => view! { <span class="faint">"This account sees no subscriptions."</span> }.into_any(),
        Some(Ok(list)) => view! {
            <select class="input" prop:value=move || sub.get() on:change=move |ev| sub.set(event_target_value(&ev))>
                {list.iter().map(|s| view! {
                    <option value=s.id.clone()>{if s.state == "Enabled" { s.name.clone() } else { format!("{} ({})", s.name, s.state) }}</option>
                }).collect_view()}
            </select>
        }
        .into_any(),
    };

    let gateways = move || match hubs.get() {
        None if sub.get().is_empty() => view! { <span class="faint">"Choose a subscription first."</span> }.into_any(),
        None => loading(if wireguard.get() { "Looking for WireGuard relays…" } else { "Looking for VPN gateways…" }).into_any(),
        Some(Err(e)) => view! { <div class="form-error">{e}</div> }.into_any(),
        Some(Ok(list)) => view! {
            <div class="az-hubs">
                {list.iter().all(|h| h.unusable.is_some()).then(|| gateway_setup(store, wireguard.get(), refresh_hubs))}
                {list.into_iter().map(|h| {
                    let id = h.gateway_id.clone();
                    let usable = h.unusable.is_none();
                    let joined = store.s2s.with_untracked(|s| s.hubs.iter().find(|x| x.gateway_id.eq_ignore_ascii_case(&h.gateway_id)).map(|x| x.networks.len()));
                    let mut ranges = h.vnet_prefixes.clone();
                    ranges.extend(h.peered_prefixes.iter().cloned());
                    let place = [h.resource_group.clone(), h.location.clone(), h.sku.clone()].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" · ");
                    let vnet = if h.vnet_name.is_empty() { String::new() } else { format!("{} · {}", h.vnet_name, ranges.join(", ")) };
                    let hub = h.clone();
                    view! {
                        <button
                            class=move || match (usable, gateway.get() == id) { (false, _) => "az-hub off", (true, true) => "az-hub on", _ => "az-hub" }
                            disabled=!usable
                            on:click=move |_| choose(&hub)
                        >
                            <span class="az-hub-icon"><Icon name="cloud" size=18/></span>
                            <span class="names">
                                <strong>{h.name.clone()}</strong>
                                <span>{place}</span>
                                {(!vnet.is_empty()).then(|| view! { <span class="mono">{vnet}</span> })}
                                {h.unusable.clone().map(|why| view! { <span class="az-why">{why}</span> })}
                            </span>
                            <span class="az-hub-side">
                                <span class="mono">{h.public_ip.clone()}</span>
                                {joined.map(|n| view! { <span class="badge ok">{format!("joined · {}", fmt::count(n as u64, "network"))}</span> })}
                            </span>
                        </button>
                    }
                }).collect_view()}
            </div>
        }
        .into_any(),
    };

    let joining = move || {
        let gw = gateway.get();
        store.s2s.with(|s| s.hubs.iter().find(|h| h.gateway_id.eq_ignore_ascii_case(&gw)).cloned())
    };
    let settings = move || {
        (!gateway.get().is_empty()).then(|| view! {
            {move || relay.get().and_then(|h| h.relay).map(|r| {
                let can_choose = r.self_enroll && !r.enrollment_host.is_empty();
                view! {
                    <div class="field">
                        <label class="field-label">"Enrollment"</label>
                        <div class="seg" style:display=if can_choose { "" } else { "none" }>
                            {r.self_enroll.then(|| view! {
                                <button class:on=move || !manual.get() on:click=move |_| { password.set(String::new()); manual.set(false); }>"Use Azure access"</button>
                            })}
                            {(can_choose || !r.self_enroll).then(|| view! {
                                <button class:on=move || manual.get() on:click=move |_| manual.set(true)>"Use credentials"</button>
                            })}
                        </div>
                        {move || if manual.get() {
                            view! {
                                <div class="az-row az-gap">
                                    <input class="input" placeholder="Relay username" autocomplete="off" prop:value=move || username.get() on:input=move |ev| username.set(event_target_value(&ev))/>
                                    <input class="input" type="password" placeholder="Invitation password" autocomplete="off" prop:value=move || password.get() on:input=move |ev| password.set(event_target_value(&ev))/>
                                </div>
                                <p class="az-help">{format!("One-time enrollment via https://{}. Not your Azure or VM password.", r.enrollment_host)}</p>
                            }.into_any()
                        } else {
                            view! { <p class="az-help">"Use Azure access to register this bridge via Run Command. Requires VM operator access."</p> }.into_any()
                        }}
                    </div>
                }
            })}
            <div class="field">
                <label class="field-label">"Forward DNS to (optional)"</label>
                <textarea class="input area" rows="2" spellcheck="false" placeholder="10.100.2.4" prop:value=move || dns.get() on:input=move |ev| dns.set(event_target_value(&ev))></textarea>
                <p class="az-help">{move || if wireguard.get() { "Defaults to the relay. Replace it with Azure DNS Private Resolver or other reachable servers, one per line." } else { "Use a reachable DNS server such as an Azure DNS Private Resolver inbound endpoint." }}</p>
            </div>
            <details class="az-more">
                <summary>"Azure routes · "{move || split_list(&prefixes.get()).join(", ")}</summary>
                <textarea class="input area" rows="3" aria-label="Azure address ranges" spellcheck="false" prop:value=move || prefixes.get() on:input=move |ev| prefixes.set(event_target_value(&ev))></textarea>
                <p class="az-help">"Only traffic to these ranges and the DNS servers above goes through the tunnel. One prefix per line."</p>
            </details>
            {move || (!wireguard.get()).then(|| address_field(public_ip, seen, detecting, detect))}
            {move || joining().map(|h| view! {
                <div class="az-hint">
                    <Icon name="link" size=18/>
                    <div class="names">
                        <strong>{format!("Shares gateway {}", h.container)}</strong>
                        <span>{format!(
                            "Already used by {}. The routed ranges are shared by every network on this VNet.",
                            h.networks.iter().map(|n| n.name.clone()).collect::<Vec<_>>().join(", ")
                        )}</span>
                    </div>
                </div>
            })}
        })
    };

    let has_context = Signal::derive(move || !context.get().is_empty());
    let has_sub = Signal::derive(move || !sub.get().is_empty());
    let has_gateway = Signal::derive(move || !gateway.get().is_empty());
    let ready = Signal::derive(move || problem.get().is_none());
    let title = format!("Connect {network} to Azure");
    let subtitle = if subnet.is_empty() { String::new() } else { format!("{network} · {subnet}") };

    view! {
        <div class="modal-head">
            <div class="az-title">
                <span class="az-title-icon"><Icon name="cloud" size=20/></span>
                <div class="names"><h3>{title}</h3><span class="mono">{subtitle}</span></div>
            </div>
            <button class="btn ghost icon-only" title="Close (Esc)" on:click=move |_| store.azure_network.set(None)><Icon name="x" size=18/></button>
        </div>
        <div class="modal-body pad">
            {match blocked {
                Some(why) => view! {
                    <div class="az-hint warn"><Icon name="alert" size=18/><div class="names"><strong>"This network cannot be connected"</strong><span>{format!("{why}. Create a bridge network with an IPv4 subnet that does not overlap the Azure ranges.")}</span></div></div>
                }.into_any(),
                None => view! {
                    {move || if running.get() {
                        progress_card(store, "A new connection takes Azure a minute or two. You can close this dialog; the Networks page keeps showing the progress.").into_any()
                    } else {
                        view! {
                            <div class="seg az-transport">
                                <button class:on=move || !wireguard.get() on:click=move |_| wireguard.set(false)><Icon name="cloud" size=16/>"VPN Gateway"</button>
                                <button class:on=move || wireguard.get() on:click=move |_| wireguard.set(true)><Icon name="network" size=16/>"WireGuard"</button>
                            </div>
                            <div class="az-steps">
                                {step(1, "Azure account", has_context, Signal::derive(|| true), account)}
                                {step(2, "Subscription", has_sub, has_context, subscription)}
                                {move || step(3, if wireguard.get() { "WireGuard relay" } else { "VPN gateway" }, has_gateway, has_sub, gateways)}
                                {step(4, "Connection settings", ready, has_gateway, settings)}
                            </div>
                        }.into_any()
                    }}
                    {move || problem.get().filter(|p| !p.is_empty()).map(|p| view! { <div class="form-error az-gap">{p}</div> })}
                    {move || error.get().map(|e| view! { <div class="form-error az-gap">{e}</div> })}
                }.into_any(),
            }}
        </div>
        <div class="modal-actions pad">
            <span class="az-foot faint">{move || if wireguard.get() { "One gateway per VNet. No fixed public IP required here." } else { "Creates this machine's local network gateway and connection in Azure." }}</span>
            <button class="btn" on:click=move |_| store.azure_network.set(None)>{move || if running.get() { "Close" } else { "Cancel" }}</button>
            <button class="btn primary" disabled=move || running.get() || problem.get().is_some() on:click=submit>
                <Icon name="cloud" size=15/>{move || if running.get() { "Connecting…" } else { "Connect" }}
            </button>
        </div>
    }
}

#[component]
fn ManageView(network: String) -> impl IntoView {
    let store = expect_context::<Store>();
    let net = network.clone();
    let hub = Memo::new(move |_| store.s2s.with(|s| s.hub_of(&net).cloned()));
    let initial = hub.get_untracked().unwrap_or_default();
    let mine = initial.networks.iter().find(|n| n.name == network).cloned().unwrap_or_default();
    let prefixes = RwSignal::new(initial.remote_prefixes.join("\n"));
    let dns = RwSignal::new(mine.dns_servers.join("\n"));
    let public_ip = RwSignal::new(initial.public_ip.clone());
    let seen: RwSignal<Vec<String>> = RwSignal::new(Vec::new());
    let detecting = RwSignal::new(false);
    let confirming = RwSignal::new(false);
    let confirm_box = NodeRef::<leptos::html::Div>::new();
    Effect::new(move |_| {
        if let Some(el) = confirm_box.get() {
            el.scroll_into_view_with_bool(false);
        }
    });
    let wg = initial.relay.is_some();
    let can_revoke = initial.relay.as_ref().is_none_or(|r| r.self_enroll);
    let update_azure = RwSignal::new(can_revoke);
    let saving = RwSignal::new(false);
    let error: RwSignal<Option<String>> = RwSignal::new(None);

    let detect = move || {
        detecting.set(true);
        spawn_local(async move {
            if let Ok(found) = api::s2s_public_ip().await {
                seen.set(found.seen);
            }
            detecting.set(false);
        });
    };

    let net = network.clone();
    let saved_dns = Memo::new(move |_| hub.with(|h| h.as_ref().and_then(|h| h.networks.iter().find(|n| n.name == net).map(|n| n.dns_servers.clone())).unwrap_or_default()));
    let dirty = Memo::new(move |_| {
        hub.with(|h| {
            h.as_ref().is_some_and(|h| {
                split_list(&prefixes.get()) != h.remote_prefixes || public_ip.get().trim() != h.public_ip || split_list(&dns.get()) != saved_dns.get()
            })
        })
    });
    let net = network.clone();
    let problem = Memo::new(move |_| -> Option<String> {
        let h = hub.get()?;
        let others: Vec<S2sHub> = store.s2s.with(|s| s.hubs.iter().filter(|x| x.gateway_id != h.gateway_id).cloned().collect());
        let refs: Vec<&S2sHub> = others.iter().collect();
        let subnets: Vec<String> = h.networks.iter().map(|n| n.subnet.clone()).collect();
        let mut servers = split_list(&dns.get());
        servers.extend(h.networks.iter().filter(|n| n.name != net).flat_map(|n| n.dns_servers.clone()));
        let ip = if wg { h.gateway_ip.clone() } else { public_ip.get() };
        s2s_validate(&subnets, &split_list(&prefixes.get()), &servers, ip.trim(), &refs).err()
    });
    let running = Memo::new(move |_| store.s2s.with(|s| s.progress.is_some()));

    Effect::new(move |_| {
        let (progress, failure) = store.s2s.with(|s| (s.progress.clone(), s.error.clone()));
        if saving.get_untracked() && progress.is_none() {
            saving.set(false);
            match failure {
                Some(e) => error.set(Some(e)),
                None => store.toast(ToastKind::Ok, "Azure connection updated"),
            }
        }
    });

    let net = network.clone();
    let save = move |_| {
        let update = S2sUpdate {
            network: net.clone(),
            remote_prefixes: split_list(&prefixes.get_untracked()),
            dns_servers: split_list(&dns.get_untracked()),
            public_ip: public_ip.get_untracked().trim().to_string(),
        };
        error.set(None);
        saving.set(true);
        spawn_local(async move {
            match api::s2s_update(&update).await {
                Ok(()) => store.s2s.update(|s| {
                    s.progress = Some("Applying the changes".to_string());
                    s.error = None;
                }),
                Err(e) => {
                    error.set(Some(e));
                    saving.set(false);
                }
            }
        });
    };

    let net = network.clone();
    let disconnect = move |_| {
        let (network, update) = (net.clone(), update_azure.get_untracked());
        spawn_local(async move {
            match api::s2s_disconnect(&network, update).await {
                Ok(()) => {
                    store.s2s.update(|s| {
                        s.progress = Some(format!("Disconnecting {network}"));
                        s.error = None;
                    });
                    store.azure_network.set(None);
                }
                Err(e) => error.set(Some(e)),
            }
        });
    };

    let open_logs = move |_| {
        let name = hub.get_untracked().map(|h| h.container).unwrap_or_default();
        let id = store.containers.with_untracked(|c| c.iter().find(|x| x.name == name && x.is_s2s).map(|x| x.id.clone()));
        match id {
            Some(id) => {
                store.azure_network.set(None);
                store.open_container(id, Some("logs"));
            }
            None => store.toast(ToastKind::Info, "The tunnel container is not there"),
        }
    };

    let net = network.clone();
    let gateway_dns = mine.gateway.clone();
    let usage = move || {
        let mut servers = saved_dns.get();
        if servers.is_empty() {
            return view! {
                <p class="az-help">"Add DNS servers (for example an Azure DNS Private Resolver inbound endpoint) to resolve private endpoints. Without them containers use the engine's DNS and get public addresses."</p>
            }
            .into_any();
        }
        if !gateway_dns.is_empty() { servers = vec![gateway_dns.clone()]; }
        let run_flags = servers.iter().map(|s| format!(" --dns {s}")).collect::<String>();
        let compose_dns = servers.join(", ");
        let dev_dns = servers.iter().map(|s| format!(", \"--dns={s}\"")).collect::<String>();
        view! {
            <details class="az-more">
            <summary>{format!("Docker DNS · {} · Show CLI and Compose settings", servers.join(", "))}</summary>
            <div class="az-snippets">
                {snippet(store, "docker run", format!("docker run --network {net}{run_flags} IMAGE"))}
                {snippet(store, "compose.yaml", format!("services:\n  app:\n    image: IMAGE\n    networks: [{net}]\n    dns: [{compose_dns}]\nnetworks:\n  {net}:\n    external: true"))}
                {snippet(store, "devcontainer.json", format!("\"runArgs\": [\"--network={net}\"{dev_dns}]"))}
            </div>
            <p class="az-help">"New containers created here use the bridge DNS address. For external tools, use the address above once. Upstream changes then apply without recreating those containers."</p>
            </details>
        }
        .into_any()
    };

    let restart_net = network.clone();
    let try_again = move |_| {
        let net = restart_net.clone();
        spawn_local(async move {
            match api::s2s_restart(&net).await {
                Ok(()) => store.s2s.update(|s| {
                    s.progress = Some("Restarting the tunnel".to_string());
                    s.error = None;
                }),
                Err(e) => error.set(Some(e)),
            }
        });
    };

    let net = network.clone();
    let stats = move || {
        hub.get().map(|h| {
            let received = format!("↓ {}", fmt::bytes_iec(h.bytes_in as f64));
            let sent = format!("↑ {} sent", fmt::bytes_iec(h.bytes_out as f64));
            let after = match h.retry {
                0 => String::new(),
                1 => " · after 1 retry".to_string(),
                n => format!(" · after {n} retries"),
            };
            let since = match (h.state, h.trouble) {
                (TunnelState::Up, _) if wg => format!("Handshake {} ago", duration(h.established.unwrap_or_default())),
                (TunnelState::Up, _) => format!("{}{after}", h.established.map_or_else(|| "just now".to_string(), |s| format!("for {}", duration(s)))),
                (TunnelState::Connecting, Trouble::NoAnswer) => "Azure did not answer".to_string(),
                (TunnelState::Connecting, Trouble::GaveUp) => format!("gave up after {} retries", h.retries),
                (TunnelState::Connecting, Trouble::Stuck) => "Azure answers, the tunnel is not accepted".to_string(),
                (TunnelState::Connecting, Trouble::None) => "waiting for Azure".to_string(),
                (TunnelState::Down, _) => "the tunnel is not running".to_string(),
            };
            let missing = h.networks.iter().any(|n| n.name == net && n.missing);
            let ip = h.public_ip.clone();
            // What the yellow bubble says, and whether it offers to try again.
            let notice = match h.trouble {
                Trouble::None => None,
                Trouble::NoAnswer => Some((
                    format!("Azure does not answer · retry {} of {}", h.retry, h.retries),
                    format!("Azure only answers connections that arrive from the address in the local network gateway ({ip}). Behind a corporate NAT each new connection can leave from another address, so the tunnel starts over with a new connection."),
                    false,
                )),
                Trouble::GaveUp => Some((
                    format!("Azure did not answer after {} retries", h.retries),
                    format!("Azure only answers connections from {ip}, and the network used other addresses every time. Try again for new connections, or detect the address below and use that one."),
                    true,
                )),
                Trouble::Stuck => Some((
                    "Azure answers, but the tunnel does not come up".to_string(),
                    "The pre-shared key or the address ranges probably differ from what Azure has. The tunnel logs say which.".to_string(),
                    false,
                )),
            };
            view! {
                <div class="az-stats">
                    <div class="az-stat"><small>"Tunnel"</small><strong>{tunnel_state(&h)}</strong><span>{since}</span></div>
                    <div class="az-stat"><small>"Traffic"</small><strong class="mono">{received}</strong><span class="mono">{sent}</span></div>
                    <div class="az-stat"><small>"Gateway"</small><strong>{h.hub_name.clone()}</strong><span class="mono">{h.gateway_ip.clone()}</span></div>
                    <div class="az-stat"><small>{h.transport()}</small><strong>{if h.dns_ready { "DNS listening" } else { "DNS inactive" }}</strong><span>{h.location.clone()}</span></div>
                </div>
                {notice.map(|(title, text, again)| view! {
                    <div class="az-hint warn az-gap">
                        <Icon name="alert" size=18/>
                        <div class="names">
                            <strong>{title}</strong>
                            <span>{text}</span>
                            {again.then(|| { let try_again = try_again.clone(); view! {
                                <div class="az-actions"><button class="btn" disabled=move || running.get() on:click=try_again><Icon name="refresh" size=14/>"Try again"</button></div>
                            }})}
                        </div>
                    </div>
                })}
                {missing.then(|| view! {
                    <div class="az-hint warn az-gap"><Icon name="alert" size=18/><div class="names"><strong>"The Docker network is gone or changed"</strong><span>"Disconnect it here, or recreate it with the same subnet."</span></div></div>
                })}
            }
        })
    };

    let net = network.clone();
    let shared = Memo::new(move |_| hub.with(|h| h.as_ref().map(|h| h.networks.iter().filter(|n| n.name != net).map(|n| n.name.clone()).collect::<Vec<_>>()).unwrap_or_default()));
    let subnet = mine.subnet.clone();
    let title = format!("{network} · Azure");
    let subtitle = format!("{} · {}", subnet, initial.hub_name);
    let confirm_title = format!("Disconnect {network} from Azure?");

    view! {
        <div class="modal-head">
            <div class="az-title">
                <span class="az-title-icon"><Icon name="cloud" size=20/></span>
                <div class="names"><h3>{title}</h3><span class="mono">{subtitle}</span></div>
            </div>
            <button class="btn ghost icon-only" title="Close (Esc)" on:click=move |_| store.azure_network.set(None)><Icon name="x" size=18/></button>
        </div>
        <div class="modal-body pad">
            {move || running.get().then(|| progress_card(store, "Changes apply only to this VNet gateway."))}
            {move || (!running.get()).then(|| store.s2s.with(|s| s.error.clone())).flatten().map(|e| view! { <div class="form-error az-gap">{format!("The last Azure change failed: {e}")}</div> })}
            {stats}

            <div class="section-title">"DNS for containers"</div>
            <div class="field">
                <label class="field-label">"Forward DNS to"</label>
                <textarea class="input area" rows="2" spellcheck="false" placeholder="10.100.2.4" prop:value=move || dns.get() on:input=move |ev| dns.set(event_target_value(&ev))></textarea>
                {initial.relay.clone().map(|r| view! {
                    <button class="btn ghost sm" on:click=move |_| dns.set(r.dns.clone())>"Use relay DNS"</button>
                })}
            </div>
            {usage}

            <div class="section-title">"Routing"</div>
            <div class="field">
                <label class="field-label">"Azure address ranges"</label>
                <textarea class="input area" rows="3" spellcheck="false" prop:value=move || prefixes.get() on:input=move |ev| prefixes.set(event_target_value(&ev))></textarea>
                {move || {
                    let others = shared.get();
                    (!others.is_empty()).then(|| view! { <p class="az-help">{format!("Shared with {} on the same connection.", others.join(", "))}</p> })
                }}
            </div>
            {(!wg).then(|| address_field(public_ip, seen, detecting, detect))}

            <div class="section-title">"In Azure"</div>
            <dl class="kv narrow">
                <dt>"Subscription"</dt><dd>{initial.subscription_name.clone()}</dd>
                <dt>"Resource group"</dt><dd class="mono">{initial.resource_group.clone()}</dd>
                <dt>"Virtual network"</dt><dd class="mono">{initial.vnet_name.clone()}</dd>
                <dt>"Gateway container"</dt><dd class="mono">{initial.container.clone()}</dd>
                {(!wg).then(|| view! {
                    <dt>"Local network gateway"</dt><dd class="mono">{initial.local_gateway_name.clone()}</dd>
                    <dt>"Connection"</dt><dd class="mono">{initial.connection_name.clone()}</dd>
                })}
                <dt>"Signed in as"</dt><dd class="mono">{initial.context.clone()}</dd>
            </dl>

            {move || confirming.get().then(|| {
                let last = shared.get().is_empty();
                view! {
                    <div class="az-hint warn az-gap" node_ref=confirm_box>
                        <Icon name="alert" size=18/>
                        <div class="names">
                            <strong>{confirm_title.clone()}</strong>
                            <span>{if last {
                                "Containers on this network lose access to Azure. It is the last network on this connection, so the tunnel stops."
                            } else {
                                "Containers on this network lose access to Azure. The other networks on the connection keep it."
                            }}</span>
                            <label class="check"><input type="checkbox" disabled=!can_revoke prop:checked=move || update_azure.get() on:change=move |ev| update_azure.set(event_target_checked(&ev))/>
                                <span>{if !can_revoke { "Local only. Ask the relay administrator to revoke this subnet." } else if wg { "Also revoke this subnet on the relay via Azure Run Command" } else if last { "Also delete this machine's connection and local network gateway in Azure" } else { "Also remove the subnet from the local network gateway in Azure" }}</span>
                            </label>
                            <div class="az-actions">
                                <button class="btn" on:click=move |_| confirming.set(false)>"Keep"</button>
                                <button class="btn danger" on:click=disconnect.clone()>"Disconnect"</button>
                            </div>
                        </div>
                    </div>
                }
            })}
            {move || problem.get().map(|p| view! { <div class="form-error az-gap">{p}</div> })}
            {move || error.get().map(|e| view! { <div class="form-error az-gap">{e}</div> })}
        </div>
        <div class="modal-actions pad">
            <button class="btn danger" disabled=move || running.get() on:click=move |_| confirming.set(true)><Icon name="power" size=15/>"Disconnect…"</button>
            <span class="az-foot"></span>
            <button class="btn" on:click=open_logs><Icon name="file" size=15/>"Tunnel logs"</button>
            <button class="btn" on:click=move |_| store.azure_network.set(None)>"Close"</button>
            <button class="btn primary" disabled=move || running.get() || !dirty.get() || problem.get().is_some() on:click=save>
                <Icon name="save" size=15/>{move || if saving.get() { "Saving…" } else { "Save changes" }}
            </button>
        </div>
    }
}
