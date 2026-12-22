//! Demo backend for the Azure site-to-site feature: two signed-in accounts, a few gateways and a
//! tunnel whose progress is simulated with timers.

use crate::demo::{arg_str, emit, ok};
use cd_models::*;
use serde_json::Value;
use std::cell::RefCell;
use std::time::Duration;

const SUB_PROD: &str = "6f1c2d3e-4b5a-4c7d-9e8f-0a1b2c3d4e5f";
const SUB_DEV: &str = "0b9a8c7d-6e5f-4a3b-8c2d-1e0f9a8b7c6d";
const SUB_EMPTY: &str = "dc7a0f07-2f59-4b6a-a255-3b5d9ef0ae8a";
const POLICY_BASED: &str = "Policy-based gateways (IKEv1, one tunnel) are not supported. Any route-based gateway works, Basic included.";
const UPDATING: &str = "The gateway is not ready yet (Updating).";

fn gateway_id(sub: &str, rg: &str, name: &str) -> String {
    format!("/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Network/virtualNetworkGateways/{name}")
}

fn hub(sub: &str, rg: &str, name: &str, sku: &str, vnet: &str, prefixes: &[&str], peered: &[&str], ip: &str, unusable: Option<&str>) -> AzHub {
    AzHub {
        gateway_id: gateway_id(sub, rg, name),
        name: name.into(),
        resource_group: rg.into(),
        location: "switzerlandnorth".into(),
        sku: sku.into(),
        vpn_type: if unusable == Some(POLICY_BASED) { "PolicyBased".into() } else { "RouteBased".into() },
        provisioning_state: if unusable == Some(UPDATING) { "Updating".into() } else { "Succeeded".into() },
        public_ip: ip.into(),
        vnet_name: vnet.into(),
        vnet_prefixes: prefixes.iter().map(|s| s.to_string()).collect(),
        peered_prefixes: peered.iter().map(|s| s.to_string()).collect(),
        unusable: unusable.map(str::to_string),
        vnet_id: format!("{sub}/{rg}/{vnet}"),
        relay: None,
    }
}

fn hubs_of(sub: &str) -> Vec<AzHub> {
    if sub == SUB_PROD {
        vec![
            hub(sub, "container-hub", "vgw-hub", "Basic", "vnet-hub", &["10.100.0.0/22"],             &["10.110.0.0/16"], "198.51.100.10", None),
                        hub(sub, "network-legacy", "vgw-legacy", "Basic", "vnet-legacy", &["10.20.0.0/16"], &[], "198.51.100.31", Some(POLICY_BASED)),
        ]
    } else {
        vec![
            hub(sub, "rg-dev-network", "vgw-dev", "VpnGw1AZ", "vnet-dev", &["10.60.0.0/20"], &[], "198.51.100.18", None),
            hub(sub, "rg-staging", "vgw-staging", "VpnGw2AZ", "vnet-staging", &["10.70.0.0/20"], &[], "", Some(UPDATING)),
        ]
    }
}

fn demo_relay(sub: &str) -> AzHub {
    let mut h = hub(sub, "hubtest", "cd-wg-relay", "Standard_B2ts_v2", "vnet-dev", &["10.74.0.0/16"], &[], "203.0.113.18", None);
    h.gateway_id = format!("/subscriptions/{sub}/resourceGroups/hubtest/providers/Microsoft.Compute/virtualMachines/cd-wg-relay");
    h.relay = Some(WireGuardRelay {
        dns: "10.74.0.4".into(),
        pool: "172.18.0.0/16".into(),
        self_enroll: true,
        enrollment_host: "demo.example.com".into(),
        ..Default::default()
    });
    h
}

fn joined(e: &AzHub, sub_name: &str, context: &str, network: S2sNetwork, prefixes: Vec<String>, public_ip: &str) -> S2sHub {
    S2sHub {
        container: format!("cd-s2s-{}", e.vnet_name),
        vnet_id: e.vnet_id.clone(),
        relay: e.relay.clone(),
        dns_ready: !network.dns_servers.is_empty(),
        gateway_id: e.gateway_id.clone(),
        hub_name: e.name.clone(),
        vnet_name: e.vnet_name.clone(),
        resource_group: e.resource_group.clone(),
        location: e.location.clone(),
        gateway_ip: e.public_ip.clone(),
        context: context.into(),
        subscription_id: e.gateway_id.split('/').nth(2).unwrap_or_default().into(),
        subscription_name: sub_name.into(),
        public_ip: public_ip.into(),
        local_gateway_name: format!("lng-cd-demo-pc-{}", e.name),
        connection_name: format!("cn-cd-demo-pc-{}", e.name),
        networks: vec![network],
        remote_prefixes: prefixes,
        state: TunnelState::Up,
        established: Some(3 * 3600 + 17 * 60),
        bytes_in: 48_300_000,
        bytes_out: 6_900_000,
        trouble: Trouble::None,
        retry: 0,
        retries: 3,
    }
}

/// How a tunnel that Azure does not answer at first goes on: state, trouble and retry per step.
type Script = &'static [(TunnelState, Trouble, u32)];

const RETRIES_THEN_UP: Script = &[
    (TunnelState::Connecting, Trouble::None, 0),
    (TunnelState::Connecting, Trouble::NoAnswer, 1),
    (TunnelState::Up, Trouble::None, 1),
];
const RETRIES_THEN_GIVE_UP: Script = &[
    (TunnelState::Connecting, Trouble::None, 0),
    (TunnelState::Connecting, Trouble::NoAnswer, 1),
    (TunnelState::Connecting, Trouble::NoAnswer, 2),
    (TunnelState::Connecting, Trouble::NoAnswer, 3),
    (TunnelState::Connecting, Trouble::GaveUp, 3),
];

/// Plays a script on one gateway, a step every few seconds.
fn play(gateway_id: String, script: Script, i: usize) {
    let Some(&(state, trouble, retry)) = script.get(i) else { return };
    publish(|st| {
        if let Some(h) = st.hubs.iter_mut().find(|h| h.gateway_id.eq_ignore_ascii_case(&gateway_id)) {
            h.state = state;
            h.trouble = trouble;
            h.retry = retry;
            h.retries = 3;
            h.established = (state == TunnelState::Up).then_some(0);
        }
        let finished = state == TunnelState::Up || trouble == Trouble::GaveUp;
        st.progress = (!finished).then(|| match retry {
            0 => "Waiting for Azure to answer".to_string(),
            n => format!("Azure did not answer: starting over with a new connection (retry {n} of 3)"),
        });
    });
    leptos::prelude::set_timeout(move || play(gateway_id, script, i + 1), Duration::from_millis(3000));
}

thread_local! {
    static S: RefCell<Option<S2sStatus>> = const { RefCell::new(None) };
}

fn initial() -> S2sStatus {
    let gw = &hubs_of(SUB_PROD)[0];
    let net = S2sNetwork { name: "monitoring_default".into(), subnet: "172.19.0.0/16".into(), gateway: "172.19.0.1".into(), dns_servers: vec!["10.100.2.4".into()], ..Default::default() };
    S2sStatus {
        hubs: vec![joined(gw, "Contoso Production", "marco@contoso.com", net, vec!["10.100.0.0/22".into(), "10.110.0.0/16".into()], "203.0.113.70")],
        running: true,
        progress: None,
        error: None,
    }
}

fn s<R>(f: impl FnOnce(&mut S2sStatus) -> R) -> R {
    S.with(|cell| f(cell.borrow_mut().get_or_insert_with(initial)))
}

fn publish(f: impl FnOnce(&mut S2sStatus)) {
    let status = s(|st| {
        f(st);
        st.clone()
    });
    emit(events::S2S, &status);
}

/// Runs the steps one after another, then `done`.
fn simulate(steps: &'static [&'static str], done: impl FnOnce(&mut S2sStatus) + 'static) {
    fn next(i: usize, steps: &'static [&'static str], done: Box<dyn FnOnce(&mut S2sStatus)>) {
        if i == steps.len() {
            publish(|st| {
                st.progress = None;
                done(st);
            });
            return;
        }
        publish(|st| st.progress = Some(steps[i].into()));
        leptos::prelude::set_timeout(move || next(i + 1, steps, done), Duration::from_millis(1100));
    }
    next(0, steps, Box::new(done));
}

fn parse<T: serde::de::DeserializeOwned>(args: &Value, key: &str) -> Result<T, String> {
    serde_json::from_value(args.get(key).cloned().unwrap_or(Value::Null)).map_err(|e| e.to_string())
}

fn busy() -> Result<(), String> {
    if s(|st| st.progress.is_some()) {
        return Err("Another Azure change is still running.".into());
    }
    Ok(())
}

pub fn handle(cmd: &str, args: &Value) -> Result<String, String> {
    match cmd {
        "az_contexts" => ok(AzContexts {
            contexts: vec![
                AzContext {
                    name: "Contoso Production (6f1c2d3e-…) - marco@contoso.com".into(),
                    account: "marco@contoso.com".into(),
                    tenant: "contoso.onmicrosoft.com".into(),
                    subscription_id: SUB_PROD.into(),
                    subscription_name: "Contoso Production".into(),
                    default: true,
                },
                AzContext {
                    name: "Contoso Dev/Test (0b9a8c7d-…) - marco@contoso.com".into(),
                    account: "marco@contoso.com".into(),
                    tenant: "contoso.onmicrosoft.com".into(),
                    subscription_id: SUB_DEV.into(),
                    subscription_name: "Contoso Dev/Test".into(),
                    default: false,
                },
            ],
            problem: None,
        }),
        "az_open_shell" => ok(()),
        "az_subscriptions" => ok(vec![
            AzSubscription { id: SUB_PROD.into(), name: "Contoso Production".into(), state: "Enabled".into() },
            AzSubscription { id: SUB_DEV.into(), name: "Contoso Dev/Test".into(), state: "Enabled".into() },
            AzSubscription { id: SUB_EMPTY.into(), name: "Contoso Sandbox".into(), state: "Enabled".into() },
            AzSubscription { id: "9d8c7b6a-0000-4000-8000-000000000000".into(), name: "Old sandbox".into(), state: "Disabled".into() },
        ]),
        "az_hubs" | "az_relays" if arg_str(args, "subscription_id") == SUB_EMPTY => ok(Vec::<AzHub>::new()),
        "az_hubs" => ok(hubs_of(&arg_str(args, "subscription_id"))),
        "az_relays" => ok(vec![demo_relay(&arg_str(args, "subscription_id"))]),
        "s2s_public_ip" => ok(S2sPublicIp { address: "203.0.113.70".into(), seen: vec!["203.0.113.70".into(), "203.0.113.68".into()] }),
        "s2s_status" => ok(s(|st| st.clone())),
        "s2s_connect" => {
            busy()?;
            let request: S2sRequest = parse(args, "request")?;
            let gw = [SUB_PROD, SUB_DEV]
                .iter()
                .flat_map(|sub| hubs_of(sub))
                .chain([demo_relay(&request.subscription_id)])
                .find(|h| h.gateway_id.eq_ignore_ascii_case(&request.gateway_id))
                .ok_or("The gateway no longer exists.")?;
            let subnet = crate::demo::with(|d| d.networks.iter().find(|n| n.name == request.network).map(|n| n.subnet.clone())).unwrap_or_default();
            let gateway = crate::demo::with(|d| d.networks.iter().find(|n| n.name == request.network).map(|n| n.gateway.clone())).unwrap_or_default();
            let network = S2sNetwork { name: request.network.clone(), subnet, gateway, dns_servers: request.dns_servers.clone(), ..Default::default() };
            let first = s(|st| !st.hubs.iter().any(|h| h.gateway_id.eq_ignore_ascii_case(&gw.gateway_id)));
            let steps: &'static [&'static str] = if gw.relay.is_some() {
                &["Enrolling this Docker subnet on the relay", "Applying routing and DNS"]
            } else if first {
                &["Signing in to Azure", "Reading the gateway", "Creating the local network gateway", "Creating the connection", "Starting the tunnel", "Waiting for Azure to answer"]
            } else {
                &["Signing in to Azure", "Updating the local network gateway", "Starting the tunnel"]
            };
            simulate(steps, move |st| {
                st.running = true;
                st.error = None;
                match st.hubs.iter_mut().find(|h| h.gateway_id.eq_ignore_ascii_case(&gw.gateway_id)) {
                    Some(h) => {
                        h.networks.push(network);
                        h.remote_prefixes = request.remote_prefixes;
                        h.public_ip = request.public_ip;
                    }
                    None => {
                        let mut h = joined(&gw, &request.subscription_name, &request.context, network, request.remote_prefixes, &request.public_ip);
                        if gw.relay.is_some() { st.hubs.push(h); return; }
                        h.state = TunnelState::Connecting;
                        h.established = None;
                        h.bytes_in = 0;
                        h.bytes_out = 0;
                        let id = h.gateway_id.clone();
                        st.hubs.push(h);
                        st.progress = Some("Waiting for Azure to answer".into());
                        leptos::prelude::set_timeout(move || play(id, RETRIES_THEN_GIVE_UP, 0), Duration::from_millis(50));
                    }
                }
            });
            ok(())
        }
        "s2s_restart" => {
            busy()?;
            simulate(&["Restarting the tunnel"], |st| {
                for h in st.hubs.iter_mut().filter(|h| h.state != TunnelState::Up) {
                    h.state = TunnelState::Connecting;
                    h.trouble = Trouble::None;
                    h.retry = 0;
                    h.established = None;
                    let id = h.gateway_id.clone();
                    st.progress = Some("Waiting for Azure to answer".into());
                    leptos::prelude::set_timeout(move || play(id, RETRIES_THEN_UP, 0), Duration::from_millis(50));
                }
            });
            ok(())
        }
        "s2s_update" => {
            busy()?;
            let update: S2sUpdate = parse(args, "update")?;
            simulate(&["Signing in to Azure", "Updating the local network gateway", "Restarting the tunnel"], move |st| {
                if let Some(h) = st.hubs.iter_mut().find(|h| h.networks.iter().any(|n| n.name == update.network)) {
                    h.remote_prefixes = update.remote_prefixes;
                    h.public_ip = update.public_ip;
                    if let Some(n) = h.networks.iter_mut().find(|n| n.name == update.network) {
                        n.dns_servers = update.dns_servers;
                    }
                }
            });
            ok(())
        }
        "s2s_disconnect" => {
            busy()?;
            let network = arg_str(args, "network");
            let update_azure = args.get("update_azure").and_then(Value::as_bool).unwrap_or(true);
            let last = s(|st| st.hub_of(&network).is_some_and(|h| h.networks.len() == 1));
            let steps: &'static [&'static str] = match (last, update_azure) {
                (true, true) => &["Signing in to Azure", "Deleting the connection", "Deleting the local network gateway", "Removing the tunnel"],
                (true, false) => &["Removing the tunnel"],
                (false, true) => &["Signing in to Azure", "Updating the local network gateway", "Restarting the tunnel"],
                (false, false) => &["Restarting the tunnel"],
            };
            simulate(steps, move |st| {
                for h in &mut st.hubs {
                    h.networks.retain(|n| n.name != network);
                }
                st.hubs.retain(|h| !h.networks.is_empty());
                st.running = !st.hubs.is_empty();
            });
            ok(())
        }
        _ => unreachable!(),
    }
}
