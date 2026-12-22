//! Explicit opt-in: enrolls an existing, disposable Docker bridge on an Azure test relay.
use anyhow::{ensure, Context, Result};
use cd_engine::{azure, Engine};
use cd_models::{S2sRequest, TunnelState, WireGuardEnrollment};

#[tokio::test]
#[ignore = "requires an authorized Azure relay, Docker engine and a dedicated test bridge"]
async fn enroll_bridge() -> Result<()> {
    let id = std::env::var("CD_TEST_RELAY_ID")?;
    let network = std::env::var("CD_TEST_BRIDGE")?;
    let engine = Engine::connect("integration", &std::env::var("CD_TEST_ENGINE")?).await?;
    let ctx = azure::contexts().await.contexts.into_iter().find(|c| c.default).context("No default Az context")?;
    let arm = azure::Arm::new(&ctx.name).await?;
    let gw = arm.relays(&ctx.subscription_id).await?.into_iter().find(|g| g.gateway_id.eq_ignore_ascii_case(&id)).context("Relay not found")?;
    ensure!(gw.unusable.is_none(), "{:?}", gw.unusable);
    let r = gw.relay.context("Not a relay")?;
    ensure!(r.self_enroll, "Azure enrollment is not enabled");
    let request = S2sRequest {
        context: ctx.name,
        subscription_id: ctx.subscription_id,
        subscription_name: ctx.subscription_name,
        network: network.clone(),
        gateway_id: gw.gateway_id,
        dns_servers: vec![r.dns],
        remote_prefixes: gw.vnet_prefixes,
        wireguard: Some(WireGuardEnrollment { vm_id: r.vm_id, public_key: r.public_key, public_ip: gw.public_ip, username: String::new(), password: None }),
        ..Default::default()
    };
    engine.s2s_connect(&request, || ()).await?;
    let status = engine.s2s_status().await;
    let hub = status.hub_of(&network).context("Missing gateway after enrollment")?;
    ensure!(hub.state == TunnelState::Up && hub.dns_ready, "Missing handshake or DNS listener: {:?}", hub.state);
    println!("{}: {} attached, DNS ready", hub.container, hub.networks.len());
    Ok(())
}
