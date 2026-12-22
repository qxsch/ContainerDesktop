use super::*;
use anyhow::ensure;
use futures_util::{stream, StreamExt};

const COMPUTE_API: &str = "2024-11-01";

fn tag<'a>(vm: &'a Value, name: &str) -> Option<&'a str> {
    vm["tags"].as_object()?.iter().find(|(k, _)| k.eq_ignore_ascii_case(name))?.1.as_str()
}

fn tagged(vm: &Value) -> bool {
    tag(vm, "containerdesktop") == Some("wireguardrelay")
}

fn valid_key(key: &str) -> bool {
    base64::engine::general_purpose::STANDARD.decode(key).is_ok_and(|k| k.len() == 32 && k.iter().any(|&b| b != 0))
}

impl Arm {
    pub async fn relays(&self, subscription: &str) -> Result<Vec<AzHub>> {
        let path = format!("/subscriptions/{subscription}/providers/Microsoft.Compute/virtualMachines?api-version={COMPUTE_API}");
        let vms = self.list(&path).await?;
        let mut found = stream::iter(vms.into_iter().filter(tagged))
            .map(|vm| async move {
                let id = s(&vm["id"]);
                self.relay(&id, subscription).await.map_err(|e| anyhow!("{}: {e}", resource_name(&id)))
            })
            .buffer_unordered(6);
        let mut relays = Vec::new();
        let mut failures = Vec::new();
        while let Some(result) = found.next().await {
            match result {
                Ok(Some(r)) => relays.push(r),
                Ok(None) => (),
                Err(e) => failures.push(e.to_string()),
            }
        }
        if relays.is_empty() && !failures.is_empty() {
            return Err(anyhow!("{}", failures.join("; ")));
        }
        relays.sort_by_key(|h| (h.unusable.is_some(), h.name.to_lowercase()));
        Ok(relays)
    }

    pub async fn relay(&self, id: &str, subscription: &str) -> Result<Option<AzHub>> {
        let parts: Vec<_> = id.split('/').collect();
        ensure!(
            parts.len() == 9
                && id.to_lowercase().starts_with(&format!("/subscriptions/{}/resourcegroups/", subscription.to_lowercase()))
                && parts[5..8].join("/").eq_ignore_ascii_case("providers/Microsoft.Compute/virtualMachines")
                && !id.contains(['?', '#', '\\']),
            "Invalid relay resource ID"
        );
        let vm = self.get(&format!("{id}?api-version={COMPUTE_API}&$expand=instanceView")).await?;
        ensure!(tagged(&vm), "VM is not tagged containerdesktop=wireguardrelay");
        let props = &vm["properties"];
        let mut candidates = Vec::new();
        for link in props["networkProfile"]["networkInterfaces"].as_array().into_iter().flatten() {
            let nic = self.get(&format!("{}?api-version={NETWORK_API}", s(&link["id"]))).await?;
            for cfg in nic["properties"]["ipConfigurations"].as_array().into_iter().flatten() {
                let ip = &cfg["properties"];
                let Some(pip_id) = ip["publicIPAddress"]["id"].as_str() else { continue };
                let pip = self.get(&format!("{pip_id}?api-version={NETWORK_API}")).await?;
                let Some(public_ip) = pip["properties"]["ipAddress"].as_str().and_then(ipv4) else { continue };
                let subnet = s(&ip["subnet"]["id"]);
                let Some((vnet, _)) = subnet.rsplit_once("/subnets/") else { continue };
                let primary = link["properties"]["primary"] != false && ip["primary"] != false;
                let domain = s(&pip["properties"]["dnsSettings"]["fqdn"]);
                candidates.push((primary, public_ip, s(&ip["privateIPAddress"]), vnet.to_owned(), domain, nic["properties"]["enableIPForwarding"] == true));
            }
        }
        candidates.sort_by_key(|item| item.0);
        let Some((primary, public_ip, dns, vnet_id, enrollment_host, forwarding)) = candidates.pop() else { return Ok(None) };
        let vnet = self.get(&format!("{vnet_id}?api-version={NETWORK_API}")).await?;
        let ranges = strings(&vnet["properties"]["addressSpace"]["addressPrefixes"]).into_iter().filter(|p| Ipv4Net::parse(p).is_ok()).collect();
        let relay = WireGuardRelay {
            vm_id: s(&props["vmId"]),
            public_key: tag(&vm, "wgpublickey").unwrap_or_default().into(),
            pool: tag(&vm, "wgpool").unwrap_or_default().into(),
            self_enroll: tag(&vm, "wgcreateusers") == Some("true"),
            dns,
            enrollment_host,
        };
        let running = props["instanceView"]["statuses"].as_array().is_some_and(|a| a.iter().any(|v| v["code"] == "PowerState/running"));
        let unusable = if candidates.iter().any(|c| c.0 == primary) {
            Some("Ambiguous public endpoints. Specify a primary NIC and IP configuration.")
        } else if !running || props["provisioningState"] != "Succeeded" {
            Some("VM is not running or its power state is unavailable.")
        } else if !forwarding {
            Some("IP forwarding is disabled on the relay NIC.")
        } else if !valid_key(&relay.public_key) || relay.vm_id.is_empty() || Ipv4Net::parse(&relay.pool).is_err() {
            Some("Incomplete relay metadata. Run New-WireGuardRelay.ps1.")
        } else if !relay.self_enroll && relay.enrollment_host.is_empty() {
            Some("Enable self-enrollment or configure a public HTTPS enrollment hostname.")
        } else {
            None
        };
        Ok(Some(AzHub {
            gateway_id: id.to_owned(),
            name: s(&vm["name"]),
            resource_group: resource_group(id),
            location: s(&vm["location"]),
            sku: s(&props["hardwareProfile"]["vmSize"]),
            vnet_name: s(&vnet["name"]),
            vnet_id,
            vnet_prefixes: ranges,
            relay: Some(relay),
            public_ip,
            unusable: unusable.map(String::from),
            ..Default::default()
        }))
    }
}

const ENROLL_PS: &str = r#"
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
try {
  Import-Module Az.Accounts,Az.Compute -WarningAction SilentlyContinue
  $ctx = Select-AzContext -Name $env:CD_AZ_CONTEXT -Scope Process
  $ctx = Set-AzContext -SubscriptionId $env:CD_SUB -TenantId $ctx.Tenant.Id -Scope Process
  $script = 'set -eu
exec /usr/local/sbin/cd-wg-onboard "$action" "$prefix" "$pubkey"'
  $argsMap = @{action=$env:CD_OP; prefix=$env:CD_PREFIX; pubkey=$env:CD_PUBLIC}
  $result = Invoke-AzVMRunCommand -DefaultProfile $ctx -ResourceId $env:CD_VM -CommandId RunShellScript -ScriptString $script -Parameter $argsMap
  $text = $result.Value.Message -join "`n"
  if ($text -notmatch '(?m)^CD_PEER ([A-Za-z0-9+/]{43}=)\s*$') {
    if ($text -match 'Docker subnet already assigned') { throw 'This Docker subnet is assigned to another peer.' }
    throw 'Relay did not acknowledge enrollment. Check the installed helper and VM agent.'
  }
  @{key=$Matches[1]} | ConvertTo-Json -Compress
} catch { @{error=$_.Exception.Message} | ConvertTo-Json -Compress }
"#;

pub async fn change_peer(hub: &S2sHub, subnet: &str, key: &str, credentials: Option<&WireGuardEnrollment>, remove: bool) -> Result<()> {
    let relay = hub.relay.as_ref().ok_or_else(|| anyhow!("Not a WireGuard relay"))?;
    ensure!(valid_key(key) && valid_key(&relay.public_key), "Invalid WireGuard key");
    let prefix = Ipv4Net::parse(subnet).map_err(|e| anyhow!(e))?;
    let pool = Ipv4Net::parse(&relay.pool).map_err(|e| anyhow!(e))?;
    ensure!(prefix.len >= pool.len && prefix.overlaps(&pool), "Choose a Docker subnet inside {}", relay.pool);
    let response = if let Some((user, pass)) = credentials.and_then(|c| c.password.as_ref().map(|p| (&c.username, p))) {
        ensure!(!remove && !user.is_empty() && !pass.is_empty(), "Enter the relay username and invitation password");
        let host = &relay.enrollment_host;
        ensure!(host.ends_with(".cloudapp.azure.com") && host.bytes().all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b)), "Invalid enrollment host");
        let body = json!({"username":user, "password":pass, "key":key, "prefix":subnet});
        let resp = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(20))
            .build()?
            .post(format!("https://{host}/enroll"))
            .header("Content-Type", "application/json")
            .body(serde_json::to_vec(&body)?)
            .send()
            .await?;
        ensure!(resp.status().as_u16() == 200, "Relay enrollment failed ({}). Check your invitation and subnet.", resp.status());
        resp.text().await?
    } else {
        ensure!(relay.self_enroll, "This relay does not allow Azure self-enrollment");
        let shell = az_shell().lock().unwrap().clone().ok_or_else(|| anyhow!("Sign in with Az PowerShell"))?;
        let params = [
            ("CD_AZ_CONTEXT", hub.context.as_str()),
            ("CD_SUB", &hub.subscription_id),
            ("CD_VM", &hub.gateway_id),
            ("CD_OP", if remove { "remove" } else { "add" }),
            ("CD_PREFIX", subnet),
            ("CD_PUBLIC", key),
        ];
        let v = run_ps(&shell, ENROLL_PS, &params, Duration::from_secs(240)).await?;
        if let Some(e) = v["error"].as_str() {
            return Err(anyhow!("Azure relay command: {e}"));
        }
        s(&v["key"])
    };
    ensure!(response.trim() == relay.public_key, "Relay identity changed. Refresh the relay list.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_discovery_requires_exact_vm_tag_values() {
        assert!(tagged(&json!({"tags":{"ContainerDesktop":"wireguardrelay"}})));
        assert!(!tagged(&json!({"tags":{"containerdesktop":"WireGuardRelay"}})));
        assert!(!tagged(&json!({"tags":{"wgcreateusers":"true"}})));
    }
}
