//! Azure for the site-to-site VPN. Sign-in stays with the Az PowerShell module: the app asks it
//! for short-lived Azure Resource Manager tokens of the chosen context (process scope, so the
//! user's default context is untouched). Discovery uses ARM. VPN Gateway manages a local network
//! gateway and connection; WireGuard enrollment uses Az.Compute or a relay invitation.

use anyhow::{anyhow, Result};
use base64::Engine as _;
use cd_models::*;
use futures_util::future::join_all;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::process::Command;

const ARM: &str = "https://management.azure.com";
const NETWORK_API: &str = "2024-05-01";
mod wireguard;
pub(crate) use wireguard::change_peer;
/// Tag on everything the app creates in Azure.
pub const CREATED_BY: &str = "ContainerDesktop";

// ---- PowerShell ----

fn on_path(exe: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?).map(|d| d.join(exe)).find(|p| p.is_file())
}

/// PowerShell 7 first, Windows PowerShell second.
fn powershells() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if cfg!(windows) {
        let var = |k: &str| std::env::var_os(k).map(PathBuf::from);
        if let Some(p) = on_path("pwsh.exe").or_else(|| var("ProgramFiles").map(|pf| pf.join(r"PowerShell\7\pwsh.exe")).filter(|p| p.is_file())) {
            out.push(p);
        }
        if let Some(p) = on_path("powershell.exe").or_else(|| {
            var("SystemRoot").map(|r| r.join(r"System32\WindowsPowerShell\v1.0\powershell.exe")).filter(|p| p.is_file())
        }) {
            out.push(p);
        }
    } else if let Some(p) = on_path("pwsh") {
        out.push(p);
    }
    out
}

/// The PowerShell that has the Az module, once found.
fn az_shell() -> &'static Mutex<Option<PathBuf>> {
    static SHELL: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
    SHELL.get_or_init(|| Mutex::new(None))
}

/// Runs a script hidden and returns the last JSON object it printed. Scripts report their own
/// failures as `{"error": "..."}`.
async fn run_ps(exe: &Path, script: &str, env: &[(&str, &str)], timeout: Duration) -> Result<Value> {
    let utf16: Vec<u8> = script.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let encoded = base64::engine::general_purpose::STANDARD.encode(utf16);
    let mut cmd = Command::new(exe);
    cmd.args(["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &encoded])
        .kill_on_drop(true);
    for (k, v) in env {
        cmd.env(k, v);
    }
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    let out = tokio::time::timeout(timeout, cmd.output())
        .await
        .map_err(|_| anyhow!("PowerShell did not answer in time"))??;
    let stdout = String::from_utf8_lossy(&out.stdout);
    stdout
        .lines()
        .rev()
        .find_map(|l| serde_json::from_str::<Value>(l.trim()).ok().filter(Value::is_object))
        .ok_or_else(|| {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            anyhow!("{}", if err.is_empty() { "PowerShell gave no answer".to_string() } else { err })
        })
}

const CONTEXTS_PS: &str = r#"
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
try {
  if (-not (Get-Module -ListAvailable -Name Az.Accounts)) { '{"az":false}'; exit 0 }
  Import-Module Az.Accounts -WarningAction SilentlyContinue | Out-Null
  $current = Get-AzContext -ErrorAction SilentlyContinue
  $list = @(Get-AzContext -ListAvailable -ErrorAction SilentlyContinue | ForEach-Object {
    [ordered]@{
      name = "$($_.Name)"; account = "$($_.Account.Id)"; tenant = "$($_.Tenant.Id)"
      subscription_id = "$($_.Subscription.Id)"; subscription_name = "$($_.Subscription.Name)"
      default = [bool]($current -and $_.Name -eq $current.Name)
    }
  })
  @{ az = $true; contexts = $list } | ConvertTo-Json -Depth 4 -Compress
} catch { @{ error = $_.Exception.Message } | ConvertTo-Json -Compress }
"#;

const TOKEN_PS: &str = r#"
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
try {
  Import-Module Az.Accounts -WarningAction SilentlyContinue | Out-Null
  $null = Select-AzContext -Name $env:CD_AZ_CONTEXT -Scope Process
  try { $t = Get-AzAccessToken -ResourceUrl 'https://management.azure.com/' -AsSecureString -WarningAction SilentlyContinue }
  catch [System.Management.Automation.ParameterBindingException] { $t = Get-AzAccessToken -ResourceUrl 'https://management.azure.com/' -WarningAction SilentlyContinue }
  $token = $t.Token
  if ($token -is [securestring]) { $token = [System.Net.NetworkCredential]::new('', $token).Password }
  @{ token = $token; expires = $t.ExpiresOn.ToUnixTimeSeconds() } | ConvertTo-Json -Compress
} catch { @{ error = $_.Exception.Message } | ConvertTo-Json -Compress }
"#;

/// The signed-in Az PowerShell contexts, or why there are none.
pub async fn contexts() -> AzContexts {
    let shells = powershells();
    if shells.is_empty() {
        return AzContexts { contexts: Vec::new(), problem: Some(AzProblem::NoPowerShell) };
    }
    let mut ran = false;
    let mut failure = None;
    for exe in shells {
        let v = match run_ps(&exe, CONTEXTS_PS, &[], Duration::from_secs(60)).await {
            Ok(v) => v,
            Err(e) => {
                failure = Some(e.to_string());
                continue;
            }
        };
        ran = true;
        if v.get("az").and_then(Value::as_bool) == Some(false) {
            continue;
        }
        if let Some(err) = v.get("error").and_then(Value::as_str) {
            return AzContexts { contexts: Vec::new(), problem: Some(AzProblem::Failed(err.to_string())) };
        }
        *az_shell().lock().unwrap() = Some(exe);
        let mut contexts: Vec<AzContext> = serde_json::from_value(v.get("contexts").cloned().unwrap_or(Value::Null)).unwrap_or_default();
        contexts.sort_by(|a, b| b.default.cmp(&a.default).then(a.account.cmp(&b.account)).then(a.name.cmp(&b.name)));
        let problem = contexts.is_empty().then_some(AzProblem::NoContexts);
        return AzContexts { contexts, problem };
    }
    let problem = if ran {
        AzProblem::NoAzModule
    } else {
        failure.map(AzProblem::Failed).unwrap_or(AzProblem::NoPowerShell)
    };
    AzContexts { contexts: Vec::new(), problem: Some(problem) }
}

/// Opens a visible PowerShell window that signs in (`Connect-AzAccount`) or installs the Az
/// module for the current user, so the user sees and answers its prompts.
pub fn open_shell(install: bool) -> Result<()> {
    let exe = powershells().into_iter().next().ok_or_else(|| anyhow!("PowerShell is not installed"))?;
    let script = if install {
        "Write-Host 'Installing the Az PowerShell module for the current user...'; Install-Module Az -Scope CurrentUser -Repository PSGallery; Write-Host 'Done. Sign in with Connect-AzAccount, then refresh Container Desktop.'"
    } else {
        "Connect-AzAccount; Write-Host 'Signed in. Return to Container Desktop and refresh.'"
    };
    #[cfg(target_os = "macos")]
    {
        let command = format!("{} -NoLogo -NoExit -Command {}", crate::platform::shell_quote(&exe.to_string_lossy()), crate::platform::shell_quote(script));
        crate::platform::open_terminal(&command).map_err(|e| anyhow!("could not open Terminal: {e}"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let mut cmd = std::process::Command::new(exe);
        cmd.args(["-NoLogo", "-NoExit", "-Command", script]);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0000_0010); // CREATE_NEW_CONSOLE
        }
        cmd.spawn().map_err(|e| anyhow!("could not open PowerShell: {e}"))?;
        Ok(())
    }
}

/// Runs a script with the PowerShell that has the Az module; `{"error": ...}` becomes an error.
pub(crate) async fn run_az(script: &str, env: &[(&str, &str)], timeout: Duration) -> Result<Value> {
    let known = az_shell().lock().unwrap().clone();
    let shell = match known {
        Some(s) => s,
        None => {
            contexts().await;
            az_shell().lock().unwrap().clone().ok_or_else(|| anyhow!("the Az PowerShell module is not installed"))?
        }
    };
    let v = run_ps(&shell, script, env, timeout).await?;
    match v.get("error").and_then(Value::as_str) {
        Some(err) => Err(anyhow!("{err}")),
        None => Ok(v),
    }
}

fn token_cache() -> &'static Mutex<HashMap<String, (String, u64)>> {
    static CACHE: OnceLock<Mutex<HashMap<String, (String, u64)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or_default()
}

/// An ARM token of a context, cached until five minutes before it expires.
async fn token(context: &str) -> Result<String> {
    if let Some((token, expires)) = token_cache().lock().unwrap().get(context).cloned() {
        if expires > now_secs() + 300 {
            return Ok(token);
        }
    }
    let known = az_shell().lock().unwrap().clone();
    let shell = match known {
        Some(s) => s,
        None => {
            contexts().await;
            az_shell().lock().unwrap().clone().ok_or_else(|| anyhow!("the Az PowerShell module is not installed"))?
        }
    };
    let v = run_ps(&shell, TOKEN_PS, &[("CD_AZ_CONTEXT", context)], Duration::from_secs(90)).await?;
    if let Some(err) = v.get("error").and_then(Value::as_str) {
        return Err(anyhow!("Azure sign-in failed: {err} Sign in again with Connect-AzAccount."));
    }
    let token = v.get("token").and_then(Value::as_str).filter(|t| !t.is_empty()).ok_or_else(|| anyhow!("Az PowerShell returned no token"))?;
    let expires = v.get("expires").and_then(Value::as_u64).unwrap_or(now_secs() + 1800);
    token_cache().lock().unwrap().insert(context.to_string(), (token.to_string(), expires));
    Ok(token.to_string())
}

// ---- ARM ----

fn s(v: &Value) -> String {
    v.as_str().unwrap_or_default().to_string()
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default()
}

/// The resource group in an Azure resource ID.
pub fn resource_group(id: &str) -> String {
    let parts: Vec<&str> = id.split('/').collect();
    parts
        .iter()
        .position(|p| p.eq_ignore_ascii_case("resourceGroups"))
        .and_then(|i| parts.get(i + 1))
        .map(|s| s.to_string())
        .unwrap_or_default()
}

pub(crate) fn encode_query(v: &str) -> String {
    v.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// The Azure objects that represent this machine at one gateway: `lng-cd-<machine>-<gateway>`
/// and `cn-cd-<machine>-<gateway>`, in the gateway's resource group.
pub fn join_names(gateway: &str) -> (String, String) {
    let machine = std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_else(|_| "machine".to_string());
    let clean = |t: &str, max: usize| -> String {
        let s: String = t.to_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
        s.trim_matches('-').chars().take(max).collect()
    };
    let suffix = format!("{}-{}", clean(&machine, 30), clean(gateway, 40));
    (format!("lng-cd-{suffix}"), format!("cn-cd-{suffix}"))
}

pub struct Arm {
    http: reqwest::Client,
    token: String,
}

impl Arm {
    /// Signs in with a context through Az PowerShell.
    pub async fn new(context: &str) -> Result<Self> {
        let token = token(context).await?;
        let http = reqwest::Client::builder().timeout(Duration::from_secs(60)).build()?;
        Ok(Self { http, token })
    }

    async fn send(&self, method: reqwest::Method, path: &str, body: Option<&Value>) -> Result<(u16, Value)> {
        let url = if path.starts_with("https://") { path.to_string() } else { format!("{ARM}{path}") };
        let mut req = self.http.request(method, &url).bearer_auth(&self.token);
        if let Some(body) = body {
            req = req.header("Content-Type", "application/json").body(serde_json::to_vec(body)?);
        }
        let resp = req.send().await.map_err(|e| anyhow!("could not reach Azure: {e}"))?;
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        let value = serde_json::from_str(&text).unwrap_or(Value::Null);
        Ok((status, value))
    }

    fn failure(status: u16, body: &Value) -> anyhow::Error {
        let message = body["error"]["message"].as_str().unwrap_or("no details");
        let code = body["error"]["code"].as_str().unwrap_or("");
        match status {
            401 => anyhow!("Azure rejected the sign-in ({code}). Sign in again with Connect-AzAccount."),
            403 => anyhow!("This account may not do that in Azure: {message}"),
            _ if code.is_empty() => anyhow!("Azure answered {status}: {message}"),
            _ => anyhow!("Azure answered {status}: {message} ({code})"),
        }
    }

    async fn get(&self, path: &str) -> Result<Value> {
        match self.send(reqwest::Method::GET, path, None).await? {
            (200, v) => Ok(v),
            (status, v) => Err(Self::failure(status, &v)),
        }
    }

    async fn get_opt(&self, path: &str) -> Result<Option<Value>> {
        match self.send(reqwest::Method::GET, path, None).await? {
            (200, v) => Ok(Some(v)),
            (404, _) => Ok(None),
            (status, v) => Err(Self::failure(status, &v)),
        }
    }

    async fn put(&self, path: &str, body: &Value) -> Result<Value> {
        match self.send(reqwest::Method::PUT, path, Some(body)).await? {
            (200 | 201 | 202, v) => Ok(v),
            (status, v) => Err(Self::failure(status, &v)),
        }
    }

    async fn delete(&self, path: &str) -> Result<()> {
        match self.send(reqwest::Method::DELETE, path, None).await? {
            (200 | 202 | 204 | 404, _) => Ok(()),
            (status, v) => Err(Self::failure(status, &v)),
        }
    }

    /// Every item of a list, following `nextLink`.
    async fn list(&self, path: &str) -> Result<Vec<Value>> {
        let mut out = Vec::new();
        let mut next = Some(path.to_string());
        while let Some(url) = next {
            let v = self.get(&url).await?;
            out.extend(v["value"].as_array().cloned().unwrap_or_default());
            next = v["nextLink"].as_str().map(str::to_string);
        }
        Ok(out)
    }

    pub async fn subscriptions(&self) -> Result<Vec<AzSubscription>> {
        let mut subs: Vec<AzSubscription> = self
            .list("/subscriptions?api-version=2022-12-01")
            .await?
            .iter()
            .map(|v| AzSubscription { id: s(&v["subscriptionId"]), name: s(&v["displayName"]), state: s(&v["state"]) })
            .collect();
        subs.sort_by(|a, b| (a.state != "Enabled").cmp(&(b.state != "Enabled")).then(a.name.to_lowercase().cmp(&b.name.to_lowercase())));
        Ok(subs)
    }

    /// The VPN gateways of a subscription.
    pub async fn hubs(&self, subscription: &str) -> Result<Vec<AzHub>> {
        let filter = encode_query("resourceType eq 'Microsoft.Network/virtualNetworkGateways'");
        let ids: Vec<String> = self
            .list(&format!("/subscriptions/{subscription}/resources?api-version=2021-04-01&$filter={filter}"))
            .await?
            .iter()
            .map(|r| s(&r["id"]))
            .filter(|id| !id.is_empty())
            .collect();
        let found = join_all(ids.iter().map(|id| self.hub(id))).await;
        let mut hubs: Vec<AzHub> = Vec::new();
        for (id, result) in ids.iter().zip(found) {
            match result {
                Ok(Some(hub)) => hubs.push(hub),
                Ok(None) => {}
                Err(e) => hubs.push(AzHub {
                    gateway_id: id.clone(),
                    name: resource_name(id).to_string(),
                    resource_group: resource_group(id),
                    unusable: Some(e.to_string()),
                    ..Default::default()
                }),
            }
        }
        hubs.sort_by(|a, b| a.unusable.is_some().cmp(&b.unusable.is_some()).then(a.name.to_lowercase().cmp(&b.name.to_lowercase())));
        Ok(hubs)
    }

    /// One VPN gateway with its public address and network; `None` for other gateway kinds.
    pub async fn hub(&self, gateway_id: &str) -> Result<Option<AzHub>> {
        let gw = self.get(&format!("{gateway_id}?api-version={NETWORK_API}")).await?;
        let p = &gw["properties"];
        if p["gatewayType"].as_str() != Some("Vpn") {
            return Ok(None);
        }
        let mut hub = AzHub {
            gateway_id: s(&gw["id"]),
            name: s(&gw["name"]),
            resource_group: resource_group(gateway_id),
            location: s(&gw["location"]),
            sku: s(&p["sku"]["name"]),
            vpn_type: s(&p["vpnType"]),
            provisioning_state: s(&p["provisioningState"]),
            ..Default::default()
        };
        let ip_config = &p["ipConfigurations"][0]["properties"];
        if let Some(pip) = ip_config["publicIPAddress"]["id"].as_str() {
            if let Ok(v) = self.get(&format!("{pip}?api-version={NETWORK_API}")).await {
                hub.public_ip = s(&v["properties"]["ipAddress"]);
            }
        }
        if let Some((vnet_id, _)) = ip_config["subnet"]["id"].as_str().and_then(|id| id.split_once("/subnets/")) {
            hub.vnet_id = vnet_id.to_string();
            if let Ok(vnet) = self.get(&format!("{vnet_id}?api-version={NETWORK_API}")).await {
                hub.vnet_name = s(&vnet["name"]);
                hub.vnet_prefixes = strings(&vnet["properties"]["addressSpace"]["addressPrefixes"]);
                for peering in vnet["properties"]["virtualNetworkPeerings"].as_array().cloned().unwrap_or_default() {
                    let pp = &peering["properties"];
                    if pp["allowGatewayTransit"].as_bool() == Some(true) && pp["peeringState"].as_str() == Some("Connected") {
                        hub.peered_prefixes.extend(strings(&pp["remoteAddressSpace"]["addressPrefixes"]));
                    }
                }
            }
        }
        hub.unusable = if hub.vpn_type != "RouteBased" {
            Some("Policy-based gateways (IKEv1, one tunnel) are not supported. Any route-based gateway works, Basic included.".to_string())
        } else if hub.provisioning_state != "Succeeded" {
            Some(format!("The gateway is not ready yet ({}).", hub.provisioning_state))
        } else if hub.public_ip.is_empty() {
            Some("The gateway has no public IP address yet.".to_string())
        } else {
            None
        };
        Ok(Some(hub))
    }

    fn local_gateway_id(hub: &S2sHub) -> String {
        format!(
            "/subscriptions/{}/resourceGroups/{}/providers/Microsoft.Network/localNetworkGateways/{}",
            hub.subscription_id, hub.resource_group, hub.local_gateway_name
        )
    }

    fn connection_id(hub: &S2sHub) -> String {
        format!(
            "/subscriptions/{}/resourceGroups/{}/providers/Microsoft.Network/connections/{}",
            hub.subscription_id, hub.resource_group, hub.connection_name
        )
    }

    /// Waits until a resource has finished provisioning.
    async fn wait_provisioned(&self, id: &str) -> Result<()> {
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(900) {
            let v = self.get(&format!("{id}?api-version={NETWORK_API}")).await?;
            match v["properties"]["provisioningState"].as_str() {
                Some("Succeeded") => return Ok(()),
                Some("Failed") => return Err(anyhow!("Azure could not set up {}", resource_name(id))),
                _ => tokio::time::sleep(Duration::from_secs(4)).await,
            }
        }
        Err(anyhow!("Azure is still working on {}; try again in a few minutes", resource_name(id)))
    }

    async fn wait_gone(&self, id: &str) -> Result<()> {
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(900) {
            if self.get_opt(&format!("{id}?api-version={NETWORK_API}")).await?.is_none() {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_secs(4)).await;
        }
        Err(anyhow!("Azure is still removing {}", resource_name(id)))
    }

    /// Creates or updates the local network gateway: this machine's public address and the
    /// Docker subnets behind it.
    pub async fn put_local_gateway(&self, hub: &S2sHub, subnets: &[String]) -> Result<()> {
        let id = Self::local_gateway_id(hub);
        let body = json!({
            "location": hub.location,
            "tags": { "createdBy": CREATED_BY },
            "properties": {
                "gatewayIpAddress": hub.public_ip,
                "localNetworkAddressSpace": { "addressPrefixes": subnets },
            },
        });
        self.put(&format!("{id}?api-version={NETWORK_API}"), &body).await?;
        self.wait_provisioned(&id).await
    }

    /// Another connection on the same gateway whose local network gateway has this machine's
    /// public address. Azure allows only one such connection per gateway.
    async fn conflicting_connection(&self, hub: &S2sHub) -> Option<String> {
        let path = format!(
            "/subscriptions/{}/resourceGroups/{}/providers/Microsoft.Network/connections?api-version={NETWORK_API}",
            hub.subscription_id, hub.resource_group
        );
        for c in self.list(&path).await.ok()? {
            let p = &c["properties"];
            let name = s(&c["name"]);
            if name == hub.connection_name || !s(&p["virtualNetworkGateway1"]["id"]).eq_ignore_ascii_case(&hub.gateway_id) {
                continue;
            }
            let lng = s(&p["localNetworkGateway2"]["id"]);
            if lng.is_empty() {
                continue;
            }
            if let Ok(v) = self.get(&format!("{lng}?api-version={NETWORK_API}")).await {
                if s(&v["properties"]["gatewayIpAddress"]) == hub.public_ip {
                    return Some(name);
                }
            }
        }
        None
    }

    /// Returns the pre-shared key of this machine's connection, creating the connection when it
    /// does not exist yet (or when an earlier attempt left it in the Failed state).
    pub async fn ensure_connection(&self, hub: &S2sHub) -> Result<String> {
        let id = Self::connection_id(hub);
        if let Some(existing) = self.get_opt(&format!("{id}?api-version={NETWORK_API}")).await? {
            if existing["properties"]["provisioningState"].as_str() != Some("Failed") {
                let key = self.get(&format!("{id}/sharedkey?api-version={NETWORK_API}")).await?;
                return key["value"].as_str().map(str::to_string).ok_or_else(|| anyhow!("Azure did not return the connection's key"));
            }
            self.delete(&format!("{id}?api-version={NETWORK_API}")).await?;
            self.wait_gone(&id).await?;
        }
        let psk = new_psk()?;
        let body = json!({
            "location": hub.location,
            "tags": { "createdBy": CREATED_BY },
            "properties": {
                "connectionType": "IPsec",
                "connectionProtocol": "IKEv2",
                "virtualNetworkGateway1": { "id": hub.gateway_id, "properties": {} },
                "localNetworkGateway2": { "id": Self::local_gateway_id(hub), "properties": {} },
                "sharedKey": psk,
                "enableBgp": false,
                "routingWeight": 0,
            },
        });
        self.put(&format!("{id}?api-version={NETWORK_API}"), &body).await?;
        if let Err(e) = self.wait_provisioned(&id).await {
            // A failed connection cannot be repaired; remove it so the next attempt starts clean.
            let _ = self.delete(&format!("{id}?api-version={NETWORK_API}")).await;
            return Err(match self.conflicting_connection(hub).await {
                Some(other) => anyhow!(
                    "{e}. The gateway already has a connection ({other}) from this machine's public address {}; Azure allows only one. Delete that connection first.",
                    hub.public_ip
                ),
                None => e,
            });
        }
        Ok(psk)
    }

    /// Removes this machine's connection and local network gateway.
    pub async fn remove_connection(&self, hub: &S2sHub) -> Result<()> {
        let conn = Self::connection_id(hub);
        self.delete(&format!("{conn}?api-version={NETWORK_API}")).await?;
        self.wait_gone(&conn).await?;
        let lng = Self::local_gateway_id(hub);
        self.delete(&format!("{lng}?api-version={NETWORK_API}")).await?;
        self.wait_gone(&lng).await
    }
}

/// 32 random letters and digits.
fn new_psk() -> Result<String> {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| anyhow!("no randomness for the key: {e}"))?;
    Ok(bytes.iter().map(|b| ALPHABET[*b as usize % ALPHABET.len()] as char).collect())
}

// ---- public address ----

fn ipv4(text: &str) -> Option<String> {
    let t = text.trim();
    Ipv4Net::parse(t).ok().filter(|n| n.len == 32 && !t.contains('/')).map(|_| t.to_string())
}

/// Asks a STUN server which address and port it saw. That is the closest match to what the
/// gateway sees, as IKE runs over UDP as well.
async fn stun(server: &str) -> Option<String> {
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await.ok()?;
    socket.connect(server).await.ok()?;
    let mut req = vec![0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42];
    let mut txid = [0u8; 12];
    getrandom::fill(&mut txid).ok()?;
    req.extend_from_slice(&txid);
    let mut buf = [0u8; 512];
    for _ in 0..2 {
        socket.send(&req).await.ok()?;
        if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(1500), socket.recv(&mut buf)).await {
            return parse_stun(&buf[..n], &txid);
        }
    }
    None
}

fn parse_stun(msg: &[u8], txid: &[u8; 12]) -> Option<String> {
    if msg.len() < 20 || msg[0..2] != [0x01, 0x01] || &msg[8..20] != txid {
        return None;
    }
    let mut i = 20;
    let mut mapped = None;
    while i + 4 <= msg.len() {
        let kind = u16::from_be_bytes([msg[i], msg[i + 1]]);
        let len = u16::from_be_bytes([msg[i + 2], msg[i + 3]]) as usize;
        let value = msg.get(i + 4..i + 4 + len)?;
        if len >= 8 && value[1] == 0x01 {
            let a = [value[4], value[5], value[6], value[7]];
            match kind {
                0x0020 => {
                    let x = [a[0] ^ 0x21, a[1] ^ 0x12, a[2] ^ 0xA4, a[3] ^ 0x42];
                    return Some(format!("{}.{}.{}.{}", x[0], x[1], x[2], x[3]));
                }
                0x0001 => mapped = Some(format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3])),
                _ => {}
            }
        }
        i += 4 + len.div_ceil(4) * 4;
    }
    mapped
}

async fn https_ip(http: &reqwest::Client, url: &str) -> Option<String> {
    let text = http.get(url).send().await.ok()?.text().await.ok()?;
    match text.lines().find_map(|l| l.strip_prefix("ip=")) {
        Some(ip) => ipv4(ip),
        None => ipv4(&text),
    }
}

/// This machine's public address as a few services see it: STUN first (UDP, like IKE), then
/// HTTPS without the proxy, which is how the tunnel leaves the network.
pub async fn detect_public_ip() -> S2sPublicIp {
    let stun_servers = ["stun.l.google.com:19302", "stun.cloudflare.com:3478"];
    let urls = ["https://api.ipify.org", "https://checkip.amazonaws.com", "https://www.cloudflare.com/cdn-cgi/trace"];
    let http = reqwest::Client::builder().timeout(Duration::from_secs(6)).no_proxy().build().ok();
    let stun_results = join_all(stun_servers.iter().map(|s| stun(s)));
    let https_results = async {
        match &http {
            Some(http) => join_all(urls.iter().map(|u| https_ip(http, u))).await,
            None => Vec::new(),
        }
    };
    let (a, b) = tokio::join!(stun_results, https_results);
    let all: Vec<String> = a.into_iter().chain(b).flatten().collect();
    let mut seen: Vec<String> = Vec::new();
    let mut counts: HashMap<String, usize> = HashMap::new();
    for ip in &all {
        if !seen.contains(ip) {
            seen.push(ip.clone());
        }
        *counts.entry(ip.clone()).or_default() += 1;
    }
    let best = seen.iter().max_by_key(|ip| (counts[*ip], std::cmp::Reverse(seen.iter().position(|s| s == *ip)))).cloned();
    S2sPublicIp { address: best.unwrap_or_default(), seen }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_resource_groups_and_names_joins() {
        let id = "/subscriptions/x/resourceGroups/container-hub/providers/Microsoft.Network/virtualNetworkGateways/vgw-hub";
        assert_eq!(resource_group(id), "container-hub");
        let (lng, cn) = join_names("VGW_Hub");
        assert!(lng.starts_with("lng-cd-") && lng.ends_with("-vgw-hub"), "{lng}");
        assert!(cn.starts_with("cn-cd-") && cn.ends_with("-vgw-hub"), "{cn}");
        assert_eq!(encode_query("a eq 'b/c'"), "a%20eq%20%27b%2Fc%27");
    }

    #[test]
    fn parses_stun_answers() {
        let txid = [7u8; 12];
        let mut msg = vec![0x01, 0x01, 0x00, 0x0C, 0x21, 0x12, 0xA4, 0x42];
        msg.extend_from_slice(&txid);
        // XOR-MAPPED-ADDRESS of 203.0.113.70
        msg.extend_from_slice(&[0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0x00, 0x00, 203 ^ 0x21, 0 ^ 0x12, 113 ^ 0xA4, 70 ^ 0x42]);
        assert_eq!(parse_stun(&msg, &txid).as_deref(), Some("203.0.113.70"));
        assert_eq!(parse_stun(&msg, &[0u8; 12]), None);
    }
}
