//! The service principals behind identities (Az PowerShell), their secrets and their tokens.

use super::imds::Token;
use crate::azure::{encode_query, run_az};
use anyhow::{anyhow, Result};
use cd_models::AzApplication;
use serde_json::Value;
use std::time::Duration;

/// Lifetime of the client secrets the app creates.
const SECRET_DAYS: &str = "30";

const PS_HEAD: &str = r#"
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; $WarningPreference = 'SilentlyContinue'
try {
  Import-Module Az.Accounts | Out-Null
  $null = Select-AzContext -Name $env:CD_AZ_CONTEXT -Scope Process
  Import-Module Az.Resources | Out-Null
"#;

const PS_TAIL: &str = r#"
} catch { @{ error = $_.Exception.Message } | ConvertTo-Json -Compress }
"#;

/// A new secret; a new application may take a while to appear in the directory.
const ADD_SECRET: &str = r#"
  function Add-CdSecret($appId) {
    $end = [datetime]::UtcNow.AddDays([int]$env:CD_DAYS)
    for ($i = 0; ; $i++) {
      try { $c = New-AzADAppCredential -ApplicationId $appId -PasswordCredentials @{ DisplayName = 'Container Desktop'; EndDateTime = $end }; break }
      catch { if ($i -ge 5) { throw }; Start-Sleep -Seconds 3 }
    }
    @{ secret = $c.SecretText; key_id = "$($c.KeyId)"; expires = [DateTimeOffset]::new($end).ToUnixTimeSeconds() }
  }
"#;

const NEW_SP_PS: &str = r#"
  $app = New-AzADApplication -DisplayName $env:CD_NAME
  try {
    for ($i = 0; ; $i++) {
      try { $sp = New-AzADServicePrincipal -ApplicationId $app.AppId; break }
      catch { if ($i -ge 5) { throw }; Start-Sleep -Seconds 3 }
    }
    $r = Add-CdSecret $app.AppId
  } catch { Remove-AzADApplication -ApplicationId $app.AppId -ErrorAction SilentlyContinue; throw }
  $r.client_id = "$($app.AppId)"; $r.object_id = "$($sp.Id)"; $r.tenant = "$((Get-AzContext).Tenant.Id)"
  $r | ConvertTo-Json -Compress
"#;

const EXISTING_SP_PS: &str = r#"
  $sp = Get-AzADServicePrincipal -ApplicationId $env:CD_CLIENT_ID
  if (-not $sp) { throw "There is no service principal for application $($env:CD_CLIENT_ID) in this tenant." }
  $r = Add-CdSecret $env:CD_CLIENT_ID
  $r.client_id = $env:CD_CLIENT_ID; $r.object_id = "$($sp.Id)"; $r.tenant = "$((Get-AzContext).Tenant.Id)"
  $r | ConvertTo-Json -Compress
"#;

const LIST_APPS_PS: &str = r#"
  $search = $env:CD_SEARCH
  $apps = if (-not $search) { Get-AzADApplication -OwnedApplication }
    elseif ($search -as [guid]) { Get-AzADApplication -ApplicationId $search }
    else { Get-AzADApplication -DisplayNameStartWith $search }
  $list = @($apps | Select-Object -First 50 | ForEach-Object { @{ client_id = "$($_.AppId)"; display_name = "$($_.DisplayName)" } })
  @{ apps = $list } | ConvertTo-Json -Depth 3 -Compress
"#;

const REMOVE_SECRET_PS: &str = r#"
  Remove-AzADAppCredential -ApplicationId $env:CD_CLIENT_ID -KeyId $env:CD_KEY_ID
  '{}'
"#;

const DELETE_APP_PS: &str = r#"
  Remove-AzADApplication -ApplicationId $env:CD_CLIENT_ID
  '{}'
"#;

async fn script(body: &str, env: &[(&str, &str)]) -> Result<Value> {
    run_az(&format!("{PS_HEAD}{body}{PS_TAIL}"), env, Duration::from_secs(180)).await
}

fn field<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or_else(|| anyhow!("Az PowerShell returned no {key}"))
}

/// A service principal with a freshly added secret.
pub struct SpSecret {
    pub tenant: String,
    pub client_id: String,
    pub object_id: String,
    pub secret: String,
    pub key_id: String,
    pub expires: i64,
}

fn sp_secret(v: &Value) -> Result<SpSecret> {
    Ok(SpSecret {
        tenant: field(v, "tenant")?.to_string(),
        client_id: field(v, "client_id")?.to_string(),
        object_id: field(v, "object_id")?.to_string(),
        secret: field(v, "secret")?.to_string(),
        key_id: field(v, "key_id")?.to_string(),
        expires: v.get("expires").and_then(Value::as_i64).ok_or_else(|| anyhow!("Az PowerShell returned no expiry"))?,
    })
}

pub async fn new_sp(context: &str, display_name: &str) -> Result<SpSecret> {
    let body = format!("{ADD_SECRET}{NEW_SP_PS}");
    let v = script(&body, &[("CD_AZ_CONTEXT", context), ("CD_NAME", display_name), ("CD_DAYS", SECRET_DAYS)]).await?;
    sp_secret(&v)
}

/// Adds a secret to an existing application (also how secrets are renewed).
pub async fn add_secret(context: &str, client_id: &str) -> Result<SpSecret> {
    let body = format!("{ADD_SECRET}{EXISTING_SP_PS}");
    let v = script(&body, &[("CD_AZ_CONTEXT", context), ("CD_CLIENT_ID", client_id), ("CD_DAYS", SECRET_DAYS)]).await?;
    sp_secret(&v)
}

/// Applications the context owns, or those matching a name prefix or application ID.
pub async fn applications(context: &str, search: &str) -> Result<Vec<AzApplication>> {
    let v = script(LIST_APPS_PS, &[("CD_AZ_CONTEXT", context), ("CD_SEARCH", search)]).await?;
    let mut apps: Vec<AzApplication> = serde_json::from_value(v.get("apps").cloned().unwrap_or(Value::Null)).unwrap_or_default();
    apps.sort_by_key(|a| a.display_name.to_lowercase());
    Ok(apps)
}

pub async fn remove_secret(context: &str, client_id: &str, key_id: &str) -> Result<()> {
    script(REMOVE_SECRET_PS, &[("CD_AZ_CONTEXT", context), ("CD_CLIENT_ID", client_id), ("CD_KEY_ID", key_id)]).await.map(|_| ())
}

pub async fn delete_app(context: &str, client_id: &str) -> Result<()> {
    script(DELETE_APP_PS, &[("CD_AZ_CONTEXT", context), ("CD_CLIENT_ID", client_id)]).await.map(|_| ())
}

pub async fn sp_token(tenant: &str, client_id: &str, secret: &str, resource: &str) -> Result<Token> {
    let client = reqwest::Client::builder().timeout(Duration::from_secs(30)).build()?;
    let form = [("grant_type", "client_credentials"), ("client_id", client_id), ("client_secret", secret), ("resource", resource)]
        .map(|(k, v)| format!("{k}={}", encode_query(v)))
        .join("&");
    let response = client
        .post(format!("https://login.microsoftonline.com/{}/oauth2/token", encode_query(tenant)))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form)
        .send()
        .await?;
    let status = response.status();
    let v: Value = serde_json::from_slice(&response.bytes().await?).unwrap_or(Value::Null);
    if !status.is_success() {
        let text = v.get("error_description").and_then(Value::as_str).unwrap_or("sign-in failed");
        return Err(anyhow!("{}", text.lines().next().unwrap_or(text)));
    }
    let expires_on = v.get("expires_on").and_then(|e| e.as_str().and_then(|s| s.parse().ok()).or_else(|| e.as_i64()));
    Ok(Token {
        access_token: field(&v, "access_token")?.to_string(),
        client_id: client_id.to_string(),
        expires_on: expires_on.ok_or_else(|| anyhow!("Entra ID returned no expiry"))?,
    })
}

#[cfg(any(windows, target_os = "macos"))]
fn entry(id: &str) -> Result<keyring::Entry> {
    Ok(keyring::Entry::new("ContainerDesktop.identity", id)?)
}

/// Keeps a client secret in Windows Credential Manager or the macOS Keychain.
#[cfg(any(windows, target_os = "macos"))]
pub fn store_secret(id: &str, secret: &str) -> Result<()> {
    entry(id)?.set_password(secret).map_err(|e| anyhow!("could not save the secret: {e}"))
}

#[cfg(any(windows, target_os = "macos"))]
pub fn read_secret(id: &str) -> Result<String> {
    entry(id)?.get_password().map_err(|e| anyhow!("could not read the saved secret: {e}"))
}

#[cfg(any(windows, target_os = "macos"))]
pub fn delete_secret(id: &str) {
    if let Ok(e) = entry(id) {
        let _ = e.delete_credential();
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn store_secret(_id: &str, _secret: &str) -> Result<()> {
    Err(anyhow!("managed identities are supported on Windows and macOS"))
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn read_secret(_id: &str) -> Result<String> {
    Err(anyhow!("managed identities are supported on Windows and macOS"))
}

#[cfg(not(any(windows, target_os = "macos")))]
pub fn delete_secret(_id: &str) {}
