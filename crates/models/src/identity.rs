//! Managed identities that containers get from the emulated Azure Instance Metadata Service.

use serde::{Deserialize, Serialize};

/// The address Azure SDKs ask for managed identity tokens.
pub const IMDS_HOST: &str = "169.254.169.254";

/// A new client secret is added this long before the current one expires.
pub const RENEW_BEFORE_SECS: i64 = 5 * 86_400;

/// A service principal whose client secret the app creates and renews. The secret itself is
/// kept in the operating system's credential store.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct Identity {
    pub id: String,
    pub name: String,
    pub tenant: String,
    pub client_id: String,
    pub object_id: String,
    /// The app registered it, so it may also delete it.
    pub app_created: bool,
    /// The Az context that creates and removes its secrets.
    pub context: String,
    pub key_id: String,
    /// When the current secret expires (unix seconds).
    pub expires: i64,
    /// Why the last secret renewal or token request failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

impl Identity {
    /// When the secret is due for renewal (unix seconds).
    pub fn renews_at(&self) -> i64 {
        self.expires - RENEW_BEFORE_SECS
    }
}

/// What to create.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NewIdentity {
    /// Registers a new application with a service principal.
    NewServicePrincipal { name: String, display_name: String, context: String },
    /// Adds a secret to an existing application.
    ExistingServicePrincipal { name: String, client_id: String, context: String },
}

/// An application the context can pick.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct AzApplication {
    pub client_id: String,
    pub display_name: String,
}

/// A container that can be assigned an identity.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct IdentityContainer {
    pub name: String,
    pub id: String,
    pub image: String,
    pub running: bool,
    pub ips: Vec<String>,
    /// Host and `none` networking give the container no address of its own.
    pub assignable: bool,
    pub identity: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum EndpointState {
    /// Nothing is assigned on this engine, so nothing listens.
    #[default]
    Off,
    Starting,
    Listening,
    Failed { message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct TokenRequestEntry {
    /// Unix seconds.
    pub time: i64,
    pub container: String,
    pub identity: String,
    pub resource: String,
    pub status: u16,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct IdentitiesStatus {
    pub identities: Vec<Identity>,
    pub containers: Vec<IdentityContainer>,
    pub endpoint: EndpointState,
    /// Newest first.
    pub requests: Vec<TokenRequestEntry>,
}
