//! Desktop-only management. These commands are deliberately not MCP tools.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Inventory {
    pub available: bool,
    pub mcp_enabled: bool,
    pub adapter: String,
    pub profiles: Vec<Item>,
    pub sandboxes: Vec<Item>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Item {
    pub name: String,
    pub profile: String,
    pub state: String,
    pub cpus: u32,
    pub memory_mib: u64,
    pub disk_mib: u64,
    pub idle_pause: Option<u64>,
    pub idle_stop: Option<u64>,
    pub workspace: String,
    #[serde(default)]
    pub mounts: Vec<FolderMount>,
    pub network: String,
    pub details: String,
    pub managed: bool,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub job_profile_id: Option<String>,
    #[serde(default)]
    pub image: String,
    pub execution_id: Option<String>,
    pub handed_over: bool,
    #[serde(default)]
    pub agent_client: Option<AgentClient>,
    #[serde(default)]
    pub grant: Option<AgentGrant>,
    #[serde(default)]
    pub expires_at: Option<u64>,
    /// The `runtime.agent` name. Agent inside also needs `command`.
    #[serde(default)]
    pub agent: Option<String>,
    /// The profile's `runtime.liveMounts` opt-in for agent access.
    #[serde(default)]
    pub live_mounts: LiveMounts,
    /// The profile's `runtime.liveMountPaths`: live folders have to be one of these or inside one. Empty allows any.
    #[serde(default)]
    pub mount_paths: Vec<String>,
    /// The profile turned off ② with `runtime.disposableJobs: false`.
    #[serde(default)]
    pub jobs_off: bool,
    /// The profile turned off ③ with `runtime.toolsInside: false`; sandboxes keep their profile's value.
    #[serde(default)]
    pub tools_off: bool,
    /// Names of the MCP servers the profile declares.
    #[serde(default)]
    pub mcp_servers: Vec<String>,
    #[serde(default)]
    pub workflows: Workflows,
    /// `network.enforce: audit`: unmatched public HTTP and HTTPS passes the broker and is recorded as `would-deny`.
    #[serde(default)]
    pub audit_traffic: bool,
    /// `network.auditLog`: a named sandbox also keeps a hash-chained audit journal of its network events.
    #[serde(default)]
    pub audit_journal: bool,
}

/// Live folders allowed at desktop creation and for agent access.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LiveMounts {
    #[default]
    Deny,
    ReadOnly,
    ReadWrite,
}

/// Whether a profile or sandbox fits a workflow, and why not.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Fit {
    pub supported: bool,
    #[serde(default)]
    pub reason: String,
}

impl Fit {
    fn check(problems: &[(bool, &str)]) -> Self {
        match problems.iter().find(|(failed, _)| *failed) {
            Some((_, reason)) => Self {
                supported: false,
                reason: (*reason).into(),
            },
            None => Self {
                supported: true,
                reason: String::new(),
            },
        }
    }
}

/// ① Agent inside, ② Disposable jobs, ③ Tools inside.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Workflows {
    pub agent_inside: Fit,
    pub disposable_jobs: Fit,
    pub tools_inside: Fit,
}

/// The facts that decide workflow support, shared by the desktop and the demo.
#[derive(Debug, Clone, Copy, Default)]
pub struct Traits {
    pub agent: bool,
    pub command: bool,
    pub mounts: bool,
    pub writable_mounts: bool,
    pub live_mounts: LiveMounts,
    pub ports: bool,
    pub workspace: bool,
    pub git_clone: bool,
    /// `runtime.disposableJobs: false` in the profile.
    pub jobs_off: bool,
    /// `runtime.toolsInside: false` in the profile.
    pub tools_off: bool,
    /// A temporary job VM rather than a persistent sandbox.
    pub managed: bool,
    /// An instance rather than a profile. Jobs always start from profiles.
    pub instance: bool,
}

impl LiveMounts {
    fn problem(self, mounts: bool, writable: bool) -> Option<&'static str> {
        match self {
            _ if !mounts => None,
            LiveMounts::Deny => Some("Live host mounts need runtime.liveMounts in the profile"),
            LiveMounts::ReadOnly if writable => {
                Some("Writable host mounts need runtime.liveMounts: read-write")
            }
            _ => None,
        }
    }
}

impl Workflows {
    pub fn evaluate(t: Traits) -> Self {
        let mounts = t.live_mounts.problem(t.mounts, t.writable_mounts);
        Self {
            agent_inside: Fit::check(&[
                (
                    t.managed,
                    "Temporary job VMs cannot run an interactive agent",
                ),
                (!t.agent, "Set runtime.agent in the profile recipe"),
                (!t.command, "Set runtime.command to launch the agent"),
                (mounts.is_some(), mounts.unwrap_or_default()),
            ]),
            // A temporary job VM is ② in use; other instances cannot start jobs.
            disposable_jobs: if t.managed {
                Fit::check(&[])
            } else {
                Fit::check(&[
                    (
                        t.instance,
                        "Jobs start from profiles, not existing sandboxes",
                    ),
                    (t.jobs_off, JOBS_OFF),
                    (t.mounts, "Live host mounts are not allowed"),
                    (t.ports, "Published ports are not allowed"),
                    (
                        t.workspace || t.git_clone,
                        "Profiles with a workspace are not allowed",
                    ),
                ])
            },
            tools_inside: Fit::check(&[
                (t.managed, "Temporary job VMs cannot be handed over"),
                (t.tools_off, TOOLS_OFF),
                (mounts.is_some(), mounts.unwrap_or_default()),
            ]),
        }
    }
}

pub const JOBS_OFF: &str = "Turned off in the profile (runtime.disposableJobs: false)";
pub const TOOLS_OFF: &str = "Turned off in the profile (runtime.toolsInside: false)";

/// Where a guest MCP server definition was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpSource {
    /// Added in the desktop.
    Manual,
    /// The profile recipe's `mcpServers`.
    Profile,
    /// `/etc/cdsbx/mcp.d/*.json`
    System,
    /// `~/.config/cdsbx/mcp.d/*.json`
    User,
    /// `.mcp.json` in the working directory.
    Project,
    /// `.vscode/mcp.json` in the working directory.
    VsCode,
    /// An executable on PATH that looks like an MCP server. Never started automatically.
    Path,
}

/// Launches one stdio MCP server inside the guest.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerSpec {
    /// 1–24 lowercase letters, digits or `-`.
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub cwd: Option<String>,
}

impl McpServerSpec {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !valid_server_name(&self.name) {
            return Err("Use 1–24 lowercase letters, digits or hyphens for the server name");
        }
        if self.command.trim().is_empty() || self.command.contains('\0') {
            return Err("Enter the server command");
        }
        if self.args.len() > 64 || self.args.iter().any(|a| a.contains('\0')) {
            return Err("Use at most 64 arguments without NUL characters");
        }
        if self.env.len() > 64
            || self.env.iter().any(|(k, v)| {
                k.is_empty()
                    || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    || k.as_bytes()[0].is_ascii_digit()
                    || v.contains('\0')
            })
        {
            return Err("Use valid environment variable names");
        }
        if self
            .cwd
            .as_ref()
            .is_some_and(|d| !d.starts_with('/') || d.contains('\0'))
        {
            return Err("Use an absolute Linux working directory");
        }
        Ok(())
    }
}

pub fn valid_server_name(name: &str) -> bool {
    (1..=24).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpState {
    /// Found but not contacted yet, e.g. the sandbox is stopped.
    #[default]
    Discovered,
    Connected,
    Failed,
    /// Opted out by the user.
    Disabled,
    /// A PATH match. Add it manually to use it.
    Suggestion,
    /// Not a stdio server, uses unresolved placeholders, or is shadowed by another definition.
    Unsupported,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct McpTool {
    /// The guest server's tool name.
    pub name: String,
    /// The forwarded name, `guest_<server>_<tool>`.
    pub exposed: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub description: String,
    /// Tools are forwarded unless the user opts out.
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpServer {
    pub spec: McpServerSpec,
    pub source: McpSource,
    /// File path, profile name or PATH entry.
    #[serde(default)]
    pub origin: String,
    /// Servers are started unless the user opts out. Suggestions are never started.
    pub enabled: bool,
    pub state: McpState,
    /// Failure, unsupported reason or the tail of its stderr.
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub tools: Vec<McpTool>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct McpInventory {
    pub sandbox: String,
    pub running: bool,
    /// Unix seconds of the last scan of the guest, if any.
    #[serde(default)]
    pub discovered_at: Option<u64>,
    pub servers: Vec<McpServer>,
}

/// Desktop-only management of forwarded guest MCP servers. Opt-outs persist per sandbox identity.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum McpAction {
    /// The cached result, without contacting the guest.
    Inspect { name: String },
    /// Scan the running guest, start enabled servers and list their tools.
    Discover { name: String, execution_id: String },
    SetServer {
        name: String,
        server: String,
        enabled: bool,
    },
    SetTool {
        name: String,
        server: String,
        tool: String,
        enabled: bool,
    },
    /// Add a server by hand, or adopt a PATH suggestion.
    Add { name: String, spec: McpServerSpec },
    /// Remove a manually added server.
    Remove { name: String, server: String },
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum AgentClient {
    Copilot,
    Claude,
    VsCode,
}

impl AgentClient {
    pub fn config(self, adapter: &str, sandbox: &str, key: &str) -> serde_json::Value {
        use serde_json::json;
        let mut server = json!({
            "type":"stdio", "command":adapter, "args":["--sandbox", sandbox],
            "env":{"CD_MCP_TOKEN":key}
        });
        if self == Self::Copilot {
            server["type"] = json!("local");
            server["tools"] = json!(["*"]);
        }
        let field = if self == Self::VsCode {
            "servers"
        } else {
            "mcpServers"
        };
        json!({(field):{"agent-sandbox":server}})
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    SandboxStatus,
    SandboxStart,
    SandboxStop,
    SandboxExec,
    SandboxUpload,
    SandboxDownload,
    SandboxNetworkStatus,
    SandboxNetworkEvents,
    SandboxSnapshotCreate,
    SandboxSnapshotRestore,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentGrant {
    pub tools: std::collections::BTreeSet<Capability>,
    pub upload_base_dir: String,
    pub download_base_dir: String,
    pub max_mib: u32,
    pub hours: Option<u32>,
}

impl Default for AgentGrant {
    fn default() -> Self {
        use Capability::*;
        Self {
            tools: [SandboxStart, SandboxStop, SandboxExec].into(),
            upload_base_dir: String::new(),
            download_base_dir: String::new(),
            max_mib: 100,
            hours: None,
        }
    }
}

impl AgentGrant {
    pub fn validate(&self) -> Result<(), &'static str> {
        use Capability::*;
        if !self.tools.contains(&SandboxExec) {
            return Err("Sandbox handover always includes command execution");
        }
        if self.hours.is_some_and(|h| !(1..=720).contains(&h)) {
            return Err("Choose an expiration between 1 and 720 hours");
        }
        if !(1..=1024).contains(&self.max_mib) {
            return Err("File limit must be between 1 and 1024 MiB");
        }
        for (tool, root) in [
            (SandboxUpload, &self.upload_base_dir),
            (SandboxDownload, &self.download_base_dir),
        ] {
            if self.tools.contains(&tool)
                && (root.trim().is_empty() || root.chars().any(char::is_control))
            {
                return Err("Select a host base directory for each enabled transfer");
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentAction {
    Export {
        name: String,
        execution_id: String,
        client: AgentClient,
        #[serde(default)]
        grant: AgentGrant,
    },
    Revoke {
        name: String,
    },
}

/// Where a log read continues in one sandbox. A cursor of 0 starts with the oldest retained event.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogCursor {
    pub name: String,
    #[serde(default)]
    pub cursor: u64,
}

/// Desktop-only reads of sandbox logs. Like the other management commands, these are not MCP tools.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Logs {
    /// Broker events of each sandbox after its cursor.
    Network { sandboxes: Vec<LogCursor> },
    /// The tail of the VM log of a sandbox.
    Machine { name: String },
    /// Check the hash chain of the audit journal of a sandbox.
    Verify { name: String },
}

/// One broker decision from a sandbox's `network.log`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NetEvent {
    pub sandbox: String,
    /// Milliseconds since the Unix epoch.
    pub time: u64,
    /// `allow`, `deny`, `would-deny`, `dns`, `apply`, `revoke`, `error` or `close`.
    pub action: String,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub resolved: Vec<String>,
    #[serde(default)]
    pub bytes_in: u64,
    #[serde(default)]
    pub bytes_out: u64,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    /// The deciding rule: `rules[N]`, `default`, `allowlist` or `denylist`.
    #[serde(default)]
    pub rule: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    /// The name of the credential that the request carried. Never the secret.
    #[serde(default)]
    pub credential: Option<String>,
}

/// The events of one sandbox since its cursor.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NetLog {
    pub name: String,
    /// Where to continue.
    pub cursor: u64,
    pub events: Vec<NetEvent>,
    /// Older events were left out to keep the answer small.
    #[serde(default)]
    pub truncated: bool,
    /// Why the log cannot be read, if it cannot.
    #[serde(default)]
    pub error: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Logged {
    /// One entry per requested sandbox, in the order asked.
    #[serde(default)]
    pub network: Vec<NetLog>,
    /// The VM log tail, or the result of a verification.
    #[serde(default)]
    pub text: String,
}

/// A secret on its way to the host. Its `Debug` output hides it, so it cannot end up in a log by accident.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretText(pub String);

impl std::fmt::Debug for SecretText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretText(…)")
    }
}

/// Desktop-only management of the credentials that sandbox rules name. Like the other management commands, these are
/// not MCP tools, and nothing here ever returns a secret.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum CredentialAction {
    /// What the host offers, with the profiles and sandboxes that name each credential. Nothing is run.
    List,
    /// The text of `credentials.yaml`, or what a new one starts as.
    Text,
    /// Replace `credentials.yaml`. The text must have no errors; the file it replaces is kept as `credentials.yaml.bak`.
    Save { text: String },
    /// Add a credential, or with `replace` change the one of that name. `yaml` is what follows the name in
    /// `credentials.yaml`. The file is written again as plain YAML, without comments, like `cdsbx credential add`.
    Define {
        name: String,
        yaml: String,
        #[serde(default)]
        replace: bool,
    },
    /// Store the secret of a credential that keeps it in the credential store.
    Set { name: String, secret: SecretText },
    /// Remove the stored secret of a credential.
    Clear { name: String },
    /// Ask a credential for its secret now and say whether it works.
    Test { name: String },
    /// Remove the definition of a credential, and its stored secret unless `keep_secret`.
    Remove {
        name: String,
        #[serde(default)]
        keep_secret: bool,
    },
    /// The file of a provider, as text: what is written, or for a built-in provider what it is defined by. A file that
    /// cannot be used is read all the same, so that it can be repaired.
    ProviderText { name: String },
    /// Write a provider file. With `name`, it changes the file of that provider, and the text must say `name: NAME`.
    /// Without, it is a new provider named by the `name:` in the text, and a provider that has a file already is
    /// refused. The text must have no errors. A file it replaces is kept as `NAME.yaml.bak`.
    SaveProvider {
        #[serde(default)]
        name: Option<String>,
        text: String,
    },
    /// Take the file of a provider away, keeping it as `NAME.yaml.bak`. A built-in provider that the file replaced is in
    /// use again.
    RemoveProvider { name: String },
    /// Names to offer where a rule takes a credential. `profile` is the profile being edited: what its saved version
    /// names does not count as another profile's. `here` are the names its draft already uses.
    Suggest {
        #[serde(default)]
        profile: Option<String>,
        #[serde(default)]
        here: Vec<String>,
    },
}

/// A credential as a list shows it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CredentialItem {
    pub name: String,
    /// `builtin` (part of cdsbx, there on every update) or `file` (defined in `credentials.yaml`).
    pub origin: String,
    #[serde(default)]
    pub description: String,
    /// `stored`, `env`, `provider` or `command`. Empty when the definition cannot be used.
    #[serde(default)]
    pub source: String,
    /// Where exactly, such as `env GITHUB_TOKEN` or `provider gh`.
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub auth: String,
    /// The requests the credential may be used for, such as `GET https://api.github.com/**`. Empty with a `source`
    /// means it may be used for any address and method; with no `source` the definition cannot be used at all.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// The reminder date of a stored secret.
    #[serde(default)]
    pub expires: Option<String>,
    /// `ready`, `missing`, `unchecked`, `invalid` or `error`.
    pub state: String,
    /// What to do, or what is wrong.
    #[serde(default)]
    pub note: Option<String>,
    /// The profiles and sandboxes whose rules name it, such as `profile dev`.
    #[serde(default)]
    pub used_by: Vec<String>,
}

/// A program that gives a credential its secret, and the headers that go with it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProviderItem {
    pub name: String,
    pub origin: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub parameters: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub format: String,
    #[serde(default)]
    pub auth: String,
    #[serde(default)]
    pub ttl: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Whether the program is on the PATH.
    #[serde(default)]
    pub installed: bool,
    #[serde(default)]
    pub setup: Option<String>,
    /// A file of the name of a built-in provider, which it replaces. Removing the file brings the built-in one back.
    #[serde(default)]
    pub replaces_builtin: bool,
}

/// The outcome of asking a credential for its secret.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CredentialTest {
    pub name: String,
    pub ok: bool,
    pub message: String,
    /// Seconds until the secret stops working, when the source says.
    #[serde(default)]
    pub expires_in: Option<u64>,
    /// The names of the headers it would set, never their values.
    #[serde(default)]
    pub headers: Vec<String>,
}

/// A name to offer where a rule takes a credential.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CredentialSuggestion {
    pub name: String,
    /// The profile being edited names it already.
    #[serde(default)]
    pub here: bool,
    /// The other profiles and sandboxes that name it, such as `profile dev`.
    #[serde(default)]
    pub used_by: Vec<String>,
    /// `builtin` or `file`. `None` when nothing defines it yet, which a rule that names it will find out.
    #[serde(default)]
    pub origin: Option<String>,
    #[serde(default)]
    pub description: String,
}

/// The answer to a [`CredentialAction`]. `List`, `Save`, `Define`, `Set`, `Clear`, `Remove`, `SaveProvider` and
/// `RemoveProvider` fill in what the host offers, so a page can show the result of a change without asking again; the
/// other actions fill in only their own part.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Credentials {
    /// Why nothing can be presented, when `credentials.yaml` cannot be used.
    #[serde(default)]
    pub broken: Option<String>,
    #[serde(default)]
    pub credentials: Vec<CredentialItem>,
    #[serde(default)]
    pub providers: Vec<ProviderItem>,
    /// Provider files that cannot be used, by file name.
    #[serde(default)]
    pub problems: std::collections::BTreeMap<String, String>,
    /// The folder that holds `credentials.yaml` and the providers.
    #[serde(default)]
    pub folder: String,
    /// `credentials.yaml` for `Text` and `Save`, or a provider's file for `ProviderText`.
    #[serde(default)]
    pub text: String,
    /// What the host found worth saying about a `Save`, `Define` or `SaveProvider` that went through, such as a scope
    /// that is broad.
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub test: Option<CredentialTest>,
    #[serde(default)]
    pub suggestions: Vec<CredentialSuggestion>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FolderMount {
    pub host: String,
    pub guest: String,
    #[serde(default)]
    pub writable: bool,
}

impl FolderMount {
    pub fn description(&self) -> String {
        let mode = if self.writable { "WRITE" } else { "READ" };
        format!("{mode} {} -> {}", self.host, self.guest)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Draft {
    pub name: String,
    pub profile: String,
    pub cpus: u32,
    pub memory_mib: u64,
    pub disk_mib: u64,
    /// Missing in older clients (keep the current pause); explicit null turns it off.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "pause_change"
    )]
    pub idle_pause: Option<Option<u64>>,
    pub idle_stop: Option<u64>,
    pub workspace: String,
    #[serde(default)]
    pub mounts: Vec<FolderMount>,
    /// Profile YAML options, or None for an instance.
    pub options: Option<String>,
    pub editing: bool,
}

fn pause_change<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<Option<u64>>, D::Error> {
    Option::<u64>::deserialize(de).map(Some)
}

impl Draft {
    /// What is wrong with a new sandbox's settings: `level` and `folders` are the profile's `runtime.liveMounts` and
    /// `runtime.liveMountPaths`.
    pub fn validate_instance(
        &self,
        level: LiveMounts,
        folders: &[String],
        pause: Option<u64>,
    ) -> Result<(), String> {
        if [pause, self.idle_stop]
            .into_iter()
            .flatten()
            .any(|n| !(1..=86400 * 365).contains(&n))
        {
            return Err("Choose positive idle timeouts within one year".into());
        }
        if matches!((pause, self.idle_stop), (Some(p), Some(s)) if p >= s) {
            return Err("Idle pause must precede idle stop".into());
        }
        if self.editing && !self.mounts.is_empty() {
            return Err("Host folders can only be mapped when creating a sandbox".into());
        }
        if let Some(problem) = level.problem(
            !self.mounts.is_empty(),
            self.mounts.iter().any(|m| m.writable),
        ) {
            return Err(problem.into());
        }
        for (i, mount) in self.mounts.iter().enumerate() {
            let guest = mount.guest.as_str();
            if mount.host.trim().is_empty() || mount.host.contains(char::is_control) {
                return Err("Enter a host folder".into());
            }
            if let Some(problem) = cdsbx_spec::paths::problem(folders, mount.host.trim()) {
                return Err(problem);
            }
            if guest != "/workspace"
                && !guest.strip_prefix("/mnt/").is_some_and(|path| {
                    path.split('/').all(|part| !matches!(part, "" | "." | ".."))
                        && !path.contains('\\')
                        && !path.contains(char::is_control)
                })
            {
                return Err("Use /workspace or a path below /mnt without . or .. components".into());
            }
            if !self.workspace.trim().is_empty()
                && matches!(guest, "/workspace" | "/mnt/cdsbx-input")
            {
                return Err("Host folder conflicts with the Git workspace".into());
            }
            if self.mounts[..i].iter().any(|other| {
                let path = std::path::Path::new(guest);
                path.starts_with(&other.guest)
                    || std::path::Path::new(&other.guest).starts_with(path)
            }) {
                return Err("Overlapping mount targets".into());
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Manage {
    ProfileOptions {
        name: String,
    },
    /// Validate a profile draft without saving it. Returns `Review::check`.
    Check {
        draft: Draft,
    },
    Save {
        draft: Draft,
        approval: Option<String>,
    },
    Start {
        name: String,
    },
    Pause {
        name: String,
    },
    Resume {
        name: String,
    },
    Stop {
        name: String,
    },
    Remove {
        name: String,
        profile: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Review {
    pub text: String,
    pub approval: String,
    #[serde(default)]
    pub check: Option<Check>,
}

/// Live editor feedback for a profile draft.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct Check {
    /// Empty when the draft is valid.
    pub error: String,
    pub workflows: Workflows,
    /// The `runtime.agent` name.
    pub agent: Option<String>,
    #[serde(default)]
    pub live_mounts: LiveMounts,
    /// The effective launch command line.
    #[serde(default)]
    pub command: Vec<String>,
    pub mcp_servers: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_targets_are_distinct_and_cannot_shadow_the_workspace() {
        let mut draft = Draft {
            mounts: vec![FolderMount {
                host: "input".into(),
                guest: "/mnt/data".into(),
                writable: false,
            }],
            workspace: "repo".into(),
            ..Draft::default()
        };
        let check = |draft: &Draft| draft.validate_instance(LiveMounts::ReadOnly, &[], None);
        assert!(check(&draft).is_ok());
        draft.mounts.push(draft.mounts[0].clone());
        for target in [
            "/etc",
            "/mnt/",
            "/mnt/../etc",
            "/workspace",
            "/mnt/cdsbx-input",
            "/mnt/data",
            "/mnt/data/logs",
        ] {
            draft.mounts[1].guest = target.into();
            assert!(check(&draft).is_err(), "{target}");
        }
        draft.mounts[1].guest = "/mnt/data2".into();
        assert!(check(&draft).is_ok());
    }

    #[test]
    fn host_folders_must_be_inside_the_folders_a_profile_allows() {
        let mut draft = Draft {
            mounts: vec![FolderMount {
                host: "C:\\work\\shop".into(),
                guest: "/mnt/shop".into(),
                writable: true,
            }],
            ..Draft::default()
        };
        let roots = ["C:\\work".to_owned(), "D:\\reference".to_owned()];
        let check = |draft: &Draft, roots: &[String]| {
            draft.validate_instance(LiveMounts::ReadWrite, roots, None)
        };
        assert!(check(&draft, &roots).is_ok());
        for inside in ["c:/WORK/shop/", "D:\\reference", "C:\\work\\a\\b"] {
            draft.mounts[0].host = inside.into();
            assert!(check(&draft, &roots).is_ok(), "{inside}");
        }
        for outside in ["C:\\workshop", "C:\\works", "c:\\workstation\\a", "E:\\work", "C:\\work\\..\\data", "shop"] {
            draft.mounts[0].host = outside.into();
            let why = check(&draft, &roots).unwrap_err();
            assert!(
                why.starts_with(outside) && why.ends_with("C:\\work, D:\\reference"),
                "{why}"
            );
            assert!(check(&draft, &[]).is_ok(), "{outside}: no folders listed");
        }
    }

    #[test]
    fn older_drafts_keep_idle_pause_and_explicit_null_clears_it() {
        let mut data = serde_json::to_value(Draft::default()).unwrap();
        data.as_object_mut().unwrap().remove("mounts");
        let old: Draft = serde_json::from_value(data.clone()).unwrap();
        assert!(old.mounts.is_empty() && old.idle_pause.is_none());
        data["idle_pause"] = serde_json::Value::Null;
        assert_eq!(
            serde_json::from_value::<Draft>(data).unwrap().idle_pause,
            Some(None)
        );
    }

    #[test]
    fn profiles_default_to_jobs_and_tools_and_live_mounts_need_an_opt_in() {
        let plain = Workflows::evaluate(Traits::default());
        assert!(
            !plain.agent_inside.supported
                && plain.disposable_jobs.supported
                && plain.tools_inside.supported
        );
        let agent = Traits {
            agent: true,
            command: true,
            ..Traits::default()
        };
        assert!(Workflows::evaluate(agent).agent_inside.supported);
        let off = Workflows::evaluate(Traits {
            jobs_off: true,
            tools_off: true,
            ..agent
        });
        assert!(off.agent_inside.supported);
        assert_eq!(
            (
                off.disposable_jobs.reason.as_str(),
                off.tools_inside.reason.as_str()
            ),
            (JOBS_OFF, TOOLS_OFF)
        );
        let mounted = Traits {
            instance: true,
            mounts: true,
            writable_mounts: true,
            ..agent
        };
        let denied = Workflows::evaluate(mounted);
        assert!(!denied.agent_inside.supported && !denied.tools_inside.supported);
        assert!(denied.tools_inside.reason.contains("runtime.liveMounts"));
        let read_only = Workflows::evaluate(Traits {
            live_mounts: LiveMounts::ReadOnly,
            ..mounted
        });
        assert!(read_only.tools_inside.reason.contains("read-write"));
        let ro_mounts = Traits {
            writable_mounts: false,
            live_mounts: LiveMounts::ReadOnly,
            ..mounted
        };
        assert!(Workflows::evaluate(ro_mounts).tools_inside.supported);
        let rw = Workflows::evaluate(Traits {
            live_mounts: LiveMounts::ReadWrite,
            ..mounted
        });
        assert!(
            rw.agent_inside.supported && rw.tools_inside.supported && !rw.disposable_jobs.supported
        );
        let job = Workflows::evaluate(Traits {
            managed: true,
            instance: true,
            ..agent
        });
        assert!(!job.agent_inside.supported && !job.tools_inside.supported);
        assert!(job.disposable_jobs.supported, "a job VM is ② in use");
        assert_eq!(
            serde_json::to_string(&LiveMounts::ReadOnly).unwrap(),
            "\"read-only\""
        );
    }
}
