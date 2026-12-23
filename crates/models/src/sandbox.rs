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
    pub idle_stop: Option<u64>,
    pub workspace: String,
    pub network: String,
    pub details: String,
    pub managed: bool,
    pub execution_id: Option<String>,
    pub handed_over: bool,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentAction {
    Export {
        name: String,
        execution_id: String,
        client: AgentClient,
    },
    Revoke {
        name: String,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Draft {
    pub name: String,
    pub profile: String,
    pub cpus: u32,
    pub memory_mib: u64,
    pub disk_mib: u64,
    pub idle_stop: Option<u64>,
    pub workspace: String,
    /// Profile YAML options, or None for an instance.
    pub options: Option<String>,
    pub editing: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Manage {
    ProfileOptions {
        name: String,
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
}
