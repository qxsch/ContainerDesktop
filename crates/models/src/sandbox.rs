//! Desktop-only management. These commands are deliberately not MCP tools.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Inventory {
    pub available: bool,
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
