//! Filesystem inspection of containers, volumes and image layers.

use serde::{Deserialize, Serialize};

/// What is being browsed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FsTarget {
    Container { id: String },
    Volume { name: String },
    /// `layer: None` is the merged filesystem the image would start with.
    Image { id: String, layer: Option<u32> },
}

impl FsTarget {
    /// Writing is only possible for live filesystems.
    pub fn is_writable_kind(&self) -> bool {
        !matches!(self, FsTarget::Image { .. })
    }

    pub fn key(&self) -> String {
        match self {
            FsTarget::Container { id } => format!("c:{id}"),
            FsTarget::Volume { name } => format!("v:{name}"),
            FsTarget::Image { id, layer } => match layer {
                Some(l) => format!("i:{id}:{l}"),
                None => format!("i:{id}"),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum FsKind {
    #[default]
    File,
    Dir,
    Symlink,
    Other,
}

/// How an entry differs from the layers below it (layer view only).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FsChange {
    Added,
    Modified,
    Deleted,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct FsEntry {
    pub name: String,
    pub path: String,
    pub kind: FsKind,
    pub size: u64,
    /// Permission string such as `rwxr-xr-x`.
    pub mode: String,
    /// Seconds since the Unix epoch, 0 when unknown.
    pub mtime: i64,
    pub owner: String,
    pub link_target: Option<String>,
    pub change: Option<FsChange>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct FsListing {
    pub path: String,
    pub entries: Vec<FsEntry>,
    /// The listing was cut short because the directory is very large.
    pub truncated: bool,
    /// Files can be edited and uploaded.
    pub can_write: bool,
    /// Entries can be created, renamed and deleted (needs a running container).
    pub can_manage: bool,
    /// Extra context for the user, e.g. that the listing came from a slower fallback.
    pub notice: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum FsContent {
    #[default]
    Text,
    Image,
    /// Not text: `text` carries a hex dump of the first bytes.
    Binary,
    /// Too large to open here, only metadata is returned.
    TooLarge,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct FsFile {
    pub path: String,
    pub size: u64,
    pub mode: String,
    pub mtime: i64,
    pub owner: String,
    pub content: FsContent,
    pub text: Option<String>,
    pub mime: Option<String>,
    /// Base64 of the bytes when `content` is `Image`.
    pub base64: Option<String>,
    pub truncated: bool,
    pub can_write: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ImageLayer {
    /// Position among the filesystem layers, `None` for steps that change no files (ENV, CMD, …).
    pub index: Option<u32>,
    pub digest: String,
    /// Uncompressed size of the files in this layer.
    pub size: u64,
    pub files: u32,
    pub created_by: String,
    pub created: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ImageLayers {
    pub id: String,
    pub platform: String,
    pub total_size: u64,
    /// Every build step in order, oldest first.
    pub layers: Vec<ImageLayer>,
}
