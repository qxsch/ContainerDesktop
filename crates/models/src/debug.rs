//! The debug shell: a temporary helper container that joins a container's process and network namespaces, so a
//! container without a shell (distroless, scratch) can be looked at without changing it or its image.

use serde::{Deserialize, Serialize};

/// The image the helper runs when the user picks none. It is also what the file browser uses.
pub const DEFAULT_DEBUG_IMAGE: &str = "busybox:latest";

/// The helper's label; its value is the id of the container being debugged.
pub const DEBUG_LABEL: &str = "dev.containerdesktop.debug";

/// What starting a debug shell on a container would do, and whether it can.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct DebugShellCheck {
    pub container: String,
    /// The helper image the shell would run.
    pub image: String,
    /// The engine has the image; otherwise it is pulled first.
    pub image_present: bool,
    pub ok: bool,
    /// Why no shell can start, empty when `ok`.
    pub blockers: Vec<String>,
    /// Things the user should know before opening the shell.
    pub notes: Vec<String>,
    /// The helper shares the container's network namespace. False when the container uses the engine host's network.
    pub shares_network: bool,
}

/// Whether `image` can be handed to the engine as the helper image.
pub fn valid_debug_image(image: &str) -> Result<(), String> {
    let image = image.trim();
    if image.is_empty() {
        return Ok(());
    }
    if image.len() > 255 || image.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("An image name has no spaces.".to_string());
    }
    if image.starts_with('-') {
        return Err("An image name does not start with a dash.".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_images_are_checked() {
        assert!(valid_debug_image("").is_ok());
        assert!(valid_debug_image("nicolaka/netshoot:latest").is_ok());
        assert!(valid_debug_image("localhost:5000/tools@sha256:abc").is_ok());
        assert!(valid_debug_image("my image").is_err());
        assert!(valid_debug_image("--privileged").is_err());
    }
}
