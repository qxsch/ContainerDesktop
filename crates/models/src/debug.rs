//! A temporary helper supplies a shell for images such as distroless or scratch.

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
    /// Things about this container that change what the shell shows, such as the engine host's network.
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
    crate::parse_reference(image).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_images_are_checked() {
        assert!(valid_debug_image("").is_ok());
        assert!(valid_debug_image("nicolaka/netshoot:latest").is_ok());
        assert!(valid_debug_image(&format!("localhost:5000/tools@sha256:{}", "ab".repeat(32))).is_ok());
        assert!(valid_debug_image("localhost:5000/tools@sha256:abc").is_err());
        assert!(valid_debug_image("my image").is_err());
        assert!(valid_debug_image("--privileged").is_err());
    }
}
