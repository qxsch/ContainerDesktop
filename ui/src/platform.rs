//! The desktop the UI runs on, for the words that differ: macOS has a menu bar, the Finder and the Mac's disk where
//! Windows has a tray, Explorer and a Windows drive. Read from the WebView's user agent, so it also works in demo mode.

use std::sync::OnceLock;

pub fn is_mac() -> bool {
    static MAC: OnceLock<bool> = OnceLock::new();
    *MAC.get_or_init(|| {
        web_sys::window()
            .and_then(|w| w.navigator().user_agent().ok())
            .is_some_and(|agent| agent.contains("Macintosh") || agent.contains("Mac OS X"))
    })
}

/// Whether the app's MCP server and sandbox pages work here. They need the Windows builds of cd-mcp and cdsbx so far.
pub fn has_automation() -> bool {
    !is_mac()
}

/// The operating system's name.
pub fn os() -> &'static str {
    if is_mac() { "macOS" } else { "Windows" }
}

/// The drive that holds the data disk.
pub fn drive() -> &'static str {
    if is_mac() { "Mac's disk" } else { "Windows drive" }
}

/// Where the app's icon lives while the window is closed.
pub fn tray() -> &'static str {
    if is_mac() { "menu bar" } else { "tray" }
}

pub fn file_manager() -> &'static str {
    if is_mac() { "Finder" } else { "Explorer" }
}

/// An example folder for a bind mount.
pub fn example_folder() -> &'static str {
    if is_mac() { "/Users/you/project" } else { "C:\\Users\\you\\project" }
}
