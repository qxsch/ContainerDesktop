//! What differs between the desktops the app runs on, beyond the engine host.

/// Folders where macOS keeps the command line tools this app runs (`docker`, `rdctl`, `pwsh`, `kubectl`).
#[cfg(target_os = "macos")]
fn mac_tool_dirs(home: &std::path::Path) -> Vec<std::path::PathBuf> {
    use std::path::PathBuf;
    vec![
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/usr/local/bin"),
        home.join(".rd/bin"),
        home.join(".docker/bin"),
        PathBuf::from("/Applications/Docker.app/Contents/Resources/bin"),
        home.join(".orbstack/bin"),
        PathBuf::from("/usr/local/microsoft/powershell/7"),
        PathBuf::from("/opt/homebrew/opt/powershell/bin"),
    ]
}

/// An app opened from the Finder gets a minimal `PATH` (`/usr/bin:/bin:/usr/sbin:/sbin`), without Homebrew or the
/// folders where Docker Desktop, Rancher Desktop and PowerShell put their tools. This adds those that exist, after
/// what is there, so the app finds the same tools as a terminal. Elsewhere it does nothing.
pub fn augment_path() {
    #[cfg(target_os = "macos")]
    {
        let Some(home) = std::env::var_os("HOME").map(std::path::PathBuf::from) else { return };
        let mut paths: Vec<std::path::PathBuf> = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
        for dir in mac_tool_dirs(&home) {
            if dir.is_dir() && !paths.contains(&dir) {
                paths.push(dir);
            }
        }
        if let Ok(joined) = std::env::join_paths(paths) {
            // SAFETY: called once at start-up, before the app starts any threads that read the environment.
            unsafe { std::env::set_var("PATH", joined) };
        }
    }
}

/// Text for an AppleScript string literal.
pub fn applescript_string(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Runs `command` in a new Terminal window on macOS, so the user sees and answers its prompts.
#[cfg(target_os = "macos")]
pub fn open_terminal(command: &str) -> std::io::Result<()> {
    std::process::Command::new("osascript")
        .args(["-e", &format!("tell application \"Terminal\" to do script {}", applescript_string(command)), "-e", "tell application \"Terminal\" to activate"])
        .spawn()
        .map(|_| ())
}

/// Quotes `text` as one word for a POSIX shell.
pub fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_for_applescript_and_the_shell() {
        assert_eq!(applescript_string(r#"say "hi" \ there"#), r#""say \"hi\" \\ there""#);
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
    }
}
