//! Copies committed audit lines to the unified log, the counterpart of the Event Log on Windows.
//!
//! macOS cuts a message at about 1000 bytes. A longer line goes out in parts that start with `[number/parts id] `,
//! where `id` is the start of the line's own hash.
use std::ffi::CString;

const MAX: usize = 900;

fn messages(line: &str) -> Vec<String> {
    if line.len() <= MAX {
        return vec![line.to_owned()];
    }
    let mut parts = Vec::new();
    let mut rest = line;
    while !rest.is_empty() {
        let mut end = rest.len().min(MAX);
        while !rest.is_char_boundary(end) {
            end -= 1;
        }
        let (part, tail) = rest.split_at(end);
        parts.push(part);
        rest = tail;
    }
    let id = line
        .split_once("\"hash\":\"")
        .and_then(|(_, hash)| hash.get(..12))
        .unwrap_or("-");
    let count = parts.len();
    parts
        .iter()
        .enumerate()
        .map(|(i, part)| format!("[{}/{count} {id}] {part}", i + 1))
        .collect()
}

pub(super) fn report(line: &str) -> std::io::Result<()> {
    static OPEN: std::sync::Once = std::sync::Once::new();
    // syslog keeps the pointer to the name, which is static.
    OPEN.call_once(|| unsafe { libc::openlog(c"cdsbx".as_ptr(), 0, libc::LOG_USER) });
    for message in messages(line) {
        let message = CString::new(message)?;
        unsafe { libc::syslog(libc::LOG_NOTICE, c"%s".as_ptr(), message.as_ptr()) };
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_lines_are_split_so_that_they_can_be_joined_again() {
        assert_eq!(messages("{}"), ["{}"]);
        let line = format!(
            "{{\"text\":\"{}\",\"unmapped\":{{\"hash\":\"0123456789abcdef\"}}}}",
            "ä".repeat(1200)
        );
        let parts = messages(&line);
        assert_eq!(parts.len(), 3);
        let joined: String = parts
            .iter()
            .enumerate()
            .map(|(i, part)| {
                assert!(part.len() < 1000);
                part.strip_prefix(&format!("[{}/3 0123456789ab] ", i + 1))
                    .unwrap()
            })
            .collect();
        assert_eq!(joined, line);
    }

    #[test]
    #[ignore = "writes to this Mac's log and reads it back"]
    fn a_long_line_arrives_whole_in_the_unified_log() {
        let id = format!("{:012x}", std::process::id());
        let line = format!("{{\"hash\":\"{id}\",\"text\":\"{}\"}}", "x".repeat(2500));
        report(&line).unwrap();
        std::thread::sleep(std::time::Duration::from_secs(3));
        let out = std::process::Command::new("/usr/bin/log")
            .args(["show", "--last", "1m", "--style", "ndjson", "--predicate"])
            .arg(format!("eventMessage CONTAINS \"/3 {id}] \""))
            .output()
            .unwrap();
        let joined: String = String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .filter_map(|v| v["eventMessage"].as_str().map(str::to_owned))
            .filter(|m| m.starts_with('['))
            .filter_map(|m| m.split_once("] ").map(|(_, part)| part.to_owned()))
            .collect();
        assert_eq!(joined, line);
    }
}
