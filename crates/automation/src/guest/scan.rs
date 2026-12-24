//! Finds guest MCP server definitions without starting any of them.
//!
//! One bounded POSIX `sh` script prints framed, encoded file contents. Every payload is base64 (or
//! hex when `base64` is missing), so guest data can never forge a frame marker.

use super::Found;
use cd_models::sandbox::{McpServerSpec, McpSource};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const MAX_FILE: usize = 64 * 1024;
pub(super) const MAX_TOTAL: usize = 512 * 1024;
pub(super) const MAX_FOUND: usize = 64;
pub(super) const MAX_SUGGESTIONS: usize = 16;
const MAX_DESCRIPTION: usize = 512;

/// Frames: `@@E <enc>`, `@@P`/`@@H` (working directory and home), `@@F <src>` (path, `@@C`,
/// contents), `@@S <src> <reason>` (skipped path), `@@X` (PATH match), `@@L` (file limit), `@@Z`.
/// Each block ends with `@@.`.
pub(super) const SCRIPT: &str = r#"LC_ALL=C; export LC_ALL
if command -v base64 >/dev/null 2>&1; then E=b64; else E=hex; fi
enc() { if [ "$E" = b64 ]; then base64; else od -A n -v -t x1; fi; }
put() { printf '%s' "$1" | enc; echo; echo "@@."; }
echo "@@E $E"
echo "@@P"; put "$PWD"
echo "@@H"; put "$HOME"
n=0; total=0
emit() {
  [ -f "$2" ] && [ -r "$2" ] || return 0
  if [ "$n" -ge 64 ]; then echo "@@L"; return 0; fi
  n=$((n + 1))
  size=$(wc -c < "$2" 2>/dev/null | tr -dc 0-9)
  [ -n "$size" ] || size=0
  if [ "$size" -gt 65536 ]; then echo "@@S $1 size"; put "$2"; return 0; fi
  if [ $((total + size)) -gt 524288 ]; then echo "@@S $1 total"; put "$2"; return 0; fi
  total=$((total + size))
  echo "@@F $1"; printf '%s' "$2" | enc; echo; echo "@@C"
  dd if="$2" bs=4096 count=16 2>/dev/null | enc
  echo; echo "@@."
}
for f in /etc/cdsbx/mcp.d/*.json; do emit system "$f"; done
if [ -n "$HOME" ]; then for f in "$HOME"/.config/cdsbx/mcp.d/*.json; do emit user "$f"; done; fi
emit project "$PWD/.mcp.json"
emit vscode "$PWD/.vscode/mcp.json"
x=0
old=$IFS; IFS=:; set -f; set -- $PATH; set +f; IFS=$old
for d in "$@"; do
  [ -n "$d" ] && [ -d "$d" ] || continue
  for f in "$d"/mcp-server-* "$d"/*-mcp "$d"/*-mcp-server; do
    [ -f "$f" ] && [ -x "$f" ] || continue
    if [ "$x" -ge 32 ]; then break 2; fi
    x=$((x + 1))
    echo "@@X"; put "$f"
  done
done
echo "@@Z"
"#;

pub(super) fn argv() -> Vec<String> {
    vec!["/bin/sh".into(), "-c".into(), SCRIPT.into()]
}

#[derive(Debug, Default)]
pub(super) struct Scan {
    pub pwd: String,
    pub home: String,
    pub files: Vec<(McpSource, String, Vec<u8>)>,
    /// Source, path and reason.
    pub skipped: Vec<(McpSource, String, String)>,
    pub paths: Vec<String>,
    pub limited: bool,
    pub complete: bool,
}

fn source(tag: &str) -> Option<McpSource> {
    Some(match tag {
        "system" => McpSource::System,
        "user" => McpSource::User,
        "project" => McpSource::Project,
        "vscode" => McpSource::VsCode,
        _ => return None,
    })
}

pub(super) fn label(source: McpSource) -> &'static str {
    match source {
        McpSource::Manual => "Manual",
        McpSource::Profile => "Profile",
        McpSource::System => "System",
        McpSource::User => "User",
        McpSource::Project => "Project",
        McpSource::VsCode => "VS Code",
        McpSource::Path => "PATH",
    }
}

fn base64(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0);
    for &c in text {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            c if c.is_ascii_whitespace() => continue,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn hex(text: &[u8]) -> Option<Vec<u8>> {
    let digits: Vec<u8> = text
        .iter()
        .copied()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    digits
        .chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok())
        .collect()
}

/// One encoded block up to `end`, bounded by the guest file limit.
fn block<'a>(
    lines: &mut impl Iterator<Item = &'a [u8]>,
    end: &[u8],
    hexed: bool,
) -> Option<Vec<u8>> {
    let mut data = Vec::new();
    for line in lines.by_ref() {
        if line == end {
            return if hexed { hex(&data) } else { base64(&data) };
        }
        if line.starts_with(b"@@") || data.len() + line.len() > MAX_FILE * 3 {
            return None;
        }
        data.extend_from_slice(line);
    }
    None
}

pub(super) fn parse(output: &[u8]) -> Scan {
    let mut scan = Scan::default();
    let mut lines = output.split(|&b| b == b'\n').map(|l| l.trim_ascii());
    let mut hexed = false;
    let text = |b: Vec<u8>| String::from_utf8_lossy(&b).into_owned();
    while let Some(line) = lines.next() {
        let Ok(line) = std::str::from_utf8(line) else {
            continue;
        };
        let mut words = line.split_ascii_whitespace();
        match words.next() {
            Some("@@E") => hexed = words.next() == Some("hex"),
            Some(tag @ ("@@P" | "@@H")) => {
                if let Some(value) = block(&mut lines, b"@@.", hexed).map(text) {
                    if tag == "@@P" {
                        scan.pwd = value;
                    } else {
                        scan.home = value;
                    }
                }
            }
            Some("@@F") => {
                let src = words.next().and_then(source);
                let path = block(&mut lines, b"@@C", hexed).map(text);
                let body = block(&mut lines, b"@@.", hexed);
                if let (Some(src), Some(path), Some(mut body)) = (src, path, body) {
                    body.truncate(MAX_FILE);
                    let used: usize = scan.files.iter().map(|f| f.2.len()).sum();
                    if used + body.len() > MAX_TOTAL {
                        scan.skipped.push((src, path, "total".into()));
                    } else {
                        scan.files.push((src, path, body));
                    }
                }
            }
            Some("@@S") => {
                let src = words.next().and_then(source);
                let reason = words.next().unwrap_or("size").to_string();
                if let (Some(src), Some(path)) = (src, block(&mut lines, b"@@.", hexed).map(text)) {
                    scan.skipped.push((src, path, reason));
                }
            }
            Some("@@X") => {
                if let Some(path) = block(&mut lines, b"@@.", hexed).map(text) {
                    scan.paths.push(path);
                }
            }
            Some("@@L") => scan.limited = true,
            Some("@@Z") => scan.complete = true,
            _ => {}
        }
    }
    scan
}

/// JSON with comments and trailing commas, as VS Code writes it.
fn strip_jsonc(text: &str) -> String {
    let mut plain = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                plain.push(c);
                while let Some(c) = chars.next() {
                    plain.push(c);
                    if c == '\\' {
                        if let Some(n) = chars.next() {
                            plain.push(n);
                        }
                    } else if c == '"' {
                        break;
                    }
                }
            }
            '/' if chars.peek() == Some(&'/') => {
                while chars.peek().is_some_and(|&n| n != '\n') {
                    chars.next();
                }
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut prev = ' ';
                for n in chars.by_ref() {
                    if prev == '*' && n == '/' {
                        break;
                    }
                    prev = n;
                }
                plain.push(' ');
            }
            _ => plain.push(c),
        }
    }
    let mut out = String::with_capacity(plain.len());
    let (mut quoted, mut escaped) = (false, false);
    for (i, c) in plain.char_indices() {
        if quoted {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                quoted = false;
            }
        } else if c == '"' {
            quoted = true;
        } else if c == ',' && plain[i + 1..].trim_start().starts_with(['}', ']']) {
            continue;
        }
        out.push(c);
    }
    out
}

fn clip(text: &str, max: usize) -> String {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

/// Lowercase letters, digits and single hyphens, at most 24 characters.
pub(super) fn server_name(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars().map(|c| c.to_ascii_lowercase()) {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            out.push(c);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    clip(&out, 24).trim_end_matches('-').to_string()
}

fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn fill(
    spec: &mut McpServerSpec,
    source: McpSource,
    value: &Value,
    scan: &Scan,
) -> Result<(), String> {
    let obj = value.as_object().ok_or("The definition is not an object")?;
    if let Some(d) = obj.get("description").and_then(Value::as_str) {
        spec.description = clip(d, MAX_DESCRIPTION);
    }
    match obj.get("type").and_then(Value::as_str) {
        None | Some("stdio") | Some("local") => {}
        Some(t) => {
            return Err(format!(
                "Only stdio servers can be forwarded, not {}",
                clip(t, 32)
            ))
        }
    }
    if obj.contains_key("url") || obj.contains_key("serverUrl") {
        return Err("Only stdio servers can be forwarded, not remote URLs".into());
    }
    if obj.contains_key("envFile") {
        return Err("envFile is not supported. Set env instead".into());
    }
    spec.command = obj
        .get("command")
        .and_then(Value::as_str)
        .ok_or("Missing command")?
        .into();
    if let Some(args) = obj.get("args") {
        spec.args = args
            .as_array()
            .ok_or("args must be a list")?
            .iter()
            .map(scalar)
            .collect::<Option<_>>()
            .ok_or("Arguments must be strings")?;
    }
    if let Some(env) = obj.get("env") {
        for (k, v) in env.as_object().ok_or("env must be an object")? {
            spec.env.insert(
                k.clone(),
                scalar(v).ok_or("Environment values must be strings")?,
            );
        }
    }
    if let Some(cwd) = obj.get("cwd") {
        spec.cwd = Some(cwd.as_str().ok_or("cwd must be a string")?.into());
    }
    let base = scan.pwd.rsplit('/').next().unwrap_or_default();
    let vars = [
        ("${workspaceFolder}", scan.pwd.as_str()),
        ("${workspaceFolderBasename}", base),
        ("${userHome}", scan.home.as_str()),
        ("${pathSeparator}", "/"),
    ];
    let values = std::iter::once(&mut spec.command)
        .chain(spec.args.iter_mut())
        .chain(spec.env.values_mut())
        .chain(spec.cwd.iter_mut());
    for value in values {
        if value.contains("${input:") {
            return Err("Uses ${input:…} placeholders, which need an interactive prompt".into());
        }
        for (var, with) in vars {
            if value.contains(var) {
                *value = value.replace(var, with);
            }
        }
        if value.contains("${") {
            return Err("Uses a placeholder that cannot be resolved outside its editor".into());
        }
    }
    if matches!(source, McpSource::Project | McpSource::VsCode) && scan.pwd.starts_with('/') {
        let pwd = scan.pwd.trim_end_matches('/');
        spec.cwd = Some(match spec.cwd.take() {
            None => scan.pwd.clone(),
            Some(d) if d.starts_with('/') => d,
            Some(d) => format!("{pwd}/{}", d.trim_start_matches("./")),
        });
    }
    spec.validate().map_err(String::from)
}

fn problem(name: &str, source: McpSource, origin: &str, error: String) -> Found {
    let stem = origin.rsplit('/').next().unwrap_or_default();
    Found {
        spec: McpServerSpec {
            name: Some(server_name(name))
                .filter(|n| !n.is_empty())
                .or_else(|| Some(server_name(stem.trim_end_matches(".json"))))
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| "config".into()),
            ..Default::default()
        },
        source,
        origin: origin.into(),
        unsupported: error,
    }
}

/// Every definition the scan found, in discovery order, before precedence is applied.
pub(super) fn found(scan: &Scan) -> Vec<Found> {
    let mut out = Vec::new();
    for (source, path, body) in &scan.files {
        let text = String::from_utf8_lossy(body);
        let parsed =
            serde_json::from_str::<Value>(&strip_jsonc(text.trim_start_matches('\u{feff}')));
        let keys = if *source == McpSource::VsCode {
            ["servers", "mcpServers"]
        } else {
            ["mcpServers", "servers"]
        };
        let servers: Option<&Map<String, Value>> = match &parsed {
            Ok(root) => keys
                .iter()
                .find_map(|k| root.get(*k))
                .and_then(Value::as_object),
            Err(e) => {
                out.push(problem("", *source, path, format!("Invalid JSON: {e}")));
                continue;
            }
        };
        let Some(servers) = servers else {
            if matches!(source, McpSource::System | McpSource::User) {
                out.push(problem(
                    "",
                    *source,
                    path,
                    format!("Missing the {} object", keys[0]),
                ));
            }
            continue;
        };
        for (name, value) in servers {
            if out.len() >= MAX_FOUND {
                break;
            }
            let mut spec = McpServerSpec {
                name: name.clone(),
                ..Default::default()
            };
            let error = fill(&mut spec, *source, value, scan)
                .err()
                .unwrap_or_default();
            if !error.is_empty() && spec.name.len() > 64 {
                spec.name = server_name(name);
            }
            out.push(Found {
                spec,
                source: *source,
                origin: path.clone(),
                unsupported: error,
            });
        }
    }
    for (source, path, reason) in &scan.skipped {
        let why = if reason == "size" {
            "Skipped: larger than 64 KiB".to_string()
        } else {
            "Skipped: discovery reads at most 512 KiB of configuration".to_string()
        };
        out.push(problem("", *source, path, why));
    }
    out.truncate(MAX_FOUND);
    let mut seen = BTreeSet::new();
    for path in &scan.paths {
        let base = path.rsplit('/').next().unwrap_or_default();
        if !seen.insert(base.to_string()) {
            continue;
        }
        let stem = base
            .strip_prefix("mcp-server-")
            .or_else(|| base.strip_suffix("-mcp-server"))
            .or_else(|| base.strip_suffix("-mcp"))
            .unwrap_or(base);
        let name = server_name(stem);
        if name.is_empty() || !path.starts_with('/') {
            continue;
        }
        out.push(Found {
            spec: McpServerSpec {
                name,
                command: path.clone(),
                ..Default::default()
            },
            source: McpSource::Path,
            origin: path.clone(),
            unsupported: String::new(),
        });
    }
    out
}

/// Applies precedence (Manual > Profile > System > User > Project > VS Code), shadowing, the
/// runnable-server limit and suggestion filtering. Returns every entry, winners first per source.
pub(super) fn merge(
    manual: &BTreeMap<String, McpServerSpec>,
    profile: &str,
    profiled: &[McpServerSpec],
    scanned: &[Found],
    limit: usize,
) -> Vec<Found> {
    let mut all: Vec<Found> = manual
        .values()
        .map(|spec| Found {
            spec: spec.clone(),
            source: McpSource::Manual,
            origin: String::new(),
            unsupported: spec.validate().err().unwrap_or_default().into(),
        })
        .chain(profiled.iter().map(|spec| Found {
            spec: spec.clone(),
            source: McpSource::Profile,
            origin: profile.into(),
            unsupported: spec.validate().err().unwrap_or_default().into(),
        }))
        .chain(
            scanned
                .iter()
                .filter(|f| f.source != McpSource::Path)
                .cloned(),
        )
        .collect();
    all.sort_by_key(|f| f.source);
    let mut winners: BTreeMap<String, (McpSource, String)> = BTreeMap::new();
    let mut runnable = 0;
    for f in &mut all {
        // A file that could not be read is not a server and shadows nothing.
        if f.spec.command.is_empty() && !f.unsupported.is_empty() {
            continue;
        }
        if let Some((source, origin)) = winners.get(&f.spec.name) {
            if f.unsupported.is_empty() {
                f.unsupported = if origin.is_empty() {
                    format!("Shadowed by {}", label(*source))
                } else {
                    format!("Shadowed by {} ({origin})", label(*source))
                };
            }
            continue;
        }
        winners.insert(f.spec.name.clone(), (f.source, f.origin.clone()));
        if f.unsupported.is_empty() {
            runnable += 1;
            if runnable > limit {
                f.unsupported = format!("Limit of {limit} servers reached");
            }
        }
    }
    let commands: BTreeSet<&str> = all
        .iter()
        .map(|f| f.spec.command.rsplit('/').next().unwrap_or_default())
        .collect();
    let mut suggestions: Vec<Found> = Vec::new();
    for f in scanned.iter().filter(|f| f.source == McpSource::Path) {
        let base = f.spec.command.rsplit('/').next().unwrap_or_default();
        if suggestions.len() >= MAX_SUGGESTIONS
            || winners.contains_key(&f.spec.name)
            || commands.contains(base)
            || suggestions.iter().any(|s| s.spec.name == f.spec.name)
        {
            continue;
        }
        suggestions.push(f.clone());
    }
    all.extend(suggestions);
    all
}
