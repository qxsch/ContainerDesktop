//! `cdsbx validate`, `fmt`, `schema` and `init`: the commands that read YAML and start nothing, so they need no
//! runtime and work on a machine that cannot run sandboxes, such as a CI runner.
use anyhow::{ensure, Context, Result};
use cdsbx::validate::{self, Checked, FileKind};
use cdsbx_spec::{Report, Severity};
use clap::{Args, ValueEnum};
use serde_json::json;
use std::{fs, path::PathBuf};

#[derive(Clone, Copy, ValueEnum)]
pub enum Format {
    /// Compiler-style lines: file:line:column: severity[code]: message.
    Text,
    /// One JSON document with every finding, for scripts and agents.
    Json,
    /// GitHub Actions annotations.
    Github,
    /// SARIF 2.1.0, for code scanning.
    Sarif,
}

#[derive(Args)]
pub struct ValidateArgs {
    /// Sandbox, profile, network policy, credentials or provider files; cdsbx.yaml when none is given.
    files: Vec<PathBuf>,
    #[arg(long, value_enum, default_value = "text")]
    format: Format,
    /// Same as --format json.
    #[arg(long, conflicts_with = "format")]
    json: bool,
    /// Fail on warnings too, such as retired modes.
    #[arg(long)]
    deny_warnings: bool,
    /// Also resolve the file against the installed runtime; needs a runtime pack.
    #[arg(long)]
    resolve: bool,
    /// Also check the credentials the rules name against this host: defined, allowed where the rules use them, and
    /// ready. Reads credentials.yaml and the credential store; runs no program.
    #[arg(long)]
    check_credentials: bool,
}

#[derive(Args)]
pub struct FmtArgs {
    /// Files to rewrite; cdsbx.yaml when none is given.
    files: Vec<PathBuf>,
    /// Rewrite the files. Without it, only list what would change.
    #[arg(long)]
    write: bool,
    /// Exit 1 when a file needs changes; change nothing.
    #[arg(long, conflicts_with = "write")]
    check: bool,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum SchemaKind {
    Sandbox,
    Profile,
    Network,
    /// The host's credentials.yaml.
    Credentials,
    /// A provider file of the host's providers folder.
    Provider,
}

#[derive(Args)]
pub struct InitArgs {
    /// The sandbox name; or `sandbox`, `profile` or `network` and then the name.
    #[arg(value_name = "NAME", num_args = 0..=2)]
    words: Vec<String>,
    /// The name, instead of a positional NAME.
    #[arg(long)]
    name: Option<String>,
    /// The profile a sandbox starts from, or the one a profile extends.
    #[arg(long, alias = "extends", default_value = "dev")]
    profile: String,
    /// Write the file instead of printing it; an existing file is never replaced.
    #[arg(short, long)]
    out: Option<PathBuf>,
}

fn files(given: Vec<PathBuf>) -> Vec<PathBuf> {
    if given.is_empty() {
        vec![PathBuf::from("cdsbx.yaml")]
    } else {
        given
    }
}

fn read(path: &PathBuf) -> Result<String> {
    fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))
}

struct Outcome {
    file: String,
    checked: Checked,
}

fn resolve(path: &PathBuf, kind: Option<FileKind>, report: &mut Report) {
    let outcome = (|| -> Result<()> {
        let host = cdsbx::Host::local()?;
        match kind {
            Some(FileKind::Sandbox) => host.plan(path).map(drop),
            Some(FileKind::Profile) => host.plan_profile(path, None, None).map(drop),
            _ => Ok(()),
        }
    })();
    if let Err(e) = outcome {
        let message = format!("{e:#}");
        let d = report.error("resolve", "", message.clone());
        if message.contains("os error 2") || message.contains("runtime") {
            d.hint("this check needs the installed runtime; set CDSBX_RUNTIME to the folder that holds runtime.json");
        }
    }
}

fn text(out: &[Outcome]) -> String {
    let mut s = String::new();
    for o in out {
        for d in &o.checked.report.items {
            let at = match (d.line, d.column) {
                (Some(l), Some(c)) => format!("{}:{l}:{c}", o.file),
                _ => o.file.clone(),
            };
            let place = if d.path.is_empty() { String::new() } else { format!("{}: ", d.path) };
            s.push_str(&format!("{at}: {}[{}]: {place}{}\n", d.severity.name(), d.code, d.message));
            if let Some(hint) = &d.hint {
                s.push_str(&format!("    = hint: {hint}\n"));
            }
        }
        let r = &o.checked.report;
        let kind = o.checked.kind.map_or("unknown", FileKind::name);
        if r.items.is_empty() {
            s.push_str(&format!("{}: ok ({kind})\n", o.file));
        } else {
            s.push_str(&format!(
                "{}: {} error(s), {} warning(s) ({kind})\n",
                o.file,
                r.count(Severity::Error),
                r.count(Severity::Warning)
            ));
        }
    }
    s
}

fn github(out: &[Outcome]) -> String {
    let mut s = String::new();
    for o in out {
        for d in &o.checked.report.items {
            let level = match d.severity {
                Severity::Error => "error",
                Severity::Warning => "warning",
                Severity::Info => "notice",
            };
            let mut at = format!("file={}", o.file);
            if let (Some(l), Some(c)) = (d.line, d.column) {
                at.push_str(&format!(",line={l},col={c}"));
            }
            let message = match &d.hint {
                Some(h) => format!("{}{} ({h})", if d.path.is_empty() { String::new() } else { format!("{}: ", d.path) }, d.message),
                None => d.message.clone(),
            };
            let message = message.replace('%', "%25").replace('\r', "%0D").replace('\n', "%0A");
            s.push_str(&format!("::{level} {at},title={}::{message}\n", d.code));
        }
    }
    s
}

fn json_report(out: &[Outcome]) -> serde_json::Value {
    json!(out
        .iter()
        .map(|o| json!({
            "file": o.file,
            "kind": o.checked.kind.map(FileKind::name),
            "ok": !o.checked.report.has_errors(),
            "diagnostics": o.checked.report.items.iter().map(diagnostic).collect::<Vec<_>>(),
        }))
        .collect::<Vec<_>>())
}

/// `{path, line, col, code, message, hint, severity}`: a finding as scripts and agents read it.
pub fn diagnostic(d: &cdsbx_spec::Diagnostic) -> serde_json::Value {
    let mut value = json!({
        "path": d.path,
        "line": d.line,
        "col": d.column,
        "code": d.code,
        "message": d.message,
        "hint": d.hint,
        "severity": d.severity,
    });
    if let Some(object) = value.as_object_mut() {
        object.retain(|_, v| !v.is_null());
    }
    value
}

fn sarif(out: &[Outcome]) -> serde_json::Value {
    let results: Vec<_> = out
        .iter()
        .flat_map(|o| {
            o.checked.report.items.iter().map(move |d| {
                let mut region = serde_json::Map::new();
                if let (Some(l), Some(c)) = (d.line, d.column) {
                    region.insert("startLine".into(), l.into());
                    region.insert("startColumn".into(), c.into());
                }
                json!({
                    "ruleId": d.code,
                    "level": match d.severity { Severity::Error => "error", Severity::Warning => "warning", Severity::Info => "note" },
                    "message": {"text": match &d.hint { Some(h) => format!("{} ({h})", d.message), None => d.message.clone() }},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": o.file}, "region": region}}],
                })
            })
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "cdsbx", "informationUri": "https://github.com/qxsch/ContainerDesktop"}}, "results": results}],
    })
}

/// Exit codes: 0 clean, 1 findings (errors, or warnings with --deny-warnings), 3 a file could not be read.
pub fn validate(args: ValidateArgs) -> Result<i32> {
    let format = if args.json { Format::Json } else { args.format };
    let mut out = Vec::new();
    let mut unreadable = false;
    let book = if args.check_credentials { Some(cdsbx::Host::local()?.credentials()) } else { None };
    for path in files(args.files) {
        let file = path.display().to_string();
        match read(&path) {
            Ok(text) => {
                let mut checked = validate::check(&text);
                if args.resolve && !checked.report.has_errors() {
                    resolve(&path, checked.kind, &mut checked.report);
                }
                if let Some(book) = &book {
                    if !checked.report.has_errors() {
                        checked.report.extend(validate::check_credentials(&text, book));
                    }
                }
                out.push(Outcome { file, checked });
            }
            Err(e) => {
                unreadable = true;
                let mut report = Report::default();
                report.error("unreadable", "", format!("{e:#}"));
                out.push(Outcome { file, checked: Checked { kind: None, report } });
            }
        }
    }
    match format {
        Format::Text => print!("{}", text(&out)),
        Format::Github => print!("{}", github(&out)),
        Format::Json => println!("{}", serde_json::to_string_pretty(&json_report(&out))?),
        Format::Sarif => println!("{}", serde_json::to_string_pretty(&sarif(&out))?),
    }
    let failed = out.iter().any(|o| {
        o.checked.report.has_errors()
            || (args.deny_warnings && o.checked.report.count(Severity::Warning) > 0)
    });
    Ok(if unreadable { 3 } else { i32::from(failed) })
}

/// Before a command resolves a file: its errors as `validate` prints them, and exit code 1. `None` when the file
/// has no errors (warnings are printed and do not stop it) or cannot be read, which the command itself reports.
pub fn refuse_invalid(path: &PathBuf) -> Result<Option<i32>> {
    let Ok(source) = fs::read_to_string(path) else {
        return Ok(None);
    };
    let checked = validate::check(&source);
    if checked.report.items.is_empty() {
        return Ok(None);
    }
    let failed = checked.report.has_errors();
    let out = [Outcome { file: path.display().to_string(), checked }];
    eprint!("{}", text(&out));
    Ok(failed.then_some(1))
}

pub fn fmt(args: FmtArgs) -> Result<i32> {
    let mut code = 0;
    for path in files(args.files) {
        let file = path.display();
        let original = read(&path)?;
        let up = validate::upgrade(&original);
        if let Some(report) = &up.blocked {
            code = 1;
            println!("{file}: needs a manual change; nothing was rewritten");
            for d in report.items.iter().filter(|d| d.severity == Severity::Error) {
                println!("    {}{}", d.text(), d.line.map(|l| format!(" (line {l})")).unwrap_or_default());
            }
            continue;
        }
        if up.changes.is_empty() {
            println!("{file}: already current");
            continue;
        }
        for c in &up.changes {
            println!("{file}:{}: {}  ->  {}", c.line, c.from, c.to);
        }
        if args.write {
            fs::write(&path, &up.text).with_context(|| format!("writing {file}"))?;
        } else {
            code = 1;
        }
    }
    Ok(code)
}

pub fn schema(kind: SchemaKind) -> Result<i32> {
    let value = cdsbx::json_schema(match kind {
        SchemaKind::Sandbox => FileKind::Sandbox,
        SchemaKind::Profile => FileKind::Profile,
        SchemaKind::Network => FileKind::Network,
        SchemaKind::Credentials => FileKind::Credentials,
        SchemaKind::Provider => FileKind::CredentialProvider,
    })?;
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(0)
}

/// The name of the current folder as a sandbox name: lowercase letters, digits and `-`.
fn folder_name() -> String {
    let folder = std::env::current_dir()
        .ok()
        .and_then(|d| d.file_name().map(|n| n.to_string_lossy().to_lowercase()))
        .unwrap_or_default();
    let mut name: String = folder
        .chars()
        .map(|c| if c.is_ascii_lowercase() || c.is_ascii_digit() { c } else { '-' })
        .collect();
    name = name.trim_matches('-').chars().take(48).collect::<String>().trim_end_matches('-').to_owned();
    if name.is_empty() || matches!(name.as_str(), "base" | "dev" | "docker") {
        "my-project".into()
    } else {
        name
    }
}

pub fn init(args: InitArgs) -> Result<i32> {
    let mut words = args.words.into_iter();
    let (what, name) = match words.next() {
        Some(kind) if matches!(kind.as_str(), "sandbox" | "profile" | "network") => (kind, words.next()),
        Some(name) => {
            ensure!(words.next().is_none(), "use `cdsbx init NAME` or `cdsbx init sandbox|profile|network NAME`");
            ("sandbox".to_owned(), Some(name))
        }
        None => ("sandbox".to_owned(), None),
    };
    ensure!(
        name.is_none() || args.name.is_none(),
        "give the name once, as NAME or --name"
    );
    let name = name.or(args.name).unwrap_or_else(folder_name);
    let text = validate::template(&what, &name, &args.profile)?;
    match args.out {
        Some(path) => {
            ensure!(!path.exists(), "{} exists; choose another file", path.display());
            fs::write(&path, text).with_context(|| format!("writing {}", path.display()))?;
            println!("Wrote {}; check it with: cdsbx validate {}", path.display(), path.display());
        }
        None => print!("{text}"),
    }
    Ok(0)
}
