//! `cdsbx credential` and `cdsbx provider`: the names that rules may use, and the secrets behind them. They read and
//! write the host's `credentials.yaml` and the operating system's credential store and start nothing, so they need no
//! runtime.
use super::check;
use anyhow::{bail, ensure, Context, Result};
use cdsbx::{
    credentials::{
        inventory::{self, Index},
        registry, Book, Origin, State, Summary,
    },
    validate, Host,
};
use cdsbx_spec::{
    credential::{command_summary, Auth, Format, Grant},
    Report, Severity,
};
use clap::{Args, Subcommand, ValueEnum};
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    terminal,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    fs,
    io::{self, IsTerminal, Read, Write},
    path::{Path, PathBuf},
    process::Command,
};
use zeroize::Zeroizing;

#[derive(Subcommand)]
pub enum Credentials {
    /// List the credentials rules can name, where each secret comes from and whether it is there.
    Ls {
        #[arg(long)]
        json: bool,
    },
    /// Show one credential: where it may be sent, how the secret is presented, and which profiles and sandboxes name it.
    Show {
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// Define a credential in credentials.yaml, without a secret in it.
    #[command(after_help = "\
Examples:
  cdsbx credential add internal --scope \"GET|POST https://api.corp.example/v1/**\"
      a secret you store with `cdsbx credential set internal`
  cdsbx credential add anthropic --env ANTHROPIC_API_KEY --auth header:x-api-key --scope \"POST https://api.anthropic.com/v1/messages\"
      a secret from an environment variable, sent as the x-api-key header
  cdsbx credential add vault --scope \"GET https://vault.example.org/**\" -- op read op://team/vault/token
      a secret from a program, asked again when its answer is older than --ttl")]
    Add(AddArgs),
    /// Open credentials.yaml in your editor ($VISUAL or $EDITOR), and check it before it is saved.
    Edit,
    /// Store the secret of a credential in the operating system's credential store. It is asked for without echo.
    Set {
        name: String,
        /// Read the secret from standard input instead of asking for it.
        #[arg(long)]
        stdin: bool,
    },
    /// Remove only the stored secret of a credential.
    Clear { name: String },
    /// Remove the definition of a credential from credentials.yaml, and its stored secret.
    Rm {
        name: String,
        /// Keep the stored secret.
        #[arg(long)]
        keep_secret: bool,
    },
    /// Ask a credential for its secret now and say whether it works. Prints the names of the headers it would set,
    /// never a secret.
    Test {
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// Check that the credentials named by profiles, sandboxes or files are defined, allowed where the rules use them,
    /// and ready. Without files, checks every installed profile and saved sandbox.
    Check {
        files: Vec<PathBuf>,
        #[arg(long)]
        json: bool,
        /// Fail on warnings too, such as a secret that is not stored yet.
        #[arg(long)]
        deny_warnings: bool,
    },
}

#[derive(Subcommand)]
pub enum Providers {
    /// List the providers a credential can ask for its secret, such as the GitHub CLI.
    Ls {
        #[arg(long)]
        json: bool,
    },
    /// Show one provider: the program it runs, its settings, and where it says the secret may go.
    Show {
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// Write a new provider as providers/NAME.yaml. Your editor ($VISUAL or $EDITOR) opens a starting point, and the
    /// file is checked before it is saved.
    #[command(after_help = "\
A provider runs a program that prints a secret, or a JSON document with a token and when it expires, and a credential
that names it as its `provider:` gets the secret from it. The file is YAML:

  version: 1
  kind: CredentialProvider
  name: my-tool
  command: [my-tool, token]
  scopes: ['GET https://api.example.org/**']

Without an editor, give the file: `cdsbx provider new my-tool --file my-tool.yaml`, or `--file -` for standard input.")]
    New {
        /// The name credentials write after `provider:`: lowercase letters, digits and `-`. It is the name of the file.
        name: String,
        /// Take the provider from this file, or from standard input with `-`, instead of opening the editor.
        #[arg(long, value_name = "FILE")]
        file: Option<PathBuf>,
    },
    /// Change a provider in your editor, and check it before it is saved. A built-in provider opens as the file that
    /// would take its place.
    Edit {
        name: String,
        /// Take the provider from this file, or from standard input with `-`, instead of opening the editor.
        #[arg(long, value_name = "FILE")]
        file: Option<PathBuf>,
    },
    /// Take the file of a provider away, keeping it as NAME.yaml.bak. A built-in provider that the file replaced is in
    /// use again.
    Rm { name: String },
}

#[derive(Clone, Copy, ValueEnum)]
enum Printed {
    /// The secret and a newline.
    Text,
    /// A JSON document with the token, or headers, and when they expire.
    Json,
}

#[derive(Args)]
pub struct AddArgs {
    /// The name rules write after `credential:`: lowercase letters, digits and `-`.
    name: String,
    /// Where the secret may be sent: `[METHODS ]https://HOST/PATH`, such as `GET|POST https://api.example.org/v1/**`.
    /// Repeat for several. Without any, the secret may be sent to any address, with any method.
    #[arg(long = "scope", value_name = "SCOPE")]
    scopes: Vec<String>,
    /// Take the secret from this environment variable of the process that runs the sandbox.
    #[arg(long, value_name = "VAR", conflicts_with_all = ["provider", "command"])]
    env: Option<String>,
    /// Ask a provider for the secret, such as `gh`. `cdsbx provider ls` lists them.
    #[arg(long, conflicts_with = "command")]
    provider: Option<String>,
    /// A setting for the provider, `KEY=VALUE`, such as `hostname=github.example.org`. Repeat for several.
    #[arg(long = "with", value_name = "KEY=VALUE", requires = "provider")]
    with: Vec<String>,
    /// How the secret is sent: `bearer` (the default), `provider`, `basic:USER` or `header:NAME`.
    #[arg(long)]
    auth: Option<String>,
    /// With `--auth header:NAME`: text before the secret, such as `Token `.
    #[arg(long, requires = "auth")]
    prefix: Option<String>,
    /// What the credential is for.
    #[arg(long)]
    description: Option<String>,
    /// How long the answer of a provider or a command is reused, such as `5m`.
    #[arg(long, conflicts_with = "env")]
    ttl: Option<String>,
    /// A reminder date for a stored secret, `YYYY-MM-DD`.
    #[arg(long, conflicts_with_all = ["env", "provider", "command"])]
    expires: Option<String>,
    /// What a command prints.
    #[arg(long, value_enum, requires = "command")]
    format: Option<Printed>,
    /// Change the credential if it is already defined.
    #[arg(long)]
    replace: bool,
    /// A program that prints the secret: put `--` before it.
    #[arg(last = true)]
    command: Vec<String>,
}

fn auth_of(args: &AddArgs) -> Result<Option<Auth>> {
    let Some(text) = args.auth.as_deref() else {
        return Ok(None);
    };
    let mut map = serde_yaml::Mapping::new();
    match text.split_once(':') {
        None => return Ok(Some(Auth::from_value(&text.into()).map_err(anyhow::Error::msg)?)),
        Some(("basic", user)) => {
            map.insert("basic".into(), user.into());
        }
        Some(("header", name)) => {
            map.insert("header".into(), name.into());
            if let Some(prefix) = &args.prefix {
                map.insert("prefix".into(), prefix.as_str().into());
            }
        }
        Some(_) => bail!("--auth is `bearer`, `provider`, `basic:USER` or `header:NAME`"),
    }
    ensure!(
        args.prefix.is_none() || text.starts_with("header:"),
        "--prefix goes with --auth header:NAME"
    );
    Ok(Some(Auth::from_value(&map.into()).map_err(anyhow::Error::msg)?))
}

fn grant_of(args: AddArgs) -> Result<Grant> {
    let mut grant = Grant {
        description: args.description.clone(),
        scopes: args.scopes.clone(),
        env: args.env.clone(),
        provider: args.provider.clone(),
        command: args.command.clone(),
        ttl: args.ttl.clone(),
        expires: args.expires.clone(),
        auth: auth_of(&args)?,
        format: args.format.map(|f| match f {
            Printed::Text => Format::Text,
            Printed::Json => Format::Json,
        }),
        ..Grant::default()
    };
    for pair in &args.with {
        let (key, value) = pair.split_once('=').context("use --with KEY=VALUE")?;
        grant.with.insert(key.to_owned(), value.to_owned());
    }
    Ok(grant)
}

fn state_name(state: State) -> &'static str {
    match state {
        State::Ready => "ready",
        State::Missing => "missing",
        State::Unchecked => "unchecked",
        State::Invalid => "invalid",
        State::Error => "error",
    }
}

/// Where a provider comes from: the program itself, or the file in `providers/` that defines it.
fn provider_origin(name: &str, origin: Origin) -> String {
    match origin {
        Origin::Builtin => "built in".to_owned(),
        Origin::File => format!("{}/{name}.yaml", registry::PROVIDERS),
    }
}

fn table(rows: &[Vec<String>]) {
    let columns = rows.iter().map(Vec::len).max().unwrap_or(0);
    let widths: Vec<usize> = (0..columns)
        .map(|c| rows.iter().filter_map(|r| r.get(c)).map(|s| s.chars().count()).max().unwrap_or(0))
        .collect();
    for row in rows {
        let mut line = String::new();
        for (c, cell) in row.iter().enumerate() {
            if c + 1 == row.len() {
                line.push_str(cell);
            } else {
                line.push_str(&format!("{cell:<width$}  ", width = widths[c]));
            }
        }
        println!("{}", line.trim_end());
    }
}

fn used_by(index: &Index, name: &str) -> Vec<String> {
    let places: BTreeSet<String> = index.uses(name).iter().map(|u| u.place.to_string()).collect();
    places.into_iter().collect()
}

fn summary_json(summary: &Summary, index: &Index) -> Result<Value> {
    let mut value = serde_json::to_value(summary)?;
    value["usedBy"] = json!(used_by(index, &summary.name));
    Ok(value)
}

fn print_report(place: &str, report: &Report) {
    for d in &report.items {
        let at = match (d.line, d.column) {
            (Some(l), Some(c)) => format!("{place}:{l}:{c}"),
            _ => place.to_owned(),
        };
        let here = if d.path.is_empty() { String::new() } else { format!("{}: ", d.path) };
        println!("{at}: {}[{}]: {here}{}", d.severity.name(), d.code, d.message);
        if let Some(hint) = &d.hint {
            println!("    = hint: {hint}");
        }
    }
}

/// A secret typed at the terminal, without echo.
fn ask(prompt: &str) -> Result<Zeroizing<String>> {
    ensure!(
        io::stdin().is_terminal(),
        "there is no terminal to ask on; pass the secret on standard input with --stdin"
    );
    eprint!("{prompt}");
    io::stderr().flush()?;
    terminal::enable_raw_mode()?;
    let secret = read_hidden();
    let _ = terminal::disable_raw_mode();
    eprintln!();
    secret
}

fn read_hidden() -> Result<Zeroizing<String>> {
    let mut secret = Zeroizing::new(String::new());
    loop {
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.kind == KeyEventKind::Release {
            continue;
        }
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Enter => return Ok(secret),
            KeyCode::Esc => bail!("cancelled"),
            KeyCode::Char('c') if control && !key.modifiers.contains(KeyModifiers::ALT) => bail!("cancelled"),
            KeyCode::Backspace => {
                secret.pop();
            }
            // AltGr reports control and alt together.
            KeyCode::Char(c) if !control || key.modifiers.contains(KeyModifiers::ALT) => secret.push(c),
            _ => {}
        }
    }
}

fn read_stdin() -> Result<Zeroizing<String>> {
    let mut text = Zeroizing::new(String::new());
    io::stdin().lock().take(8 * 1024).read_to_string(&mut text)?;
    let first = text.lines().next().unwrap_or_default().to_owned();
    Ok(Zeroizing::new(first))
}

/// The program that edits `credentials.yaml`.
fn editor() -> Vec<String> {
    for var in ["VISUAL", "EDITOR"] {
        let Ok(value) = std::env::var(var) else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        if Path::new(value).is_file() {
            return vec![value.to_owned()];
        }
        return value.split_whitespace().map(str::to_owned).collect();
    }
    vec![if cfg!(windows) { "notepad" } else { "vi" }.to_owned()]
}

/// Edit `original` in the editor until it passes `check` and `save` takes it. `label` is how messages name the file,
/// `file` what the editor opens. With `must_change`, leaving the text as it was saves nothing: it is a starting point.
fn edit_text(
    label: &str,
    file: &str,
    original: &str,
    must_change: bool,
    check: impl Fn(&str) -> Report,
    save: impl Fn(&str) -> Result<Report>,
) -> Result<i32> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join(file);
    fs::write(&path, original)?;
    let command = editor();
    loop {
        let status = Command::new(&command[0])
            .args(&command[1..])
            .arg(&path)
            .status()
            .with_context(|| format!("starting {}; set $EDITOR", command[0]))?;
        ensure!(status.success(), "{} failed ({status})", command[0]);
        let text = fs::read_to_string(&path)?;
        if text == original {
            if must_change {
                eprintln!("Nothing was saved: {label} is still the example");
                return Ok(1);
            }
            println!("{label} is unchanged");
            return Ok(0);
        }
        let report = check(&text);
        print_report(label, &report);
        let mut failed = report.has_errors();
        if !failed {
            match save(&text) {
                Ok(saved) => {
                    print_report(label, &saved);
                    println!("Saved {label}");
                    return Ok(0);
                }
                Err(e) => {
                    eprintln!("{label}: {e:#}");
                    failed = true;
                }
            }
        }
        if failed {
            if !io::stdin().is_terminal() {
                bail!("not saved: {label} has errors");
            }
            eprint!("Edit again? [Y/n] ");
            io::stderr().flush()?;
            let mut answer = String::new();
            io::stdin().read_line(&mut answer)?;
            if answer.trim().to_ascii_lowercase().starts_with('n') {
                bail!("not saved: {label} has errors");
            }
        }
    }
}

fn edit(book: &Book) -> Result<i32> {
    let original = book.text()?;
    edit_text(
        registry::FILE,
        registry::FILE,
        &original,
        false,
        Book::check_text,
        |text| book.save_text(text),
    )
}

/// What a provider file says, read from a file or from standard input (`-`).
fn read_provider_text(file: &Path) -> Result<String> {
    // One byte more than a provider file may hold, so that a file that is too large is refused and not cut short.
    let limit = 64 * 1024 + 1;
    let mut text = String::new();
    if file == Path::new("-") {
        io::stdin().lock().take(limit).read_to_string(&mut text)?;
    } else {
        fs::File::open(file)
            .with_context(|| format!("cannot read {}", file.display()))?
            .take(limit)
            .read_to_string(&mut text)
            .with_context(|| format!("cannot read {}", file.display()))?;
    }
    Ok(text)
}

/// `provider new` and `provider edit`: the file of a provider, from a file or standard input, or in the editor.
fn provider_file(book: &Book, name: &str, create: bool, file: Option<&Path>) -> Result<i32> {
    let label = format!("{}/{name}.yaml", registry::PROVIDERS);
    if let Some(file) = file {
        let report = book.save_provider(name, &read_provider_text(file)?, create)?;
        print_report(&label, &report);
        println!("Saved {label}");
        return Ok(0);
    }
    // Asked for before the editor opens, so a name that cannot be a file stops here.
    cdsbx_spec::credential::check_name(name).map_err(anyhow::Error::msg)?;
    let original = if create {
        ensure!(!book.has_provider_file(name), "{label} exists already; `cdsbx provider edit {name}` changes it");
        cdsbx_spec::credential::provider_skeleton(name)
    } else {
        book.provider_text(name)?
    };
    edit_text(
        &label,
        &format!("{name}.yaml"),
        &original,
        create,
        |text| Book::check_provider_text(name, text),
        |text| book.save_provider(name, text, create),
    )
}

fn list(host: &Host, book: &Book, json: bool) -> Result<i32> {
    let listing = book.list();
    let index = Index::scan(host);
    let defined: BTreeSet<&str> = listing.credentials.iter().map(|c| c.name.as_str()).collect();
    let undefined: Vec<&str> = index.names().filter(|n| !defined.contains(n)).collect();
    if json {
        let credentials = listing
            .credentials
            .iter()
            .map(|c| summary_json(c, &index))
            .collect::<Result<Vec<_>>>()?;
        let undefined: Vec<Value> = undefined
            .iter()
            .map(|n| json!({"name": n, "usedBy": used_by(&index, n)}))
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "broken": listing.broken,
                "credentials": credentials,
                "undefined": undefined,
                "problems": listing.problems,
            }))?
        );
        return Ok(0);
    }
    if let Some(broken) = &listing.broken {
        eprintln!("credentials.yaml cannot be used, so no credential is presented: {broken}");
    }
    let mut rows = vec![vec!["NAME".into(), "SOURCE".into(), "STATE".into(), "USED BY".into()]];
    for c in &listing.credentials {
        let origin = if c.origin == Origin::Builtin { " (built in)" } else { "" };
        rows.push(vec![
            c.name.clone(),
            format!("{}{origin}", c.detail),
            state_name(c.state).into(),
            used_by(&index, &c.name).join(", "),
        ]);
    }
    for name in undefined {
        rows.push(vec![
            name.into(),
            "-".into(),
            "undefined".into(),
            used_by(&index, name).join(", "),
        ]);
    }
    if rows.len() == 1 {
        println!("No credentials. `cdsbx credential add NAME` defines one.");
    } else {
        table(&rows);
    }
    for (file, problem) in &listing.problems {
        eprintln!("providers/{file}: {problem}");
    }
    Ok(0)
}

fn show(host: &Host, book: &Book, name: &str, json: bool) -> Result<i32> {
    let index = Index::scan(host);
    let Some(summary) = book.summary(name) else {
        let places = used_by(&index, name);
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({"name": name, "state": "undefined", "usedBy": places}))?
            );
        } else {
            println!("no credential is named `{name}`; `cdsbx credential add {name}` defines it");
            if !places.is_empty() {
                println!("named by: {}", places.join(", "));
            }
        }
        return Ok(1);
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&summary_json(&summary, &index)?)?);
        return Ok(0);
    }
    let origin = if summary.origin == Origin::Builtin { " (built in)" } else { "" };
    println!("{}{origin}", summary.name);
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row = |label: &str, value: String| rows.push(vec![format!("  {label}"), value]);
    if !summary.description.is_empty() {
        row("what", summary.description.clone());
    }
    row("source", summary.detail.clone());
    row("auth", summary.auth.clone());
    if summary.scopes.is_empty() && !summary.source.is_empty() {
        row("scopes", "none: any address, any method".into());
    }
    for (i, scope) in summary.scopes.iter().enumerate() {
        row(if i == 0 { "scopes" } else { "" }, scope.clone());
    }
    if let Some(expires) = &summary.expires {
        row("expires", format!("{expires} (a reminder)"));
    }
    let note = summary.note.as_deref().map(|n| format!(": {n}")).unwrap_or_default();
    row("state", format!("{}{note}", state_name(summary.state)));
    for (i, usage) in index.uses(name).iter().enumerate() {
        row(if i == 0 { "used by" } else { "" }, format!("{}: {}", usage.place, usage.at));
    }
    table(&rows);
    Ok(0)
}

fn check_all(host: &Host, book: &Book, files: Vec<PathBuf>, json: bool, deny_warnings: bool) -> Result<i32> {
    let mut results: Vec<(String, Report)> = Vec::new();
    if files.is_empty() {
        for name in host.profile_names().unwrap_or_default() {
            if let Ok(config) = host.profile(&name) {
                let needs = inventory::needs_of(&config.network);
                results.push((format!("profile {name}"), inventory::check(&needs, book)));
            }
        }
        for info in host.list().unwrap_or_default() {
            let needs = inventory::needs_of(&info.config.network);
            results.push((format!("sandbox {}", info.name), inventory::check(&needs, book)));
        }
    } else {
        for file in files {
            let text = fs::read_to_string(&file).with_context(|| format!("reading {}", file.display()))?;
            results.push((file.display().to_string(), validate::check_credentials(&text, book)));
        }
    }
    let failed = results.iter().any(|(_, r)| r.has_errors() || (deny_warnings && r.count(Severity::Warning) > 0));
    if json {
        let items: Vec<Value> = results
            .iter()
            .map(|(place, report)| {
                json!({
                    "place": place,
                    "findings": report.items.iter().map(check::diagnostic).collect::<Vec<_>>(),
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&json!({"ok": !failed, "results": items}))?);
    } else {
        for (place, report) in &results {
            print_report(place, report);
        }
        let (errors, warnings) = results.iter().fold((0, 0), |(e, w), (_, r)| {
            (e + r.count(Severity::Error), w + r.count(Severity::Warning))
        });
        println!(
            "{} checked: {errors} error(s), {warnings} warning(s)",
            results.len()
        );
    }
    Ok(i32::from(failed))
}

pub fn credential(action: Credentials) -> Result<i32> {
    let host = Host::local()?;
    let book = host.credentials();
    match action {
        Credentials::Ls { json } => list(&host, &book, json),
        Credentials::Show { name, json } => show(&host, &book, &name, json),
        Credentials::Add(args) => {
            let name = args.name.clone();
            let replace = args.replace;
            let stored = args.env.is_none() && args.provider.is_none() && args.command.is_empty();
            let report = book.define(&name, grant_of(args)?, replace)?;
            print_report("credentials.yaml", &report);
            println!("Defined credential `{name}`");
            if stored {
                println!("Store its secret with `cdsbx credential set {name}`");
            }
            Ok(0)
        }
        Credentials::Edit => edit(&book),
        Credentials::Set { name, stdin } => {
            let Some(summary) = book.summary(&name) else {
                bail!("no credential is named `{name}`; `cdsbx credential add {name}` defines it");
            };
            ensure!(
                summary.source == "stored",
                "credential `{name}` gets its secret from {}; there is nothing to store",
                summary.detail
            );
            let secret = if stdin { read_stdin()? } else { ask(&format!("Secret for `{name}` (not shown): "))? };
            book.set_secret(&name, &secret)?;
            println!("Stored the secret of `{name}` in the operating system's credential store");
            Ok(0)
        }
        Credentials::Clear { name } => {
            if book.clear_secret(&name)? {
                println!("Removed the stored secret of `{name}`");
            } else {
                println!("No secret is stored for `{name}`");
            }
            Ok(0)
        }
        Credentials::Rm { name, keep_secret } => {
            let removed = book.remove(&name, keep_secret)?;
            if removed.definition {
                println!("Removed the definition of `{name}` from credentials.yaml");
            }
            if removed.secret {
                println!("Removed the stored secret of `{name}`");
            }
            let index = Index::scan(&host);
            let places = used_by(&index, &name);
            if !places.is_empty() {
                eprintln!(
                    "still named by {}: requests that use it are refused until it is defined again",
                    places.join(", ")
                );
            }
            Ok(0)
        }
        Credentials::Test { name, json } => {
            let test = book.test(&name);
            if json {
                println!("{}", serde_json::to_string_pretty(&test)?);
            } else {
                println!("{name}: {}", if test.ok { "ok" } else { "failed" });
                println!("  {}", test.message);
                if !test.headers.is_empty() {
                    println!("  sets: {}", test.headers.join(", "));
                }
                if let Some(seconds) = test.expires_in {
                    println!("  valid for about {} min", seconds / 60);
                }
            }
            Ok(i32::from(!test.ok))
        }
        Credentials::Check { files, json, deny_warnings } => check_all(&host, &book, files, json, deny_warnings),
    }
}

pub fn provider(action: Providers) -> Result<i32> {
    let host = Host::local()?;
    let book = host.credentials();
    match action {
        Providers::Ls { json } => {
            let listing = book.list();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "providers": listing.providers,
                        "problems": listing.problems,
                    }))?
                );
                return Ok(0);
            }
            let mut rows = vec![vec!["NAME".into(), "RUNS".into(), "INSTALLED".into(), "FROM".into()]];
            for p in &listing.providers {
                rows.push(vec![
                    p.name.clone(),
                    command_summary(&p.command),
                    if p.installed { "yes" } else { "no" }.into(),
                    provider_origin(&p.name, p.origin),
                ]);
            }
            table(&rows);
            for (file, problem) in &listing.problems {
                eprintln!("providers/{file}: {problem}");
            }
            Ok(0)
        }
        Providers::Show { name, json } => {
            let listing = book.list();
            let Some(p) = listing.providers.iter().find(|p| p.name == name) else {
                if let Some(problem) = listing.problems.get(&format!("{name}.yaml")) {
                    bail!(
                        "{}/{name}.yaml cannot be used: {problem}; `cdsbx provider edit {name}` fixes it",
                        registry::PROVIDERS
                    );
                }
                bail!("no provider is named `{name}`; `cdsbx provider ls` lists them");
            };
            if json {
                println!("{}", serde_json::to_string_pretty(p)?);
                return Ok(0);
            }
            println!("{} ({})", p.name, provider_origin(&p.name, p.origin));
            if p.replaces_builtin {
                println!("  it takes the place of the built-in provider of that name; `cdsbx provider rm {name}` brings that one back");
            }
            let mut rows: Vec<Vec<String>> = Vec::new();
            let mut row = |label: &str, value: String| rows.push(vec![format!("  {label}"), value]);
            if !p.description.is_empty() {
                row("what", p.description.clone());
            }
            row("runs", command_summary(&p.command));
            row("installed", if p.installed { "yes".into() } else { "no".into() });
            row("prints", p.format.clone());
            row("auth", p.auth.clone());
            row("reused", p.ttl.clone());
            for (i, scope) in p.scopes.iter().enumerate() {
                row(if i == 0 { "scopes" } else { "" }, scope.clone());
            }
            for (i, (key, value)) in p.parameters.iter().enumerate() {
                row(if i == 0 { "settings" } else { "" }, format!("{key} = {value}"));
            }
            if let Some(setup) = &p.setup {
                row("setup", setup.clone());
            }
            table(&rows);
            Ok(0)
        }
        Providers::New { name, file } => provider_file(&book, &name, true, file.as_deref()),
        Providers::Edit { name, file } => provider_file(&book, &name, false, file.as_deref()),
        Providers::Rm { name } => {
            let left = book.remove_provider(&name)?;
            println!("Removed {}/{name}.yaml; it is kept as {name}.yaml.bak", registry::PROVIDERS);
            if book.registry().providers.get(&name).is_some_and(|p| p.origin == Origin::Builtin) {
                println!("The built-in provider `{name}` is in use again");
            }
            if !left.is_empty() {
                eprintln!(
                    "provider `{name}` is gone, so {} cannot get a secret until it is defined again",
                    left.iter().map(|c| format!("`{c}`")).collect::<Vec<_>>().join(", ")
                );
            }
            Ok(0)
        }
    }
}
