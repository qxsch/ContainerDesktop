//! Credentials: the names rules use, where a secret may be sent, how it is presented, and the files that say so.
//!
//! A profile or sandbox names a credential (`credential: github`) and never holds one. What a name means is the
//! host's decision, kept in `credentials.yaml` (where the secret comes from, where it may be sent, how it is put on
//! the request) and in provider files (programs that fetch a secret, with their expiry).
//!
//! ```yaml
//! version: 1
//! kind: Credentials
//! credentials:
//!   github:
//!     provider: gh                                  # the GitHub CLI's token; built in, so this is optional
//!   anthropic:
//!     env: ANTHROPIC_API_KEY
//!     auth: {header: x-api-key}
//!     scopes: [POST https://api.anthropic.com/v1/messages]
//! ```
use crate::{
    diag::{Diagnostic, Report, Severity},
    network,
    schema::{check_fields, field, required, Field, Node, Ty, ANY, NUMBER, TEXT, TEXTS},
    scope::{check_host, parse_methods, Scope},
    target::{Host, Target},
};
use serde::{de::Error as _, Deserialize, Deserializer, Serialize, Serializer};
use serde_yaml::{Mapping, Value};
use std::collections::BTreeMap;

pub const KIND: &str = "Credentials";
pub const PROVIDER_KIND: &str = "CredentialProvider";
pub const MAX_NAME: usize = 48;
pub const MAX_CREDENTIALS: usize = 64;
pub const MAX_SCOPES: usize = 32;
/// The most a header value can hold, in bytes.
pub const MAX_HEADER_VALUE: usize = 8 * 1024;

/// A credential name: 1 to 48 lowercase letters, digits or `-`, not starting or ending with `-`.
pub fn check_name(name: &str) -> Result<(), String> {
    let ok = (1..=MAX_NAME).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-');
    if ok {
        Ok(())
    } else {
        Err(format!(
            "{name:?} is not a credential name: use 1 to {MAX_NAME} lowercase letters, digits or `-`, such as `github`"
        ))
    }
}

/// An environment variable name as `env:` takes it.
pub fn check_env(name: &str) -> Result<(), String> {
    let ok = (1..=128).contains(&name.len())
        && !name.as_bytes()[0].is_ascii_digit()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(format!("{name:?} is not an environment variable name such as GITHUB_TOKEN"))
    }
}

/// `90s`, `10m`, `2h` or `1d` as seconds.
pub fn parse_duration(text: &str) -> Result<u64, String> {
    let bad = || format!("{text:?} is not a duration: write a number and s, m, h or d, such as `10m`");
    let text = text.trim();
    let unit = text.chars().last().ok_or_else(bad)?;
    let digits = &text[..text.len() - unit.len_utf8()];
    let seconds = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86400,
        _ => return Err(bad()),
    };
    let count: u64 = digits.parse().map_err(|_| bad())?;
    if count == 0 {
        return Err(bad());
    }
    count.checked_mul(seconds).ok_or_else(bad)
}

/// `2027-03-01` as year, month and day.
pub fn parse_date(text: &str) -> Result<(i32, u32, u32), String> {
    let bad = || format!("{text:?} is not a date: write it as YYYY-MM-DD, such as 2027-03-01");
    let b = text.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return Err(bad());
    }
    let number = |s: &str| {
        s.bytes().all(|c| c.is_ascii_digit()).then(|| s.parse::<u32>().ok()).flatten()
    };
    let (year, month, day) = (number(&text[..4]), number(&text[5..7]), number(&text[8..]));
    let (Some(year), Some(month), Some(day)) = (year, month, day) else {
        return Err(bad());
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err(bad()),
    };
    if !(1..=days).contains(&day) {
        return Err(bad());
    }
    Ok((year as i32, month, day))
}

// Headers. Every source of a header, a credential or a call, goes through the same rules.

/// Headers that frame or route the request, or that belong to the broker. No credential or rule sets them.
pub const FORBIDDEN_HEADERS: [&str; 17] = [
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "upgrade",
    "te",
    "trailer",
    "expect",
    "cookie",
    "set-cookie",
    "forwarded",
    "via",
    "proxy-authorization",
    "proxy-authenticate",
    "accept-encoding",
    "content-encoding",
];

/// Whole families of headers that no credential or rule sets.
pub const FORBIDDEN_PREFIXES: [&str; 2] = ["proxy-", "x-forwarded-"];

/// A header name the broker will send: letters, digits and `-`, and not one that frames the request.
pub fn check_header_name(name: &str) -> Result<(), String> {
    let lower = name.to_ascii_lowercase();
    if name.is_empty() || name.len() > 64 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(format!("{name:?} is not a header name: use letters, digits and `-`"));
    }
    if FORBIDDEN_HEADERS.contains(&lower.as_str()) || FORBIDDEN_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return Err(format!("the broker sets `{name}` itself; a credential or a call cannot"));
    }
    Ok(())
}

/// A header value the broker will send: printable ASCII on one line.
pub fn check_header_value(value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > MAX_HEADER_VALUE || !value.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return Err(format!(
            "a header value is 1 to {MAX_HEADER_VALUE} printable ASCII characters on one line"
        ));
    }
    Ok(())
}

/// Words in a header name that say it carries a secret. A call's `send:` is for plain headers.
const SECRETISH: [&str; 7] = ["auth", "token", "secret", "password", "passwd", "api-key", "apikey"];

/// A plain header a call adds, such as `Accept` or `X-GitHub-Api-Version`: checked like any header, and not one that
/// looks like it carries a secret, and not one the request decides for itself.
pub fn check_static_header(name: &str, value: &str) -> Result<(), String> {
    check_header_name(name)?;
    let lower = name.to_ascii_lowercase();
    if SECRETISH.iter().any(|word| lower.contains(word)) {
        return Err(format!(
            "`{name}` looks like it carries a secret; a secret is never written in YAML: name a `credential:`"
        ));
    }
    if matches!(lower.as_str(), "content-type" | "user-agent") {
        return Err(format!("the request decides `{name}` itself"));
    }
    if value.len() > 1024 {
        return Err("a header value is at most 1024 characters".into());
    }
    check_header_value(value)
}

// How a secret is presented.

/// How the secret goes on the request. The host decides, per credential.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Auth {
    /// `Authorization: Bearer SECRET`.
    #[default]
    Bearer,
    /// `Authorization: Basic base64(USER:SECRET)`.
    Basic(String),
    /// `NAME: PREFIXSECRET`, such as `x-api-key` for Anthropic or `PRIVATE-TOKEN` for GitLab.
    Header { name: String, prefix: String },
    /// The provider says which headers to send, from the list the grant allows.
    Provider,
}

impl Auth {
    pub fn from_value(value: &Value) -> Result<Self, String> {
        const FORMS: &str = "use `bearer`, `provider`, `{basic: USERNAME}` or `{header: NAME}`";
        match value {
            Value::String(word) => match word.as_str() {
                "bearer" => Ok(Self::Bearer),
                "provider" => Ok(Self::Provider),
                "basic" => Err("`basic` needs the user name: `auth: {basic: USERNAME}`".into()),
                "header" => Err("`header` needs a name: `auth: {header: x-api-key}`".into()),
                other => Err(format!("unknown auth {other:?}; {FORMS}")),
            },
            Value::Mapping(map) => {
                let text = |key: &str| map.get(key).map(|v| v.as_str().map(str::to_owned));
                if let Some(user) = text("basic") {
                    let user = user.ok_or("the user name of `basic` is text")?;
                    if map.len() != 1 {
                        return Err("`basic` takes only the user name: `auth: {basic: USERNAME}`".into());
                    }
                    if user.is_empty() || user.len() > 256 || user.contains(':') || !user.bytes().all(|b| (0x20..0x7f).contains(&b)) {
                        return Err("a basic user name is 1 to 256 printable characters without `:`".into());
                    }
                    return Ok(Self::Basic(user));
                }
                if let Some(name) = text("header") {
                    let name = name.ok_or("the header name is text")?;
                    let prefix = match text("prefix") {
                        None => String::new(),
                        Some(Some(prefix)) => prefix,
                        Some(None) => return Err("`prefix` is text".into()),
                    };
                    if map.keys().filter_map(Value::as_str).any(|k| !matches!(k, "header" | "prefix")) {
                        return Err("`header` takes a `prefix` and nothing else".into());
                    }
                    check_header_name(&name)?;
                    if !prefix.bytes().all(|b| (0x20..0x7f).contains(&b)) || prefix.len() > 64 {
                        return Err("a prefix is up to 64 printable characters, such as `Token `".into());
                    }
                    return Ok(Self::Header { name, prefix });
                }
                Err(format!("unknown auth; {FORMS}"))
            }
            _ => Err(format!("auth is `bearer`, `provider` or a mapping; {FORMS}")),
        }
    }

    /// The form to write in YAML.
    pub fn to_value(&self) -> Value {
        match self {
            Self::Bearer => "bearer".into(),
            Self::Provider => "provider".into(),
            Self::Basic(user) => {
                let mut map = Mapping::new();
                map.insert("basic".into(), user.clone().into());
                Value::Mapping(map)
            }
            Self::Header { name, prefix } => {
                let mut map = Mapping::new();
                map.insert("header".into(), name.clone().into());
                if !prefix.is_empty() {
                    map.insert("prefix".into(), prefix.clone().into());
                }
                Value::Mapping(map)
            }
        }
    }

    /// A short phrase for lists: `bearer`, `header x-api-key`.
    pub fn describe(&self) -> String {
        match self {
            Self::Bearer => "bearer".into(),
            Self::Provider => "provider headers".into(),
            Self::Basic(user) => format!("basic (user {user})"),
            Self::Header { name, .. } => format!("header {name}"),
        }
    }
}

impl Serialize for Auth {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_value().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Auth {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::from_value(&Value::deserialize(deserializer)?).map_err(D::Error::custom)
    }
}

/// What a command or a provider prints.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    /// The secret and a newline.
    #[default]
    Text,
    /// A JSON document with the token, or headers, and when they expire.
    Json,
}

/// One credential the host offers, as written in `credentials.yaml`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Grant {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Where the secret may be sent. A provider can bring its own; these replace them. With none at all, the secret may
    /// be sent anywhere, with any method.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// Settings for the provider, such as `hostname`.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub with: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<Format>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl: Option<String>,
    /// A reminder for a stored secret, `YYYY-MM-DD`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth: Option<Auth>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allow_headers: Vec<String>,
}

/// Where the secret of a grant comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source<'a> {
    /// The operating system's credential store, under the target `cdsbx:NAME`.
    Stored,
    Env(&'a str),
    Provider(&'a str),
    Command(&'a [String]),
}

impl Grant {
    pub fn source(&self) -> Result<Source<'_>, String> {
        let given = [self.env.is_some(), self.provider.is_some(), !self.command.is_empty()];
        match given.iter().filter(|g| **g).count() {
            0 => Ok(Source::Stored),
            1 => Ok(if let Some(env) = &self.env {
                Source::Env(env)
            } else if let Some(provider) = &self.provider {
                Source::Provider(provider)
            } else {
                Source::Command(&self.command)
            }),
            _ => Err("a credential has one source: `env`, `provider` or `command`, or none for the credential store".into()),
        }
    }

    pub fn parsed_scopes(&self) -> Result<Vec<Scope>, String> {
        self.scopes.iter().map(|s| Scope::parse(s)).collect()
    }

    pub fn auth(&self) -> Auth {
        self.auth.clone().unwrap_or_default()
    }
}

/// `credentials.yaml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grants {
    pub version: u32,
    pub kind: String,
    #[serde(default)]
    pub credentials: BTreeMap<String, Grant>,
}

impl Default for Grants {
    fn default() -> Self {
        Self {
            version: 1,
            kind: KIND.into(),
            credentials: BTreeMap::new(),
        }
    }
}

/// A program that fetches a secret, described in a file such as `providers/gh.yaml` or built in.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Provider {
    pub version: u32,
    pub kind: String,
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// The program and its arguments, no shell. `{name}` is replaced by a parameter.
    pub command: Vec<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub parameters: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<Format>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth: Option<Auth>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_ttl: Option<String>,
    /// Where the secret may go unless a grant says otherwise.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// A command that says whether the provider is ready, such as `gh auth status`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub check: Vec<String>,
    /// What to do when it is not ready.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub setup: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allow_headers: Vec<String>,
}

const GRANT: &[Field] = &[
    field("description", "What the credential is for.", TEXT),
    field("scopes", "Where the secret may be sent: `[METHODS ]https://HOST/PATH`, for example `GET|POST https://api.github.com/repos/*/*/issues/**`. In the path `*` is one segment and `**` everything below. A rule only gets what both the rule and a scope allow, and a call must stay inside them. Without scopes the secret may be sent to any address, with any method; a provider brings its own.", TEXTS),
    field("env", "Take the secret from this environment variable of the process that runs the sandbox.", TEXT),
    field("provider", "Ask a provider for the secret: `gh` is the GitHub CLI; `cdsbx provider ls` lists the others.", TEXT),
    field("with", "Settings for the provider, such as `hostname: github.com`.", Node::Dict(&TEXT)),
    field("command", "Run this program for the secret: the program and its arguments, no shell. It prints the token, or JSON with `format: json`.", TEXTS),
    field("format", "What `command` prints: `text` (the default) or `json`.", Node::Scalar(Ty::Enum(&["text", "json"]))),
    field("ttl", "How long a secret from a provider or command is reused, such as `5m`, when the program does not say.", TEXT),
    field("expires", "When a stored secret stops working, as YYYY-MM-DD. A reminder only; the service decides.", TEXT),
    field("auth", "How the secret is sent: `bearer` (the default), `{basic: USERNAME}`, `{header: NAME, prefix: ...}` or `provider`.", ANY),
    field("allowHeaders", "With `auth: provider`: the headers the provider may set. The default is `[Authorization]`.", TEXTS),
];

pub const FILE: &[Field] = &[
    required("version", "Always 1.", NUMBER),
    required("kind", "Credentials.", Node::Scalar(Ty::Enum(&["Credentials"]))),
    field("credentials", "The credentials the host offers, by the name a rule writes after `credential:`.", Node::Dict(&Node::Map(GRANT))),
];

pub const PROVIDER: &[Field] = &[
    required("version", "Always 1.", NUMBER),
    required("kind", "CredentialProvider.", Node::Scalar(Ty::Enum(&["CredentialProvider"]))),
    required("name", "The name a credential gives after `provider:`.", TEXT),
    field("description", "What the provider is.", TEXT),
    required("command", "The program and its arguments, no shell. `{name}` is replaced by a parameter.", TEXTS),
    field("parameters", "Settings with their defaults, such as `hostname: github.com`.", Node::Dict(&TEXT)),
    field("format", "What the command prints: `text` (the default) or `json`.", Node::Scalar(Ty::Enum(&["text", "json"]))),
    field("auth", "How the secret is sent unless a credential says otherwise; see `auth` of a credential.", ANY),
    field("ttl", "How long a secret is reused when the program does not say, such as `5m`.", TEXT),
    field("maxTtl", "The longest a secret is reused, even if it says it lasts longer. The default is 1h.", TEXT),
    field("scopes", "Where the secret may be sent unless a credential says otherwise.", TEXTS),
    field("check", "A program that exits 0 when the provider is ready, such as `gh auth status`.", TEXTS),
    field("setup", "What to do when it is not ready.", TEXT),
    field("allowHeaders", "With `auth: provider`: the headers the program may set.", TEXTS),
];

fn error(report: &mut Report, code: &'static str, at: &str, message: impl Into<String>) {
    report.push(Diagnostic::new(Severity::Error, code, at, message));
}

fn check_command(command: &[String], at: &str, report: &mut Report) {
    if command.is_empty() || command.iter().any(|a| a.is_empty() || a.contains('\0')) {
        error(report, "bad-command", at, "a command is a program and its arguments, each a non-empty word");
    } else if command.len() > 64 {
        error(report, "bad-command", at, "at most 64 arguments");
    }
}

fn check_scopes(scopes: &[String], at: &str, report: &mut Report) {
    if scopes.len() > MAX_SCOPES {
        error(report, "too-many-scopes", at, format!("at most {MAX_SCOPES} scopes"));
    }
    for (i, text) in scopes.iter().enumerate() {
        let here = format!("{at}[{i}]");
        match Scope::parse(text) {
            Err(message) => error(report, "bad-scope", &here, message),
            Ok(scope) if scope.is_broad() => {
                let why = if scope.methods.is_empty() {
                    "it allows every method; name the ones that are needed, such as `GET|POST`"
                } else {
                    "it allows every subdomain; name the hosts that are needed"
                };
                report.warning("scope-broad", &here, format!("{text} is broad: {why}"));
            }
            Ok(_) => {}
        }
    }
}

fn check_auth_headers(auth: &Option<Auth>, allow: &[String], at: &str, report: &mut Report) {
    let provider = matches!(auth, Some(Auth::Provider));
    if !allow.is_empty() && !provider {
        error(report, "allow-headers", &format!("{at}.allowHeaders"), "`allowHeaders` is for `auth: provider`");
    }
    for (i, name) in allow.iter().enumerate() {
        if let Err(message) = check_header_name(name) {
            error(report, "bad-header", &format!("{at}.allowHeaders[{i}]"), message);
        }
    }
}

fn check_timing(ttl: &Option<String>, max_ttl: &Option<String>, at: &str, report: &mut Report) {
    for (key, value) in [("ttl", ttl), ("maxTtl", max_ttl)] {
        if let Some(Err(message)) = value.as_deref().map(parse_duration) {
            error(report, "bad-duration", &format!("{at}.{key}"), message);
        }
    }
}

fn check_grant(name: &str, grant: &Grant, at: &str, report: &mut Report) {
    match grant.source() {
        Err(message) => error(report, "two-sources", at, message),
        Ok(Source::Env(var)) => {
            if let Err(message) = check_env(var) {
                error(report, "bad-env", &format!("{at}.env"), message);
            }
        }
        Ok(Source::Command(command)) => check_command(command, &format!("{at}.command"), report),
        Ok(Source::Provider(provider)) => {
            if let Err(message) = check_name(provider) {
                error(report, "bad-provider", &format!("{at}.provider"), message);
            }
        }
        Ok(Source::Stored) => {}
    }
    if grant.scopes.is_empty() && matches!(grant.source(), Ok(Source::Stored | Source::Env(_) | Source::Command(_))) {
        report
            .warning(
                "no-scopes",
                &format!("{at}.scopes"),
                format!("`{name}` names no scopes, so its secret may be sent to any address, with any method"),
            )
            .hint("say where it may go to limit it, for example `scopes: [GET https://api.example.org/**]`");
    }
    check_scopes(&grant.scopes, &format!("{at}.scopes"), report);
    if !grant.with.is_empty() && grant.provider.is_none() {
        error(report, "with-without-provider", &format!("{at}.with"), "`with` is for a `provider`");
    }
    for (key, value) in &grant.with {
        if let Err(message) = check_setting(key, value) {
            error(report, "bad-setting", &format!("{at}.with.{key}"), message);
        }
    }
    if grant.format.is_some() && grant.command.is_empty() {
        error(report, "format-without-command", &format!("{at}.format"), "`format` is for a `command`; a provider says its own");
    }
    if grant.ttl.is_some() && matches!(grant.source(), Ok(Source::Stored | Source::Env(_))) {
        error(report, "ttl-without-program", &format!("{at}.ttl"), "`ttl` is for a `provider` or a `command`; the credential store and environment are read on every request");
    }
    if grant.expires.is_some() && !matches!(grant.source(), Ok(Source::Stored)) {
        error(report, "expires-without-store", &format!("{at}.expires"), "`expires` is a reminder for a secret in the credential store");
    }
    if let Some(Err(message)) = grant.expires.as_deref().map(parse_date) {
        error(report, "bad-date", &format!("{at}.expires"), message);
    }
    check_timing(&grant.ttl, &None, at, report);
    check_auth_headers(&grant.auth, &grant.allow_headers, at, report);
}

/// A setting name, which is also what a placeholder holds between its braces: letters, digits and `_`, starting with a
/// letter.
fn is_setting_name(name: &str) -> bool {
    name.len() <= 32
        && name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// A parameter name and value of a provider: plain words, so nothing is taken for an option or a separator.
fn check_setting(key: &str, value: &str) -> Result<(), String> {
    if !is_setting_name(key) {
        return Err(format!("{key:?} is not a setting name: use letters, digits and `_`, starting with a letter"));
    }
    if value.is_empty() || value.len() > 256 || !value.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:/@-".contains(&b)) {
        return Err(format!("{value:?} is not a plain setting: use letters, digits and `. _ : / @ -`"));
    }
    Ok(())
}

/// The shape of a document, then what each entry says.
fn check_doc(fields: &[Field], kind: &str, doc: &Value, report: &mut Report) -> bool {
    check_fields(fields, doc, "", report);
    match doc.get("kind").and_then(Value::as_str) {
        Some(found) if found != kind => error(report, "unknown-kind", "kind", format!("this file is `kind: {kind}`, not `{found}`")),
        _ => {}
    }
    if let Some(version) = doc.get("version").filter(|v| v.as_u64() != Some(1)) {
        if version.is_number() {
            let shown = serde_yaml::to_string(version).unwrap_or_default();
            let message = format!("`version: {}` is not supported; write `version: 1`", shown.trim());
            error(report, "bad-version", "version", message);
        }
    }
    !report.has_errors()
}

/// Check a `credentials.yaml`.
pub fn check_grants(doc: &Value) -> Report {
    let mut report = Report::default();
    if !check_doc(FILE, KIND, doc, &mut report) {
        return report;
    }
    let Some(Value::Mapping(entries)) = doc.get("credentials") else {
        return report;
    };
    if entries.len() > MAX_CREDENTIALS {
        error(&mut report, "too-many", "credentials", format!("at most {MAX_CREDENTIALS} credentials"));
    }
    for (key, value) in entries {
        let Some(name) = key.as_str() else {
            error(&mut report, "bad-name", "credentials", "credential names are text");
            continue;
        };
        let at = format!("credentials.{name}");
        if let Err(message) = check_name(name) {
            error(&mut report, "bad-name", &at, message);
        }
        match serde_yaml::from_value::<Grant>(value.clone()) {
            Ok(grant) => check_grant(name, &grant, &at, &mut report),
            Err(e) => {
                let text = e.to_string();
                let path = ["auth", "format"]
                    .iter()
                    .find(|k| text.contains(&format!("`{k}`")) || (**k == "auth" && text.starts_with("unknown auth")))
                    .map_or(at.clone(), |k| format!("{at}.{k}"));
                error(&mut report, "bad-credential", &path, text);
            }
        }
    }
    report
}

/// Check a provider file.
pub fn check_provider(doc: &Value) -> Report {
    let mut report = Report::default();
    if !check_doc(PROVIDER, PROVIDER_KIND, doc, &mut report) {
        return report;
    }
    match serde_yaml::from_value::<Provider>(doc.clone()) {
        Err(e) => error(&mut report, "bad-provider", "", e.to_string()),
        Ok(provider) => {
            if let Err(message) = check_name(&provider.name) {
                error(&mut report, "bad-name", "name", message);
            }
            check_command(&provider.command, "command", &mut report);
            if !provider.check.is_empty() {
                check_command(&provider.check, "check", &mut report);
            }
            check_scopes(&provider.scopes, "scopes", &mut report);
            check_timing(&provider.ttl, &provider.max_ttl, "", &mut report);
            check_auth_headers(&provider.auth, &provider.allow_headers, "", &mut report);
            for (key, value) in &provider.parameters {
                if let Err(message) = check_setting(key, value) {
                    error(&mut report, "bad-setting", &format!("parameters.{key}"), message);
                }
            }
            for (at, command) in [("command", &provider.command), ("check", &provider.check)] {
                for (i, word) in command.iter().enumerate() {
                    for placeholder in placeholders(word) {
                        if !provider.parameters.contains_key(placeholder) {
                            error(&mut report, "unknown-parameter", &format!("{at}[{i}]"), format!(
                                "`{{{placeholder}}}` is not one of the `parameters`"
                            ));
                        }
                    }
                }
            }
        }
    }
    report
}

/// A provider's file is `providers/NAME.yaml` and says `name: NAME`, so the name of a provider is the name of its file.
/// A file that says another name is an error on its `name`: a rename is a new provider and the removal of the old one.
pub fn check_provider_name(name: &str, doc: &Value) -> Report {
    let mut report = Report::default();
    if let Some(said) = doc.get("name").and_then(Value::as_str).filter(|said| *said != name) {
        report
            .error("provider-name", "name", format!("this is providers/{name}.yaml, so the name stays `{name}`, not `{said}`"))
            .hint("to rename a provider, create the new one and remove this one");
    }
    report
}

/// The names inside `{...}` of a command word. Only a setting name makes a placeholder, so the braces of a script, such
/// as PowerShell's `{ ... }` and `@{ ... }`, or of JSON, are plain text.
pub fn placeholders(word: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut rest = word;
    while let Some(start) = rest.find('{') {
        rest = &rest[start + 1..];
        let Some(end) = rest.find('}') else { break };
        if is_setting_name(&rest[..end]) {
            found.push(&rest[..end]);
            rest = &rest[end + 1..];
        }
    }
    found
}

/// What a new provider file starts as: a shape that passes the checks, with the line that gives an editor the schema.
pub fn provider_skeleton(name: &str) -> String {
    format!(
        "# yaml-language-server: $schema={}\nversion: 1\nkind: {PROVIDER_KIND}\nname: {name}\ndescription: What the provider fetches, in a few words.\ncommand: [my-tool, token]\nformat: text\nttl: 5m\nscopes:\n  - GET https://api.example.org/**\ncheck: [my-tool, status]\nsetup: Install my-tool and run `my-tool login`.\n",
        crate::schema::schema_url("provider")
    )
}

/// Fill `{name}` in a command word from the settings.
pub fn fill(word: &str, settings: &BTreeMap<String, String>) -> Result<String, String> {
    let mut text = word.to_owned();
    for name in placeholders(word) {
        let value = settings.get(name).ok_or_else(|| format!("`{{{name}}}` has no value"))?;
        text = text.replace(&format!("{{{name}}}"), value);
    }
    Ok(text)
}

/// A provider's command as one short line for a table. A word that is a script, or very long, is cut after its first line.
pub fn command_summary(command: &[String]) -> String {
    const LONGEST: usize = 40;
    let words: Vec<String> = command
        .iter()
        .map(|word| {
            let first = word.lines().next().unwrap_or_default();
            if word.contains('\n') || first.chars().count() > LONGEST {
                let cut: String = first.chars().take(LONGEST).collect();
                format!("{}…", cut.trim_end())
            } else {
                word.clone()
            }
        })
        .collect();
    words.join(" ")
}

// What YAML asks for.

/// Where a credential is named.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// A `call:` rule: the host makes the request.
    Call,
    /// An inspected rule with `inject:`: the host adds the header to the sandbox's own request.
    Inject,
}

/// One place in a document that names a credential, with what the rule there needs the credential to allow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Need {
    pub name: String,
    /// Where in the document, such as `network.rules[2]`.
    pub at: String,
    pub role: Role,
    /// The requests the rule can make with the credential. Empty when the rule names hosts by a `$set`.
    pub scopes: Vec<Scope>,
}

fn strings(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Sequence(items)) => items.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect(),
        _ => Vec::new(),
    }
}

fn inject_scopes(rule: &Mapping, at: &str) -> Vec<Scope> {
    let Ok(long) = network::desugar(rule, at) else {
        return Vec::new();
    };
    let mut hosts = strings(long.get("domains"));
    if hosts.is_empty() {
        if let Some(Value::String(text)) = rule.get("allow") {
            if let Ok(Target { host: Host::Name(name), .. }) = Target::parse(text) {
                hosts.push(name);
            }
        }
    }
    let methods = parse_methods(&strings(long.get("methods")).join("|")).unwrap_or_default();
    let mut paths = strings(long.get("paths"));
    if paths.is_empty() {
        paths.push("/**".into());
    }
    let mut scopes = Vec::new();
    for host in hosts.iter().filter(|h| check_host(h).is_ok()) {
        for path in &paths {
            if let Ok(path) = crate::pathpat::Pattern::parse(path) {
                scopes.push(Scope {
                    methods: methods.clone(),
                    host: host.clone(),
                    path,
                });
            }
        }
    }
    scopes
}

/// Every credential that the rules of a profile, a sandbox or a bare network policy name, and what each rule wants it
/// to allow. Reads the text as written: shorthand rules are understood, and nothing needs to be canonical or valid.
pub fn needs(doc: &Value) -> Vec<Need> {
    let block = match doc.get("network") {
        Some(block) => block,
        None if doc.get("mode").is_some() => doc,
        None => return Vec::new(),
    };
    let mut found = Vec::new();
    let Some(Value::Sequence(rules)) = block.get("rules") else {
        return found;
    };
    for (i, rule) in rules.iter().enumerate() {
        let Some(rule) = rule.as_mapping() else { continue };
        let at = format!("network.rules[{i}]");
        if rule.contains_key("call") {
            if let Ok(call) = network::parse_call(rule, &at) {
                if let Some(name) = call.credential.clone() {
                    found.push(Need {
                        name,
                        at,
                        role: Role::Call,
                        scopes: call.scopes(),
                    });
                }
            }
        } else if let Some(name) = rule
            .get("inject")
            .and_then(|inject| inject.get("credential"))
            .and_then(Value::as_str)
        {
            found.push(Need {
                name: name.to_owned(),
                scopes: inject_scopes(rule, &at),
                at,
                role: Role::Inject,
            });
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn yaml(text: &str) -> Value {
        serde_yaml::from_str(text).unwrap()
    }

    #[test]
    fn names_are_plain_and_short() {
        for good in ["github", "a", "my-token-2", &"a".repeat(48)] {
            assert!(check_name(good).is_ok(), "{good}");
        }
        for bad in ["", "GitHub", "-a", "a-", "a_b", "a.b", "a b", "github:copilot", &"a".repeat(49), "é"] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
        assert!(check_env("GITHUB_TOKEN").is_ok() && check_env("1A").is_err() && check_env("A-B").is_err());
    }

    #[test]
    fn durations_and_dates_say_what_to_write() {
        assert_eq!(parse_duration("90s"), Ok(90));
        assert_eq!(parse_duration("10m"), Ok(600));
        assert_eq!(parse_duration("2h"), Ok(7200));
        assert_eq!(parse_duration("1d"), Ok(86400));
        for bad in ["", "m", "10", "0m", "-5m", "1.5h", "10 m", "5w", "é", "10é"] {
            assert!(parse_duration(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_date("2027-03-01"), Ok((2027, 3, 1)));
        assert_eq!(parse_date("2028-02-29"), Ok((2028, 2, 29)));
        for bad in ["2027-02-29", "2027-13-01", "2027-00-10", "2027-3-1", "27-03-01", "2027/03/01", "2027-03-32", "tomorrow", "2027-03-0é"] {
            assert!(parse_date(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn headers_follow_one_policy() {
        for good in ["Authorization", "x-api-key", "PRIVATE-TOKEN", "X-GitHub-Api-Version", "api-key"] {
            assert!(check_header_name(good).is_ok(), "{good}");
        }
        for bad in [
            "", "Host", "content-length", "Transfer-Encoding", "Connection", "Upgrade", "TE", "Trailer", "Expect", "Cookie", "Set-Cookie",
            "Proxy-Authorization", "Proxy-Anything", "X-Forwarded-For", "Forwarded", "a b", "a:b", "é", &"a".repeat(65),
        ] {
            assert!(check_header_name(bad).is_err(), "{bad}");
        }
        assert!(check_header_value("Token abc").is_ok());
        for bad in ["", "a\r\nb", "a\nb", "a\u{e9}", "a\u{7f}", &"a".repeat(MAX_HEADER_VALUE + 1)] {
            assert!(check_header_value(bad).is_err(), "{bad:?}");
        }
        assert!(check_static_header("Accept", "application/vnd.github+json").is_ok());
        assert!(check_static_header("X-GitHub-Api-Version", "2022-11-28").is_ok());
        for bad in ["Authorization", "X-Api-Key", "PRIVATE-TOKEN", "X-Secret", "Password", "Content-Type", "User-Agent", "Cookie"] {
            assert!(check_static_header(bad, "x").is_err(), "{bad}");
        }
    }

    #[test]
    fn auth_reads_the_four_forms_and_writes_them_back() {
        for (text, expected) in [
            ("bearer", Auth::Bearer),
            ("provider", Auth::Provider),
            ("{basic: me@example.org}", Auth::Basic("me@example.org".into())),
            ("{header: x-api-key}", Auth::Header { name: "x-api-key".into(), prefix: String::new() }),
            ("{header: Authorization, prefix: 'Token '}", Auth::Header { name: "Authorization".into(), prefix: "Token ".into() }),
        ] {
            let auth = Auth::from_value(&yaml(text)).unwrap_or_else(|e| panic!("{text}: {e}"));
            assert_eq!(auth, expected);
            assert_eq!(Auth::from_value(&auth.to_value()), Ok(auth));
        }
        for (text, needle) in [
            ("basic", "needs the user name"),
            ("header", "needs a name"),
            ("digest", "unknown auth"),
            ("{basic: 'a:b'}", "without `:`"),
            ("{basic: x, header: y}", "only the user name"),
            ("{header: Host}", "sets `Host` itself"),
            ("{header: x-key, other: 1}", "nothing else"),
            ("{query: key}", "unknown auth"),
            ("[bearer]", "bearer"),
        ] {
            let error = Auth::from_value(&yaml(text)).expect_err(text);
            assert!(error.contains(needle), "{text}: {error}");
        }
    }

    const GOOD: &str = "
version: 1
kind: Credentials
credentials:
  github:
    provider: gh
  anthropic:
    env: ANTHROPIC_API_KEY
    auth: {header: x-api-key}
    scopes: [POST https://api.anthropic.com/v1/messages]
  work:
    scopes: [GET|POST https://api.example.org/v1/**]
    expires: 2027-03-01
    description: The work API
  corp:
    command: ['C:\\tools\\corp-token.exe', --audience, corp]
    format: json
    ttl: 10m
    auth: provider
    allowHeaders: [Authorization, X-Tenant-Token]
    scopes: [GET https://api.corp.example/**]
";

    #[test]
    fn a_good_credentials_file_has_no_findings() {
        let report = check_grants(&yaml(GOOD));
        assert!(report.items.is_empty(), "{report:?}");
        let grants: Grants = serde_yaml::from_value(yaml(GOOD)).unwrap();
        assert_eq!(grants.credentials.len(), 4);
        assert_eq!(grants.credentials["anthropic"].auth(), Auth::Header { name: "x-api-key".into(), prefix: String::new() });
        assert_eq!(grants.credentials["work"].source(), Ok(Source::Stored));
        let again: Grants = serde_yaml::from_str(&serde_yaml::to_string(&grants).unwrap()).unwrap();
        assert_eq!(again, grants);
    }

    fn finding(text: &str) -> Vec<(String, &'static str)> {
        check_grants(&yaml(text)).items.iter().map(|d| (d.path.clone(), d.code)).collect()
    }

    #[test]
    fn mistakes_are_reported_where_they_are_written() {
        let head = "version: 1\nkind: Credentials\ncredentials:\n";
        for (body, path, code) in [
            ("  Bad: {scopes: [GET https://a.org/x]}", "credentials.Bad", "bad-name"),
            ("  a: {scopes: [GET https://a.org/x*]}", "credentials.a.scopes[0]", "bad-scope"),
            ("  a: {scopes: [https://a.org/x]}", "credentials.a.scopes[0]", "scope-broad"),
            ("  a: {scopes: [GET https://a.org/x], env: K, provider: gh}", "credentials.a", "two-sources"),
            ("  a: {scopes: [GET https://a.org/x], env: '1K'}", "credentials.a.env", "bad-env"),
            ("  a: {scopes: [GET https://a.org/x], with: {k: v}}", "credentials.a.with", "with-without-provider"),
            ("  a: {provider: gh, with: {hostname: 'a b'}}", "credentials.a.with.hostname", "bad-setting"),
            ("  a: {scopes: [GET https://a.org/x], format: json}", "credentials.a.format", "format-without-command"),
            ("  a: {scopes: [GET https://a.org/x], ttl: 5m}", "credentials.a.ttl", "ttl-without-program"),
            ("  a: {scopes: [GET https://a.org/x], env: K, expires: 2027-01-01}", "credentials.a.expires", "expires-without-store"),
            ("  a: {scopes: [GET https://a.org/x], expires: soon}", "credentials.a.expires", "bad-date"),
            ("  a: {scopes: [GET https://a.org/x], command: ['']}", "credentials.a.command", "bad-command"),
            ("  a: {scopes: [GET https://a.org/x], command: [x], ttl: forever}", "credentials.a.ttl", "bad-duration"),
            ("  a: {scopes: [GET https://a.org/x], allowHeaders: [Authorization]}", "credentials.a.allowHeaders", "allow-headers"),
            ("  a: {scopes: [GET https://a.org/x], auth: digest}", "credentials.a.auth", "bad-credential"),
            ("  a: {scopes: [GET https://a.org/x], scope: []}", "credentials.a.scope", "unknown-key"),
        ] {
            let found = finding(&format!("{head}{body}"));
            assert!(found.contains(&(path.to_owned(), code)), "{body}: {found:?}");
        }
        let found = finding("version: 1\nkind: Profile\ncredentials: {}");
        assert!(found.contains(&("kind".to_owned(), "unknown-kind")), "{found:?}");
        assert!(finding("version: 2\nkind: Credentials").contains(&("version".to_owned(), "bad-version")));
    }

    #[test]
    fn a_credential_without_scopes_is_a_warning_and_not_an_error() {
        for body in ["  a: {}", "  a: {env: KEY}", "  a: {command: [x]}"] {
            let report = check_grants(&yaml(&format!("version: 1\nkind: Credentials\ncredentials:\n{body}")));
            assert!(!report.has_errors(), "{body}: {report:?}");
            assert_eq!((report.items[0].code, report.items[0].path.as_str()), ("no-scopes", "credentials.a.scopes"), "{body}");
        }
        // A provider brings its own scopes, so there is nothing to say about the file alone.
        let report = check_grants(&yaml("version: 1\nkind: Credentials\ncredentials:\n  a: {provider: gh}"));
        assert!(report.items.is_empty(), "{report:?}");
    }

    #[test]
    fn a_broad_scope_is_a_warning_and_not_an_error() {
        let report = check_grants(&yaml("version: 1\nkind: Credentials\ncredentials:\n  a: {scopes: ['https://a.org/x']}"));
        assert!(!report.has_errors());
        assert_eq!(report.items[0].code, "scope-broad");
    }

    #[test]
    fn a_provider_file_is_checked_with_its_placeholders() {
        let good = "version: 1\nkind: CredentialProvider\nname: gh\ncommand: [gh, auth, token, --hostname, '{hostname}']\nparameters: {hostname: github.com}\nttl: 5m\nscopes: ['https://api.github.com/**']\ncheck: [gh, auth, status]\n";
        let report = check_provider(&yaml(good));
        assert!(report.items.iter().all(|d| d.severity == Severity::Warning), "{report:?}");
        let bad = good.replace("{hostname}", "{host}");
        let found: Vec<_> = check_provider(&yaml(&bad))
            .items
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .map(|d| (d.path.clone(), d.code))
            .collect();
        assert_eq!(found, [("command[4]".to_owned(), "unknown-parameter")]);
        assert!(check_provider(&yaml(&good.replace("name: gh", "name: GH"))).has_errors());
        assert!(check_provider(&yaml(&good.replace("command: [", "command: ['', "))).has_errors());
        assert!(check_provider(&yaml(&good.replace("ttl: 5m", "maxTtl: soon"))).has_errors());
        assert_eq!(fill("--hostname={hostname}", &[("hostname".to_owned(), "a.org".to_owned())].into()).unwrap(), "--hostname=a.org");
        assert!(fill("{missing}", &BTreeMap::new()).is_err());
    }

    #[test]
    fn a_provider_file_keeps_the_name_of_its_file() {
        let text = provider_skeleton("acme");
        assert!(check_provider_name("acme", &yaml(&text)).items.is_empty());
        let report = check_provider_name("acme", &yaml(&text.replace("name: acme", "name: other")));
        let found: Vec<_> = report.items.iter().map(|d| (d.severity, d.path.as_str(), d.code)).collect();
        assert_eq!(found, [(Severity::Error, "name", "provider-name")]);
        let said = report.items[0].text();
        assert!(said.contains("providers/acme.yaml") && said.contains("not `other`") && said.contains("create the new one"), "{said}");
        // What is no name at all is for `check_provider` to say.
        assert!(check_provider_name("acme", &yaml("version: 1\nkind: CredentialProvider\nname: [a]\n")).items.is_empty());
        assert!(check_provider_name("acme", &yaml("version: 1\nkind: CredentialProvider\n")).items.is_empty());
    }

    #[test]
    fn the_braces_of_a_script_are_text_and_only_a_setting_name_is_a_placeholder() {
        let script = "$t = Get-AzAccessToken -ResourceUrl '{resource}'; if ($t) { $t.Token } else { exit 1 }; @{ a = 1 } | ConvertTo-Json; '{0}' -f 1; '{\"v\":1}'";
        assert_eq!(placeholders(script), ["resource"]);
        assert_eq!(placeholders("{a}{b_2}"), ["a", "b_2"]);
        assert_eq!(placeholders("{ {a} }"), ["a"], "an inner placeholder is found inside script braces");
        for text in ["{}", "{ }", "{0}", "{a b}", "{a=1}", "{a.b}", "{\"v\":1}", "{a", "a}", "{_a}"] {
            assert!(placeholders(text).is_empty(), "{text}");
        }
        let settings: BTreeMap<String, String> = [("resource".to_owned(), "https://management.azure.com/".to_owned())].into();
        assert_eq!(
            fill(script, &settings).unwrap(),
            script.replace("{resource}", "https://management.azure.com/"),
            "only the placeholder changes"
        );
        let doc = format!("version: 1\nkind: CredentialProvider\nname: azure\ncommand: [pwsh, -NoProfile, -Command, {script:?}]\nparameters: {{resource: 'https://management.azure.com/'}}\nscopes: ['https://management.azure.com/**']\n");
        let report = check_provider(&yaml(&doc));
        assert!(!report.has_errors(), "{report:?}");
        assert!(check_provider(&yaml(&doc.replace("parameters: {resource: 'https://management.azure.com/'}\n", ""))).has_errors());
        for name in ["a", "A1", "tenant_id"] {
            assert!(check_setting(name, "x").is_ok(), "{name}");
        }
        for name in ["", "1a", "_a", "a-b", "a b"] {
            assert!(check_setting(name, "x").is_err(), "{name:?}");
        }
    }

    #[test]
    fn a_script_is_cut_to_one_line_for_a_table() {
        let plain: Vec<String> = ["gh", "auth", "token"].map(String::from).into();
        assert_eq!(command_summary(&plain), "gh auth token");
        let script: Vec<String> = ["pwsh", "-Command", "$t = Get-AzAccessToken\nsecond line"].map(String::from).into();
        assert_eq!(command_summary(&script), "pwsh -Command $t = Get-AzAccessToken…");
        let long: Vec<String> = vec!["x".repeat(100)];
        assert_eq!(command_summary(&long).chars().count(), 41);
    }

    #[test]
    fn a_new_provider_starts_from_a_file_that_passes_the_checks() {
        let text = provider_skeleton("acme");
        assert!(text.starts_with("# yaml-language-server: $schema="), "{text}");
        let report = check_provider(&yaml(&text));
        assert!(report.items.is_empty(), "a starting point has nothing to say: {report:?}");
        assert_eq!(serde_yaml::from_str::<Provider>(&text).unwrap().name, "acme");
        assert!(check_provider(&yaml(&provider_skeleton("Not Valid"))).has_errors());
    }

    #[test]
    fn needs_read_calls_and_injections_as_written() {
        let doc = yaml("
version: 1
kind: Profile
name: gh
network:
  mode: rules
  rules:
    - call: GET|POST https://api.github.com/repos/*/*/issues/**
      as: GITHUB
      credential: github
    - call: GET https://api.example.org/v1/models
      as: MODELS
    - allow: https://api.anthropic.com
      inspect: true
      methods: POST
      paths: [/v1/messages]
      inject: {credential: anthropic}
    - {action: allow, protocol: https, domains: [a.org, '$set'], inspect: true, inject: {credential: github}}
    - allow: https://plain.example.org
");
        let found = needs(&doc);
        let summary: Vec<_> = found.iter().map(|n| (n.name.as_str(), n.at.as_str(), n.role, n.scopes.len())).collect();
        assert_eq!(
            summary,
            [
                ("github", "network.rules[0]", Role::Call, 1),
                ("anthropic", "network.rules[2]", Role::Inject, 1),
                ("github", "network.rules[3]", Role::Inject, 1),
            ]
        );
        assert_eq!(found[0].scopes[0].text(), "GET|POST https://api.github.com/repos/*/*/issues/**");
        assert_eq!(found[1].scopes[0].text(), "POST https://api.anthropic.com/v1/messages");
        assert_eq!(found[2].scopes[0].text(), "https://a.org/**");
        assert!(needs(&yaml("mode: rules\nrules: [{call: GET https://a.org/x, as: A, credential: k}]"))[0].name == "k");
        let listed = needs(&yaml("mode: rules\nrules: [{call: [GET https://a.org/x, POST https://a.org/y/**], as: A, credential: k}]"));
        assert_eq!(listed.len(), 1, "one rule is one need, whatever the number of its addresses");
        assert_eq!(listed[0].scopes.iter().map(Scope::text).collect::<Vec<_>>(), ["GET https://a.org/x", "POST https://a.org/y/**"]);
        assert!(needs(&yaml("mode: rules\nrules: [{call: [GET https://a.org/x, GET https://b.org/x], as: A, credential: k}]")).is_empty(), "a call that is wrong has nothing to check");
        assert!(needs(&yaml("version: 1")).is_empty());
    }
}
