//! Structured log analysis. Recognises JSON and logfmt records, severities in plain text (level words,
//! klog, Redis, .NET console prefixes) and multi-line stack traces, so the log viewer can colour, filter
//! and fold them. Pure Rust, so it is unit tested on the host.

use cd_models::LogLine;
use serde_json::{Map, Value};

/// A stack trace longer than this starts a new entry rather than growing forever.
const MAX_TRACE: usize = 400;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Level {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
    Unknown,
}

impl Level {
    /// The filter buckets, most severe first.
    pub const BUCKETS: [Level; 5] = [Level::Error, Level::Warn, Level::Info, Level::Debug, Level::Unknown];

    pub fn label(self) -> &'static str {
        match self {
            Level::Trace => "TRACE",
            Level::Debug => "DEBUG",
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::Error => "ERROR",
            Level::Fatal => "FATAL",
            Level::Unknown => "",
        }
    }

    /// Fatal is filtered with errors and trace with debug.
    pub fn bucket(self) -> Level {
        match self {
            Level::Fatal => Level::Error,
            Level::Trace => Level::Debug,
            level => level,
        }
    }

    pub fn bucket_name(self) -> &'static str {
        match self.bucket() {
            Level::Error => "Errors",
            Level::Warn => "Warnings",
            Level::Info => "Info",
            Level::Debug => "Debug",
            _ => "Other",
        }
    }

    pub fn class(self) -> &'static str {
        match self.bucket() {
            Level::Error => "lv-error",
            Level::Warn => "lv-warn",
            Level::Info => "lv-info",
            Level::Debug => "lv-debug",
            _ => "lv-other",
        }
    }

    fn is_problem(self) -> bool {
        matches!(self, Level::Warn | Level::Error | Level::Fatal)
    }

    fn from_word(word: &str) -> Option<Level> {
        Some(match word.to_ascii_lowercase().as_str() {
            "trace" | "trc" | "trce" | "finest" | "finer" | "verbose" | "vrb" => Level::Trace,
            "debug" | "dbg" | "dbug" | "fine" => Level::Debug,
            "info" | "inf" | "information" | "informational" | "notice" | "log" => Level::Info,
            "warn" | "warning" | "wrn" => Level::Warn,
            "error" | "err" | "eror" | "fail" | "severe" => Level::Error,
            "fatal" | "ftl" | "crit" | "critical" | "panic" | "dpanic" | "emerg" | "emergency" | "alert" => Level::Fatal,
            _ => return None,
        })
    }

    /// pino and bunyan use 10…60, syslog 0…7.
    fn from_number(n: f64) -> Level {
        let n = n as i64;
        if n < 10 {
            return match n {
                ..=2 => Level::Fatal,
                3 => Level::Error,
                4 => Level::Warn,
                5 | 6 => Level::Info,
                _ => Level::Debug,
            };
        }
        match n {
            ..=10 => Level::Trace,
            11..=20 => Level::Debug,
            21..=30 => Level::Info,
            31..=40 => Level::Warn,
            41..=50 => Level::Error,
            _ => Level::Fatal,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Text,
    Json,
    Logfmt,
}

impl Format {
    pub fn label(self) -> &'static str {
        match self {
            Format::Text => "text",
            Format::Json => "JSON",
            Format::Logfmt => "logfmt",
        }
    }
}

/// One log record: a line, or a line with the stack trace that followed it.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub seq: u64,
    /// The engine's timestamp, when requested.
    pub ts: Option<String>,
    /// The service or container, in a merged project log.
    pub source: Option<String>,
    pub stderr: bool,
    /// The original first line, ANSI colours included.
    pub raw: String,
    pub format: Format,
    pub level: Level,
    /// For text the raw line (ANSI included); for structured records the message field.
    pub message: String,
    /// The remaining fields of a structured record.
    pub fields: Vec<(String, String)>,
    /// The record's own timestamp field.
    pub time: Option<String>,
    /// Stack trace or continuation lines, without ANSI.
    pub trace: Vec<String>,
    /// The record as indented JSON.
    pub pretty: Option<String>,
}

struct Record {
    level: Level,
    message: String,
    fields: Vec<(String, String)>,
    time: Option<String>,
    trace: Vec<String>,
}

const LEVEL_KEYS: [&str; 10] = ["level", "lvl", "severity", "loglevel", "log.level", "levelname", "@l", "severity_text", "log_level", "level_name"];
const MESSAGE_KEYS: [&str; 9] = ["msg", "message", "@m", "@mt", "event", "text", "body", "log", "messagetemplate"];
const TIME_KEYS: [&str; 9] = ["time", "ts", "timestamp", "@t", "@timestamp", "datetime", "date", "t", "time_local"];
/// Fields every record of a process repeats; shown after the ones that tell records apart.
const NOISE_KEYS: [&str; 5] = ["hostname", "pid", "v", "host.name", "process.pid"];
const TRACE_KEYS: [&str; 12] = [
    "stack", "stacktrace", "stack_trace", "error.stack", "error.stack_trace", "error.stacktrace", "err.stack", "exception", "exc_info", "@x", "exception.stacktrace", "exception.stack_trace",
];

impl Entry {
    fn new(seq: u64, line: LogLine, plain: &str) -> Entry {
        let structured = parse_json(plain).map(|r| (Format::Json, r)).or_else(|| parse_logfmt(plain).map(|r| (Format::Logfmt, r)));
        let pretty = match structured {
            Some((Format::Json, _)) => serde_json::from_str::<Value>(plain.trim()).ok().and_then(|v| serde_json::to_string_pretty(&v).ok()),
            _ => None,
        };
        match structured {
            Some((format, record)) => Entry {
                seq,
                ts: line.ts,
                source: line.source,
                stderr: line.stderr,
                raw: line.text,
                format,
                level: record.level,
                message: record.message,
                fields: record.fields,
                time: record.time,
                trace: record.trace,
                pretty,
            },
            None => Entry {
                seq,
                ts: line.ts,
                source: line.source,
                stderr: line.stderr,
                level: text_level(plain).unwrap_or(Level::Unknown),
                message: line.text.clone(),
                raw: line.text,
                format: Format::Text,
                fields: Vec::new(),
                time: None,
                trace: Vec::new(),
                pretty,
            },
        }
    }

    /// Changes when a trace grows, so a keyed list re-renders the entry.
    pub fn key(&self) -> (u64, usize) {
        (self.seq, self.trace.len())
    }

    /// The message without ANSI colours.
    pub fn plain_message(&self) -> String {
        match self.format {
            Format::Text => strip_ansi(&self.message),
            _ => self.message.clone(),
        }
    }

    /// The entry as plain text, as it was logged.
    pub fn plain_text(&self) -> String {
        let mut text = strip_ansi(&self.raw);
        for line in &self.trace {
            text.push('\n');
            text.push_str(line);
        }
        text
    }

    pub fn matches(&self, query: &Query) -> bool {
        for (key, value) in &query.fields {
            let ok = match key.as_str() {
                "level" | "lvl" | "severity" => {
                    let wanted = Level::from_word(value).map(Level::bucket);
                    wanted == Some(self.level.bucket()) || self.level.label().eq_ignore_ascii_case(value)
                }
                "source" | "service" | "container" => {
                    self.source.as_deref().is_some_and(|s| s.to_lowercase().contains(value)) || self.fields.iter().any(|(k, v)| k.eq_ignore_ascii_case(key) && v.to_lowercase().contains(value))
                }
                _ => self.fields.iter().any(|(k, v)| k.eq_ignore_ascii_case(key) && v.to_lowercase().contains(value)),
            };
            if !ok {
                return false;
            }
        }
        if query.terms.is_empty() {
            return true;
        }
        let mut haystack = self.plain_message().to_lowercase();
        for (k, v) in &self.fields {
            haystack.push(' ');
            haystack.push_str(&k.to_lowercase());
            haystack.push('=');
            haystack.push_str(&v.to_lowercase());
        }
        for line in &self.trace {
            haystack.push('\n');
            haystack.push_str(&line.to_lowercase());
        }
        if let Some(source) = &self.source {
            haystack.push(' ');
            haystack.push_str(&source.to_lowercase());
        }
        query.terms.iter().all(|t| haystack.contains(t.as_str()))
    }
}

/// A search: free words must all appear; `key=value` matches a field (or `level`, `service`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Query {
    pub terms: Vec<String>,
    pub fields: Vec<(String, String)>,
}

impl Query {
    pub fn parse(text: &str) -> Query {
        let mut query = Query::default();
        for token in split_quoted(text) {
            match token.split_once('=') {
                Some((k, v)) if !k.is_empty() && k.chars().all(|c| c.is_alphanumeric() || "_.-@/".contains(c)) => {
                    query.fields.push((k.to_lowercase(), unquote(v).to_lowercase()))
                }
                _ => query.terms.push(unquote(&token).to_lowercase()),
            }
        }
        query
    }

    pub fn is_empty(&self) -> bool {
        self.terms.is_empty() && self.fields.is_empty()
    }
}

/// The query text for a field filter, quoted when needed.
pub fn field_filter(key: &str, value: &str) -> String {
    if value.is_empty() || value.contains(char::is_whitespace) || value.contains('"') {
        format!("{key}=\"{}\"", value.replace('"', ""))
    } else {
        format!("{key}={value}")
    }
}

fn split_quoted(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    for c in text.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                current.push(c);
            }
            c if c.is_whitespace() && !quoted => {
                if !current.is_empty() {
                    out.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

fn unquote(s: &str) -> &str {
    s.strip_prefix('"').map(|s| s.strip_suffix('"').unwrap_or(s)).unwrap_or(s)
}

/// Turns lines into entries, folding stack traces into the line they belong to.
#[derive(Debug, Default)]
pub struct Assembler {
    seq: u64,
}

impl Assembler {
    pub fn push(&mut self, entries: &mut Vec<Entry>, line: LogLine) {
        let plain = strip_ansi(&line.text);
        if let Some(prev) = entries.last_mut() {
            if continues(prev, &line, &plain) {
                prev.trace.push(plain);
                return;
            }
        }
        self.seq += 1;
        entries.push(Entry::new(self.seq, line, &plain));
    }
}

/// Whether `line` continues `prev`: a stack frame, a traceback, a "Caused by" chain or the details of an error.
fn continues(prev: &Entry, line: &LogLine, plain: &str) -> bool {
    if prev.format == Format::Json || prev.stderr != line.stderr || prev.source != line.source || prev.trace.len() >= MAX_TRACE {
        return false;
    }
    let tracing = !prev.trace.is_empty();
    let first = prev.plain_message();
    let errorish = prev.level.is_problem() || looks_like_exception(first.trim_start()) || first.contains(" panicked at ");
    if !(tracing || errorish) {
        return false;
    }
    let trimmed = plain.trim_start();
    if trimmed.is_empty() {
        return true;
    }
    if plain.starts_with([' ', '\t']) || starts_trace(trimmed) {
        return true;
    }
    if first.contains(" panicked at ") && !tracing {
        return true;
    }
    // Java and .NET log the exception at column 0 right after the line that reports it.
    if looks_like_exception(trimmed) || postgres_detail(trimmed) {
        return true;
    }
    tracing && (trace_tail(trimmed) || go_frame(trimmed) || trimmed.starts_with("created by ") || trimmed.starts_with("note: "))
}

/// Postgres reports an error's details on lines of their own: `... [212] DETAIL:  Key (id)=(1) already exists.`
fn postgres_detail(t: &str) -> bool {
    ["DETAIL:  ", "HINT:  ", "STATEMENT:  ", "CONTEXT:  ", "QUERY:  ", "LOCATION:  "].iter().any(|k| t.starts_with(k) || t.contains(&format!(" {k}")))
}

/// The last line of a Python traceback: `psycopg.errors.UniqueViolation: duplicate key`.
fn trace_tail(t: &str) -> bool {
    let Some((name, _)) = t.split_once(": ") else { return false };
    let simple = name.rsplit('.').next().unwrap_or_default();
    !name.is_empty()
        && name.chars().all(|c| c.is_alphanumeric() || c == '.' || c == '_' || c == '$')
        && simple.chars().next().is_some_and(char::is_uppercase)
        && Level::from_word(name).is_none()
}

fn starts_trace(t: &str) -> bool {
    t.starts_with("Traceback (most recent call last)")
        || t.starts_with("Caused by:")
        || t.starts_with("Exception in thread")
        || t.starts_with("stack backtrace:")
        || t.starts_with("The above exception was the direct cause")
        || t.starts_with("During handling of the above exception")
        || t.starts_with("--- End of")
        || (t.starts_with("goroutine ") && t.ends_with(':'))
}

/// `ValueError: bad input`, `java.lang.IllegalStateException: closed`, `Error: boom`.
fn looks_like_exception(t: &str) -> bool {
    let name = t.split([':', ' ']).next().unwrap_or_default();
    let simple = name.rsplit('.').next().unwrap_or_default();
    !name.is_empty()
        && name.chars().all(|c| c.is_alphanumeric() || c == '.' || c == '_' || c == '$')
        && ["Error", "Exception", "Throwable", "Exit", "Interrupt"].iter().any(|s| simple.ends_with(s))
        && simple.chars().next().is_some_and(char::is_uppercase)
}

/// Go stack frames: `main.handler(0xc000010000)` or `net/http.(*conn).serve(...)`.
fn go_frame(t: &str) -> bool {
    t.ends_with(')') && t.contains('(') && !t.contains(' ') && t.contains('.')
}

/// The severity of a plain-text line.
pub fn text_level(plain: &str) -> Option<Level> {
    let t = plain.trim_start();
    // .NET console logger: "info: Microsoft.Hosting.Lifetime[14]".
    if let Some((word, _)) = t.split_once(": ") {
        if matches!(word, "trce" | "dbug" | "info" | "warn" | "fail" | "crit") {
            return Level::from_word(word);
        }
    }
    // klog and glog: "E1223 12:00:01.123456 1 reflector.go:..." .
    let b = t.as_bytes();
    if b.len() > 6 && matches!(b[0], b'I' | b'W' | b'E' | b'F') && b[1..5].iter().all(u8::is_ascii_digit) && b[5] == b' ' {
        return Some(match b[0] {
            b'I' => Level::Info,
            b'W' => Level::Warn,
            b'E' => Level::Error,
            _ => Level::Fatal,
        });
    }
    if let Some(level) = redis_level(t) {
        return Some(level);
    }
    if let Some(level) = level_word(t) {
        return Some(level);
    }
    if t.starts_with("Traceback (most recent call last)") || t.starts_with("Exception in thread") || looks_like_exception(t) {
        return Some(Level::Error);
    }
    if t.contains(" panicked at ") {
        return Some(Level::Fatal);
    }
    None
}

/// Redis: "1:M 23 Dec 2026 12:00:00.000 * Ready to accept connections".
fn redis_level(t: &str) -> Option<Level> {
    let mut tokens = t.split_whitespace();
    let role = tokens.next()?;
    let (pid, kind) = role.split_once(':')?;
    if pid.is_empty() || !pid.bytes().all(|c| c.is_ascii_digit()) || !matches!(kind, "M" | "S" | "C" | "X") {
        return None;
    }
    match tokens.nth(4)? {
        "." | "-" => Some(Level::Debug),
        "*" => Some(Level::Info),
        "#" => Some(Level::Warn),
        _ => None,
    }
}

/// The first level word near the start: upper case anywhere (`ERROR`, `WRN`), lower case when marked as one
/// (`[error]`, `<warn>`, `error:` at the start, `[core:error]`).
fn level_word(t: &str) -> Option<Level> {
    let head: String = t.chars().take(96).collect();
    let bytes = head.as_bytes();
    let mut start = None;
    for i in 0..=bytes.len() {
        let letter = bytes.get(i).is_some_and(u8::is_ascii_alphabetic);
        match (letter, start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                start = None;
                let word = &head[s..i];
                let Some(level) = Level::from_word(word) else { continue };
                let prev = s.checked_sub(1).map(|p| bytes[p]);
                let next = bytes.get(i).copied();
                if prev.is_some_and(|c| c.is_ascii_alphanumeric()) || next.is_some_and(|c| c.is_ascii_alphanumeric()) {
                    continue;
                }
                let upper = word.len() >= 3 && word.bytes().all(|c| c.is_ascii_uppercase());
                let bracketed = matches!(prev, Some(b'[' | b'<' | b'(' | b':')) && matches!(next, Some(b']' | b'>' | b')'));
                let leading = s == 0 && next == Some(b':');
                if upper || bracketed || leading {
                    return Some(level);
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_json(plain: &str) -> Option<Record> {
    let t = plain.trim();
    if !(t.starts_with('{') && t.ends_with('}')) {
        return None;
    }
    let Value::Object(map) = serde_json::from_str::<Value>(t).ok()? else { return None };
    let mut flat = Vec::new();
    flatten("", &map, &mut flat);
    let mut record = Record { level: Level::Unknown, message: String::new(), fields: Vec::new(), time: None, trace: Vec::new() };
    let mut used = vec![false; flat.len()];
    let find = |keys: &[&str], used: &[bool]| flat.iter().enumerate().find(|(i, (k, _))| !used[*i] && keys.iter().any(|w| k.eq_ignore_ascii_case(w))).map(|(i, _)| i);
    if let Some(i) = find(&LEVEL_KEYS, &used) {
        used[i] = true;
        record.level = match &flat[i].1 {
            Value::Number(n) => Level::from_number(n.as_f64().unwrap_or_default()),
            Value::String(s) => Level::from_word(s.trim()).or_else(|| s.trim().parse::<f64>().ok().map(Level::from_number)).unwrap_or(Level::Unknown),
            _ => Level::Unknown,
        };
    }
    if let Some(i) = find(&MESSAGE_KEYS, &used) {
        used[i] = true;
        record.message = scalar(&flat[i].1);
    }
    if let Some(i) = find(&TIME_KEYS, &used) {
        used[i] = true;
        record.time = Some(readable_time(scalar(&flat[i].1)));
    }
    if let Some(i) = find(&TRACE_KEYS, &used) {
        used[i] = true;
        record.trace = scalar(&flat[i].1).lines().map(str::to_string).collect();
    }
    split_message(&mut record);
    record.fields = flat.into_iter().zip(used).filter(|(_, used)| !used).map(|((k, v), _)| (k, scalar(&v))).collect();
    record.fields.sort_by_key(|(k, _)| NOISE_KEYS.contains(&k.as_str()));
    if record.level == Level::Unknown {
        record.level = level_word(&record.message).unwrap_or(Level::Unknown);
    }
    Some(record)
}

fn flatten(prefix: &str, map: &Map<String, Value>, out: &mut Vec<(String, Value)>) {
    for (k, v) in map {
        let key = if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") };
        match v {
            Value::Object(inner) if !inner.is_empty() => flatten(&key, inner, out),
            _ => out.push((key, v.clone())),
        }
    }
}

/// Epoch numbers (seconds, milliseconds, micro- or nanoseconds) as UTC dates; anything else as it is.
fn readable_time(text: String) -> String {
    let Ok(n) = text.parse::<f64>() else { return text };
    let ms = match n.abs() {
        a if a >= 1e17 => n / 1e6,
        a if a >= 1e14 => n / 1e3,
        a if a >= 1e11 => n,
        a if a >= 1e9 => n * 1e3,
        _ => return text,
    };
    epoch_text(ms as i64)
}

fn epoch_text(ms: i64) -> String {
    let (days, rem) = (ms.div_euclid(86_400_000), ms.rem_euclid(86_400_000));
    // Howard Hinnant's days-to-civil.
    let z = days + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z", rem / 3_600_000, rem / 60_000 % 60, rem / 1000 % 60, rem % 1000)
}

fn scalar(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// A multi-line message keeps its first line; the rest reads like a trace.
fn split_message(record: &mut Record) {
    if let Some((first, rest)) = record.message.split_once('\n') {
        let rest: Vec<String> = rest.lines().map(str::to_string).collect();
        record.trace.splice(0..0, rest);
        record.message = first.trim_end_matches('\r').to_string();
    }
}

fn parse_logfmt(plain: &str) -> Option<Record> {
    let pairs = logfmt_pairs(plain.trim())?;
    let with_value = pairs.iter().filter(|(_, v)| v.is_some()).count();
    let bare = pairs.len() - with_value;
    let known = pairs.iter().any(|(k, _)| LEVEL_KEYS.contains(&k.to_ascii_lowercase().as_str()) || matches!(k.as_str(), "msg" | "message"));
    if with_value < 2 || bare > 1 || !(known || with_value >= 3) {
        return None;
    }
    let mut record = Record { level: Level::Unknown, message: String::new(), fields: Vec::new(), time: None, trace: Vec::new() };
    for (k, v) in pairs {
        let v = v.unwrap_or_default();
        let lower = k.to_ascii_lowercase();
        if record.level == Level::Unknown && LEVEL_KEYS.contains(&lower.as_str()) {
            record.level = Level::from_word(&v).unwrap_or(Level::Unknown);
        } else if record.message.is_empty() && matches!(lower.as_str(), "msg" | "message") {
            record.message = v;
        } else if record.time.is_none() && matches!(lower.as_str(), "time" | "ts" | "t" | "timestamp") {
            record.time = Some(readable_time(v));
        } else if record.trace.is_empty() && TRACE_KEYS.contains(&lower.as_str()) {
            record.trace = v.lines().map(str::to_string).collect();
        } else {
            record.fields.push((k, v));
        }
    }
    split_message(&mut record);
    Some(record)
}

/// `key=value key="quoted \"value\"" flag`; `None` when the text is not made of pairs.
fn logfmt_pairs(text: &str) -> Option<Vec<(String, Option<String>)>> {
    let chars: Vec<char> = text.chars().collect();
    let mut pairs = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_whitespace() {
            i += 1;
            continue;
        }
        let start = i;
        while i < chars.len() && (chars[i].is_alphanumeric() || "_.-/@".contains(chars[i])) {
            i += 1;
        }
        if i == start {
            return None;
        }
        let key: String = chars[start..i].iter().collect();
        if i >= chars.len() || chars[i].is_whitespace() {
            pairs.push((key, None));
            continue;
        }
        if chars[i] != '=' {
            return None;
        }
        i += 1;
        let mut value = String::new();
        if i < chars.len() && chars[i] == '"' {
            i += 1;
            let mut closed = false;
            while i < chars.len() {
                match chars[i] {
                    '\\' if i + 1 < chars.len() => {
                        value.push(match chars[i + 1] {
                            'n' => '\n',
                            't' => '\t',
                            c => c,
                        });
                        i += 2;
                    }
                    '"' => {
                        closed = true;
                        i += 1;
                        break;
                    }
                    c => {
                        value.push(c);
                        i += 1;
                    }
                }
            }
            if !closed || (i < chars.len() && !chars[i].is_whitespace()) {
                return None;
            }
        } else {
            while i < chars.len() && !chars[i].is_whitespace() {
                value.push(chars[i]);
                i += 1;
            }
        }
        pairs.push((key, Some(value)));
    }
    Some(pairs)
}

pub fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            for n in chars.by_ref() {
                if n.is_ascii_alphabetic() {
                    break;
                }
            }
        } else if c != '\u{1b}' {
            out.push(c);
        }
    }
    out
}

/// Indented JSON as HTML with keys, strings and literals coloured.
pub fn json_html(pretty: &str) -> String {
    let mut out = String::with_capacity(pretty.len() * 2);
    let chars: Vec<char> = pretty.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '"' {
            let start = i;
            i += 1;
            while i < chars.len() && chars[i] != '"' {
                i += if chars[i] == '\\' { 2 } else { 1 };
            }
            i = (i + 1).min(chars.len());
            let token: String = chars[start..i].iter().collect();
            let key = chars[i..].iter().find(|c| !c.is_whitespace()) == Some(&':');
            out.push_str(if key { "<span class=\"j-key\">" } else { "<span class=\"j-str\">" });
            out.push_str(&crate::fmt::html_escape(&token));
            out.push_str("</span>");
        } else if c == '-' || c.is_ascii_digit() || c.is_ascii_alphabetic() {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || "+-.".contains(chars[i])) {
                i += 1;
            }
            let token: String = chars[start..i].iter().collect();
            out.push_str("<span class=\"j-lit\">");
            out.push_str(&crate::fmt::html_escape(&token));
            out.push_str("</span>");
        } else {
            out.push_str(&crate::fmt::html_escape(&c.to_string()));
            i += 1;
        }
    }
    out
}

/// Frames from the runtime or dependencies, shown dimmed so the application's own frames stand out.
pub fn library_frame(line: &str) -> bool {
    const MARKERS: [&str; 12] = [
        "node_modules", "node:internal", "site-packages", "dist-packages", "/usr/lib/", "java.base/", "at java.", "at javax.", "at sun.", "at jdk.", "/rustc/", "runtime/",
    ];
    MARKERS.iter().any(|m| line.contains(m)) || line.trim_start().starts_with("at System.") || line.trim_start().starts_with("at Microsoft.")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line_count(e: &Entry) -> usize {
        1 + e.trace.len()
    }

    fn line(text: &str) -> LogLine {
        LogLine { text: text.into(), ..Default::default() }
    }

    fn assemble(lines: &[&str]) -> Vec<Entry> {
        let mut assembler = Assembler::default();
        let mut entries = Vec::new();
        for l in lines {
            assembler.push(&mut entries, line(l));
        }
        entries
    }

    #[test]
    fn json_records_yield_level_message_fields_and_stack() {
        let e = &assemble(&[r#"{"level":50,"time":1766491200000,"msg":"payment failed","req":{"id":"r-7","method":"POST"},"err":{"type":"Error","stack":"Error: timeout\n    at charge (/app/pay.js:12:9)"}}"#])[0];
        assert_eq!((e.format, e.level, e.message.as_str()), (Format::Json, Level::Error, "payment failed"));
        assert_eq!(e.time.as_deref(), Some("2025-12-23T12:00:00.000Z"));
        assert_eq!(epoch_text(951_782_400_123), "2000-02-29T00:00:00.123Z");
        assert_eq!(epoch_text(-86_400_000), "1969-12-31T00:00:00.000Z");
        assert_eq!(readable_time("1766491200".into()), "2025-12-23T12:00:00.000Z");
        assert_eq!(readable_time("42".into()), "42");
        // Fields that every record of a process repeats go last.
        let pino = &assemble(&[r#"{"level":30,"pid":1,"hostname":"api","reqId":"r-1","msg":"done"}"#])[0];
        assert_eq!(pino.fields[0].0, "reqId");
        assert!(e.fields.contains(&("req.id".into(), "r-7".into())));
        assert!(e.fields.contains(&("err.type".into(), "Error".into())));
        assert_eq!(e.trace, ["Error: timeout", "    at charge (/app/pay.js:12:9)"]);
        assert!(e.pretty.as_deref().is_some_and(|p| p.contains("\n")));
        let ecs = &assemble(&[r#"{"@timestamp":"2026-12-23T10:00:00Z","log":{"level":"warn"},"message":"disk almost full"}"#])[0];
        assert_eq!((ecs.level, ecs.message.as_str()), (Level::Warn, "disk almost full"));
        assert_eq!(assemble(&["{not json}"])[0].format, Format::Text);
    }

    #[test]
    fn logfmt_needs_pairs_and_unquotes_values() {
        let e = &assemble(&[r#"time=2026-12-23T10:00:00Z level=INFO source=main.go:1 msg="Server is ready to receive web requests." component=web"#])[0];
        assert_eq!((e.format, e.level), (Format::Logfmt, Level::Info));
        assert_eq!(e.message, "Server is ready to receive web requests.");
        assert_eq!(e.fields, [("source".to_string(), "main.go:1".to_string()), ("component".to_string(), "web".to_string())]);
        let g = &assemble(&[r#"logger=context userId=1 t=2026-12-23T10:00:00Z level=error msg="Request Completed" status=500"#])[0];
        assert_eq!((g.level, g.time.as_deref()), (Level::Error, Some("2026-12-23T10:00:00Z")));
        // Prose with an equals sign is not logfmt.
        for text in ["GET /search?q=a=b 200", "set x=1 for now", "value=\"unterminated"] {
            assert_eq!(assemble(&[text])[0].format, Format::Text, "{text}");
        }
    }

    #[test]
    fn plain_text_severities() {
        let cases = [
            ("\u{1b}[31mERROR\u{1b}[0m upstream timeout", Level::Error),
            ("2026-12-23 10:00:00.000 UTC [1] LOG:  checkpoint starting: time", Level::Info),
            ("2026/12/23 10:00:00 [error] 29#29: *1 open() failed", Level::Error),
            ("WARNING:root:disk almost full", Level::Warn),
            ("warn: Microsoft.AspNetCore.Hosting[3]", Level::Warn),
            ("fail: Ledger.Api[0]", Level::Error),
            ("E1223 10:00:01.123456       1 reflector.go:561] failed to list", Level::Error),
            ("1:M 23 Dec 2026 10:00:00.000 * Ready to accept connections tcp", Level::Info),
            ("1:M 23 Dec 2026 10:00:00.000 # WARNING Memory overcommit must be enabled!", Level::Warn),
            ("[Mon Dec 23 10:00:00 2026] [core:crit] [pid 7] AH00102: bad", Level::Fatal),
            ("10:00:00 WRN retrying in 2s", Level::Warn),
            ("panic: runtime error: index out of range [3] with length 3", Level::Fatal),
            ("thread 'main' panicked at src/main.rs:4:5:", Level::Fatal),
            ("GET /api/cart 200 6ms", Level::Unknown),
            ("the error budget is fine", Level::Unknown),
            ("Information about errors follows", Level::Unknown),
        ];
        for (text, level) in cases {
            assert_eq!(assemble(&[text])[0].level, level, "{text}");
        }
    }

    #[test]
    fn stack_traces_fold_into_the_line_they_belong_to() {
        let java = assemble(&[
            "2026-12-23T10:00:00.123Z ERROR 1 --- [nio-8080-exec-3] c.a.l.LedgerController : Posting failed",
            "",
            "java.lang.IllegalStateException: Ledger is closed",
            "\tat com.acme.ledger.Ledger.post(Ledger.java:88)",
            "Caused by: java.io.IOException: disk full",
            "\t... 12 more",
            "2026-12-23T10:00:01.000Z  INFO 1 --- [main] c.a.l.App : recovered",
        ]);
        assert_eq!(java.len(), 2);
        assert_eq!(java[0].trace.len(), 5);
        assert_eq!(java[1].level, Level::Info);
        // Spring Boot logs the exception straight after the line that reports it.
        let spring = assemble(&[
            "2026-12-23T10:00:00.123Z ERROR 1 --- [nio-8080-exec-7] o.a.c.c.C.[.[.[/].[dispatcherServlet] : Servlet.service() threw exception",
            "java.lang.IllegalStateException: Account 42 is locked",
            "\tat com.acme.ledger.PostingService.post(PostingService.java:118)",
        ]);
        assert_eq!(spring.iter().map(line_count).collect::<Vec<_>>(), [3]);

        let postgres = assemble(&[
            "2026-12-23 10:00:00.000 UTC [212] ERROR:  duplicate key value violates unique constraint \"orders_pkey\"",
            "2026-12-23 10:00:00.000 UTC [212] DETAIL:  Key (id)=(10482) already exists.",
            "2026-12-23 10:00:00.000 UTC [212] STATEMENT:  INSERT INTO orders (id) VALUES ($1)",
            "2026-12-23 10:00:01.000 UTC [64] LOG:  checkpoint starting: time",
        ]);
        assert_eq!(postgres.iter().map(line_count).collect::<Vec<_>>(), [3, 1]);

        let python = assemble(&[
            "ERROR:alembic.runtime.migration:Migration failed",
            "Traceback (most recent call last):",
            "  File \"/app/migrate.py\", line 12, in <module>",
            "    upgrade()",
            "psycopg.errors.UniqueViolation: duplicate key value",
            "INFO:root:exiting",
        ]);
        assert_eq!(python.iter().map(line_count).collect::<Vec<_>>(), [5, 1]);

        let uncaught = assemble(&["Traceback (most recent call last):", "  File \"x.py\", line 1, in <module>", "ValueError: bad"]);
        assert_eq!((uncaught.len(), uncaught[0].level), (1, Level::Error));

        let go = assemble(&["panic: boom", "", "goroutine 1 [running]:", "main.main()", "\t/app/main.go:12 +0x1d", "exit status 2"]);
        assert_eq!(go.iter().map(line_count).collect::<Vec<_>>(), [5, 1]);

        let node = assemble(&["Error: connect ECONNREFUSED 10.0.0.2:5432", "    at TCPConnectWrap.afterConnect (node:net:1555:16)", "listening on :3000"]);
        assert_eq!(node.iter().map(line_count).collect::<Vec<_>>(), [2, 1]);

        // Indented lines after ordinary lines stay separate, and a trace never crosses streams.
        assert_eq!(assemble(&["config:", "  port: 80"]).len(), 2);
        let mut entries = Vec::new();
        let mut assembler = Assembler::default();
        assembler.push(&mut entries, line("ERROR boom"));
        assembler.push(&mut entries, LogLine { text: "  at x".into(), stderr: true, ..Default::default() });
        assert_eq!(entries.len(), 2);
    }

    #[test]
    fn queries_match_words_fields_and_levels() {
        let entries = assemble(&[r#"{"level":"error","msg":"payment failed","order":"A 17","service":"pay"}"#, "INFO ready"]);
        let hits = |q: &str| entries.iter().filter(|e| e.matches(&Query::parse(q))).count();
        assert_eq!(hits("payment"), 1);
        assert_eq!(hits("order=\"a 17\""), 1);
        assert_eq!(hits(&field_filter("order", "A 17")), 1);
        assert_eq!(hits("level=err"), 1);
        assert_eq!(hits("level=info ready"), 1);
        assert_eq!(hits("level=warn"), 0);
        assert_eq!(hits(""), 2);
    }

    #[test]
    fn json_html_colours_keys_and_escapes() {
        let html = json_html("{\n  \"a<b\": \"x\",\n  \"n\": 1\n}");
        assert!(html.contains("<span class=\"j-key\">&quot;a&lt;b&quot;</span>"));
        assert!(html.contains("<span class=\"j-str\">&quot;x&quot;</span>"));
        assert!(html.contains("<span class=\"j-lit\">1</span>"));
    }
}
