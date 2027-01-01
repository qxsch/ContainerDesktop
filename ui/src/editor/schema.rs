//! What the editor asks of a schema, and a schema built from the field tables of `cdsbx_spec`.
use super::{complete, shape};
use cdsbx_spec::schema::Field;
use cdsbx_spec::Severity;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Info,
    Warning,
    Error,
}

impl Level {
    /// The class that the editor's styles use for the level.
    pub fn class(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warn",
            Self::Error => "err",
        }
    }
}

/// A problem in the text, pinned to a line when it can be.
#[derive(Clone, Debug, PartialEq)]
pub struct Finding {
    pub level: Level,
    /// Counted from 1.
    pub line: Option<usize>,
    /// Counted from 1, in characters.
    pub column: Option<usize>,
    pub message: String,
    pub hint: Option<String>,
}

impl Finding {
    pub fn new(level: Level, line: Option<usize>, column: Option<usize>, message: impl Into<String>) -> Self {
        Self { level, line, column, message: message.into(), hint: None }
    }

    pub fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }
}

impl From<cdsbx_spec::Diagnostic> for Finding {
    fn from(d: cdsbx_spec::Diagnostic) -> Self {
        let level = match d.severity {
            Severity::Error => Level::Error,
            Severity::Warning => Level::Warning,
            Severity::Info => Level::Info,
        };
        let message = if d.path.is_empty() { d.message } else { format!("{}: {}", d.path, d.message) };
        Self { level, line: d.line, column: d.column, message, hint: d.hint }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Key,
    Value,
}

/// One thing that could be typed at the caret.
#[derive(Clone, Debug, PartialEq)]
pub struct Suggestion {
    pub label: String,
    /// A few words next to the label: the type of a key, the meaning of a value.
    pub detail: String,
    /// The longer explanation, shown for the suggestion that is selected.
    pub doc: String,
    /// What replaces the word being typed.
    pub insert: String,
    pub kind: Kind,
}

/// The suggestions for the word at the caret, and the bytes of the text that the chosen one replaces.
#[derive(Clone, Debug, PartialEq)]
pub struct Completion {
    pub from: usize,
    pub to: usize,
    pub items: Vec<Suggestion>,
}

/// What the editor needs to know about the document it edits.
///
/// The editor reports YAML syntax errors itself. A schema says what a valid document looks like: it finds what is
/// wrong with a document that parses, and offers what could be typed next.
pub trait Schema: Send + Sync {
    /// The problems of a text that is valid YAML.
    fn validate(&self, text: &str) -> Vec<Finding>;

    /// The suggestions for the word at `caret`, a byte offset into `text`. `explicit` is a request for suggestions
    /// (Ctrl+Space) rather than a pause while typing.
    fn complete(&self, text: &str, caret: usize, explicit: bool) -> Option<Completion> {
        let _ = (text, caret, explicit);
        None
    }

    /// Whether the text may hold several YAML documents, each starting with `---`. By default it holds one.
    fn documents(&self) -> bool {
        false
    }
}

/// A list of `(name, description)` pairs: the values of a key, or the keys of a mapping.
pub type Named = &'static [(&'static str, &'static str)];

/// A schema from the field tables of `cdsbx_spec`: its keys and the values they take drive the suggestions, and
/// `check` finds what is wrong with a document that parses.
pub struct FieldSchema {
    pub root: &'static [Field],
    /// Keys at the top that something else sets, such as the name of a profile: they are not offered there.
    pub hidden: &'static [&'static str],
    /// Keys that are not offered anywhere, such as retired ones.
    pub retired: &'static [&'static str],
    /// Keys that exclude each other: once one is written, the others are not offered.
    pub exclusive: &'static [&'static [&'static str]],
    /// The values that a key takes, by the path of the key (`network.rules[].allow`); they replace what the type of
    /// the field allows.
    pub values: fn(path: &str) -> Option<Named>,
    /// The values that depend on the document or on what the host offers, by the path of the key and the text of the
    /// document; they come before `values`.
    pub dynamic: fn(path: &str, text: &str) -> Option<Vec<(String, String)>>,
    /// The keys of a mapping that the tables leave open, by the path of the mapping.
    pub keys: fn(path: &str) -> Option<Named>,
    pub check: fn(&str) -> Vec<Finding>,
}

/// Whether `path` ends with `tail` at a segment boundary: `network.rules[].allow` ends with `rules[].allow`.
pub fn ends_with(path: &str, tail: &str) -> bool {
    path == tail || path.strip_suffix(tail).is_some_and(|head| head.ends_with('.'))
}

fn owned(named: Named) -> Vec<(String, String)> {
    named.iter().map(|&(name, doc)| (name.to_owned(), doc.to_owned())).collect()
}

impl complete::Source for FieldSchema {
    fn root(&self) -> &'static [shape::Field] {
        shape::lifted(self.root)
    }

    fn hidden(&self, name: &str) -> bool {
        self.hidden.contains(&name)
    }

    fn retired(&self, name: &str) -> bool {
        self.retired.contains(&name)
    }

    fn excluded(&self, name: &str, taken: &[String]) -> bool {
        self.exclusive.iter().any(|group| group.contains(&name) && group.iter().any(|k| taken.iter().any(|t| t == k)))
    }

    fn values(&self, path: &str) -> Option<Vec<(String, String)>> {
        (self.values)(path).map(owned)
    }

    fn values_in(&self, path: &str, text: &str) -> Option<Vec<(String, String)>> {
        (self.dynamic)(path, text)
    }

    fn keys(&self, path: &str) -> Option<Vec<(String, String)>> {
        (self.keys)(path).map(owned)
    }
}

impl Schema for FieldSchema {
    fn validate(&self, text: &str) -> Vec<Finding> {
        (self.check)(text)
    }

    fn complete(&self, text: &str, caret: usize, explicit: bool) -> Option<Completion> {
        complete::complete(self, text, caret, explicit)
    }
}
