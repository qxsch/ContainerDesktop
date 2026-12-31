//! The JSON Schemas of Docker Compose and Kubernetes, put to work for the editor: they validate a parsed YAML
//! document, and they become the shapes that the suggestions walk.
//!
//! Only the part of JSON Schema that these two schemas use is understood: `type`, `$ref` into `$defs`, `properties`,
//! `patternProperties`, `additionalProperties`, `unevaluatedProperties`, `required`, `items`, `enum`, `oneOf`,
//! `anyOf`, `allOf`, `minimum`, `maximum`, `pattern` and `deprecated`. Anything else is ignored, so a schema that says
//! more than the editor understands is read leniently. `x-values` is the editor's own: words to suggest for a value
//! that the schema does not limit.
mod check;
mod pattern;
mod shapes;

use super::locate::{path_text, Index, Seg};
use super::schema::{Finding, Level};
use serde_json::Value;

pub use check::{check, has_interpolation, key_text, Rules};
pub use shapes::Shaper;

/// The kinds of value that a schema allows, or that a value is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Kinds(u8);

impl Kinds {
    pub const NULL: Kinds = Kinds(1);
    pub const BOOL: Kinds = Kinds(2);
    pub const INT: Kinds = Kinds(4);
    pub const NUM: Kinds = Kinds(8);
    pub const STR: Kinds = Kinds(16);
    pub const SEQ: Kinds = Kinds(32);
    pub const MAP: Kinds = Kinds(64);

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn has(self, other: Kinds) -> bool {
        self.0 & other.0 != 0
    }

    pub fn union(self, other: Kinds) -> Kinds {
        Kinds(self.0 | other.0)
    }

    /// Whether a plain value could be one of them, which is what a `${NAME}` can stand for.
    pub fn has_scalar(self) -> bool {
        self.has(Kinds(Self::BOOL.0 | Self::INT.0 | Self::NUM.0 | Self::STR.0))
    }

    /// The kinds named by a `type`: one name, or a list of them. `number` takes whole numbers too.
    pub fn from_type(value: &Value) -> Kinds {
        let one = |name: &str| match name {
            "null" => Kinds::NULL,
            "boolean" => Kinds::BOOL,
            "integer" => Kinds::INT,
            "number" => Kinds(Self::INT.0 | Self::NUM.0),
            "string" => Kinds::STR,
            "array" => Kinds::SEQ,
            "object" => Kinds::MAP,
            _ => Kinds(0),
        };
        match value {
            Value::String(name) => one(name),
            Value::Array(names) => names.iter().filter_map(Value::as_str).fold(Kinds(0), |all, name| all.union(one(name))),
            _ => Kinds(0),
        }
    }

    /// What a parsed YAML value is. A whole number is also a number.
    pub fn of(value: &serde_yaml::Value) -> Kinds {
        use serde_yaml::Value as Yaml;
        match value {
            Yaml::Null => Kinds::NULL,
            Yaml::Bool(_) => Kinds::BOOL,
            Yaml::Number(n) => {
                if n.is_i64() || n.is_u64() || n.as_f64().is_some_and(|f| f.fract() == 0.0) {
                    Kinds(Self::INT.0 | Self::NUM.0)
                } else {
                    Kinds::NUM
                }
            }
            Yaml::String(_) => Kinds::STR,
            Yaml::Sequence(_) => Kinds::SEQ,
            Yaml::Mapping(_) => Kinds::MAP,
            Yaml::Tagged(tagged) => Kinds::of(&tagged.value),
        }
    }

    /// The kinds in words: `a mapping or text`.
    pub fn describe(self) -> String {
        let mut words = Vec::new();
        if self.has(Kinds::MAP) {
            words.push("a mapping");
        }
        if self.has(Kinds::SEQ) {
            words.push("a list");
        }
        if self.has(Kinds::STR) {
            words.push("text");
        }
        if self.has(Kinds::NUM) {
            words.push("a number");
        } else if self.has(Kinds::INT) {
            words.push("a whole number");
        }
        if self.has(Kinds::BOOL) {
            words.push("a boolean");
        }
        if self.has(Kinds::NULL) {
            words.push("nothing");
        }
        words.join(" or ")
    }
}

/// What a mapping says about the keys that it does not list.
#[derive(Clone, Copy, Debug, Default)]
pub enum Extra<'m> {
    /// Nothing: it depends on who reads the document.
    #[default]
    Unspecified,
    Free,
    Closed,
    /// Any key, with a value of this schema.
    Schema(&'m Value),
}

/// A schema node with its `$ref`s and `allOf`s resolved and merged: what is written on the node comes first, then what
/// the node refers to.
#[derive(Default)]
pub struct View<'m> {
    pub kinds: Kinds,
    pub doc: &'m str,
    pub deprecated: bool,
    pub props: Vec<(&'m str, &'m Value)>,
    pub patterns: Vec<(&'m str, &'m Value)>,
    pub extra: Extra<'m>,
    pub required: Vec<&'m str>,
    pub items: Option<&'m Value>,
    pub enums: Option<&'m Vec<Value>>,
    /// The alternatives of a `oneOf` or `anyOf`.
    pub forms: Vec<&'m Value>,
    pub minimum: Option<f64>,
    pub maximum: Option<f64>,
    pub pattern: Option<&'m str>,
    pub values: Vec<&'m str>,
}

pub struct Model {
    pub root: Value,
}

impl Model {
    pub fn parse(json: &str) -> Self {
        Self { root: serde_json::from_str(json).expect("the schema that ships is JSON") }
    }

    pub fn def(&self, name: &str) -> Option<&Value> {
        self.root.get("$defs")?.get(name)
    }

    fn target(&self, reference: &str) -> Option<&Value> {
        self.def(reference.strip_prefix("#/$defs/")?)
    }

    pub fn view<'m>(&'m self, schema: &'m Value) -> View<'m> {
        let mut view = View::default();
        self.merge(schema, &mut view, 0);
        // A schema that lists properties, or items, is about a mapping, or a list, whether or not it says so.
        if view.kinds.is_empty() {
            if !view.props.is_empty() || !view.patterns.is_empty() {
                view.kinds = Kinds::MAP;
            } else if view.items.is_some() {
                view.kinds = Kinds::SEQ;
            }
        }
        view
    }

    fn merge<'m>(&'m self, schema: &'m Value, view: &mut View<'m>, depth: usize) {
        let Some(object) = schema.as_object() else { return };
        if depth > 24 {
            return;
        }
        if view.doc.is_empty() {
            view.doc = object.get("description").and_then(Value::as_str).unwrap_or_default();
        }
        if view.kinds.is_empty() {
            view.kinds = object.get("type").map(Kinds::from_type).unwrap_or_default();
        }
        if object.get("deprecated").and_then(Value::as_bool) == Some(true) {
            view.deprecated = true;
        }
        if let Some(Value::Object(props)) = object.get("properties") {
            for (name, sub) in props {
                if !view.props.iter().any(|(known, _)| *known == name.as_str()) {
                    view.props.push((name.as_str(), sub));
                }
            }
        }
        if let Some(Value::Object(patterns)) = object.get("patternProperties") {
            for (regex, sub) in patterns {
                if !view.patterns.iter().any(|(known, _)| *known == regex.as_str()) {
                    view.patterns.push((regex.as_str(), sub));
                }
            }
        }
        if matches!(view.extra, Extra::Unspecified) {
            for key in ["additionalProperties", "unevaluatedProperties"] {
                match object.get(key) {
                    Some(Value::Bool(false)) => view.extra = Extra::Closed,
                    Some(Value::Bool(true)) => view.extra = Extra::Free,
                    Some(sub @ Value::Object(_)) => view.extra = Extra::Schema(sub),
                    _ => {}
                }
                if !matches!(view.extra, Extra::Unspecified) {
                    break;
                }
            }
        }
        if let Some(Value::Array(names)) = object.get("required") {
            for name in names.iter().filter_map(Value::as_str) {
                if !view.required.contains(&name) {
                    view.required.push(name);
                }
            }
        }
        if view.items.is_none() {
            view.items = object.get("items").filter(|items| items.is_object());
        }
        if view.enums.is_none() {
            view.enums = object.get("enum").and_then(Value::as_array);
        }
        if view.minimum.is_none() {
            view.minimum = object.get("minimum").and_then(Value::as_f64);
        }
        if view.maximum.is_none() {
            view.maximum = object.get("maximum").and_then(Value::as_f64);
        }
        if view.pattern.is_none() {
            view.pattern = object.get("pattern").and_then(Value::as_str);
        }
        if view.values.is_empty() {
            if let Some(Value::Array(words)) = object.get("x-values") {
                view.values = words.iter().filter_map(Value::as_str).collect();
            }
        }
        for key in ["oneOf", "anyOf"] {
            if let Some(Value::Array(forms)) = object.get(key) {
                view.forms.extend(forms.iter());
            }
        }
        if let Some(target) = object.get("$ref").and_then(Value::as_str).and_then(|r| self.target(r)) {
            self.merge(target, view, depth + 1);
        }
        if let Some(Value::Array(members)) = object.get("allOf") {
            for member in members {
                self.merge(member, view, depth + 1);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// The key of the value at the path, or the key that holds the mapping that lacks something.
    Key,
    Value,
}

/// A problem found in a parsed document, placed by the path of the value that it is about.
#[derive(Clone, Debug)]
pub struct Issue {
    pub path: Vec<Seg>,
    pub target: Target,
    pub level: Level,
    pub message: String,
    pub hint: Option<String>,
}

impl Issue {
    pub fn new(path: &[Seg], target: Target, level: Level, message: impl Into<String>) -> Self {
        Self { path: path.to_vec(), target, level, message: message.into(), hint: None }
    }

    pub fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }
}

/// The issues as findings, placed in the lines of `text`, whose first line is line `first_line` of the editor.
pub fn findings(text: &str, first_line: usize, issues: Vec<Issue>) -> Vec<Finding> {
    if issues.is_empty() {
        return Vec::new();
    }
    let index = Index::new(text, first_line);
    issues
        .into_iter()
        .map(|issue| {
            let (line, column) = match index.find(&issue.path) {
                Some((pos, exact)) => {
                    let column = match issue.target {
                        Target::Value if exact => pos.value.unwrap_or(pos.column),
                        _ => pos.column,
                    };
                    (Some(pos.line), Some(column))
                }
                None => (None, None),
            };
            let message = if issue.path.is_empty() {
                issue.message
            } else {
                format!("{}: {}", path_text(&issue.path), issue.message)
            };
            Finding { level: issue.level, line, column, message, hint: issue.hint }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn model(schema: Value) -> Model {
        Model { root: schema }
    }

    #[test]
    fn a_view_merges_what_a_node_refers_to() {
        let m = model(json!({
            "$defs": {
                "base": {"type": "object", "description": "The base.", "properties": {"a": {"type": "string"}}, "required": ["a"]},
                "more": {"properties": {"b": {"type": "integer"}}, "required": ["b"]},
            },
            "node": {
                "description": "The node.",
                "allOf": [{"$ref": "#/$defs/base"}, {"$ref": "#/$defs/more"}],
                "properties": {"c": {"type": "boolean"}},
                "unevaluatedProperties": false
            }
        }));
        let view = m.view(&m.root["node"]);
        assert_eq!(view.doc, "The node.");
        assert_eq!(view.kinds, Kinds::MAP);
        assert_eq!(view.props.iter().map(|(n, _)| *n).collect::<Vec<_>>(), ["c", "a", "b"]);
        assert_eq!(view.required, ["a", "b"]);
        assert!(matches!(view.extra, Extra::Closed));
    }

    #[test]
    fn a_sibling_description_wins_over_the_one_of_the_target() {
        let m = model(json!({
            "$defs": {"list": {"type": "array", "description": "A list.", "items": {"type": "string"}}},
            "node": {"$ref": "#/$defs/list", "description": "The ports."}
        }));
        let view = m.view(&m.root["node"]);
        assert_eq!((view.doc, view.kinds), ("The ports.", Kinds::SEQ));
        assert!(view.items.is_some());
    }

    #[test]
    fn kinds_follow_the_type_and_the_value() {
        use serde_yaml::from_str as yaml;
        let number = Kinds::from_type(&json!("number"));
        assert!(number.has(Kinds::INT) && number.has(Kinds::NUM));
        assert_eq!(Kinds::from_type(&json!(["object", "null"])), Kinds::MAP.union(Kinds::NULL));
        let whole: serde_yaml::Value = yaml("3").unwrap();
        let fraction: serde_yaml::Value = yaml("1.5").unwrap();
        assert!(Kinds::of(&whole).has(Kinds::INT));
        assert!(!Kinds::of(&fraction).has(Kinds::INT) && Kinds::of(&fraction).has(Kinds::NUM));
        assert_eq!(Kinds::MAP.union(Kinds::SEQ).describe(), "a mapping or a list");
        assert_eq!(Kinds::INT.describe(), "a whole number");
    }

    #[test]
    fn issues_become_findings_at_the_value_or_the_key() {
        let text = "services:\n  web:\n    image: 7\n    ports: x\n";
        let path = |keys: &[&str]| keys.iter().map(|k| Seg::Key((*k).to_owned())).collect::<Vec<_>>();
        let at_value = Issue::new(&path(&["services", "web", "image"]), Target::Value, Level::Error, "expected text");
        let at_key = Issue::new(&path(&["services", "web", "ports"]), Target::Key, Level::Warning, "odd").hint("fix it");
        let found = findings(text, 1, vec![at_value, at_key]);
        assert_eq!((found[0].line, found[0].column), (Some(3), Some(12)));
        assert_eq!(found[0].message, "services.web.image: expected text");
        assert_eq!((found[1].line, found[1].column), (Some(4), Some(5)));
        assert_eq!(found[1].hint.as_deref(), Some("fix it"));
        // A path that is not in the text falls back to the closest key that is.
        let lost = Issue::new(&path(&["services", "web", "restart"]), Target::Value, Level::Error, "missing");
        assert_eq!(findings(text, 1, vec![lost])[0].line, Some(2));
    }
}
