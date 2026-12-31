//! Checks a parsed YAML document against a JSON Schema, and says what is wrong in words.
use super::pattern::Pattern;
use super::{Extra, Issue, Kinds, Model, Target, View};
use crate::editor::locate::Seg;
use crate::editor::schema::Level;
use cdsbx_spec::closest;
use serde_json::Value;
use serde_yaml::Value as Yaml;
use std::collections::HashMap;

/// What a document may do that the schema does not say.
#[derive(Clone, Copy, Debug, Default)]
pub struct Rules {
    /// A `${NAME}` in a text stands for what is only known when the file is used, so it fits any plain value.
    pub interpolation: bool,
    /// How to report a key that a mapping does not list when its schema says nothing about other keys.
    pub unknown: Option<Level>,
    /// A key without a value is the same as no key.
    pub null_ok: bool,
}

/// The problems of `document` as `schema` sees it, in the order of the document.
pub fn check<'m>(model: &'m Model, schema: &'m Value, document: &Yaml, rules: Rules) -> Vec<Issue> {
    let mut checker = Checker { model, rules, issues: Vec::new(), patterns: HashMap::new() };
    checker.node(schema, document, &mut Vec::new());
    checker.issues
}

struct Checker<'m> {
    model: &'m Model,
    rules: Rules,
    issues: Vec<Issue>,
    patterns: HashMap<&'m str, Option<Pattern>>,
}

pub fn key_text(key: &Yaml) -> String {
    match key {
        Yaml::String(text) => text.clone(),
        Yaml::Number(n) => n.to_string(),
        Yaml::Bool(b) => b.to_string(),
        Yaml::Null => "null".to_owned(),
        other => serde_yaml::to_string(other).map(|text| text.trim().to_owned()).unwrap_or_default(),
    }
}

fn text_of(value: &Yaml) -> String {
    match value {
        Yaml::String(text) => text.clone(),
        Yaml::Number(n) => n.to_string(),
        Yaml::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

fn json_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

fn found_name(value: &Yaml) -> &'static str {
    match value {
        Yaml::Null => "nothing",
        Yaml::Bool(_) => "a boolean",
        Yaml::Number(_) => "a number",
        Yaml::String(_) => "text",
        Yaml::Sequence(_) => "a list",
        Yaml::Mapping(_) => "a mapping",
        Yaml::Tagged(_) => "a tagged value",
    }
}

/// Whether the text has a `$NAME` or `${NAME}` in it; `$$` is a dollar sign.
pub fn has_interpolation(text: &str) -> bool {
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '$' {
            continue;
        }
        match chars.peek() {
            Some('$') => {
                chars.next();
            }
            Some(next) if *next == '{' || next.is_ascii_alphabetic() || *next == '_' => return true,
            _ => {}
        }
    }
    false
}

/// Whether a text would have been a boolean or a number, had it not been quoted.
fn reads_as_scalar(text: &str, expected: Kinds) -> bool {
    (expected.has(Kinds::BOOL) && matches!(text, "true" | "false"))
        || ((expected.has(Kinds::INT) || expected.has(Kinds::NUM)) && text.trim().parse::<f64>().is_ok())
}

fn list_words(words: &[String]) -> String {
    let mut shown: Vec<&str> = words.iter().take(10).map(String::as_str).collect();
    if words.len() > 10 {
        shown.push("…");
    }
    shown.join(", ")
}

/// The error count, then the issue count: of several ways to read a value, the one with the lowest score is closest.
fn score(issues: &[Issue]) -> (usize, usize) {
    (issues.iter().filter(|issue| issue.level == Level::Error).count(), issues.len())
}

impl<'m> Checker<'m> {
    fn push(&mut self, path: &[Seg], target: Target, level: Level, message: String, hint: Option<String>) {
        let mut issue = Issue::new(path, target, level, message);
        issue.hint = hint;
        self.issues.push(issue);
    }

    fn matches(&mut self, regex: &'m str, text: &str) -> bool {
        let compiled = self.patterns.entry(regex).or_insert_with(|| Pattern::new(regex));
        compiled.as_ref().is_none_or(|pattern| pattern.is_match(text))
    }

    fn interpolated(&self, value: &Yaml) -> bool {
        self.rules.interpolation && matches!(value, Yaml::String(text) if has_interpolation(text))
    }

    fn node(&mut self, schema: &'m Value, value: &Yaml, path: &mut Vec<Seg>) {
        if path.len() > 64 {
            return;
        }
        let value = match value {
            Yaml::Tagged(tagged) => {
                // `!reset` empties what an earlier file set, whatever the schema says about the value.
                if tagged.tag.to_string() == "!reset" {
                    return;
                }
                &tagged.value
            }
            other => other,
        };
        if self.rules.null_ok && matches!(value, Yaml::Null) {
            return;
        }
        let model = self.model;
        let view = model.view(schema);
        if self.own(&view, value, path) && !view.forms.is_empty() {
            self.forms(&view.forms, value, path);
        }
    }

    /// Checks `value` against what `view` says itself. False when nothing more is to be said about it.
    fn own(&mut self, view: &View<'m>, value: &Yaml, path: &mut Vec<Seg>) -> bool {
        let kind = Kinds::of(value);
        if !view.kinds.is_empty() && !view.kinds.has(kind) {
            if !(self.interpolated(value) && view.kinds.has_scalar()) {
                self.mismatch(view.kinds, value, path);
            }
            return false;
        }
        match value {
            Yaml::Mapping(map) => self.mapping(view, map, path),
            Yaml::Sequence(items) => self.sequence(view, items, path),
            Yaml::Null | Yaml::Tagged(_) => {}
            scalar => self.scalar(view, scalar, path),
        }
        true
    }

    fn mismatch(&mut self, expected: Kinds, value: &Yaml, path: &[Seg]) {
        let level = if matches!(value, Yaml::Null) { Level::Warning } else { Level::Error };
        let hint = match value {
            Yaml::Null => Some("give it a value, or remove the key"),
            Yaml::Number(_) | Yaml::Bool(_) if expected.has(Kinds::STR) => Some("put it in quotes to make it text"),
            Yaml::String(text) if !expected.has(Kinds::STR) && reads_as_scalar(text, expected) => Some("remove the quotes"),
            Yaml::String(_) | Yaml::Mapping(_) if expected.has(Kinds::SEQ) && !expected.has(Kinds::STR) && !expected.has(Kinds::MAP) => {
                Some("write a list: one `- item` per line")
            }
            Yaml::String(_) | Yaml::Sequence(_) if expected.has(Kinds::MAP) && !expected.has(Kinds::SEQ) && !expected.has(Kinds::STR) => {
                Some("write `key: value` pairs")
            }
            _ => None,
        };
        let message = format!("expected {}, found {}", expected.describe(), found_name(value));
        self.push(path, Target::Value, level, message, hint.map(str::to_owned));
    }

    /// A value that may be written in one of several ways: the ways that fit its kind are tried, and the closest wins.
    fn forms(&mut self, forms: &[&'m Value], value: &Yaml, path: &mut Vec<Seg>) {
        let model = self.model;
        let kind = Kinds::of(value);
        let lenient = self.interpolated(value);
        let views: Vec<View<'m>> = forms.iter().map(|form| model.view(form)).collect();
        let fitting: Vec<usize> = (0..forms.len())
            .filter(|&i| {
                let kinds = views[i].kinds;
                kinds.is_empty() || kinds.has(kind) || (lenient && kinds.has_scalar())
            })
            .collect();
        match fitting.as_slice() {
            [] => {
                let expected = views.iter().fold(Kinds::default(), |all, view| all.union(view.kinds));
                self.mismatch(expected, value, path);
            }
            [only] => self.node(forms[*only], value, path),
            several => {
                let mut best: Option<Vec<Issue>> = None;
                for &i in several {
                    let before = self.issues.len();
                    self.node(forms[i], value, path);
                    let tried = self.issues.split_off(before);
                    if tried.is_empty() {
                        return;
                    }
                    if best.as_ref().is_none_or(|b| score(&tried) < score(b)) {
                        best = Some(tried);
                    }
                }
                self.issues.extend(best.unwrap_or_default());
            }
        }
    }

    fn mapping(&mut self, view: &View<'m>, map: &serde_yaml::Mapping, path: &mut Vec<Seg>) {
        for name in &view.required {
            if !map.contains_key(*name) {
                self.push(path, Target::Key, Level::Error, format!("missing `{name}`"), None);
            }
        }
        for (key, child) in map {
            let name = key_text(key);
            path.push(Seg::Key(name.clone()));
            match self.member(view, &name) {
                Some(sub) => {
                    if sub.get("deprecated").and_then(Value::as_bool) == Some(true) {
                        let hint = sub.get("description").and_then(Value::as_str).unwrap_or("remove it");
                        self.push(path, Target::Key, Level::Warning, format!("`{name}` is obsolete"), Some(hint.to_owned()));
                    }
                    self.node(sub, child, path);
                }
                None => self.unknown(view, &name, child, path),
            }
            path.pop();
        }
    }

    /// The schema of the value that `name` holds, by the properties and the patterns of the keys.
    fn member(&mut self, view: &View<'m>, name: &str) -> Option<&'m Value> {
        if let Some((_, sub)) = view.props.iter().find(|(known, _)| *known == name) {
            return Some(*sub);
        }
        for (regex, sub) in &view.patterns {
            if self.matches(*regex, name) {
                return Some(*sub);
            }
        }
        None
    }

    /// A key that the schema does not list.
    fn unknown(&mut self, view: &View<'m>, name: &str, child: &Yaml, path: &mut Vec<Seg>) {
        let level = match view.extra {
            Extra::Free => return,
            Extra::Schema(sub) => return self.node(sub, child, path),
            Extra::Closed => Level::Error,
            Extra::Unspecified => match self.rules.unknown {
                Some(level) if !view.props.is_empty() => level,
                _ => return,
            },
        };
        // A mapping of names, such as the services of a Compose file, has patterns for its keys and no properties.
        let names = view.props.is_empty() && !view.patterns.is_empty();
        let (message, hint) = if names {
            let hint = match view.patterns.first() {
                Some((regex, _)) if *regex == "^[a-zA-Z0-9._-]+$" => "use letters, digits, `.`, `_` and `-`".to_owned(),
                Some((regex, _)) => format!("a name has to match `{regex}`"),
                None => String::new(),
            };
            (format!("`{name}` is not a valid name here"), Some(hint).filter(|hint| !hint.is_empty()))
        } else {
            let near = closest(name, view.props.iter().map(|(known, _)| *known));
            (format!("unknown field `{name}`"), near.map(|near| format!("did you mean `{near}`?")))
        };
        self.push(path, Target::Key, level, message, hint);
    }

    fn sequence(&mut self, view: &View<'m>, items: &[Yaml], path: &mut Vec<Seg>) {
        let Some(schema) = view.items else { return };
        for (i, item) in items.iter().enumerate() {
            path.push(Seg::Idx(i));
            self.node(schema, item, path);
            path.pop();
        }
    }

    fn scalar(&mut self, view: &View<'m>, value: &Yaml, path: &[Seg]) {
        if self.interpolated(value) {
            return;
        }
        let text = text_of(value);
        if let Some(allowed) = view.enums {
            if !allowed.iter().any(|word| json_text(word) == text) {
                let words: Vec<String> = allowed.iter().map(json_text).filter(|word| !word.is_empty()).collect();
                let near = closest(&text, words.iter().map(String::as_str)).map(str::to_owned);
                let list = list_words(&words);
                let hint = match near {
                    Some(near) => format!("did you mean `{near}`? Allowed: {list}"),
                    None => format!("allowed: {list}"),
                };
                self.push(path, Target::Value, Level::Error, format!("`{text}` is not allowed here"), Some(hint));
            }
        }
        if let Yaml::Number(n) = value {
            if let Some(number) = n.as_f64() {
                if let Some(least) = view.minimum.filter(|least| number < *least) {
                    self.push(path, Target::Value, Level::Error, format!("must be at least {least}"), None);
                }
                if let Some(most) = view.maximum.filter(|most| number > *most) {
                    self.push(path, Target::Value, Level::Error, format!("must be at most {most}"), None);
                }
            }
        }
        if let (Some(regex), Yaml::String(text)) = (view.pattern, value) {
            if !self.matches(regex, text) {
                let hint = format!("it has to match `{regex}`");
                self.push(path, Target::Value, Level::Warning, format!("`{text}` does not look right"), Some(hint));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::editor::locate::path_text;
    use serde_json::json;

    fn run(schema: Value, text: &str, rules: Rules) -> Vec<String> {
        let model = Model { root: schema };
        let document: Yaml = serde_yaml::from_str(text).expect("the test text is YAML");
        check(&model, &model.root, &document, rules)
            .into_iter()
            .map(|issue| format!("{}|{}|{}", path_text(&issue.path), issue.level.class(), issue.message))
            .collect()
    }

    fn hints(schema: Value, text: &str) -> Vec<String> {
        let model = Model { root: schema };
        let document: Yaml = serde_yaml::from_str(text).expect("the test text is YAML");
        check(&model, &model.root, &document, Rules::default()).into_iter().filter_map(|issue| issue.hint).collect()
    }

    fn service() -> Value {
        json!({
            "type": "object",
            "properties": {
                "image": {"type": "string"},
                "ports": {"type": "array", "items": {"type": "string"}},
                "replicas": {"type": "integer", "minimum": 1},
                "tty": {"type": ["boolean", "string"]},
                "restart": {"type": "string", "enum": ["no", "always", "on-failure"]},
                "version": {"type": "string", "deprecated": true, "description": "Ignored. Remove it."}
            },
            "required": ["image"],
            "patternProperties": {"^x-": {}},
            "additionalProperties": false
        })
    }

    #[test]
    fn a_wrong_kind_is_reported_where_the_value_is() {
        let found = run(service(), "image: 7\nports: \"80:80\"\nreplicas: two\ntty: [a]\n", Rules::default());
        assert_eq!(
            found,
            [
                "image|err|expected text, found a number",
                "ports|err|expected a list, found text",
                "replicas|err|expected a whole number, found text",
                "tty|err|expected text or a boolean, found a list",
            ]
        );
    }

    #[test]
    fn a_hint_says_how_to_fix_a_wrong_kind() {
        let text = "image: 7\nports: \"80:80\"\nreplicas: \"3\"\n";
        assert_eq!(
            hints(service(), text),
            ["put it in quotes to make it text", "write a list: one `- item` per line", "remove the quotes"]
        );
    }

    #[test]
    fn what_is_missing_unknown_or_out_of_range_is_reported() {
        let found = run(service(), "imagee: x\nreplicas: 0\nx-note: fine\nversion: '3'\n", Rules::default());
        assert_eq!(
            found,
            [
                "|err|missing `image`",
                "imagee|err|unknown field `imagee`",
                "replicas|err|must be at least 1",
                "version|warn|`version` is obsolete",
            ]
        );
        assert_eq!(hints(service(), "imagee: x\n")[0], "did you mean `image`?");
    }

    #[test]
    fn a_choice_names_the_closest_word() {
        let found = run(service(), "image: a\nrestart: alwys\n", Rules::default());
        assert_eq!(found, ["restart|err|`alwys` is not allowed here"]);
        assert_eq!(hints(service(), "image: a\nrestart: alwys\n"), ["did you mean `always`? Allowed: no, always, on-failure"]);
        assert!(run(service(), "image: a\nrestart: always\n", Rules::default()).is_empty());
    }

    #[test]
    fn a_nothing_is_a_warning_unless_a_key_without_a_value_is_fine() {
        assert_eq!(run(service(), "image:\n", Rules::default()), ["image|warn|expected text, found nothing"]);
        assert!(run(service(), "image:\n", Rules { null_ok: true, ..Rules::default() }).is_empty());
    }

    #[test]
    fn a_value_with_alternatives_is_read_the_way_it_is_written() {
        let schema = json!({
            "type": "object",
            "properties": {"environment": {"oneOf": [
                {"type": "object", "patternProperties": {".+": {"type": ["string", "number", "boolean", "null"]}}, "additionalProperties": false},
                {"type": "array", "items": {"type": "string"}}
            ]}}
        });
        assert!(run(schema.clone(), "environment:\n  A: 1\n  B: x\n  C:\n", Rules::default()).is_empty());
        assert!(run(schema.clone(), "environment:\n  - A=1\n", Rules::default()).is_empty());
        assert_eq!(
            run(schema.clone(), "environment: text\n", Rules::default()),
            ["environment|err|expected a mapping or a list, found text"]
        );
        assert_eq!(
            run(schema, "environment:\n  - 5\n", Rules::default()),
            ["environment[0]|err|expected text, found a number"]
        );
    }

    #[test]
    fn alternatives_of_the_same_kind_report_the_closest_one() {
        let schema = json!({"oneOf": [
            {"type": "object", "properties": {"a": {"type": "string"}}, "additionalProperties": false},
            {"type": "object", "properties": {"b": {"type": "integer"}, "c": {"type": "integer"}}, "additionalProperties": false}
        ]});
        assert!(run(schema.clone(), "b: 1\nc: 2\n", Rules::default()).is_empty());
        assert_eq!(run(schema, "b: 1\nc: x\n", Rules::default()), ["c|err|expected a whole number, found text"]);
    }

    #[test]
    fn a_variable_stands_for_any_plain_value() {
        let text = "image: nginx\nreplicas: ${REPLICAS:-2}\ntty: ${TTY}\nrestart: ${RESTART}\n";
        assert!(run(service(), text, Rules { interpolation: true, ..Rules::default() }).is_empty());
        assert_eq!(run(service(), text, Rules::default()).len(), 2);
        // `$$` is a dollar sign, not a variable.
        assert!(!has_interpolation("cost: $$5"));
        assert!(has_interpolation("$HOME/x") && has_interpolation("a${B}"));
        // A list is not a plain value, whatever it contains.
        let list = "image: a\nreplicas:\n  - ${N}\n";
        assert_eq!(run(service(), list, Rules { interpolation: true, ..Rules::default() }).len(), 1);
    }

    #[test]
    fn the_names_of_a_mapping_are_checked_by_pattern() {
        let schema = json!({
            "type": "object",
            "properties": {"services": {
                "type": "object",
                "patternProperties": {"^[a-zA-Z0-9._-]+$": {"type": "object", "properties": {"image": {"type": "string"}}}},
                "additionalProperties": false
            }}
        });
        let found = run(schema.clone(), "services:\n  web: {image: a}\n  my service: {image: b}\n", Rules::default());
        assert_eq!(found, ["services.\"my service\"|err|`my service` is not a valid name here"]);
        assert_eq!(hints(schema, "services:\n  'a b': {}\n"), ["use letters, digits, `.`, `_` and `-`"]);
    }

    #[test]
    fn what_a_schema_leaves_open_is_reported_only_when_asked() {
        let schema = json!({"type": "object", "properties": {"kind": {"type": "string"}}});
        assert!(run(schema.clone(), "kind: a\nextra: 1\n", Rules::default()).is_empty());
        let rules = Rules { unknown: Some(Level::Warning), ..Rules::default() };
        assert_eq!(run(schema, "kind: a\nextra: 1\n", rules), ["extra|warn|unknown field `extra`"]);
        // A mapping of any keys has nothing to report.
        let free = json!({"type": "object", "additionalProperties": {"type": "string"}});
        assert_eq!(run(free, "a: x\nb: 2\n", rules), ["b|err|expected text, found a number"]);
    }

    #[test]
    fn properties_merged_from_all_of_are_known_to_a_closed_schema() {
        let schema = json!({
            "$defs": {"base": {"type": "object", "properties": {"a": {"type": "string"}}}},
            "allOf": [{"$ref": "#/$defs/base"}, {"properties": {"b": {"type": "string"}}}],
            "unevaluatedProperties": false
        });
        assert!(run(schema.clone(), "a: x\nb: y\n", Rules::default()).is_empty());
        assert_eq!(run(schema, "a: x\nc: y\n", Rules::default()), ["c|err|unknown field `c`"]);
    }

    #[test]
    fn a_tag_that_resets_a_value_is_not_checked() {
        assert!(run(service(), "image: a\nports: !reset []\nreplicas: !reset null\n", Rules::default()).is_empty());
        assert_eq!(run(service(), "image: !override 5\n", Rules::default()), ["image|err|expected text, found a number"]);
    }

    #[test]
    fn a_pattern_on_a_text_is_checked() {
        let schema = json!({"type": "object", "properties": {"pull": {"type": "string", "pattern": "^(always|never)$"}}});
        assert!(run(schema.clone(), "pull: always\n", Rules::default()).is_empty());
        assert_eq!(run(schema, "pull: later\n", Rules::default()), ["pull|warn|`later` does not look right"]);
    }
}
