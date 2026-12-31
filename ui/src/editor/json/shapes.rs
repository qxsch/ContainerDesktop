//! The shapes of a JSON Schema, which the suggestions walk: the keys of a mapping and what each one holds, the items
//! of a list, and the words that a value may be.
use super::{Extra, Kinds, Model, View};
use crate::editor::shape::{keep, keep_all, keep_str, Field, Node, Ty};
use serde_json::Value;
use std::collections::HashMap;

/// Builds shapes from the schemas of one model. A definition that several schemas use is built once.
pub struct Shaper {
    model: &'static Model,
    done: HashMap<&'static str, Node>,
    active: Vec<&'static str>,
}

/// The words that a schema lists for a value: its enumeration, or the words the editor suggests.
fn words(view: &View<'static>) -> Option<&'static [&'static str]> {
    let found: Vec<&'static str> = match view.enums {
        Some(values) => values
            .iter()
            .map(|value| match value {
                Value::String(text) => text.as_str(),
                other => keep_str(other.to_string()),
            })
            .filter(|word| !word.is_empty())
            .collect(),
        None => view.values.clone(),
    };
    (!found.is_empty()).then(|| keep_all(found))
}

/// What a plain value is, for the label next to a suggestion. A number that may also be text is just a value.
fn scalar_type(kinds: Kinds) -> Ty {
    let numeric = kinds.has(Kinds::INT) || kinds.has(Kinds::NUM);
    if kinds.has(Kinds::BOOL) {
        Ty::Bool
    } else if numeric && kinds.has(Kinds::STR) {
        Ty::Any
    } else if numeric {
        Ty::Int
    } else if kinds.has(Kinds::STR) {
        Ty::Str
    } else {
        Ty::Any
    }
}

fn same(a: &Node, b: &Node) -> bool {
    match (a, b) {
        (Node::Scalar(x), Node::Scalar(y)) => x == y,
        (Node::List(x), Node::List(y)) | (Node::Many(x), Node::Many(y)) | (Node::Dict(x), Node::Dict(y)) => same(x, y),
        (Node::Map(x), Node::Map(y)) => std::ptr::eq(x.as_ptr(), y.as_ptr()) && x.len() == y.len(),
        (Node::Either(x), Node::Either(y)) => std::ptr::eq(x.as_ptr(), y.as_ptr()) && x.len() == y.len(),
        _ => false,
    }
}

impl Shaper {
    pub fn new(model: &'static Model) -> Self {
        Self { model, done: HashMap::new(), active: Vec::new() }
    }

    pub fn node(&mut self, schema: &'static Value) -> Node {
        self.build(schema, 0)
    }

    fn build(&mut self, schema: &'static Value, depth: usize) -> Node {
        if depth > 48 {
            return Node::Scalar(Ty::Any);
        }
        // A schema that only points at a definition is built once, however many places use it.
        let reference = schema
            .as_object()
            .filter(|object| object.keys().all(|key| key == "$ref" || key == "description"))
            .and_then(|object| object.get("$ref"))
            .and_then(Value::as_str);
        let Some(name) = reference else { return self.shape(schema, depth) };
        if let Some(node) = self.done.get(name) {
            return *node;
        }
        // A definition that contains itself is not followed any further.
        if self.active.contains(&name) {
            return Node::Scalar(Ty::Any);
        }
        self.active.push(name);
        let node = self.shape(schema, depth);
        self.active.pop();
        self.done.insert(name, node);
        node
    }

    fn shape(&mut self, schema: &'static Value, depth: usize) -> Node {
        let model = self.model;
        let view = model.view(schema);
        if let Some(words) = words(&view) {
            return Node::Scalar(Ty::Enum(words));
        }
        let structured = !view.props.is_empty() || !view.patterns.is_empty() || view.items.is_some() || !view.kinds.is_empty();
        if !structured && !view.forms.is_empty() {
            return self.forms(&view.forms, depth);
        }
        if view.kinds.has(Kinds::MAP) {
            return self.mapping(&view, depth);
        }
        if view.kinds.has(Kinds::SEQ) {
            let item = match view.items {
                Some(items) => self.build(items, depth + 1),
                None => Node::Scalar(Ty::Any),
            };
            return Node::List(keep(item));
        }
        Node::Scalar(scalar_type(view.kinds))
    }

    /// A value that may be written in several ways: the ways are told apart by how the value is written.
    fn forms(&mut self, forms: &[&'static Value], depth: usize) -> Node {
        let model = self.model;
        let mut nodes: Vec<Node> = Vec::new();
        for form in forms {
            let form: &'static Value = *form;
            if model.view(form).kinds == Kinds::NULL {
                continue;
            }
            let node = self.build(form, depth + 1);
            if !nodes.iter().any(|known| same(known, &node)) {
                nodes.push(node);
            }
        }
        match nodes.len() {
            0 => Node::Scalar(Ty::Any),
            1 => nodes[0],
            _ => Node::Either(keep_all(nodes)),
        }
    }

    fn mapping(&mut self, view: &View<'static>, depth: usize) -> Node {
        let model = self.model;
        let mut fields: Vec<Field> = Vec::new();
        for (name, sub) in &view.props {
            let (name, sub): (&'static str, &'static Value) = (*name, *sub);
            if sub.get("deprecated").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            // The description written next to a reference is about this use of it, and wins.
            let doc = match sub.get("description").and_then(Value::as_str) {
                Some(text) => text,
                None => model.view(sub).doc,
            };
            let node = self.build(sub, depth + 1);
            fields.push(Field { name, doc, node, required: view.required.contains(&name) });
        }
        if !fields.is_empty() {
            return Node::Map(keep_all(fields));
        }
        // No keys are listed: any key, with the value that the schema gives to keys.
        let item = match view.extra {
            Extra::Schema(sub) => Some(sub),
            _ => view.patterns.iter().find(|(regex, _)| *regex != "^x-").map(|(_, sub)| *sub),
        };
        let inner = match item {
            Some(sub) => self.build(sub, depth + 1),
            None => Node::Scalar(Ty::Any),
        };
        Node::Dict(keep(inner))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn shaped(schema: Value) -> Node {
        let model: &'static Model = Box::leak(Box::new(Model { root: schema }));
        Shaper::new(model).node(&model.root)
    }

    fn names(fields: &[Field]) -> Vec<&str> {
        fields.iter().map(|field| field.name).collect()
    }

    #[test]
    fn a_mapping_lists_its_keys_with_what_each_holds() {
        let node = shaped(json!({
            "type": "object",
            "required": ["image"],
            "properties": {
                "image": {"type": "string", "description": "The image."},
                "ports": {"type": "array", "items": {"type": "string"}},
                "tty": {"type": ["boolean", "string"]},
                "scale": {"type": "integer"},
                "version": {"type": "string", "deprecated": true},
                "restart": {"type": "string", "x-values": ["no", "always"]}
            }
        }));
        let Node::Map(fields) = node else { panic!("a mapping") };
        assert_eq!(names(fields), ["image", "ports", "restart", "scale", "tty"]);
        let image = &fields[0];
        assert!(image.required && image.doc == "The image." && matches!(image.node, Node::Scalar(Ty::Str)));
        assert!(matches!(fields[1].node, Node::List(Node::Scalar(Ty::Str))));
        assert!(matches!(fields[2].node, Node::Scalar(Ty::Enum(["no", "always"]))));
        assert!(matches!(fields[3].node, Node::Scalar(Ty::Int)));
        assert!(matches!(fields[4].node, Node::Scalar(Ty::Bool)));
    }

    #[test]
    fn alternatives_become_forms_told_apart_by_how_they_are_written() {
        let node = shaped(json!({"oneOf": [
            {"type": "null"},
            {"type": "string"},
            {"type": "array", "items": {"type": "string"}},
            {"type": "string", "description": "again"}
        ]}));
        let Node::Either(forms) = node else { panic!("alternatives") };
        assert_eq!(forms.len(), 2);
        assert!(matches!(forms[0], Node::Scalar(Ty::Str)) && matches!(forms[1], Node::List(_)));
        // One form left is no choice.
        assert!(matches!(shaped(json!({"oneOf": [{"type": "string"}, {"type": "string"}]})), Node::Scalar(Ty::Str)));
    }

    #[test]
    fn keys_of_any_name_become_a_dictionary() {
        let by_pattern = shaped(json!({"type": "object", "patternProperties": {"^x-": {}, "^[a-z]+$": {"type": "integer"}}}));
        assert!(matches!(by_pattern, Node::Dict(Node::Scalar(Ty::Int))));
        let by_extra = shaped(json!({"type": "object", "additionalProperties": {"type": "string"}}));
        assert!(matches!(by_extra, Node::Dict(Node::Scalar(Ty::Str))));
        let open = shaped(json!({"type": "object"}));
        assert!(matches!(open, Node::Dict(Node::Scalar(Ty::Any))));
    }

    #[test]
    fn a_definition_that_contains_itself_is_cut_off() {
        let node = shaped(json!({
            "$defs": {"tree": {"type": "object", "properties": {"child": {"$ref": "#/$defs/tree"}, "name": {"type": "string"}}}},
            "type": "object",
            "properties": {"tree": {"$ref": "#/$defs/tree"}}
        }));
        let Node::Map(root) = node else { panic!("a mapping") };
        let Node::Map(tree) = root[0].node else { panic!("the definition is followed once") };
        assert_eq!(names(tree), ["child", "name"]);
        assert!(matches!(tree[0].node, Node::Scalar(Ty::Any)));
    }

    #[test]
    fn a_description_next_to_a_reference_beats_the_one_of_its_target() {
        let node = shaped(json!({
            "$defs": {"list": {"type": "array", "description": "A list.", "items": {"type": "string"}}},
            "type": "object",
            "properties": {"a": {"$ref": "#/$defs/list", "description": "The ports."}, "b": {"$ref": "#/$defs/list"}}
        }));
        let Node::Map(fields) = node else { panic!("a mapping") };
        assert_eq!((fields[0].doc, fields[1].doc), ("The ports.", "A list."));
        // The target is built once for both.
        let (Node::List(a), Node::List(b)) = (fields[0].node, fields[1].node) else { panic!("lists") };
        assert!(std::ptr::eq(a, b));
    }

    #[test]
    fn enumerations_of_numbers_are_words_too() {
        let node = shaped(json!({"type": "integer", "enum": [1, 2, ""]}));
        assert!(matches!(node, Node::Scalar(Ty::Enum(["1", "2"]))));
    }
}
