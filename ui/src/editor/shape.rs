//! The shape of what a document holds, as a tree of data that the suggestions walk: which keys a mapping takes,
//! what each key holds and which values it allows.
//!
//! The field tables of `cdsbx_spec` and the JSON Schemas of Compose and Kubernetes both become shapes, so that one
//! scanner serves them all.
use cdsbx_spec::schema as spec;
use std::sync::{Mutex, PoisonError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ty {
    Str,
    Int,
    Bool,
    /// A number of MiB, or text such as `512MiB` or `4GiB`.
    Size,
    /// One of these words.
    Enum(&'static [&'static str]),
    Any,
}

#[derive(Clone, Copy, Debug)]
pub enum Node {
    Scalar(Ty),
    Map(&'static [Field]),
    List(&'static Node),
    /// One item or a list of them.
    Many(&'static Node),
    /// Any keys, one shape of value.
    Dict(&'static Node),
    /// One of several shapes, told apart by how the value is written: a word, a list or a mapping.
    Either(&'static [Node]),
}

#[derive(Clone, Copy, Debug)]
pub struct Field {
    pub name: &'static str,
    pub doc: &'static str,
    pub node: Node,
    pub required: bool,
}

/// Keeps `value` for as long as the program runs. Shapes are built once and shared, so nothing is lost.
pub fn keep<T>(value: T) -> &'static T {
    Box::leak(Box::new(value))
}

pub fn keep_all<T>(values: Vec<T>) -> &'static [T] {
    Box::leak(values.into_boxed_slice())
}

pub fn keep_str(text: String) -> &'static str {
    Box::leak(text.into_boxed_str())
}

fn lift_node(node: &'static spec::Node) -> Node {
    match node {
        spec::Node::Scalar(ty) => Node::Scalar(match ty {
            spec::Ty::Str => Ty::Str,
            spec::Ty::Int => Ty::Int,
            spec::Ty::Bool => Ty::Bool,
            spec::Ty::Size => Ty::Size,
            spec::Ty::Enum(values) | spec::Ty::Words(values, _) => Ty::Enum(values),
            spec::Ty::Any => Ty::Any,
        }),
        spec::Node::Map(fields) => Node::Map(lift_fields(fields)),
        spec::Node::List(item) => Node::List(keep(lift_node(item))),
        spec::Node::Many(item) => Node::Many(keep(lift_node(item))),
        spec::Node::Dict(item) => Node::Dict(keep(lift_node(item))),
        spec::Node::Network => Node::Map(lift_fields(spec::NETWORK)),
    }
}

fn lift_fields(fields: &'static [spec::Field]) -> &'static [Field] {
    keep_all(
        fields
            .iter()
            .map(|f| Field { name: f.name, doc: f.doc, node: lift_node(&f.node), required: f.required })
            .collect(),
    )
}

/// The fields of a table of `cdsbx_spec`, as shapes. A table is converted once, whatever the number of callers.
pub fn lifted(root: &'static [spec::Field]) -> &'static [Field] {
    static CACHE: Mutex<Vec<(usize, &'static [Field])>> = Mutex::new(Vec::new());
    let key = root.as_ptr() as usize;
    let mut cache = CACHE.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some((_, found)) = cache.iter().find(|(k, _)| *k == key) {
        return found;
    }
    let built = lift_fields(root);
    cache.push((key, built));
    built
}

#[cfg(test)]
mod tests {
    use super::*;
    use spec::{Kind, PROFILE};

    fn field<'a>(fields: &'a [Field], name: &str) -> &'a Field {
        fields.iter().find(|f| f.name == name).unwrap_or_else(|| panic!("no field {name}"))
    }

    #[test]
    fn the_tables_become_shapes() {
        let profile = lifted(spec::fields(Kind::Profile));
        let Node::Map(network) = field(profile, "network").node else { panic!("the network is a mapping") };
        let Node::Scalar(Ty::Enum(modes)) = field(network, "mode").node else { panic!("the mode is a choice") };
        assert!(modes.contains(&"rules"));
        // The spellings that still load are not offered.
        let Node::Scalar(Ty::Enum(dns)) = field(network, "dns").node else { panic!("dns is a choice") };
        assert_eq!(dns, &["off", "policy", "open"]);
        assert!(matches!(field(network, "rules").node, Node::List(Node::Map(_))));
        assert!(matches!(field(network, "domains").node, Node::Many(Node::Scalar(Ty::Str))));
    }

    #[test]
    fn a_table_is_converted_once() {
        let first = lifted(PROFILE);
        let again = lifted(PROFILE);
        assert!(std::ptr::eq(first, again));
    }
}
