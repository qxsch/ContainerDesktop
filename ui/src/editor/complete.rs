//! Suggestions for the word at the caret: where the caret sits in the document, and what the shapes say fits there.
use super::lex::{block_header, brackets, dash, in_quote, indent, line_end, line_start, split_comment, split_key, unquote};
use super::schema::{Completion, Kind, Suggestion};
use super::shape::{Field, Node, Ty};

/// What the suggestions ask of a schema, besides the shapes of its document.
pub trait Source {
    /// The fields of the mapping at the top of the document.
    fn root(&self) -> &'static [Field];

    /// Whether `name` is not offered at the top, because something else sets it.
    fn hidden(&self, name: &str) -> bool {
        let _ = name;
        false
    }

    /// Whether `name` is not offered anywhere, because it is retired.
    fn retired(&self, name: &str) -> bool {
        let _ = name;
        false
    }

    /// Whether one of the keys that are `taken` excludes `name`.
    fn excluded(&self, name: &str, taken: &[String]) -> bool {
        let _ = (name, taken);
        false
    }

    /// The values that a key takes, by the path of the key (`network.rules[].allow`); they replace what the shape of
    /// the field allows.
    fn values(&self, path: &str) -> Option<Vec<(String, String)>> {
        let _ = path;
        None
    }

    /// The values that depend on the document being edited or on what the host offers, such as the credentials a rule
    /// may name. Tried before [`Source::values`].
    fn values_in(&self, path: &str, text: &str) -> Option<Vec<(String, String)>> {
        let _ = (path, text);
        None
    }

    /// The keys of a mapping that the shapes leave open, by the path of the mapping.
    fn keys(&self, path: &str) -> Option<Vec<(String, String)>> {
        let _ = path;
        None
    }

    /// The names that a mapping of any keys takes, by the path of the mapping: the services that one depends on.
    fn names(&self, path: &str) -> Vec<(String, String)> {
        let _ = path;
        Vec::new()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    Map,
    Seq,
}

/// What a key or an item opens when its value continues on the following lines.
#[derive(Clone)]
struct Open {
    node: Option<Node>,
    path: String,
    /// Nothing followed the key on its line, so a block is still to come.
    block: bool,
}

#[derive(Clone)]
struct Frame {
    /// The column of a mapping's keys, or of a sequence's dashes.
    indent: usize,
    shape: Shape,
    /// What the mapping is, or what each item of the sequence is.
    node: Option<Node>,
    /// A key's path (`network.rules[].allow`); the items of a sequence share the path of their key.
    path: String,
    keys: Vec<String>,
    last: Option<Open>,
    /// The keys stand under a list key without a dash, so an item has to be started with one.
    dash: bool,
}

/// The structure of the lines read so far, as a stack of the mappings and sequences that are open.
struct Scan {
    frames: Vec<Frame>,
    /// Inside a block scalar: the column its content has to be indented past.
    scalar: Option<usize>,
    /// Brackets of a flow collection that are still open.
    flow: i32,
    /// The column of the last dash of the line entered.
    last_dash: Option<usize>,
}

fn join(path: &str, name: &str) -> String {
    if path.is_empty() {
        name.to_owned()
    } else {
        format!("{path}.{name}")
    }
}

/// What a key leads to: its node and its path.
fn child_of(frame: &Frame, name: &str) -> (Option<Node>, String) {
    let node = match frame.node {
        Some(Node::Map(fields)) => fields.iter().find(|f| f.name == name).map(|f| f.node),
        Some(Node::Dict(item)) => Some(*item),
        _ => None,
    };
    (node, join(&frame.path, name))
}

/// What `node` holds when its block is written as `shape`: the node of the container, and whether its items are
/// missing their dashes.
fn resolve(node: Option<Node>, shape: Shape) -> Option<(Node, bool)> {
    Some(match (node?, shape) {
        (Node::List(item) | Node::Many(item), Shape::Seq) => (*item, false),
        (Node::List(item), Shape::Map) => (*item, true),
        (node @ (Node::Map(_) | Node::Dict(_)), Shape::Map) => (node, false),
        // Of the forms a value can take, the one written decides.
        (Node::Either(forms), shape) => forms.iter().find_map(|form| resolve(Some(*form), shape).filter(|(_, dash)| !dash))?,
        _ => return None,
    })
}

/// The node, path and dash flag of a container that opens under `open`.
fn container(open: Option<Open>, shape: Shape) -> (Option<Node>, String, bool) {
    let Some(Open { node, path, .. }) = open else { return (None, String::new(), false) };
    match resolve(node, shape) {
        Some((node, true)) => (Some(node), format!("{path}[]"), true),
        Some((node, false)) => (Some(node), path, false),
        None => (None, path, false),
    }
}

impl Scan {
    fn new(root: &'static [Field]) -> Self {
        let root = Frame {
            indent: 0,
            shape: Shape::Map,
            node: Some(Node::Map(root)),
            path: String::new(),
            keys: Vec::new(),
            last: None,
            dash: false,
        };
        Self { frames: vec![root], scalar: None, flow: 0, last_dash: None }
    }

    fn top(&self) -> &Frame {
        self.frames.last().expect("the root frame stays")
    }

    fn top_mut(&mut self) -> &mut Frame {
        self.frames.last_mut().expect("the root frame stays")
    }

    /// Makes the top of the stack the container of `shape` at column `col`, opening one under what is pending.
    fn ensure(&mut self, col: usize, shape: Shape) {
        let top = self.top_mut();
        if top.indent == col && top.shape == shape {
            return;
        }
        let deeper = top.indent < col || (top.indent == col && shape == Shape::Seq);
        let pending = if deeper { top.last.take().filter(|o| o.block) } else { None };
        let (node, path, dash) = container(pending, shape);
        self.frames.push(Frame { indent: col, shape, node, path, keys: Vec::new(), last: None, dash });
    }

    /// Closes what the line leaves, then reads its dashes. Returns the column of what follows them, and that text.
    fn enter<'t>(&mut self, line: &'t str) -> (usize, &'t str) {
        let mut col = indent(line);
        let mut rest = &line[col..];
        self.last_dash = None;
        while self.frames.len() > 1 {
            let top = self.top();
            let closes = top.indent > col || (top.shape == Shape::Seq && top.indent == col && dash(rest).is_none());
            if !closes {
                break;
            }
            self.frames.pop();
        }
        while let Some((used, after)) = dash(rest) {
            self.ensure(col, Shape::Seq);
            let top = self.top_mut();
            top.last = Some(Open { node: top.node, path: format!("{}[]", top.path), block: true });
            self.last_dash = Some(col);
            col += used;
            rest = after;
        }
        (col, rest)
    }

    /// Reads what follows the dashes of a line: a key with its value, or a scalar.
    fn finish(&mut self, col: usize, rest: &str) {
        let Some((key, tail)) = split_key(rest) else {
            if block_header(rest) {
                self.scalar = Some(self.last_dash.unwrap_or(col));
            }
            self.flow = (self.flow + brackets(rest)).max(0);
            return;
        };
        let name = unquote(key);
        self.ensure(col, Shape::Map);
        let (node, path) = child_of(self.top(), &name);
        let top = self.top_mut();
        top.keys.push(name);
        top.last = Some(Open { node, path, block: tail.trim().is_empty() });
        if block_header(tail) {
            self.scalar = Some(col);
        } else {
            self.flow = (self.flow + brackets(tail)).max(0);
        }
    }

    /// Reads one line of the document.
    fn feed(&mut self, line: &str) {
        let code = split_comment(line).0;
        if code.trim().is_empty() {
            return;
        }
        if let Some(n) = self.scalar {
            if indent(code) > n {
                return;
            }
            self.scalar = None;
        }
        if self.flow > 0 {
            self.flow = (self.flow + brackets(code)).max(0);
            return;
        }
        let (col, rest) = self.enter(code);
        self.finish(col, rest);
    }
}

/// A key that a mapping offers.
struct Key {
    name: String,
    doc: String,
    node: Node,
    required: bool,
}

impl From<&Field> for Key {
    fn from(f: &Field) -> Self {
        Self { name: f.name.to_owned(), doc: f.doc.to_owned(), node: f.node, required: f.required }
    }
}

fn keys_of(src: &dyn Source, frame: &Frame) -> Vec<Key> {
    let open = |named: Vec<(String, String)>, node: Node| {
        named.into_iter().map(|(name, doc)| Key { name, doc, node, required: false }).collect()
    };
    match frame.node {
        Some(Node::Map(fields)) => fields.iter().map(Key::from).collect(),
        Some(Node::Dict(item)) => open(src.names(&frame.path), *item),
        Some(Node::Scalar(Ty::Any)) | None => src.keys(&frame.path).map(|named| open(named, Node::Scalar(Ty::Any))).unwrap_or_default(),
        Some(_) => Vec::new(),
    }
}

fn type_label(node: Node) -> String {
    match node {
        Node::Scalar(Ty::Str) => "text".into(),
        Node::Scalar(Ty::Int) => "number".into(),
        Node::Scalar(Ty::Bool) => "true | false".into(),
        Node::Scalar(Ty::Size) => "size".into(),
        Node::Scalar(Ty::Enum(values)) => {
            let all = values.join(" | ");
            if all.len() <= 26 {
                all
            } else {
                "choice".into()
            }
        }
        Node::Scalar(Ty::Any) => "value".into(),
        Node::Map(_) | Node::Dict(_) => "mapping".into(),
        Node::List(_) => "list".into(),
        Node::Many(_) => "item or list".into(),
        Node::Either(forms) => {
            let mut labels: Vec<String> = Vec::new();
            for label in forms.iter().map(|form| type_label(*form)) {
                if !labels.contains(&label) {
                    labels.push(label);
                }
            }
            let all = labels.join(" | ");
            if all.len() <= 26 {
                all
            } else {
                "several forms".into()
            }
        }
    }
}

/// The text that completes a key: a value follows scalars, and a block follows the rest.
fn key_insert(name: &str, node: Node, mapping: bool, column: usize, dash: bool, colon_follows: bool) -> String {
    if colon_follows {
        return name.to_owned();
    }
    let lead = if dash { "- " } else { "" };
    let inner = " ".repeat(column + if dash { 2 } else { 0 } + 2);
    match node {
        Node::Map(_) | Node::Dict(_) => format!("{lead}{name}:\n{inner}"),
        Node::List(_) => format!("{lead}{name}:\n{inner}- "),
        // The form listed first is the one the key starts with.
        Node::Either(forms) => key_insert(name, forms[0], mapping, column, dash, colon_follows),
        _ if mapping => format!("{lead}{name}:\n{inner}"),
        _ => format!("{lead}{name}: "),
    }
}

/// The keys written on the lines after the caret that belong to the mapping at `column`.
fn later_keys(text: &str, caret: usize, column: usize) -> Vec<String> {
    let mut keys = Vec::new();
    let Some(rest) = text.get(line_end(text, caret) + 1..) else { return keys };
    for line in rest.lines() {
        let code = split_comment(line).0;
        if code.trim().is_empty() {
            continue;
        }
        let i = indent(code);
        if i < column {
            break;
        }
        if i == column {
            if let Some((key, _)) = split_key(&code[i..]) {
                keys.push(unquote(key));
            }
        }
    }
    keys
}

fn key_items(
    src: &dyn Source,
    frame: &Frame,
    taken: Vec<String>,
    word: &str,
    caret: usize,
    colon_follows: bool,
) -> Option<Completion> {
    let lower = word.to_lowercase();
    let mut items: Vec<(bool, Suggestion)> = keys_of(src, frame)
        .into_iter()
        .filter(|k| !taken.contains(&k.name) && !src.excluded(&k.name, &taken))
        .filter(|k| !src.retired(&k.name) && !(frame.path.is_empty() && src.hidden(&k.name)))
        .filter(|k| k.name.to_lowercase().starts_with(&lower))
        .map(|k| {
            let child = join(&frame.path, &k.name);
            let mapping = src.keys(&child).is_some();
            let suggestion = Suggestion {
                insert: key_insert(&k.name, k.node, mapping, frame.indent, frame.dash, colon_follows),
                detail: if mapping { "mapping".into() } else { type_label(k.node) },
                doc: if k.required { format!("Required. {}", k.doc) } else { k.doc },
                label: k.name,
                kind: Kind::Key,
            };
            (k.required, suggestion)
        })
        .collect();
    // What was typed in full comes first, then what the document needs; the rest keeps the order of the shapes.
    items.sort_by_key(|(required, i)| (i.label != word, !required));
    let items: Vec<Suggestion> = items.into_iter().map(|(_, i)| i).collect();
    (!items.is_empty()).then(|| Completion { from: caret - word.len(), to: caret, items })
}

/// The values that a node allows, by what its shape says.
fn shape_values(node: Node) -> Option<Vec<(String, String)>> {
    match node {
        Node::Scalar(Ty::Bool) => Some(vec![("true".into(), String::new()), ("false".into(), String::new())]),
        Node::Scalar(Ty::Enum(values)) => Some(values.iter().map(|v| ((*v).to_owned(), String::new())).collect()),
        Node::List(inner) | Node::Many(inner) => shape_values(*inner),
        Node::Either(forms) => {
            let mut all: Vec<(String, String)> = Vec::new();
            for (value, doc) in forms.iter().filter_map(|form| shape_values(*form)).flatten() {
                if !all.iter().any(|(v, _)| *v == value) {
                    all.push((value, doc));
                }
            }
            (!all.is_empty()).then_some(all)
        }
        _ => None,
    }
}

/// What a value of `node` can be: a flag, a choice, or what the schema lists for the path.
fn value_names(src: &dyn Source, text: &str, node: Option<Node>, path: &str) -> Option<Vec<(String, String)>> {
    src.values_in(path, text).or_else(|| src.values(path)).or_else(|| shape_values(node?))
}

fn value_items(
    src: &dyn Source,
    text: &str,
    node: Option<Node>,
    path: &str,
    word: &str,
    caret: usize,
    after_colon: bool,
    explicit: bool,
) -> Option<Completion> {
    let lower = word.to_lowercase();
    let lead = if after_colon { " " } else { "" };
    // The word being typed is not yet something that the document names, so sources that rank by the text do not see it.
    let others = format!("{}{}", &text[..caret - word.len()], &text[caret..]);
    let mut items: Vec<Suggestion> = value_names(src, &others, node, path)?
        .into_iter()
        .filter(|(label, _)| label.to_lowercase().starts_with(&lower))
        .map(|(label, detail)| Suggestion {
            insert: format!("{lead}{label}"),
            label,
            detail,
            doc: String::new(),
            kind: Kind::Value,
        })
        .collect();
    // Nothing is left to complete once a choice has been typed in full, unless the user asks for more.
    let typed = items.iter().any(|i| i.label == word);
    if typed && (!explicit || items.len() == 1) {
        return None;
    }
    items.sort_by_key(|i| i.label != word);
    (!items.is_empty()).then(|| Completion { from: caret - word.len(), to: caret, items })
}

pub fn complete(src: &dyn Source, text: &str, caret: usize, explicit: bool) -> Option<Completion> {
    if caret > text.len() || !text.is_char_boundary(caret) {
        return None;
    }
    let start = line_start(text, caret);
    let before = &text[start..caret];
    let after = &text[caret..line_end(text, caret)];
    // A comment, a string, or the middle of a word is not a place for suggestions.
    if !split_comment(before).1.is_empty() || in_quote(before) {
        return None;
    }
    if after.chars().next().is_some_and(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | '$')) {
        return None;
    }
    let mut scan = Scan::new(src.root());
    for line in text[..start].lines() {
        scan.feed(line);
    }
    if scan.flow > 0 || scan.scalar.is_some_and(|n| indent(before) > n) {
        return None;
    }
    let (col, rest) = scan.enter(before);
    // `-` needs its space before anything can follow it.
    if rest.is_empty() && before.ends_with('-') {
        return None;
    }
    // An item that can be written as text or as a mapping is offered the names of the source, then the keys.
    let mut names = None;
    if scan.last_dash.is_some() {
        let top = scan.top();
        match top.node {
            Some(item @ Node::Scalar(ty)) => {
                let opens_keys = matches!(ty, Ty::Any) && src.keys(&format!("{}[]", top.path)).is_some();
                if !opens_keys {
                    return value_items(src, text, Some(item), &top.path.clone(), rest, caret, false, explicit);
                }
            }
            Some(Node::Either(forms)) => {
                if let Some(form) = forms.iter().copied().find(|form| matches!(form, Node::Scalar(_))) {
                    names = value_items(src, text, Some(form), &top.path.clone(), rest, caret, false, explicit);
                }
            }
            _ => {}
        }
    }

    if let Some((key, tail)) = split_key(rest) {
        scan.ensure(col, Shape::Map);
        let (node, path) = child_of(scan.top(), &unquote(key));
        return value_items(src, text, node, &path, tail.trim_start(), caret, tail.is_empty(), explicit);
    }

    // A key: only plain words are keys, and an empty one needs a request, unless it follows a dash.
    if rest.chars().any(|c| !(c.is_alphanumeric() || matches!(c, '_' | '-'))) {
        return names;
    }
    if rest.is_empty() && !explicit && scan.last_dash.is_none() {
        return None;
    }
    scan.ensure(col, Shape::Map);
    let frame = scan.top().clone();
    let mut taken = frame.keys.clone();
    taken.extend(later_keys(text, caret, frame.indent));
    let colon_follows = after.trim_start().starts_with(':');
    let keys = key_items(src, &frame, taken, rest, caret, colon_follows);
    match (names, keys) {
        (Some(mut names), Some(keys)) => {
            names.items.extend(keys.items);
            Some(names)
        }
        (names, keys) => names.or(keys),
    }
}
