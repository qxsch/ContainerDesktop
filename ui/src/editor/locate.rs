//! Where a path such as `services.web.ports[0]` sits in the lines of a YAML document, so that a finding can say
//! "line 14".
//!
//! The YAML parser keeps no positions, so the structure is read from the lines: mappings and sequences by their
//! indentation. A value written inline (`ports: [80, 81]`) resolves to the line of its key.
use super::lex::{block_header, brackets, dash, indent, split_comment, split_key, unquote};
use std::collections::HashMap;

/// One step of a path: a key of a mapping, or the index of an item of a sequence.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Seg {
    Key(String),
    Idx(usize),
}

/// Where a key or an item starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pos {
    pub line: usize,
    /// Counted from 1: the column of the key, or of the dash of an item.
    pub column: usize,
    /// The column of the value, when it follows on the line.
    pub value: Option<usize>,
}

struct Frame {
    indent: usize,
    seq: bool,
    /// Where the frame is in the document; `None` when the indentation gave no clue.
    path: Option<Vec<Seg>>,
    /// The index of the next item of a sequence.
    next: usize,
    /// The key or item whose block may follow on the next lines, and whether nothing followed it on its line.
    last: Option<(Vec<Seg>, bool)>,
}

pub struct Index {
    at: HashMap<Vec<Seg>, Pos>,
    first: Option<Pos>,
}

fn ensure(frames: &mut Vec<Frame>, col: usize, seq: bool) {
    let nothing_yet = frames.len() == 1 && frames[0].last.is_none() && frames[0].next == 0;
    let top = frames.last_mut().expect("the root frame stays");
    if nothing_yet {
        // The first line of the document sets how the top is indented and whether it is a list.
        top.indent = col;
        top.seq = seq;
        return;
    }
    if top.indent == col && top.seq == seq {
        return;
    }
    let deeper = top.indent < col || (top.indent == col && seq);
    let pending = if deeper { top.last.take().filter(|(_, block)| *block) } else { None };
    frames.push(Frame { indent: col, seq, path: pending.map(|(path, _)| path), next: 0, last: None });
}

impl Index {
    /// Reads `text`, whose first line is line `first_line` of the editor.
    pub fn new(text: &str, first_line: usize) -> Self {
        let root = Frame { indent: 0, seq: false, path: Some(Vec::new()), next: 0, last: None };
        let mut frames = vec![root];
        let mut at = HashMap::new();
        let mut first = None;
        // Inside a block scalar: the column its content has to be indented past.
        let mut scalar: Option<usize> = None;
        let mut flow = 0i32;
        for (i, raw) in text.lines().enumerate() {
            let line = first_line + i;
            let code = split_comment(raw).0.trim_end();
            if code.trim().is_empty() {
                continue;
            }
            if let Some(n) = scalar {
                if indent(code) > n {
                    continue;
                }
                scalar = None;
            }
            if flow > 0 {
                flow = (flow + brackets(code)).max(0);
                continue;
            }
            let mut col = indent(code);
            let mut rest = &code[col..];
            if first.is_none() {
                first = Some(Pos { line, column: col + 1, value: None });
            }
            while frames.len() > 1 {
                let top = frames.last().expect("the root frame stays");
                if top.indent > col || (top.seq && top.indent == col && dash(rest).is_none()) {
                    frames.pop();
                } else {
                    break;
                }
            }
            let mut last_dash = None;
            while let Some((used, after)) = dash(rest) {
                ensure(&mut frames, col, true);
                let top = frames.last_mut().expect("the root frame stays");
                if let Some(base) = &top.path {
                    let mut path = base.clone();
                    path.push(Seg::Idx(top.next));
                    let value = (!after.trim().is_empty()).then_some(col + used + 1);
                    at.insert(path.clone(), Pos { line, column: col + 1, value });
                    top.last = Some((path, true));
                }
                top.next += 1;
                last_dash = Some(col);
                col += used;
                rest = after;
            }
            match split_key(rest) {
                Some((key, tail)) => {
                    ensure(&mut frames, col, false);
                    let top = frames.last_mut().expect("the root frame stays");
                    let empty = tail.trim().is_empty();
                    if let Some(base) = &top.path {
                        let mut path = base.clone();
                        path.push(Seg::Key(unquote(key)));
                        let before_value = rest.len() - tail.trim_start().len();
                        let value = (!empty).then(|| col + rest[..before_value].chars().count() + 1);
                        at.insert(path.clone(), Pos { line, column: col + 1, value });
                        top.last = Some((path, empty));
                    }
                    if block_header(tail) {
                        scalar = Some(col);
                    } else {
                        flow = (flow + brackets(tail)).max(0);
                    }
                }
                None => {
                    if block_header(rest) {
                        scalar = Some(last_dash.unwrap_or(col));
                    }
                    flow = (flow + brackets(rest)).max(0);
                }
            }
        }
        Self { at, first }
    }

    /// The position of `path`, or else of the closest enclosing key or item; the flag says which of the two it is.
    pub fn find(&self, path: &[Seg]) -> Option<(Pos, bool)> {
        (1..=path.len())
            .rev()
            .find_map(|n| self.at.get(&path[..n]).map(|pos| (*pos, n == path.len())))
            .or_else(|| self.first.map(|pos| (pos, path.is_empty())))
    }
}

/// A path as people write it: `services.web.ports[0]`, with the keys that need it in quotes.
pub fn path_text(path: &[Seg]) -> String {
    let mut out = String::new();
    for seg in path {
        match seg {
            Seg::Idx(i) => out.push_str(&format!("[{i}]")),
            Seg::Key(key) => {
                if !out.is_empty() {
                    out.push('.');
                }
                if key.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | '-')) {
                    out.push_str(key);
                } else {
                    out.push_str(&format!("\"{key}\""));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(name: &str) -> Seg {
        Seg::Key(name.to_owned())
    }

    fn at(index: &Index, path: &[Seg]) -> Option<(usize, usize, Option<usize>, bool)> {
        index.find(path).map(|(p, exact)| (p.line, p.column, p.value, exact))
    }

    const DOC: &str = "\
# a compose file
name: shop
services:
  web:
    image: nginx:1.27   # the front
    ports:
      - \"8080:80\"
      - target: 443
        published: 8443
    environment: {A: 1,
      B: 2}
    command: >
      run: this
  db.1:
    labels:
      com.example.tier: data
    depends_on:
    - web
    - cache
volumes:
  data: {}
";

    #[test]
    fn keys_and_items_are_found_by_their_path() {
        let index = Index::new(DOC, 1);
        let web = [key("services"), key("web")];
        assert_eq!(at(&index, &[key("name")]), Some((2, 1, Some(7), true)));
        assert_eq!(at(&index, &[key("services")]), Some((3, 1, None, true)));
        assert_eq!(at(&index, &web), Some((4, 3, None, true)));
        let image = [key("services"), key("web"), key("image")];
        assert_eq!(at(&index, &image), Some((5, 5, Some(12), true)));
        let ports = |i| [key("services"), key("web"), key("ports"), Seg::Idx(i)];
        assert_eq!(at(&index, &ports(0)), Some((7, 7, Some(9), true)));
        assert_eq!(at(&index, &ports(1)), Some((8, 7, Some(9), true)));
        let published = [key("services"), key("web"), key("ports"), Seg::Idx(1), key("published")];
        assert_eq!(at(&index, &published), Some((9, 9, Some(20), true)));
    }

    #[test]
    fn flow_values_and_block_scalars_do_not_start_keys() {
        let index = Index::new(DOC, 1);
        let environment = [key("services"), key("web"), key("environment")];
        assert_eq!(at(&index, &environment), Some((10, 5, Some(18), true)));
        // `B: 2}` is part of the flow mapping, and `run: this` is text of the block scalar.
        let inner = [key("services"), key("web"), key("environment"), key("B")];
        assert_eq!(at(&index, &inner), Some((10, 5, Some(18), false)));
        let command = [key("services"), key("web"), key("command")];
        assert_eq!(at(&index, &command), Some((12, 5, Some(14), true)));
        let run = [key("services"), key("web"), key("command"), key("run")];
        assert_eq!(at(&index, &run), Some((12, 5, Some(14), false)));
        assert_eq!(at(&index, &[key("services"), key("db.1")]), Some((14, 3, None, true)));
    }

    #[test]
    fn keys_with_dots_and_lists_at_the_indent_of_their_key() {
        let index = Index::new(DOC, 1);
        let label = [key("services"), key("db.1"), key("labels"), key("com.example.tier")];
        assert_eq!(at(&index, &label), Some((16, 7, Some(25), true)));
        let depends = |i| [key("services"), key("db.1"), key("depends_on"), Seg::Idx(i)];
        assert_eq!(at(&index, &depends(0)), Some((18, 5, Some(7), true)));
        assert_eq!(at(&index, &depends(1)), Some((19, 5, Some(7), true)));
        assert_eq!(at(&index, &[key("volumes"), key("data")]), Some((21, 3, Some(9), true)));
    }

    #[test]
    fn what_is_not_there_falls_back_to_its_closest_parent() {
        let index = Index::new(DOC, 1);
        let missing = [key("services"), key("web"), key("restart")];
        assert_eq!(at(&index, &missing), Some((4, 3, None, false)));
        assert_eq!(at(&index, &[key("nothing")]), Some((2, 1, None, false)));
        assert_eq!(at(&index, &[]), Some((2, 1, None, true)));
    }

    #[test]
    fn a_document_after_a_marker_counts_from_its_own_first_line() {
        let index = Index::new("kind: Service\nspec:\n  ports:\n    - port: 80\n", 11);
        let port = [key("spec"), key("ports"), Seg::Idx(0), key("port")];
        assert_eq!(at(&index, &port), Some((14, 7, Some(13), true)));
        assert_eq!(at(&index, &[]), Some((11, 1, None, true)));
    }

    #[test]
    fn a_list_at_the_top_and_an_indented_document_are_read_too() {
        let index = Index::new("- name: a\n  image: b\n- name: c\n", 1);
        assert_eq!(at(&index, &[Seg::Idx(1), key("name")]), Some((3, 3, Some(9), true)));
        assert_eq!(at(&index, &[Seg::Idx(0), key("image")]), Some((2, 3, Some(10), true)));
        let index = Index::new("  a: 1\n  b:\n    c: 2\n", 1);
        assert_eq!(at(&index, &[key("b"), key("c")]), Some((3, 5, Some(8), true)));
    }

    #[test]
    fn quoted_keys_are_found_without_their_quotes() {
        let index = Index::new("\"a b\": 1\n'c': 2\n", 1);
        assert_eq!(at(&index, &[key("a b")]), Some((1, 1, Some(8), true)));
        assert_eq!(at(&index, &[key("c")]), Some((2, 1, Some(6), true)));
    }

    #[test]
    fn paths_read_the_way_they_are_written() {
        let path = [key("services"), key("web.1"), key("ports"), Seg::Idx(0)];
        assert_eq!(path_text(&path), "services.\"web.1\".ports[0]");
        assert_eq!(path_text(&[]), "");
    }
}
