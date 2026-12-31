//! What Tab, Enter and Ctrl+/ do in a YAML editor, as edits of the text that the editor applies.
use super::lex::{block_header, brackets, dash, indent, line_end, line_start, split_comment, split_key};

/// One change to the text: the bytes `from..to` are replaced by `insert`, and `select` is the selection afterwards,
/// as offsets into `insert`.
#[derive(Debug, PartialEq, Eq)]
pub struct Edit {
    pub from: usize,
    pub to: usize,
    pub insert: String,
    pub select: (usize, usize),
}

/// How one line changes: `delta` bytes are added (or removed, if negative) at the column `at`.
struct Change {
    at: usize,
    delta: isize,
}

impl Change {
    fn none() -> Self {
        Self { at: 0, delta: 0 }
    }

    /// Where a column of the old line ends up.
    fn map(&self, col: usize) -> usize {
        if self.delta >= 0 {
            return if col >= self.at { col + self.delta as usize } else { col };
        }
        let removed = self.delta.unsigned_abs();
        if col >= self.at + removed {
            col - removed
        } else {
            col.min(self.at)
        }
    }
}

/// Rewrites the lines that the selection `start..end` touches. A selection that ends at the start of a line leaves
/// that line alone.
fn map_lines(text: &str, start: usize, end: usize, change: impl Fn(&str) -> (String, Change)) -> Edit {
    let first = line_start(text, start);
    let last = if end > start && end == line_start(text, end) { end - 1 } else { end };
    let block_end = line_end(text, last.max(first));
    let block_len = block_end - first;
    let points = [start - first, end.max(start) - first];
    let mut out = String::new();
    let mut select = [None, None];
    let (mut old, mut new) = (0, 0);
    for (i, line) in text[first..block_end].split('\n').enumerate() {
        let (rewritten, change) = change(line);
        for (k, &point) in points.iter().enumerate() {
            if point >= old && point <= old + line.len() {
                select[k] = Some(new + change.map(point - old));
            }
        }
        if i > 0 {
            out.push('\n');
        }
        out.push_str(&rewritten);
        old += line.len() + 1;
        new += rewritten.len() + 1;
    }
    // A selection that ends at the start of the next line keeps its place after the block.
    let place = |k: usize| select[k].unwrap_or(out.len() + points[k].saturating_sub(block_len));
    let select = (place(0), place(1));
    Edit { from: first, to: block_end, insert: out, select }
}

/// Tab: up to the next multiple of two spaces at the caret, or two more spaces on every selected line. Shift+Tab takes
/// up to two spaces off the lines.
pub fn tab(text: &str, start: usize, end: usize, outdent: bool) -> Edit {
    if start == end && !outdent {
        let col = text[line_start(text, start)..start].chars().count();
        let spaces = 2 - col % 2;
        return Edit { from: start, to: start, insert: " ".repeat(spaces), select: (spaces, spaces) };
    }
    map_lines(text, start, end, |line| {
        if outdent {
            let removed = indent(line).min(2);
            (line[removed..].to_owned(), Change { at: 0, delta: -(removed as isize) })
        } else if line.trim().is_empty() {
            (line.to_owned(), Change::none())
        } else {
            (format!("  {line}"), Change { at: 0, delta: 2 })
        }
    })
}

/// Ctrl+/: comments the selected lines, or uncomments them when every one of them is a comment already.
pub fn comment(text: &str, start: usize, end: usize) -> Edit {
    let first = line_start(text, start);
    let last = if end > start && end == line_start(text, end) { end - 1 } else { end };
    let block = &text[first..line_end(text, last.max(first))];
    let filled: Vec<&str> = block.split('\n').filter(|l| !l.trim().is_empty()).collect();
    let all_comments = !filled.is_empty() && filled.iter().all(|l| l.trim_start().starts_with('#'));
    let margin = filled.iter().map(|l| indent(l)).min().unwrap_or(0);
    map_lines(text, start, end, |line| {
        if all_comments {
            if line.trim().is_empty() {
                return (line.to_owned(), Change::none());
            }
            let at = indent(line);
            let space = usize::from(line[at + 1..].starts_with(' '));
            (format!("{}{}", &line[..at], &line[at + 1 + space..]), Change { at, delta: -(1 + space as isize) })
        } else if line.trim().is_empty() && !filled.is_empty() {
            (line.to_owned(), Change::none())
        } else {
            let at = margin.min(line.len());
            (format!("{}# {}", &line[..at], &line[at..]), Change { at, delta: 2 })
        }
    })
}

/// Enter: the new line starts where the content of this one does, one level deeper after a key that opens a block, and
/// with a new `- ` after a list item. Enter on an empty item ends the list.
pub fn enter(text: &str, start: usize, end: usize) -> Edit {
    let first = line_start(text, start);
    let before = &text[first..start];
    let code = split_comment(before).0;
    let mut col = indent(code);
    let mut rest = &code[col..];
    let mut dash_col = None;
    while let Some((used, after)) = dash(rest) {
        dash_col = Some(col);
        col += used;
        rest = after;
    }
    let tail_end = line_end(text, end);
    if let Some(at) = dash_col {
        if rest.trim().is_empty() && text[end..tail_end].trim().is_empty() && !before.contains('#') {
            let spaces = " ".repeat(at);
            let select = (spaces.len(), spaces.len());
            return Edit { from: first, to: tail_end, insert: spaces, select };
        }
    }
    let (level, lead) = match split_key(rest) {
        // Inside a bracket that is still open, the next line is one level in.
        _ if brackets(code) > 0 => (col + 2, ""),
        Some((_, value)) if value.trim().is_empty() || block_header(value) => (col + 2, ""),
        Some(_) => (col, ""),
        None => match dash_col {
            Some(at) => (at, "- "),
            None => (col, ""),
        },
    };
    let insert = format!("\n{}{lead}", " ".repeat(level));
    let caret = insert.len();
    Edit { from: start, to: end, insert, select: (caret, caret) }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Applies an edit, with the selection written as `|` (a caret, the last one) or `[` and `]`.
    fn apply(marked: &str, run: impl Fn(&str, usize, usize) -> Edit) -> String {
        let (text, start, end) = match (marked.find('['), marked.find(']')) {
            (Some(a), Some(b)) => (marked.replace(['[', ']'], ""), a, b - 1),
            _ => {
                let at = marked.rfind('|').expect("a caret");
                (format!("{}{}", &marked[..at], &marked[at + 1..]), at, at)
            }
        };
        let edit = run(&text, start, end);
        let mut out = text[..edit.from].to_owned();
        out.push_str(&edit.insert);
        out.push_str(&text[edit.to..]);
        let at = edit.from;
        let (a, b) = (at + edit.select.0, at + edit.select.1);
        if a == b {
            out.insert(a, '|');
        } else {
            out.insert(b, ']');
            out.insert(a, '[');
        }
        out
    }

    #[test]
    fn tab_pads_to_the_next_stop_and_indents_lines() {
        assert_eq!(apply("a:\n|b", |t, s, e| tab(t, s, e, false)), "a:\n  |b");
        // The caret is at an even column, then at an odd one: the next multiple of two either way.
        assert_eq!(apply("a:\n b|", |t, s, e| tab(t, s, e, false)), "a:\n b  |");
        assert_eq!(apply("a:\n  b|", |t, s, e| tab(t, s, e, false)), "a:\n  b |");
        // The selection keeps what it covered: its start moves behind the new indent.
        assert_eq!(apply("a:\n[b: 1\nc: 2]", |t, s, e| tab(t, s, e, false)), "a:\n  [b: 1\n  c: 2]");
        assert_eq!(apply("[a\n\nb\n]c", |t, s, e| tab(t, s, e, false)), "  [a\n\n  b\n]c");
        assert_eq!(apply("a:\n    b|: 1", |t, s, e| tab(t, s, e, true)), "a:\n  b|: 1");
        assert_eq!(apply("a:\n |b", |t, s, e| tab(t, s, e, true)), "a:\n|b");
        assert_eq!(apply("[    a\n  b]", |t, s, e| tab(t, s, e, true)), "[  a\nb]");
    }

    #[test]
    fn comments_toggle_for_each_selected_line() {
        assert_eq!(apply("a: 1|\nb: 2", |t, s, e| comment(t, s, e)), "# a: 1|\nb: 2");
        assert_eq!(apply("# a: 1|", |t, s, e| comment(t, s, e)), "a: 1|");
        // The marks go at the smallest indent, so that the lines keep their shape.
        assert_eq!(apply("[a: 1\n  b: 2]", |t, s, e| comment(t, s, e)), "# [a: 1\n#   b: 2]");
        assert_eq!(apply("[# a: 1\n#b: 2\n\n]", |t, s, e| comment(t, s, e)), "[a: 1\nb: 2\n\n]");
        // One line that is not a comment makes the whole selection comments.
        assert_eq!(apply("[# a: 1\nb: 2]", |t, s, e| comment(t, s, e)), "# [# a: 1\n# b: 2]");
        assert_eq!(apply("|\n", |t, s, e| comment(t, s, e)), "# |\n");
    }

    #[test]
    fn enter_keeps_the_structure_going() {
        let enter = |marked: &str| apply(marked, |t, s, e| enter(t, s, e));
        assert_eq!(enter("a: 1|"), "a: 1\n|");
        assert_eq!(enter("  a: 1|"), "  a: 1\n  |");
        assert_eq!(enter("network:|"), "network:\n  |");
        assert_eq!(enter("  rules: # all|"), "  rules: # all\n    |");
        assert_eq!(enter("text: |-|"), "text: |-\n  |");
        assert_eq!(enter("  - a|"), "  - a\n  - |");
        assert_eq!(enter("  - allow: x|"), "  - allow: x\n    |");
        assert_eq!(enter("  - name:|"), "  - name:\n      |");
        assert_eq!(enter("  - |"), "  |");
        assert_eq!(enter("  -|"), "  |");
        assert_eq!(enter("  - a|b"), "  - a\n  - |b");
        // Inside a bracket that is still open, the next line is one level in. The brackets are the text here, so
        // the edit is read directly.
        assert_eq!(super::enter("a: []", 4, 4).insert, "\n  ");
    }
}
