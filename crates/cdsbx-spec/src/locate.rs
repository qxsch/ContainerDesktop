//! Find where a path such as `network.rules[2].allow` sits in YAML text, so a finding can say "line 14".
//!
//! The YAML parser keeps no positions, so this reads the block structure itself: mappings and sequences by their
//! indentation. A value written inline (`rules: [{...}]`) resolves to the line of its key.

#[derive(Debug, PartialEq)]
enum Seg {
    Key(String),
    Index(usize),
}

fn segments(path: &str) -> Vec<Seg> {
    let mut segs = Vec::new();
    let mut key = String::new();
    let mut chars = path.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '.' => {
                if !key.is_empty() {
                    segs.push(Seg::Key(std::mem::take(&mut key)));
                }
            }
            '[' => {
                if !key.is_empty() {
                    segs.push(Seg::Key(std::mem::take(&mut key)));
                }
                let mut digits = String::new();
                for d in chars.by_ref() {
                    if d == ']' {
                        break;
                    }
                    digits.push(d);
                }
                if let Ok(n) = digits.parse() {
                    segs.push(Seg::Index(n));
                }
            }
            _ => key.push(c),
        }
    }
    if !key.is_empty() {
        segs.push(Seg::Key(key));
    }
    segs
}

#[derive(Clone, Copy)]
struct Line<'a> {
    no: usize,
    indent: usize,
    text: &'a str,
}

fn lines(text: &str) -> Vec<Line<'_>> {
    text.strip_prefix('\u{feff}')
        .unwrap_or(text)
        .lines()
        .enumerate()
        .filter_map(|(i, raw)| {
            let trimmed = raw.trim_start();
            let skip = trimmed.is_empty()
                || trimmed.starts_with('#')
                || trimmed.starts_with('%')
                || trimmed.trim_end() == "---"
                || trimmed.trim_end() == "...";
            (!skip).then_some(Line {
                no: i + 1,
                indent: raw.len() - trimmed.len(),
                text: trimmed.trim_end(),
            })
        })
        .collect()
}

fn is_item(text: &str) -> bool {
    text == "-" || text.starts_with("- ")
}

/// `Some(true)` when `text` is `key:` with a value on later lines, `Some(false)` when the value follows inline.
fn key_line(text: &str, key: &str) -> Option<bool> {
    for quote in ["", "\"", "'"] {
        let Some(rest) = text
            .strip_prefix(quote)
            .and_then(|t| t.strip_prefix(key))
            .and_then(|t| t.strip_prefix(quote))
            .and_then(|t| t.strip_prefix(':'))
        else {
            continue;
        };
        if rest.is_empty() || rest.starts_with([' ', '\t']) {
            let rest = rest.trim();
            return Some(rest.is_empty() || rest.starts_with('#'));
        }
    }
    None
}

fn find(lines: &[Line<'_>], segs: &[Seg]) -> Option<(usize, usize)> {
    let first = lines.first()?;
    let Some((seg, rest)) = segs.split_first() else {
        return Some((first.no, first.indent + 1));
    };
    let base = first.indent;
    match seg {
        Seg::Key(key) => {
            for (i, line) in lines.iter().enumerate() {
                if line.indent != base {
                    continue;
                }
                let Some(block_follows) = key_line(line.text, key) else {
                    continue;
                };
                let here = Some((line.no, line.indent + 1));
                let mut end = i + 1;
                while end < lines.len()
                    && (lines[end].indent > base
                        || (block_follows
                            && lines[end].indent == base
                            && is_item(lines[end].text)))
                {
                    end += 1;
                }
                if rest.is_empty() || end == i + 1 {
                    return here;
                }
                return find(&lines[i + 1..end], rest).or(here);
            }
            None
        }
        Seg::Index(n) => {
            let mut count = 0;
            let mut i = 0;
            while i < lines.len() {
                let line = lines[i];
                if line.indent != base || !is_item(line.text) {
                    i += 1;
                    continue;
                }
                let mut end = i + 1;
                while end < lines.len() && lines[end].indent > base {
                    end += 1;
                }
                if count == *n {
                    let here = Some((line.no, line.indent + 1));
                    let after = &line.text[1..];
                    let inner = after.trim_start();
                    let mut item = Vec::new();
                    if !inner.is_empty() && !inner.starts_with('#') {
                        item.push(Line {
                            no: line.no,
                            indent: line.indent + 1 + (after.len() - inner.len()),
                            text: inner,
                        });
                    }
                    item.extend_from_slice(&lines[i + 1..end]);
                    if rest.is_empty() || item.is_empty() {
                        return here;
                    }
                    return find(&item, rest).or(here);
                }
                count += 1;
                i = end;
            }
            None
        }
    }
}

/// The 1-based line and column of `path` in `text`, or the closest enclosing node that has a position.
pub fn locate(text: &str, path: &str) -> Option<(usize, usize)> {
    let segs = segments(path);
    let lines = lines(text);
    if segs.is_empty() {
        return lines.first().map(|l| (l.no, l.indent + 1));
    }
    // An unresolvable leaf still has a parent worth pointing at.
    (1..=segs.len())
        .rev()
        .find_map(|n| find(&lines, &segs[..n]))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOC: &str = "\
# a sandbox
version: 1
kind: Sandbox
name: demo
network:
  mode: rules
  # comment
  rules:
    - allow: https://api.example.org
      methods: [GET]
    - name: second
      deny: tcp://10.0.0.0/8
    -
      allow: internet
  tests: [{request: 'https://a.org', expect: allow}]
mounts:
- source: .
  mode: rw
";

    #[test]
    fn finds_block_mappings_and_sequence_items() {
        assert_eq!(locate(DOC, "network"), Some((5, 1)));
        assert_eq!(locate(DOC, "network.mode"), Some((6, 3)));
        assert_eq!(locate(DOC, "network.rules"), Some((8, 3)));
        assert_eq!(locate(DOC, "network.rules[0]"), Some((9, 5)));
        assert_eq!(locate(DOC, "network.rules[0].allow"), Some((9, 7)));
        assert_eq!(locate(DOC, "network.rules[0].methods"), Some((10, 7)));
        assert_eq!(locate(DOC, "network.rules[1].name"), Some((11, 7)));
        assert_eq!(locate(DOC, "network.rules[1].deny"), Some((12, 7)));
        assert_eq!(locate(DOC, "network.rules[2].allow"), Some((14, 7)));
    }

    #[test]
    fn same_indent_sequences_and_inline_values() {
        assert_eq!(locate(DOC, "mounts[0].mode"), Some((18, 3)));
        // Inline flow values resolve to their key's line.
        assert_eq!(locate(DOC, "network.tests[0].expect"), Some((15, 3)));
    }

    #[test]
    fn unknown_leaf_falls_back_to_its_parent() {
        assert_eq!(locate(DOC, "network.rules[1].paths"), Some((11, 5)));
        assert_eq!(locate(DOC, "network.nothing.deeper"), Some((5, 1)));
        assert_eq!(locate(DOC, "nothing"), None);
    }
}
