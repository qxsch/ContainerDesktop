//! YAML syntax errors, as findings pinned to the line to fix.
use super::lex::{dash, indent, split_key, unquote};
use super::schema::{Finding, Level};

/// The first syntax error of a text of several documents, on its line of the whole text.
pub fn check_documents(text: &str) -> Option<Finding> {
    super::docs::split(text).into_iter().find_map(|doc| {
        let mut error = check(doc.text)?;
        error.line = error.line.map(|line| line + doc.line - 1);
        Some(error)
    })
}

/// The first syntax error of `text`, or `None` when it is valid YAML.
pub fn check(text: &str) -> Option<Finding> {
    let error = serde_yaml::from_str::<serde_yaml::Value>(text).err()?;
    let (message, marks) = split_marks(&error.to_string());
    let message = plain(message);
    let lines: Vec<&str> = text.split('\n').collect();
    let primary = error.location().map(|l| (l.line(), l.column()));

    // A quote or a bracket that is left open, or a key that never gets its colon, is fixed where it starts, not where
    // the parser gave up.
    let opens = ["while scanning a quoted scalar", "while parsing a flow sequence", "while parsing a flow mapping", "while scanning a simple key"]
        .iter()
        .any(|context| message.contains(context));
    let mut at = if opens { marks.last().copied().or(primary) } else { primary };
    let mut hint = None;

    if message.contains("more than one document") {
        // The parser stops after the first document; the second starts at the next marker.
        let marker = lines.iter().enumerate().skip(1).find(|(_, l)| l.trim_end() == "---").map(|(i, _)| i + 1);
        at = marker.map(|line| (line, 1)).or(at);
        hint = Some("keep one document: remove the second `---` and what follows it");
    } else if let Some((_, key)) = message.split_once("duplicate entry with key ") {
        // The error carries the position of the first one; the one to remove is the second.
        let key = unquote(key);
        at = at.and_then(|(line, _)| second(&lines, &key, line)).or(at);
        hint = Some("a key can be written once in a mapping");
    }

    let at = at.map(|(line, column)| (line.clamp(1, lines.len()), column.max(1)));
    let hint = hint.or_else(|| {
        let (line, column) = at?;
        explain(&message, lines[line - 1], column)
    });
    let finding = Finding::new(Level::Error, at.map(|a| a.0), at.map(|a| a.1), message);
    Some(match hint {
        Some(hint) => finding.hint(hint),
        None => finding,
    })
}

/// The message of libyaml without the positions in it, which come as ` at line 2 column 5`, and those positions.
fn split_marks(full: &str) -> (String, Vec<(usize, usize)>) {
    const AT: &str = " at line ";
    let (mut message, mut marks, mut rest) = (String::new(), Vec::new(), full);
    while let Some(i) = rest.find(AT) {
        let tail = &rest[i + AT.len()..];
        let Some((line, tail)) = number(tail) else { break };
        let Some((column, tail)) = tail.strip_prefix(" column ").and_then(number) else { break };
        message.push_str(&rest[..i]);
        marks.push((line, column));
        rest = tail;
    }
    message.push_str(rest);
    (message, marks)
}

fn number(text: &str) -> Option<(usize, &str)> {
    let end = text.find(|c: char| !c.is_ascii_digit()).unwrap_or(text.len());
    Some((text[..end].parse().ok()?, &text[end..]))
}

/// The message without the parts of libyaml's own account that say nothing to somebody who writes YAML.
fn plain(mut message: String) -> String {
    for context in [", while scanning for the next token", ", while parsing a block mapping", ", while parsing a block collection"] {
        if let Some(head) = message.strip_suffix(context) {
            message = head.to_owned();
        }
    }
    message
}

/// The key of a line and the column it starts at, dashes of a list item skipped.
fn key_of(line: &str) -> Option<(usize, String)> {
    let mut col = indent(line);
    let mut rest = &line[col..];
    while let Some((used, after)) = dash(rest) {
        col += used;
        rest = after;
    }
    split_key(rest).map(|(key, _)| (col, unquote(key)))
}

/// The line and column of the second `key` of the mapping whose first one is on or after line `from`.
fn second(lines: &[&str], key: &str, from: usize) -> Option<(usize, usize)> {
    let mut column = None;
    for (i, line) in lines.iter().enumerate().skip(from.saturating_sub(1)) {
        let code = line.trim();
        if code.is_empty() || code.starts_with('#') {
            continue;
        }
        let Some((at, name)) = key_of(line) else {
            if column.is_some_and(|c| indent(line) < c) {
                return None;
            }
            continue;
        };
        match column {
            None if name == key => column = Some(at),
            Some(c) if at < c => return None,
            Some(c) if at == c && name == key => return Some((i + 1, at + 1)),
            _ => {}
        }
    }
    None
}

/// What to do about the error, when the message alone does not say.
fn explain(message: &str, line: &str, column: usize) -> Option<&'static str> {
    if line.trim_start_matches(' ').starts_with('\t') || message.contains("tab character") {
        return Some("YAML indents with spaces, never tabs");
    }
    let has = |text: &str| message.contains(text);
    let offender = line.chars().nth(column.saturating_sub(1));
    Some(match () {
        _ if has("cannot start any token") && matches!(offender, Some('@' | '`')) => {
            "`@` and the backtick are reserved in YAML: put the value in quotes"
        }
        _ if has("cannot start any token") => "a value with special characters needs quotes",
        _ if has("mapping values are not allowed") => {
            "a value that contains `: ` must be quoted, and a key needs its own line"
        }
        _ if has("did not find expected key") => "this line is indented differently from the lines around it",
        _ if has("did not find expected ',' or ']'") => "a list in brackets needs commas between its items and a closing `]`",
        _ if has("did not find expected ',' or '}'") => "a map in braces needs commas between its pairs and a closing `}`",
        _ if has("unexpected end of stream") || has("quoted scalar") => "a quote is not closed",
        _ if has("block sequence entries are not allowed") => "a list item (`- `) belongs on its own line under a key",
        _ if has("did not find expected '-' indicator") => "every item of this list starts with `- `",
        _ if has("could not find expected ':'") => "a line of a mapping is `key: value`: this one has no `:`",
        _ if has("unknown anchor") => "an alias (`*name`) needs an anchor (`&name`) defined above it",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The line, the column and the message of the error, and its hint.
    fn found(text: &str) -> ((usize, usize), String, String) {
        let f = check(text).unwrap_or_else(|| panic!("{text:?} is valid"));
        assert_eq!(f.level, Level::Error);
        ((f.line.unwrap(), f.column.unwrap()), f.message, f.hint.unwrap_or_default())
    }

    #[test]
    fn valid_documents_have_no_error() {
        for text in [
            "",
            "# only a comment\n",
            "a: 1\n",
            "- a\n- b: [1, 2]\n",
            "a: |\n  text: here\n  more\n",
            "a: 'it''s'\nb: \"x # y\"\n",
            "a: 1\nb:\n  a: 2\n",
        ] {
            assert_eq!(check(text), None, "{text:?}");
        }
    }

    #[test]
    fn indenting_with_tabs_is_explained() {
        let (at, message, hint) = found("a:\n\tb: 1\n");
        assert_eq!((at, message.as_str()), ((2, 1), "found character that cannot start any token"));
        assert_eq!(hint, "YAML indents with spaces, never tabs");
    }

    #[test]
    fn the_line_to_look_at_is_the_one_the_parser_names() {
        let (at, message, hint) = found("a: b: c\n");
        assert_eq!((at, message.as_str()), ((1, 5), "mapping values are not allowed in this context"));
        assert!(hint.contains("must be quoted"), "{hint}");
        assert_eq!(found("a:\n  b: 1\n c: 2\n").0, (3, 2));
        assert_eq!(found("key: value\n  more: 1\n").0, (2, 7));
        assert_eq!(found("- a\nb: 1\n").0, (2, 1));
    }

    #[test]
    fn what_is_left_open_is_reported_where_it_opens() {
        // The parser gives up at the next line, or at the end of the text; the line to fix is the one with the opener.
        let (at, message, hint) = found("a: [1, 2\nb: 3\n");
        assert_eq!(at, (1, 4));
        assert_eq!(message, "did not find expected ',' or ']', while parsing a flow sequence");
        assert!(hint.contains("closing `]`"), "{hint}");
        assert_eq!(found("a: {x: 1\nb: 3\n").0, (1, 4));
        let (at, message, hint) = found("x: 1\na: \"open\nb: 3\n");
        assert_eq!(at, (2, 4));
        assert!(message.ends_with("while scanning a quoted scalar"), "{message}");
        assert_eq!(hint, "a quote is not closed");
        assert_eq!(found("a: 'it''s\n").0, (1, 4));
        // A key without its colon is reported on its own line, not on the one where the parser noticed.
        let (at, message, hint) = found("image:\n  tag: 1\n  pullPolicy Always\n\n");
        assert_eq!(at, (3, 3));
        assert_eq!(message, "could not find expected ':', while scanning a simple key");
        assert!(hint.contains("has no `:`"), "{hint}");
    }

    #[test]
    fn a_duplicate_key_is_reported_at_the_second_one() {
        let (at, message, hint) = found("a: 1\nb: 2\na: 3\n");
        assert_eq!((at, message.as_str()), ((3, 1), "duplicate entry with key \"a\""));
        assert_eq!(hint, "a key can be written once in a mapping");
        assert_eq!(found("top: 1\nm:\n  k: 1\n  j: 2\n  k: 3\n").0, (5, 3));
        assert_eq!(found("- k: 1\n  k: 2\n").0, (2, 3));
        assert_eq!(found("network:\n  mode: none\nnetwork:\n  mode: rules\n").0, (3, 1));
    }

    #[test]
    fn a_second_document_is_reported_at_its_marker() {
        let (at, _, hint) = found("a: 1\n---\nb: 2\n");
        assert_eq!(at, (2, 1));
        assert!(hint.contains("remove the second `---`"), "{hint}");
    }

    #[test]
    fn every_document_of_a_text_is_checked_on_its_own_lines() {
        assert_eq!(check_documents("a: 1\n---\nb: 2\n---\n- c\n"), None);
        assert_eq!(check_documents("---\n---\n# nothing\n"), None);
        let error = check_documents("a: 1\n---\nb: [1\nc: 2\n").expect("an open bracket");
        assert_eq!((error.line, error.column), (Some(3), Some(4)));
        let error = check_documents("a: 1\n---\n---\nx:\n\ty: 1\n").expect("a tab");
        assert_eq!(error.line, Some(5));
        assert_eq!(error.hint.as_deref(), Some("YAML indents with spaces, never tabs"));
        // The first error decides, as in a single document.
        let error = check_documents("a:\n\tb: 1\n---\nc: [\n").expect("two errors");
        assert_eq!(error.line, Some(2));
    }

    #[test]
    fn reserved_characters_and_aliases_say_what_to_do() {
        let (at, _, hint) = found("a: @x\n");
        assert_eq!(at, (1, 4));
        assert!(hint.contains("put the value in quotes"), "{hint}");
        let (at, message, hint) = found("a: *nope\n");
        assert_eq!((at, message.as_str()), ((1, 4), "unknown anchor"));
        assert!(hint.contains("anchor"), "{hint}");
    }

    #[test]
    fn the_message_loses_the_positions_it_carried() {
        assert_eq!(split_marks("oops at line 3 column 7"), ("oops".to_owned(), vec![(3, 7)]));
        assert_eq!(
            split_marks("a at line 2 column 2, while b at line 1 column 4"),
            ("a, while b".to_owned(), vec![(2, 2), (1, 4)])
        );
        assert_eq!(split_marks("no position here"), ("no position here".to_owned(), vec![]));
        assert_eq!(split_marks("odd at line x"), ("odd at line x".to_owned(), vec![]));
    }
}
