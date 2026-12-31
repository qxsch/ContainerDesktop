//! The little of YAML's line structure that the editor needs: indentation, dashes, keys, comments and quotes.

/// The number of leading spaces of a line.
pub fn indent(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

/// A leading `- ` or a lone `-`: how many bytes the dash and its spaces take, and the text after them.
pub fn dash(rest: &str) -> Option<(usize, &str)> {
    let after = rest.strip_prefix('-')?;
    if after.is_empty() {
        return Some((1, ""));
    }
    if !after.starts_with(' ') {
        return None;
    }
    let spaces = indent(after);
    Some((1 + spaces, &after[spaces..]))
}

/// Where a comment starts outside quotes, and whether a quote is still open at the end of the line.
fn scan(line: &str) -> (Option<usize>, bool) {
    let mut quote: Option<char> = None;
    let mut prev = ' ';
    let mut chars = line.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match quote {
            Some('"') if c == '\\' => {
                chars.next();
            }
            Some(q) if c == q => {
                if q == '\'' && chars.peek().is_some_and(|&(_, next)| next == '\'') {
                    chars.next();
                } else {
                    quote = None;
                }
            }
            Some(_) => {}
            // A quote opens a string only at the start of a token: `don't` is a word.
            None if matches!(c, '"' | '\'') && (prev.is_whitespace() || matches!(prev, '[' | '{' | ',')) => quote = Some(c),
            None if c == '#' && prev.is_whitespace() => return (Some(i), false),
            None => {}
        }
        prev = c;
    }
    (None, quote.is_some())
}

/// Splits off a `# comment` that is not inside quotes.
pub fn split_comment(line: &str) -> (&str, &str) {
    match scan(line).0 {
        Some(i) => (&line[..i], &line[i..]),
        None => (line, ""),
    }
}

/// Whether a quote is still open at the end of `line`.
pub fn in_quote(line: &str) -> bool {
    scan(line).1
}

/// The byte index just past the closing quote of the string that `text` starts with.
pub fn quoted_end(text: &str) -> Option<usize> {
    let quote = text.chars().next().filter(|c| matches!(c, '"' | '\''))?;
    let mut chars = text.char_indices().skip(1).peekable();
    let mut escaped = false;
    while let Some((i, c)) = chars.next() {
        if quote == '"' {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                return Some(i + 1);
            }
        } else if c == '\'' {
            if chars.peek().is_some_and(|&(_, next)| next == '\'') {
                chars.next();
            } else {
                return Some(i + 1);
            }
        }
    }
    None
}

/// Splits `key: value` into the key as written and the text after the colon.
pub fn split_key(rest: &str) -> Option<(&str, &str)> {
    let first = rest.chars().next()?;
    if matches!(first, '{' | '[' | '}' | ']' | ',' | '#' | '|' | '>' | '%' | '@' | '`') {
        return None;
    }
    if matches!(first, '"' | '\'') {
        let end = quoted_end(rest)?;
        let tail = rest[end..].trim_start_matches(' ').strip_prefix(':')?;
        return (tail.is_empty() || tail.starts_with([' ', '\t'])).then_some((&rest[..end], tail));
    }
    let mut prev_space = true;
    for (i, c) in rest.char_indices() {
        if c == '#' && prev_space {
            return None;
        }
        if c == ':' && i > 0 {
            let tail = &rest[i + 1..];
            if tail.is_empty() || tail.starts_with([' ', '\t']) {
                return Some((&rest[..i], tail));
            }
        }
        prev_space = c == ' ' || c == '\t';
    }
    None
}

/// Whether `value`, the text after a colon, starts a block scalar (`|`, `>-`, `|2`...).
pub fn block_header(value: &str) -> bool {
    let (code, _) = split_comment(value);
    let mut chars = code.trim().chars();
    matches!(chars.next(), Some('|' | '>')) && chars.all(|c| matches!(c, '+' | '-' | '0'..='9'))
}

/// How many flow brackets a piece of a line opens, minus how many it closes; quoted text does not count.
pub fn brackets(text: &str) -> i32 {
    let mut depth = 0;
    let mut quote: Option<char> = None;
    let mut prev = ' ';
    for c in text.chars() {
        match quote {
            Some(q) => {
                if c == q && prev != '\\' {
                    quote = None;
                }
            }
            None => match c {
                '"' | '\'' if prev.is_whitespace() || matches!(prev, '[' | '{' | ',' | ':') => quote = Some(c),
                '[' | '{' => depth += 1,
                ']' | '}' => depth -= 1,
                _ => {}
            },
        }
        prev = c;
    }
    depth
}

/// A key without its quotes.
pub fn unquote(text: &str) -> String {
    let text = text.trim();
    match text.as_bytes() {
        [q @ (b'"' | b'\''), .., last] if q == last && text.len() >= 2 => text[1..text.len() - 1].to_owned(),
        _ => text.to_owned(),
    }
}

/// The byte offset of the UTF-16 offset that a textarea reports.
pub fn utf16_to_byte(text: &str, units: usize) -> usize {
    let mut seen = 0;
    for (i, c) in text.char_indices() {
        if seen >= units {
            return i;
        }
        seen += c.len_utf16();
    }
    text.len()
}

/// The UTF-16 offset of a byte offset, which a textarea understands.
pub fn byte_to_utf16(text: &str, byte: usize) -> usize {
    text.char_indices().take_while(|&(i, _)| i < byte).map(|(_, c)| c.len_utf16()).sum()
}

/// The byte offset at which the line of `byte` starts.
pub fn line_start(text: &str, byte: usize) -> usize {
    text[..byte].rfind('\n').map_or(0, |i| i + 1)
}

/// The byte offset at which the line of `byte` ends, before its newline.
pub fn line_end(text: &str, byte: usize) -> usize {
    text[byte..].find('\n').map_or(text.len(), |i| byte + i)
}

/// The line and column, both counted from 1 and the column in characters, of a byte offset.
pub fn line_col(text: &str, byte: usize) -> (usize, usize) {
    let before = &text[..byte.min(text.len())];
    (before.matches('\n').count() + 1, before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1)
}

/// The byte offset of a line and a column, both counted from 1, clamped to the text.
pub fn offset_of(text: &str, line: usize, column: usize) -> usize {
    let mut start = 0;
    for _ in 1..line.max(1) {
        match text[start..].find('\n') {
            Some(i) => start += i + 1,
            None => return text.len(),
        }
    }
    let end = line_end(text, start);
    text[start..end].char_indices().nth(column.saturating_sub(1)).map_or(end, |(i, _)| start + i)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_found_the_way_yaml_reads_them() {
        assert_eq!(split_key("mode: rules"), Some(("mode", " rules")));
        assert_eq!(split_key("mode:"), Some(("mode", "")));
        assert_eq!(split_key("\"a b\": 1"), Some(("\"a b\"", " 1")));
        assert_eq!(split_key("some text: more"), Some(("some text", " more")));
        // A colon inside a value is not a key, nor is a comment or a flow collection.
        assert_eq!(split_key("https://example.org"), None);
        assert_eq!(split_key("10:30"), None);
        assert_eq!(split_key("# a: b"), None);
        assert_eq!(split_key("{a: b}"), None);
        assert_eq!(split_key("plain value"), None);
    }

    #[test]
    fn dashes_and_block_headers() {
        assert_eq!(dash("- a: b"), Some((2, "a: b")));
        assert_eq!(dash("-   a"), Some((4, "a")));
        assert_eq!(dash("-"), Some((1, "")));
        assert_eq!(dash("-1"), None);
        assert_eq!(dash("--- "), None);
        for header in ["|", ">", "|-", ">+", "|2", " | # note"] {
            assert!(block_header(header), "{header}");
        }
        for plain in ["", "a", "|x", "[|]"] {
            assert!(!block_header(plain), "{plain}");
        }
    }

    #[test]
    fn comments_and_quotes_are_told_apart() {
        assert_eq!(split_comment("a: b # c"), ("a: b ", "# c"));
        assert_eq!(split_comment("a: \"b # c\""), ("a: \"b # c\"", ""));
        assert_eq!(split_comment("a: don't # c"), ("a: don't ", "# c"));
        assert_eq!(split_comment("a: x#y"), ("a: x#y", ""));
        assert!(in_quote("a: \"b"));
        assert!(!in_quote("a: \"b\""));
        assert!(!in_quote("a: don't"));
        assert_eq!(quoted_end("\"a\\\"b\" c"), Some(6));
        assert_eq!(quoted_end("'it''s' c"), Some(7));
        assert_eq!(quoted_end("\"open"), None);
        assert_eq!(unquote(" \"a\" "), "a");
        assert_eq!(unquote("plain"), "plain");
    }

    #[test]
    fn offsets_agree_between_a_textarea_and_rust() {
        let text = "a: é\nb: 😀 x\n";
        // `é` is one UTF-16 unit and two bytes; the emoji is two units and four bytes, so `x` is the 12th unit and
        // the 15th byte.
        assert_eq!(utf16_to_byte(text, 5), 6);
        assert_eq!(utf16_to_byte(text, 11), 14);
        assert_eq!(byte_to_utf16(text, 6), 5);
        assert_eq!(byte_to_utf16(text, 14), 11);
        assert_eq!(utf16_to_byte(text, 999), text.len());
        assert_eq!(line_col(text, 6), (2, 1));
        assert_eq!(line_col(text, 14), (2, 6));
        assert_eq!(offset_of(text, 2, 6), 14);
        assert_eq!(offset_of(text, 9, 1), text.len());
        assert_eq!(offset_of(text, 1, 99), 5);
        assert_eq!((line_start(text, 8), line_end(text, 8)), (6, 15));
    }
}
