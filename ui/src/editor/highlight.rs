//! The text layer of the editor: the colours of YAML, and the marks on the lines that have findings.
//!
//! The layer sits exactly under the text area, so it must reproduce the text character for character; it only wraps
//! pieces of it in spans.
use super::lex::{block_header, dash, indent, quoted_end, split_comment, split_key};
use super::schema::{Finding, Level};
use crate::fmt::html_escape;
use std::collections::BTreeMap;

fn span(out: &mut String, class: &str, text: &str) {
    if text.is_empty() {
        return;
    }
    out.push_str("<span class=\"");
    out.push_str(class);
    out.push_str("\">");
    out.push_str(&html_escape(text));
    out.push_str("</span>");
}

fn plain(out: &mut String, text: &str) {
    out.push_str(&html_escape(text));
}

fn is_number(word: &str) -> bool {
    let word = word.strip_prefix(['-', '+']).unwrap_or(word);
    if let Some(hex) = word.strip_prefix("0x") {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    if let Some(octal) = word.strip_prefix("0o") {
        return !octal.is_empty() && octal.bytes().all(|b| (b'0'..=b'7').contains(&b));
    }
    matches!(word, ".inf" | ".Inf" | ".INF" | ".nan" | ".NaN" | ".NAN")
        || (word.bytes().any(|b| b.is_ascii_digit())
            && word.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'))
            && word.parse::<f64>().is_ok())
}

/// A value that YAML reads as something other than text. `yes` and `no` are text in YAML 1.2, so they are not here.
fn is_literal(word: &str) -> bool {
    matches!(word, "true" | "True" | "TRUE" | "false" | "False" | "FALSE" | "null" | "Null" | "NULL" | "~") || is_number(word)
}

/// The length of a leading `scheme://`, or 0.
fn scheme_len(text: &str) -> usize {
    let mut chars = text.char_indices();
    match chars.next() {
        Some((_, c)) if c.is_ascii_alphabetic() => {}
        _ => return 0,
    }
    for (i, c) in chars {
        if c == ':' {
            return if text[i..].starts_with("://") { i + 3 } else { 0 };
        }
        if !(c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-')) {
            return 0;
        }
    }
    0
}

/// The words of the policy language get colours of their own: what is allowed, what is denied, and `any`.
fn verb(word: &str) -> Option<&'static str> {
    match word {
        "allow" => Some("y-allow"),
        "deny" => Some("y-deny"),
        "call" => Some("y-call"),
        "any" => Some("y-any"),
        _ => None,
    }
}

fn scalar(out: &mut String, text: &str) {
    if is_literal(text) {
        span(out, "y-lit", text);
    } else if let Some(class) = verb(text) {
        span(out, class, text);
    } else {
        let scheme = scheme_len(text);
        span(out, "y-scheme", &text[..scheme]);
        span(out, "y-val", &text[scheme..]);
    }
}

#[derive(Clone, Copy)]
enum Tok<'t> {
    Punct(&'t str),
    Space(&'t str),
    Word(&'t str),
    Quoted(&'t str),
    Colon,
}

fn colon_ends(after: &str) -> bool {
    after.is_empty() || after.starts_with(|c: char| c.is_whitespace() || matches!(c, ',' | ']' | '}'))
}

/// A flow collection, `[a, b]` or `{k: v}`, on one line.
fn flow(out: &mut String, text: &str) {
    let mut toks: Vec<Tok> = Vec::new();
    let mut i = 0;
    while i < text.len() {
        let rest = &text[i..];
        let Some(c) = rest.chars().next() else { break };
        let n = c.len_utf8();
        let len = match c {
            '[' | ']' | '{' | '}' | ',' => {
                toks.push(Tok::Punct(&rest[..n]));
                n
            }
            _ if c.is_whitespace() => {
                let len = rest.find(|ch: char| !ch.is_whitespace()).unwrap_or(rest.len());
                toks.push(Tok::Space(&rest[..len]));
                len
            }
            '"' | '\'' => {
                let len = quoted_end(rest).unwrap_or(rest.len());
                toks.push(Tok::Quoted(&rest[..len]));
                len
            }
            ':' if colon_ends(&rest[n..]) || matches!(toks.last(), Some(Tok::Quoted(_))) => {
                toks.push(Tok::Colon);
                n
            }
            _ => {
                let mut len = 0;
                for (j, ch) in rest.char_indices() {
                    if ch.is_whitespace() || matches!(ch, ',' | '[' | ']' | '{' | '}') || (ch == ':' && colon_ends(&rest[j + 1..])) {
                        break;
                    }
                    len = j + ch.len_utf8();
                }
                // A `:` that does not end a word (`:x`) is part of it, so the word is never empty.
                let len = len.max(n);
                toks.push(Tok::Word(&rest[..len]));
                len
            }
        };
        i += len;
    }
    for (k, tok) in toks.iter().enumerate() {
        let key = matches!(tok, Tok::Word(_) | Tok::Quoted(_))
            && toks[k + 1..].iter().find(|t| !matches!(t, Tok::Space(_))).is_some_and(|t| matches!(t, Tok::Colon));
        match *tok {
            Tok::Punct(p) => span(out, "y-pun", p),
            Tok::Colon => span(out, "y-pun", ":"),
            Tok::Space(s) => plain(out, s),
            Tok::Quoted(q) => span(out, if key { "y-key" } else { "y-str" }, q),
            Tok::Word(w) if key => span(out, "y-key", w),
            Tok::Word(w) => scalar(out, w),
        }
    }
}

/// What follows a colon or a dash: a value, and perhaps a comment.
fn value(out: &mut String, text: &str) {
    let (code, comment) = split_comment(text);
    let body = code.trim();
    let lead = code.len() - code.trim_start().len();
    plain(out, &code[..lead]);
    if !body.is_empty() {
        match body.chars().next() {
            Some('[' | '{') => flow(out, body),
            Some('"' | '\'') => match quoted_end(body) {
                Some(end) => {
                    span(out, "y-str", &body[..end]);
                    plain(out, &body[end..]);
                }
                None => span(out, "y-str", body),
            },
            Some('&' | '*' | '!') => {
                let end = body.find(char::is_whitespace).unwrap_or(body.len());
                span(out, "y-pun", &body[..end]);
                let tail = &body[end..];
                let spaces = tail.len() - tail.trim_start().len();
                plain(out, &tail[..spaces]);
                if !tail.trim_start().is_empty() {
                    scalar(out, tail.trim_start());
                }
            }
            Some('|' | '>') if block_header(body) => span(out, "y-pun", body),
            _ => scalar(out, body),
        }
    }
    plain(out, &code[lead + body.len()..]);
    span(out, "y-com", comment);
}

#[derive(Default)]
struct State {
    /// Inside a block scalar: the column that its content has to be indented past.
    block: Option<usize>,
}

fn line_html(out: &mut String, line: &str, state: &mut State) {
    let ind = indent(line);
    let rest = &line[ind..];
    plain(out, &line[..ind]);
    if let Some(parent) = state.block {
        if rest.is_empty() || ind > parent {
            span(out, "y-str", rest);
            return;
        }
        state.block = None;
    }
    if rest.is_empty() {
        return;
    }
    if rest.starts_with('#') {
        span(out, "y-com", rest);
        return;
    }
    if rest == "---" || rest == "..." {
        span(out, "y-pun", rest);
        return;
    }
    let mut col = ind;
    let mut rest = rest;
    let mut item = None;
    while let Some((used, after)) = dash(rest) {
        item = Some(col);
        span(out, "y-dash", "-");
        plain(out, &rest[1..used]);
        col += used;
        rest = after;
    }
    match split_key(rest) {
        Some((key, tail)) => {
            let name = key.trim_matches(['"', '\'']);
            let class = match verb(name) {
                Some(v) if v != "y-any" => format!("y-key {v}"),
                _ => "y-key".to_owned(),
            };
            span(out, &class, key);
            span(out, "y-pun", &rest[key.len()..rest.len() - tail.len()]);
            value(out, tail);
            if block_header(tail) {
                state.block = Some(col);
            }
        }
        None => {
            value(out, rest);
            if block_header(rest) {
                state.block = Some(item.unwrap_or(col));
            }
        }
    }
}

/// What the findings of one line look like.
struct Mark {
    level: Level,
    column: Option<usize>,
    messages: Vec<String>,
}

fn marks(findings: &[Finding]) -> BTreeMap<usize, Mark> {
    let mut found: BTreeMap<usize, Mark> = BTreeMap::new();
    for f in findings {
        let Some(line) = f.line else { continue };
        let mark = found.entry(line).or_insert(Mark { level: f.level, column: f.column, messages: Vec::new() });
        // The worst finding of a line decides its colour, and where it is underlined.
        if f.level > mark.level {
            mark.level = f.level;
            mark.column = f.column;
        }
        mark.messages.push(f.message.clone());
    }
    found
}

/// The HTML of the text layer: one block per line, so that line numbers and marks can line up with it.
pub fn render(text: &str, findings: &[Finding], current: Option<usize>) -> String {
    let marks = marks(findings);
    let mut out = String::with_capacity(text.len() * 4);
    let mut state = State::default();
    for (i, raw) in text.split('\n').enumerate() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let no = i + 1;
        out.push_str("<span class=\"ce-l");
        let mark = marks.get(&no);
        if let Some(mark) = mark {
            out.push(' ');
            out.push_str(mark.level.class());
        }
        if current == Some(no) {
            out.push_str(" cur");
        }
        out.push_str("\">");
        line_html(&mut out, line, &mut state);
        if let Some(column) = mark.and_then(|m| m.column) {
            // Underline from the column to the end of the code on the line.
            let from = column.saturating_sub(1);
            let end = split_comment(line).0.trim_end().chars().count();
            out.push_str(&format!("<i class=\"ce-sq\" style=\"left:{from}ch;width:{}ch\"></i>", end.saturating_sub(from).max(1)));
        }
        out.push_str("</span>");
    }
    out
}

/// The HTML of the gutter: a number for each line, tinted where the line has findings.
pub fn gutter(lines: usize, findings: &[Finding], current: Option<usize>) -> String {
    let marks = marks(findings);
    let mut out = String::with_capacity(lines * 40);
    for no in 1..=lines {
        out.push_str("<span class=\"ce-n");
        let mark = marks.get(&no);
        if let Some(mark) = mark {
            out.push(' ');
            out.push_str(mark.level.class());
        }
        if current == Some(no) {
            out.push_str(" cur");
        }
        out.push('"');
        if let Some(mark) = mark {
            out.push_str(" title=\"");
            out.push_str(&html_escape(&mark.messages.join("\n")));
            out.push('"');
        }
        out.push('>');
        out.push_str(&no.to_string());
        out.push_str("</span>");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The text of the layer: its tags dropped and its entities decoded.
    fn text_of(html: &str) -> String {
        let mut out = String::new();
        let mut in_tag = false;
        for c in html.chars() {
            match c {
                '<' => in_tag = true,
                '>' => in_tag = false,
                _ if !in_tag => out.push(c),
                _ => {}
            }
        }
        out.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&amp;", "&")
    }

    fn lines(text: &str) -> String {
        text.replace('\n', "")
    }

    #[test]
    fn the_layer_reproduces_the_text() {
        for text in [
            "",
            "a: 1\n",
            "network:\n  mode: rules\n  rules:\n    - allow: https://api.github.com # docs\n      methods: [GET, \"HEAD\"]\n",
            "a: \"x # not a comment\"\nb: 'it''s'\nc: {k: v, \"q\": 1, n: [1, 2]}\n",
            "text: |\n  # kept\n  a: b\nnext: 1\n",
            "- a\n- - b\n-\n- key: &anchor value\n- *anchor\n",
            "é: 😀 <b>&amp;</b>\n",
            "a: [unclosed\n",
            "a: \"unclosed\n",
            "---\na: 1\n...\n",
            "  - :x\n",
        ] {
            assert_eq!(text_of(&render(text, &[], None)), lines(text), "{text:?}");
        }
    }

    #[test]
    fn tokens_get_their_colours() {
        let html = render("  - allow: https://a.org # why\n", &[], None);
        for part in [
            "<span class=\"y-dash\">-</span>",
            "<span class=\"y-key y-allow\">allow</span><span class=\"y-pun\">:</span>",
            "<span class=\"y-scheme\">https://</span><span class=\"y-val\">a.org</span>",
            "<span class=\"y-com\"># why</span>",
        ] {
            assert!(html.contains(part), "{part} in {html}");
        }
        let html = render("a: [any, 443, \"x\"]\nb: yes\nc: any\nd: deny\nlimits: {requestsPerMinute: 60}", &[], None);
        for part in [
            "<span class=\"y-any\">any</span>",
            "<span class=\"y-lit\">443</span>",
            "<span class=\"y-str\">&quot;x&quot;</span>",
            "<span class=\"y-val\">yes</span>",
            "<span class=\"y-deny\">deny</span>",
            "<span class=\"y-key\">requestsPerMinute</span>",
        ] {
            assert!(html.contains(part), "{part} in {html}");
        }
    }

    #[test]
    fn block_scalars_are_strings_until_the_indent_returns() {
        let html = render("t: |\n  # no comment\n  k: v\nnext: 1", &[], None);
        assert!(html.contains("<span class=\"y-str\"># no comment</span>"), "{html}");
        assert!(html.contains("<span class=\"y-str\">k: v</span>"), "{html}");
        assert!(html.contains("<span class=\"y-key\">next</span>"), "{html}");
    }

    #[test]
    fn findings_mark_their_lines_and_the_worst_one_decides() {
        let found = [
            Finding::new(Level::Warning, Some(2), Some(3), "careful"),
            Finding::new(Level::Error, Some(2), Some(5), "wrong <here>"),
            Finding::new(Level::Info, None, None, "somewhere"),
        ];
        let html = render("a: 1\n  bb: 2 # c\nc: 3", &found, Some(3));
        assert!(html.contains("<span class=\"ce-l\">"), "{html}");
        assert!(html.contains("<span class=\"ce-l err\">"), "{html}");
        assert!(html.contains("<span class=\"ce-l cur\">"), "{html}");
        // From column 5 to the end of `  bb: 2`: the comment is not underlined.
        assert!(html.contains("<i class=\"ce-sq\" style=\"left:4ch;width:3ch\"></i>"), "{html}");
        let gutter = gutter(3, &found, Some(3));
        assert!(gutter.contains("<span class=\"ce-n err\" title=\"careful\nwrong &lt;here&gt;\">2</span>"), "{gutter}");
        assert!(gutter.contains("<span class=\"ce-n cur\">3</span>"), "{gutter}");
    }
}
