//! Path patterns: `*` is one segment, `**` is everything below.
//!
//! One grammar for every path in the sandbox YAML: the `call:` of a rule, the `scopes` of a credential and the
//! `paths:` of an allow or deny rule.
//!
//! | pattern        | matches                                      | does not match               |
//! |----------------|----------------------------------------------|------------------------------|
//! | `/v1/models`   | `/v1/models`                                 | `/v1/models/x`, `/v1/Models` |
//! | `/v1/*`        | `/v1/models`, `/v1/x`                        | `/v1`, `/v1/models/x`        |
//! | `/v1/*/items`  | `/v1/a/items`                                | `/v1/items`, `/v1/a/b/items` |
//! | `/v1/**`       | `/v1`, `/v1/`, `/v1/a`, `/v1/a/b/c`          | `/v2/a`, `/v1x`              |
//! | `/**`          | every path, `/` included                     |                              |
//!
//! A segment of a pattern is literal, or exactly `*`, or the last one is exactly `**`. There are no partial wildcards
//! such as `/admin*`: write `/admin` and `/admin/**`. A literal is made of letters, digits and `._~:-`, and a
//! pattern has no query, no `%` escapes, no empty segments and no `.` or `..` segments.
//!
//! What a pattern is matched against is the [`canonical`] form of the path that was sent: escapes of letters,
//! digits and `-._~:` are decoded, and a path with an escaped `/` or `\`, a dot segment or an empty segment is
//! refused, so the path that is checked is the path that is sent. A segment that still holds an escape, such as
//! `my%20file.txt`, is matched by `*` and `**` and never by a literal.

/// Longest pattern or path, in bytes.
pub const MAX_LEN: usize = 1024;
const MAX_PATH: usize = 2048;

fn segment_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"._~:-".contains(&b)
}

fn plain(segment: &str) -> bool {
    !segment.is_empty() && !matches!(segment, "." | "..") && segment.bytes().all(segment_byte)
}

fn hex(byte: u8) -> Option<u8> {
    char::from(byte).to_digit(16).and_then(|d| u8::try_from(d).ok())
}

/// Characters a path spells the same with or without an escape: the canonical form never escapes them.
fn unescaped(value: u8) -> bool {
    segment_byte(value)
}

/// A segment of a canonical path: no separator, query or fragment, and every escape is one the canonical form keeps.
fn sound(segment: &str) -> bool {
    if segment.is_empty() || matches!(segment, "." | "..") {
        return false;
    }
    let bytes = segment.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let (Some(&high), Some(&low)) = (bytes.get(i + 1), bytes.get(i + 2)) else {
                    return false;
                };
                let upper = |b: u8| b.is_ascii_digit() || (b'A'..=b'F').contains(&b);
                if !upper(high) || !upper(low) {
                    return false;
                }
                let value = hex(high).unwrap_or(0) << 4 | hex(low).unwrap_or(0);
                if !(0x20..0x7f).contains(&value) || value == b'/' || value == b'\\' || unescaped(value) {
                    return false;
                }
                i += 3;
            }
            b'\\' | b'?' | b'#' => return false,
            b if (0x21..0x7f).contains(&b) => i += 1,
            _ => return false,
        }
    }
    true
}

/// The segments of a canonical path, or `None` when the path is not one we can reason about: not absolute, too long,
/// a query, an empty or a dot segment, or an escape the canonical form would not keep. `/` is one empty segment and
/// `/a/` is `a` and an empty one.
fn segments(path: &str) -> Option<Vec<&str>> {
    let rest = path.strip_prefix('/')?;
    if path.len() > MAX_PATH {
        return None;
    }
    let parts: Vec<&str> = rest.split('/').collect();
    let last = parts.len() - 1;
    parts
        .iter()
        .enumerate()
        .all(|(i, s)| (i == last && s.is_empty()) || sound(s))
        .then_some(parts)
}

/// Whether `path` is a canonical path: one that patterns can be matched against.
pub fn valid_path(path: &str) -> bool {
    segments(path).is_some()
}

/// The canonical form of the path of a request target, without its query. Escapes of letters, digits and `-._~:` are
/// decoded and the others are kept with upper-case hex digits. `None` when the path is ambiguous: it is not absolute,
/// it holds an escaped `/`, `\` or control character, a dot segment (an escaped one too) or an empty segment, or it
/// is too long.
pub fn canonical(raw: &str) -> Option<String> {
    let path = raw.split_once('?').map_or(raw, |(p, _)| p);
    let bytes = path.as_bytes();
    let mut out = String::with_capacity(path.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let value = hex(*bytes.get(i + 1)?)? << 4 | hex(*bytes.get(i + 2)?)?;
            if unescaped(value) {
                out.push(char::from(value));
            } else if value == b'/' || value == b'\\' || !(0x20..0x7f).contains(&value) {
                return None;
            } else {
                out.push_str(&format!("%{value:02X}"));
            }
            i += 3;
        } else {
            out.push(char::from(bytes[i]));
            i += 1;
        }
    }
    valid_path(&out).then_some(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Seg {
    Lit(String),
    One,
    Rest,
    /// The empty last segment of a path that ends in `/`.
    Slash,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pattern {
    text: String,
    segments: Vec<Seg>,
}

impl Pattern {
    /// Parse a pattern. The error says what to write instead.
    pub fn parse(text: &str) -> Result<Self, String> {
        if !text.starts_with('/') {
            return Err(format!("a path starts with `/`, for example `/v1/**`; got {text:?}"));
        }
        if text.len() > MAX_LEN {
            return Err(format!("a path is at most {MAX_LEN} characters"));
        }
        if text.contains(['?', '#']) {
            return Err("a path has no `?` or `#`; the query is not part of the path".into());
        }
        if text.contains('%') {
            return Err("a path has no `%` escapes; write the character itself".into());
        }
        if text.contains('\\') || text.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
            return Err("a path is made of letters, digits and `/ . _ ~ : - *`".into());
        }
        let mut parts: Vec<&str> = text[1..].split('/').collect();
        let mut segments = Vec::with_capacity(parts.len());
        let trailing = parts.len() > 1 && parts.last() == Some(&"");
        if trailing {
            parts.pop();
        }
        let last = parts.len() - 1;
        for (i, part) in parts.iter().enumerate() {
            segments.push(match *part {
                "" if parts.len() == 1 && !trailing => Seg::Slash,
                "" => return Err("a path has no empty segment (`//`)".into()),
                "*" => Seg::One,
                "**" if i == last && !trailing => Seg::Rest,
                "**" => {
                    return Err("`**` means everything below, so it is the last segment: `/v1/**`".into())
                }
                "." | ".." => return Err("a path has no `.` or `..` segment".into()),
                s if s.contains('*') => {
                    return Err(format!(
                        "`*` is a whole segment, not part of one: write `/v1/*/x`, or end with `/**`; `{s}` is not allowed"
                    ))
                }
                s if !plain(s) => {
                    return Err(format!("{s:?} is not a path segment; use letters, digits and `. _ ~ : -`"))
                }
                s => Seg::Lit(s.to_owned()),
            });
        }
        if trailing {
            segments.push(Seg::Slash);
        }
        Ok(Self {
            text: text.to_owned(),
            segments,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Whether the pattern names exactly one path.
    pub fn is_literal(&self) -> bool {
        self.segments.iter().all(|s| matches!(s, Seg::Lit(_) | Seg::Slash))
    }

    /// Whether the pattern reaches every path, as `/**` does.
    pub fn is_everything(&self) -> bool {
        self.segments == [Seg::Rest]
    }

    pub fn matches(&self, path: &str) -> bool {
        self.walk(path, false)
    }

    /// For rules that deny: servers often treat `/Admin` like `/admin`.
    pub fn matches_ignore_case(&self, path: &str) -> bool {
        self.walk(path, true)
    }

    fn walk(&self, path: &str, fold: bool) -> bool {
        let Some(parts) = segments(path) else {
            return false;
        };
        for (i, want) in self.segments.iter().enumerate() {
            let got = match want {
                Seg::Rest => return true,
                _ => parts.get(i),
            };
            let ok = match (want, got) {
                (Seg::Lit(l), Some(p)) => {
                    if fold {
                        l.eq_ignore_ascii_case(p)
                    } else {
                        l == p
                    }
                }
                (Seg::One, Some(p)) => !p.is_empty(),
                (Seg::Slash, Some(p)) => p.is_empty(),
                _ => false,
            };
            if !ok {
                return false;
            }
        }
        parts.len() == self.segments.len()
    }

    /// Whether every path that `other` matches is also matched by `self`.
    pub fn covers(&self, other: &Pattern) -> bool {
        for (i, mine) in self.segments.iter().enumerate() {
            if *mine == Seg::Rest {
                return true;
            }
            let ok = match (mine, other.segments.get(i)) {
                (Seg::Lit(a), Some(Seg::Lit(b))) => a == b,
                (Seg::One, Some(Seg::Lit(_) | Seg::One)) => true,
                (Seg::Slash, Some(Seg::Slash)) => true,
                _ => false,
            };
            if !ok {
                return false;
            }
        }
        other.segments.len() == self.segments.len()
    }
}

impl std::fmt::Display for Pattern {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(text: &str) -> Pattern {
        Pattern::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"))
    }

    #[test]
    fn the_table_in_the_docs_is_true() {
        for (pattern, yes, no) in [
            ("/v1/models", &["/v1/models"][..], &["/v1/models/x", "/v1/Models", "/v1", "/v1/models/"][..]),
            ("/v1/*", &["/v1/models", "/v1/x"], &["/v1", "/v1/", "/v1/models/x"]),
            ("/v1/*/items", &["/v1/a/items"], &["/v1/items", "/v1/a/b/items", "/v1/a/items/"]),
            ("/v1/**", &["/v1", "/v1/", "/v1/a", "/v1/a/b/c", "/v1/a/"], &["/v2/a", "/v1x", "/v1x/a", "/"]),
            ("/**", &["/", "/a", "/a/b/", "/v1"], &[]),
            ("/", &["/"], &["/a", "//"]),
            ("/x/", &["/x/"], &["/x", "/x/y", "/x//"]),
            ("/*/", &["/a/"], &["/a", "/a/b/", "//"]),
            ("/repos/*/*/issues/**", &["/repos/o/r/issues", "/repos/o/r/issues/1/comments"], &["/repos/o/issues", "/repos/o/r/pulls"]),
            ("/models/gemini:generate", &["/models/gemini:generate"], &["/models/gemini"]),
        ] {
            let pattern = p(pattern);
            for path in yes {
                assert!(pattern.matches(path), "{pattern} should match {path}");
            }
            for path in no {
                assert!(!pattern.matches(path), "{pattern} should not match {path}");
            }
        }
    }

    #[test]
    fn paths_that_cannot_be_reasoned_about_never_match() {
        let everything = p("/**");
        for path in [
            "", "a", "//", "/a//b", "/a/./b", "/a/../b", "/a/..", "/.", "/a?x=1", "/a#f", "/a%2Fb", "/a%2fb", "/a%41",
            "/a%3a", "/a%7e", "/a%zz", "/a%2", "/a%3f", "/a%0A", "/a%7F", "/a%5C", "/a b", "/a\\b", "/\u{e9}", "/a\0",
        ] {
            assert!(!everything.matches(path), "{path:?}");
            assert!(!p("/a/*").matches(path), "{path:?}");
            assert!(!valid_path(path), "{path:?}");
        }
        assert!(!everything.matches(&format!("/{}", "a".repeat(MAX_PATH))));
        assert!(valid_path("/") && valid_path("/a/b-c_d.e~f:g/") && valid_path("/..."));
    }

    #[test]
    fn an_escape_is_matched_by_a_wildcard_and_never_by_a_literal() {
        assert!(valid_path("/a%20b/c%3F/d+e@f/g;h=1/(x)"));
        assert!(p("/v1/*").matches("/v1/my%20file.txt"));
        assert!(p("/v1/**").matches("/v1/a%20b/c"));
        assert!(p("/v1/*/x").matches("/v1/a%25/x"));
        assert!(p("/v1/*").matches("/v1/a;b=1") && p("/v1/*").matches("/v1/a+b"));
        assert!(!p("/v1/x").matches("/v1/x%20") && !p("/v1/x").matches("/v1/x;a=1"));
        assert!(p("/v1/x").matches_ignore_case("/V1/X") && !p("/v1/x").matches_ignore_case("/v1/x%20"));
    }

    #[test]
    fn a_canonical_path_decodes_what_is_spelled_the_same_and_refuses_what_is_ambiguous() {
        for (raw, want) in [
            ("/a/%7Euser/%41?q=%2F", "/a/~user/A"),
            ("/a%20b/", "/a%20b/"),
            ("/a%3ab", "/a:b"),
            ("/a%3f", "/a%3F"),
            ("/a%2d%2E%5f", "/a-._"),
            ("/", "/"),
            ("/?x=1", "/"),
            ("/a/b/", "/a/b/"),
            ("/a+b@c", "/a+b@c"),
        ] {
            let path = canonical(raw).unwrap_or_else(|| panic!("{raw}"));
            assert_eq!(path, want, "{raw}");
            assert!(valid_path(&path), "{path}");
            assert_eq!(canonical(&path).as_deref(), Some(want), "a canonical path stays as it is: {raw}");
        }
        for bad in [
            "", "a", "/a/../b", "/a/%2e%2E/b", "/a/.%2e", "/a%2Fb", "/a%2fb", "/a//b", "/a/./b", "/a\\b", "/a%5Cb",
            "/%zz", "/%2", "/%", "/a%00", "/a%0d%0a", "/a%7f", "/a%FF", "/a b", "/a#b", "/\u{e9}",
        ] {
            assert_eq!(canonical(bad), None, "{bad:?}");
        }
        assert_eq!(canonical(&format!("/{}", "a".repeat(MAX_PATH))), None);
    }

    #[test]
    fn mistakes_say_what_to_write() {
        for (text, needle) in [
            ("v1", "starts with `/`"),
            ("", "starts with `/`"),
            ("/v1/*x", "whole segment"),
            ("/admin*", "whole segment"),
            ("/a/x*y/b", "whole segment"),
            ("/**/x", "last segment"),
            ("/a/**/", "last segment"),
            ("/a/***", "whole segment"),
            ("/a//b", "empty segment"),
            ("//a", "empty segment"),
            ("/a/./b", "`.` or `..`"),
            ("/a/..", "`.` or `..`"),
            ("/a?b", "no `?`"),
            ("/a#b", "no `?`"),
            ("/a%2Fb", "`%`"),
            ("/a b", "letters, digits"),
            ("/a\\b", "letters, digits"),
            ("/\u{e9}", "letters, digits"),
            ("/a=b", "not a path segment"),
            ("/a,b", "not a path segment"),
        ] {
            let error = Pattern::parse(text).expect_err(text);
            assert!(error.contains(needle), "{text:?}: {error}");
        }
        assert!(Pattern::parse(&format!("/{}", "a".repeat(MAX_LEN))).is_err());
    }

    #[test]
    fn case_is_significant_unless_a_deny_rule_folds_it() {
        let pattern = p("/Admin/**");
        assert!(pattern.matches("/Admin/x") && !pattern.matches("/admin/x"));
        assert!(pattern.matches_ignore_case("/aDMIN/x") && !pattern.matches_ignore_case("/administrator"));
    }

    #[test]
    fn literals_and_everything_are_recognised() {
        assert!(p("/a/b").is_literal() && p("/").is_literal() && p("/a/").is_literal());
        assert!(!p("/a/*").is_literal() && !p("/a/**").is_literal());
        assert!(p("/**").is_everything() && !p("/a/**").is_everything());
    }

    /// `covers` is the set relation on what the patterns match, checked against every path of a small universe.
    #[test]
    fn covers_agrees_with_matching_on_every_path_of_a_small_universe() {
        let names = ["a", "b", "c"];
        let mut paths = vec!["/".to_owned()];
        let mut frontier = vec![String::new()];
        for _ in 0..4 {
            let mut next = Vec::new();
            for base in &frontier {
                for name in names {
                    let path = format!("{base}/{name}");
                    paths.push(path.clone());
                    paths.push(format!("{path}/"));
                    next.push(path);
                }
            }
            frontier = next;
        }
        let parts = ["a", "b", "*"];
        let mut patterns = vec!["/".to_owned(), "/**".to_owned()];
        let mut level = vec![String::new()];
        for _ in 0..3 {
            let mut next = Vec::new();
            for base in &level {
                for part in parts {
                    let text = format!("{base}/{part}");
                    patterns.push(text.clone());
                    patterns.push(format!("{text}/"));
                    patterns.push(format!("{text}/**"));
                    next.push(text);
                }
            }
            level = next;
        }
        let patterns: Vec<Pattern> = patterns.iter().map(|t| p(t)).collect();
        assert!(patterns.len() > 100 && paths.len() > 200);
        for s in &patterns {
            for o in &patterns {
                let subset = paths.iter().all(|path| !o.matches(path) || s.matches(path));
                assert_eq!(s.covers(o), subset, "{s} covers {o}");
            }
        }
    }
}
