//! A small regular expression matcher for the patterns of the schemas: literals, `.`, classes, groups, `|`, the
//! repeats `*`, `+`, `?` and `{n,m}`, and the anchors. Like a JSON Schema pattern, it matches wherever it is found.
//!
//! The matcher follows the set of positions that the pattern can have reached, so it never backtracks.
use std::collections::BTreeSet;

enum Atom {
    Char(char),
    Any,
    Class { negated: bool, ranges: Vec<(char, char)> },
    Start,
    End,
    Group(Vec<Vec<Piece>>),
}

struct Piece {
    atom: Atom,
    min: usize,
    max: usize,
}

pub struct Pattern {
    alternatives: Vec<Vec<Piece>>,
}

const WORD: [(char, char); 4] = [('a', 'z'), ('A', 'Z'), ('0', '9'), ('_', '_')];
const SPACE: [(char, char); 2] = [(' ', ' '), ('\t', '\r')];
const DIGIT: [(char, char); 1] = [('0', '9')];

struct Parser {
    chars: Vec<char>,
    at: usize,
}

impl Parser {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.at).copied()
    }

    fn next(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.at += 1;
        Some(c)
    }

    /// The alternatives up to the end of the pattern, or up to the `)` that closes a group.
    fn alternatives(&mut self, nested: bool) -> Option<Vec<Vec<Piece>>> {
        let mut all: Vec<Vec<Piece>> = vec![Vec::new()];
        loop {
            match self.peek() {
                None if nested => return None,
                None => return Some(all),
                Some(')') if nested => {
                    self.at += 1;
                    return Some(all);
                }
                Some(')') => return None,
                Some('|') => {
                    self.at += 1;
                    all.push(Vec::new());
                }
                Some(_) => {
                    let atom = self.atom()?;
                    let (min, max) = self.repeat()?;
                    all.last_mut()?.push(Piece { atom, min, max });
                }
            }
        }
    }

    fn atom(&mut self) -> Option<Atom> {
        Some(match self.next()? {
            '.' => Atom::Any,
            '^' => Atom::Start,
            '$' => Atom::End,
            '(' => {
                if self.chars[self.at..].starts_with(&['?', ':']) {
                    self.at += 2;
                }
                Atom::Group(self.alternatives(true)?)
            }
            '[' => self.class()?,
            '\\' => self.escape()?,
            '*' | '+' | '?' => return None,
            c => Atom::Char(c),
        })
    }

    fn escape(&mut self) -> Option<Atom> {
        let class = |negated: bool, ranges: &[(char, char)]| Atom::Class { negated, ranges: ranges.to_vec() };
        Some(match self.next()? {
            'd' => class(false, &DIGIT),
            'D' => class(true, &DIGIT),
            'w' => class(false, &WORD),
            'W' => class(true, &WORD),
            's' => class(false, &SPACE),
            'S' => class(true, &SPACE),
            'n' => Atom::Char('\n'),
            't' => Atom::Char('\t'),
            c => Atom::Char(c),
        })
    }

    fn class(&mut self) -> Option<Atom> {
        let negated = self.peek() == Some('^');
        if negated {
            self.at += 1;
        }
        let mut ranges = Vec::new();
        loop {
            let c = self.next()?;
            if c == ']' {
                break;
            }
            let low = if c == '\\' {
                match self.next()? {
                    'd' => {
                        ranges.extend(DIGIT);
                        continue;
                    }
                    'w' => {
                        ranges.extend(WORD);
                        continue;
                    }
                    's' => {
                        ranges.extend(SPACE);
                        continue;
                    }
                    'n' => '\n',
                    't' => '\t',
                    other => other,
                }
            } else {
                c
            };
            // A dash between two characters makes a range; a dash before the `]` is a dash.
            if self.peek() == Some('-') && self.chars.get(self.at + 1).is_some_and(|c| *c != ']') {
                self.at += 1;
                let mut high = self.next()?;
                if high == '\\' {
                    high = self.next()?;
                }
                ranges.push((low, high));
            } else {
                ranges.push((low, low));
            }
        }
        Some(Atom::Class { negated, ranges })
    }

    fn repeat(&mut self) -> Option<(usize, usize)> {
        let range = match self.peek() {
            Some('*') => (0, usize::MAX),
            Some('+') => (1, usize::MAX),
            Some('?') => (0, 1),
            Some('{') => return self.braces(),
            _ => return Some((1, 1)),
        };
        self.at += 1;
        // A lazy repeat finds the same matches when all that is asked is whether there is one.
        if self.peek() == Some('?') {
            self.at += 1;
        }
        Some(range)
    }

    /// `{n}`, `{n,}` or `{n,m}`.
    fn braces(&mut self) -> Option<(usize, usize)> {
        let close = self.chars[self.at..].iter().position(|c| *c == '}')? + self.at;
        let body: String = self.chars[self.at + 1..close].iter().collect();
        self.at = close + 1;
        match body.split_once(',') {
            None => {
                let n = body.trim().parse().ok()?;
                Some((n, n))
            }
            Some((low, high)) if high.trim().is_empty() => Some((low.trim().parse().ok()?, usize::MAX)),
            Some((low, high)) => Some((low.trim().parse().ok()?, high.trim().parse().ok()?)),
        }
    }
}

/// The positions after one match of `atom` at `at`.
fn once(atom: &Atom, text: &[char], at: usize) -> BTreeSet<usize> {
    let mut out = BTreeSet::new();
    let here = text.get(at).copied();
    match atom {
        Atom::Char(want) => {
            if here == Some(*want) {
                out.insert(at + 1);
            }
        }
        Atom::Any => {
            if here.is_some_and(|c| c != '\n') {
                out.insert(at + 1);
            }
        }
        Atom::Class { negated, ranges } => {
            if let Some(c) = here {
                if ranges.iter().any(|(low, high)| (*low..=*high).contains(&c)) != *negated {
                    out.insert(at + 1);
                }
            }
        }
        Atom::Start => {
            if at == 0 {
                out.insert(at);
            }
        }
        Atom::End => {
            if at == text.len() {
                out.insert(at);
            }
        }
        Atom::Group(alternatives) => out = run(alternatives, text, &BTreeSet::from([at])),
    }
    out
}

/// The positions after `piece`, repeated as often as it allows, from any of the positions in `from`.
fn repeat(piece: &Piece, text: &[char], from: &BTreeSet<usize>) -> BTreeSet<usize> {
    let mut reached = BTreeSet::new();
    if piece.min == 0 {
        reached.extend(from.iter().copied());
    }
    let mut current = from.clone();
    // Every repeat of a piece that consumes text moves on, so this many is all there can be.
    let most = piece.max.min(text.len().max(piece.min) + 1);
    for count in 1..=most {
        let mut next = BTreeSet::new();
        for &at in &current {
            next.extend(once(&piece.atom, text, at));
        }
        if next.is_empty() {
            break;
        }
        if count >= piece.min {
            reached.extend(next.iter().copied());
        }
        current = next;
    }
    reached
}

fn run(alternatives: &[Vec<Piece>], text: &[char], from: &BTreeSet<usize>) -> BTreeSet<usize> {
    let mut out = BTreeSet::new();
    for sequence in alternatives {
        let mut current = from.clone();
        for piece in sequence {
            current = repeat(piece, text, &current);
            if current.is_empty() {
                break;
            }
        }
        out.extend(current);
    }
    out
}

impl Pattern {
    /// `None` for a pattern that uses syntax this matcher does not know; the caller then accepts anything.
    pub fn new(source: &str) -> Option<Self> {
        let mut parser = Parser { chars: source.chars().collect(), at: 0 };
        let alternatives = parser.alternatives(false)?;
        Some(Self { alternatives })
    }

    pub fn is_match(&self, text: &str) -> bool {
        let text: Vec<char> = text.chars().collect();
        (0..=text.len()).any(|start| !run(&self.alternatives, &text, &BTreeSet::from([start])).is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(pattern: &str, text: &str) -> bool {
        Pattern::new(pattern).unwrap_or_else(|| panic!("{pattern} parses")).is_match(text)
    }

    #[test]
    fn the_patterns_of_the_schemas_match_what_they_should() {
        assert!(matches("^x-", "x-extra"));
        assert!(!matches("^x-", "extra-x-"));
        assert!(matches("^[a-zA-Z0-9._-]+$", "web-1.db_2"));
        assert!(!matches("^[a-zA-Z0-9._-]+$", "my service"));
        assert!(!matches("^[a-zA-Z0-9._-]+$", ""));
        assert!(matches("^.+$", "anything"));
        assert!(!matches("^.+$", ""));
        assert!(matches(".+", "a"));
        assert!(matches("^[a-z]+$", "nofile"));
        assert!(!matches("^[a-z]+$", "noFile"));
    }

    #[test]
    fn an_unanchored_pattern_matches_wherever_it_is_found() {
        assert!(matches("[a-zA-Z0-9][a-zA-Z0-9_.-]+", "my-container"));
        assert!(!matches("[a-zA-Z0-9][a-zA-Z0-9_.-]+", "-"));
        assert!(matches("b+", "aabbb"));
        assert!(!matches("^b+", "aabbb"));
    }

    #[test]
    fn groups_alternatives_and_nested_repeats() {
        let pull = "^(always|never|build|if_not_present|missing|refresh|daily|weekly|every_([0-9]+[wdhms])+)$";
        for ok in ["always", "never", "if_not_present", "every_5m", "every_1h30m"] {
            assert!(matches(pull, ok), "{ok}");
        }
        for bad in ["alwayss", "every_5", "every_", "sometimes", ""] {
            assert!(!matches(pull, bad), "{bad}");
        }
    }

    #[test]
    fn counted_repeats_escapes_and_empty_matches() {
        assert!(matches("^a{2,3}$", "aaa"));
        assert!(!matches("^a{2,3}$", "aaaa"));
        assert!(matches("^a{2}$", "aa"));
        assert!(matches("^a{2,}$", "aaaaa"));
        assert!(matches("^\\d+\\.\\d+$", "1.25"));
        assert!(!matches("^\\d+\\.\\d+$", "1x25"));
        assert!(matches("^(a?)+$", "aaa"));
        assert!(matches("^[^0-9]+$", "abc"));
        assert!(!matches("^[^0-9]+$", "ab1"));
    }

    #[test]
    fn unknown_syntax_does_not_parse() {
        assert!(Pattern::new("(unclosed").is_none());
        assert!(Pattern::new("*star").is_none());
        assert!(Pattern::new("extra)").is_none());
    }
}
