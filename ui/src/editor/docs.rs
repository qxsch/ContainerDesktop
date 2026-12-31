//! A text of several YAML documents, cut at its `---` lines, the way `kubectl apply -f -` reads it.
//!
//! A document knows where it starts in the whole text, so that a problem found in it is shown on the right line.

/// One document of a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Doc<'a> {
    /// What the document says, without the marker that opens it. What follows the marker on its own line is kept, so
    /// the first line of `text` is the line of the marker.
    pub text: &'a str,
    /// The byte of the whole text where `text` starts.
    pub start: usize,
    /// The line of the whole text where `text` starts, counted from 1.
    pub line: usize,
}

impl Doc<'_> {
    /// The byte of the whole text where `text` ends.
    pub fn end(&self) -> usize {
        self.start + self.text.len()
    }

    /// Whether nothing but blanks and comments is written in it, as between two markers in a row.
    pub fn is_blank(&self) -> bool {
        self.text.lines().all(|line| {
            let code = line.trim();
            code.is_empty() || code.starts_with('#')
        })
    }
}

/// Whether a line starts a document (`---`) or ends one (`...`): three characters at its start, alone or followed by a blank.
fn is_marker(line: &str) -> bool {
    (line.starts_with("---") || line.starts_with("...")) && line[3..].chars().next().is_none_or(|c| matches!(c, ' ' | '\t' | '\r' | '\n'))
}

/// The documents of `text`, in order. A text without markers is one document; a marker on the first line leaves a blank
/// one before it.
pub fn split(text: &str) -> Vec<Doc<'_>> {
    let mut docs = Vec::new();
    let (mut start, mut first, mut offset, mut number) = (0, 1, 0, 1);
    for line in text.split_inclusive('\n') {
        if is_marker(line) {
            docs.push(Doc { text: &text[start..offset], start, line: first });
            start = offset + 3;
            first = number;
        }
        offset += line.len();
        number += 1;
    }
    docs.push(Doc { text: &text[start..], start, line: first });
    docs
}

/// The document that holds the byte `caret`. A caret on a marker line is in none: what is typed there is not a part of
/// any document's structure.
pub fn at(text: &str, caret: usize) -> Option<Doc<'_>> {
    let before = text.get(..caret)?;
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    if is_marker(&text[line_start..]) {
        return None;
    }
    split(text).into_iter().find(|doc| doc.start <= caret && caret <= doc.end())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts(text: &str) -> Vec<(&str, usize, usize)> {
        split(text).into_iter().map(|d| (d.text, d.start, d.line)).collect()
    }

    #[test]
    fn a_text_without_markers_is_one_document() {
        assert_eq!(parts(""), [("", 0, 1)]);
        assert_eq!(parts("a: 1\nb: 2\n"), [("a: 1\nb: 2\n", 0, 1)]);
    }

    #[test]
    fn markers_cut_the_text_and_each_document_knows_its_line() {
        assert_eq!(parts("a: 1\n---\nb: 2\n"), [("a: 1\n", 0, 1), ("\nb: 2\n", 8, 2)]);
        // A marker first leaves a blank document before it, and documents that follow count their lines on.
        let found = parts("---\na: 1\n---\n---\nb: 2");
        assert_eq!(found.len(), 4);
        assert_eq!(found[0], ("", 0, 1));
        assert_eq!(found[1], ("\na: 1\n", 3, 1));
        assert_eq!(found[2], ("\n", 12, 3));
        assert_eq!(found[3], ("\nb: 2", 16, 4));
        // The text of each document starts where its marker ends.
        let text = "---\na: 1\n---\n---\nb: 2";
        assert!(split(text).iter().all(|d| &text[d.start..d.end()] == d.text));
    }

    #[test]
    fn what_follows_a_marker_stays_in_its_document() {
        let found = split("a: 1\n--- # second\nb: 2\n...\nc: 3\n");
        assert_eq!(found.len(), 3);
        assert_eq!(found[1].text, " # second\nb: 2\n");
        assert_eq!(found[1].line, 2);
        assert_eq!(found[2].text, "\nc: 3\n");
        // Three dashes that are not alone are the start of a value, and a marker needs the start of the line.
        assert_eq!(split("a: ---\nb: ----\n  ---\n---x\n").len(), 1);
    }

    #[test]
    fn carriage_returns_do_not_hide_a_marker() {
        assert_eq!(split("a: 1\r\n---\r\nb: 2\r\n").len(), 2);
    }

    #[test]
    fn blank_documents_are_told_from_the_ones_with_content() {
        let found = split("---\n# only a note\n---\nkind: Pod\n");
        assert_eq!(found.iter().map(Doc::is_blank).collect::<Vec<_>>(), [true, true, false]);
    }

    #[test]
    fn the_caret_belongs_to_the_document_it_is_in() {
        let text = "a: 1\n---\nb: 2\n";
        assert_eq!(at(text, 2).map(|d| d.line), Some(1));
        assert_eq!(at(text, 10).map(|d| d.line), Some(2));
        assert_eq!(at(text, text.len()).map(|d| d.line), Some(2));
        // On a marker line, before or after the dashes, it is in no document.
        assert_eq!(at(text, 5), None);
        assert_eq!(at(text, 7), None);
        assert_eq!(at(text, 8), None);
        // The start of the next line belongs to the document it opens.
        assert_eq!(at(text, 9).map(|d| d.line), Some(2));
        assert_eq!(at(text, 99), None);
    }
}
