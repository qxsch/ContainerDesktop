//! A small Markdown reader for release notes: headings, lists, paragraphs, bold, code and links.
//! Everything becomes text nodes, so the notes cannot add markup or scripts to the window, and
//! links open in the browser.

use leptos::prelude::*;

#[derive(Debug, Clone, PartialEq)]
pub enum Inline {
    Text(String),
    Strong(String),
    Code(String),
    Link { text: String, url: String },
}

#[derive(Debug, Clone, PartialEq)]
pub enum Block {
    Heading(Vec<Inline>),
    /// A list item, `marker` is "1." for numbered lists and `None` for bullets.
    Item { depth: usize, marker: Option<String>, text: Vec<Inline> },
    Para(Vec<Inline>),
}

fn heading(text: &str) -> Option<&str> {
    let hashes = text.chars().take_while(|c| *c == '#').count();
    if !(1..=6).contains(&hashes) {
        return None;
    }
    text[hashes..].strip_prefix(' ').map(str::trim)
}

fn list_item(text: &str) -> Option<(Option<String>, &str)> {
    for bullet in ["- ", "* ", "+ "] {
        if let Some(rest) = text.strip_prefix(bullet) {
            return Some((None, rest.trim_start()));
        }
    }
    let digits = text.chars().take_while(|c| c.is_ascii_digit()).count();
    if (1..=3).contains(&digits) {
        if let Some(rest) = text[digits..].strip_prefix(". ") {
            return Some((Some(text[..=digits].to_string()), rest.trim_start()));
        }
    }
    None
}

pub fn parse(markdown: &str) -> Vec<Block> {
    enum Raw {
        Heading(String),
        Item(usize, Option<String>, String),
        Para(String),
    }
    let mut raw: Vec<Raw> = Vec::new();
    // Whether the next plain line continues the last paragraph or list item.
    let mut open = false;
    for line in markdown.lines() {
        let indent: usize = line.chars().take_while(|c| c.is_whitespace()).map(|c| if c == '\t' { 4 } else { 1 }).sum();
        let text = line.trim();
        let rule = text.len() >= 3 && text.chars().all(|c| matches!(c, '-' | '*' | '_'));
        if text.is_empty() || rule || text.starts_with("<!--") {
            open = false;
        } else if let Some(title) = heading(text) {
            raw.push(Raw::Heading(title.to_string()));
            open = false;
        } else if let Some((marker, rest)) = list_item(text) {
            raw.push(Raw::Item(indent / 2, marker, rest.to_string()));
            open = true;
        } else {
            match raw.last_mut() {
                Some(Raw::Para(prev)) | Some(Raw::Item(_, _, prev)) if open => {
                    prev.push(' ');
                    prev.push_str(text);
                }
                _ => {
                    raw.push(Raw::Para(text.to_string()));
                    open = true;
                }
            }
        }
    }
    raw.into_iter()
        .map(|r| match r {
            Raw::Heading(t) => Block::Heading(inline(&t)),
            Raw::Item(depth, marker, t) => Block::Item { depth, marker, text: inline(&t) },
            Raw::Para(t) => Block::Para(inline(&t)),
        })
        .collect()
}

pub fn inline(text: &str) -> Vec<Inline> {
    let mut out = Vec::new();
    let mut plain = String::new();
    let flush = |plain: &mut String, out: &mut Vec<Inline>| {
        if !plain.is_empty() {
            out.push(Inline::Text(std::mem::take(plain)));
        }
    };
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        if let Some(after) = rest.strip_prefix("**") {
            if let Some(end) = after.find("**").filter(|end| *end > 0) {
                flush(&mut plain, &mut out);
                out.push(Inline::Strong(after[..end].to_string()));
                rest = &after[end + 2..];
                continue;
            }
        }
        if let Some(after) = rest.strip_prefix('`') {
            if let Some(end) = after.find('`').filter(|end| *end > 0) {
                flush(&mut plain, &mut out);
                out.push(Inline::Code(after[..end].to_string()));
                rest = &after[end + 1..];
                continue;
            }
        }
        if let Some(after) = rest.strip_prefix('[') {
            if let Some(close) = after.find("](") {
                let label = &after[..close];
                if let Some(end) = after[close + 2..].find(')').filter(|_| !label.contains('[')) {
                    flush(&mut plain, &mut out);
                    let url = after[close + 2..close + 2 + end].trim().to_string();
                    out.push(Inline::Link { text: label.replace("**", "").replace('`', ""), url });
                    rest = &after[close + 3 + end..];
                    continue;
                }
            }
        }
        if rest.starts_with("https://") || rest.starts_with("http://") {
            let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
            let url = rest[..end].trim_end_matches(['.', ',', ';', ':', ')', '!', '?']);
            flush(&mut plain, &mut out);
            out.push(Inline::Link { text: url.to_string(), url: url.to_string() });
            rest = &rest[url.len()..];
            continue;
        }
        plain.push(c);
        rest = &rest[c.len_utf8()..];
    }
    flush(&mut plain, &mut out);
    out
}

fn inlines(parts: Vec<Inline>) -> impl IntoView {
    parts
        .into_iter()
        .map(|part| match part {
            Inline::Text(text) => text.into_any(),
            Inline::Strong(text) => view! { <strong>{text}</strong> }.into_any(),
            Inline::Code(text) => view! { <code>{text}</code> }.into_any(),
            Inline::Link { text, url } if url.starts_with("https://") || url.starts_with("http://") => view! {
                <a href="#" title=url.clone() on:click=move |ev| {
                    ev.prevent_default();
                    let url = url.clone();
                    leptos::task::spawn_local(async move {
                        let _ = crate::api::open_url(&url).await;
                    });
                }>{text}</a>
            }
            .into_any(),
            Inline::Link { text, .. } => text.into_any(),
        })
        .collect_view()
}

pub fn render(markdown: &str) -> impl IntoView {
    let blocks = parse(markdown)
        .into_iter()
        .map(|block| match block {
            Block::Heading(text) => view! { <h4>{inlines(text)}</h4> }.into_any(),
            Block::Para(text) => view! { <p>{inlines(text)}</p> }.into_any(),
            Block::Item { depth, marker, text } => view! {
                <div class="md-li" style=format!("--depth:{}", depth.min(4))>
                    <span class="md-marker">{marker.unwrap_or_else(|| "•".to_string())}</span>
                    <span>{inlines(text)}</span>
                </div>
            }
            .into_any(),
        })
        .collect_view();
    view! { <div class="md">{blocks}</div> }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(s: &str) -> Inline {
        Inline::Text(s.to_string())
    }

    #[test]
    fn reads_headings_lists_and_paragraphs() {
        let md = "## Container Desktop 0.5.1\n\nA fix release\nfor two things.\n\n### Fixed\n\n- **No console.** Only the app\n  window opens.\n  - nested\n1. first\n#hashtag stays text\n\n---\n<!-- comment -->";
        assert_eq!(
            parse(md),
            vec![
                Block::Heading(vec![text("Container Desktop 0.5.1")]),
                Block::Para(vec![text("A fix release for two things.")]),
                Block::Heading(vec![text("Fixed")]),
                Block::Item { depth: 0, marker: None, text: vec![Inline::Strong("No console.".into()), text(" Only the app window opens.")] },
                Block::Item { depth: 1, marker: None, text: vec![text("nested")] },
                Block::Item { depth: 0, marker: Some("1.".into()), text: vec![text("first #hashtag stays text")] },
            ]
        );
    }

    #[test]
    fn reads_bold_code_and_links() {
        assert_eq!(
            inline("Run `msiexec` from [the **release**](https://github.com/x) or https://example.com/a."),
            vec![
                text("Run "),
                Inline::Code("msiexec".into()),
                text(" from "),
                Inline::Link { text: "the release".into(), url: "https://github.com/x".into() },
                text(" or "),
                Inline::Link { text: "https://example.com/a".into(), url: "https://example.com/a".into() },
                text("."),
            ]
        );
        assert_eq!(inline("a ** b and `c"), vec![text("a ** b and `c")]);
        assert_eq!(inline("<script>alert(1)</script>"), vec![text("<script>alert(1)</script>")]);
    }
}
