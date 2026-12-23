//! Human-friendly formatting helpers.

fn scaled(n: f64, base: f64, units: &[&str]) -> String {
    let mut v = n.max(0.0);
    let mut i = 0;
    while v >= base && i < units.len() - 1 {
        v /= base;
        i += 1;
    }
    if i == 0 {
        format!("{} {}", v as u64, units[0])
    } else if v >= 100.0 {
        format!("{:.0} {}", v, units[i])
    } else if v >= 10.0 {
        format!("{:.1} {}", v, units[i])
    } else {
        format!("{:.2} {}", v, units[i])
    }
}

/// Decimal units, like `docker images`.
pub fn bytes_si(n: f64) -> String {
    scaled(n, 1000.0, &["B", "kB", "MB", "GB", "TB", "PB"])
}

/// Binary units, like `docker stats`.
pub fn bytes_iec(n: f64) -> String {
    scaled(n, 1024.0, &["B", "KiB", "MiB", "GiB", "TiB", "PiB"])
}

pub fn rate(bps: f64) -> String {
    format!("{}/s", bytes_si(bps))
}

/// "1 container", "3 containers".
pub fn count(n: u64, noun: &str) -> String {
    if n == 1 {
        format!("1 {noun}")
    } else {
        format!("{n} {noun}s")
    }
}

pub fn percent(p: f64) -> String {
    if p >= 100.0 {
        format!("{:.0}%", p)
    } else if p >= 10.0 {
        format!("{:.1}%", p)
    } else {
        format!("{:.2}%", p)
    }
}

/// "850 ms", "3.2 s", "2 min 05 s".
pub fn duration_ms(ms: u64) -> String {
    if ms < 1000 {
        format!("{ms} ms")
    } else if ms < 60_000 {
        format!("{:.1} s", ms as f64 / 1000.0)
    } else {
        format!("{} min {:02} s", ms / 60_000, (ms % 60_000) / 1000)
    }
}

pub fn now_ms() -> f64 {
    js_sys::Date::now()
}

pub fn parse_ms(s: &str) -> Option<f64> {
    let ms = js_sys::Date::parse(s);
    if ms.is_nan() || s.starts_with("0001-") {
        None
    } else {
        Some(ms)
    }
}

fn ago_from_secs(diff: f64) -> String {
    let d = diff.max(0.0);
    if d < 5.0 {
        "just now".to_string()
    } else if d < 60.0 {
        format!("{}s ago", d as u64)
    } else if d < 3600.0 {
        format!("{}m ago", (d / 60.0) as u64)
    } else if d < 86400.0 {
        format!("{}h ago", (d / 3600.0) as u64)
    } else if d < 86400.0 * 45.0 {
        format!("{}d ago", (d / 86400.0) as u64)
    } else {
        format!("{}mo ago", (d / 86400.0 / 30.0) as u64)
    }
}

pub fn ago_unix(ts: i64) -> String {
    if ts <= 0 {
        return "—".to_string();
    }
    ago_from_secs(now_ms() / 1000.0 - ts as f64)
}

pub fn ago_ms(ts_ms: f64) -> String {
    ago_from_secs((now_ms() - ts_ms) / 1000.0)
}

pub fn ago_iso(s: &str) -> String {
    parse_ms(s).map(ago_ms).unwrap_or_else(|| "—".to_string())
}

pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(c),
        }
    }
    out
}

#[derive(Default, Clone)]
struct AnsiStyle {
    fg: Option<u8>,
    bold: bool,
    dim: bool,
}

fn flush(out: &mut String, text: &mut String, style: &AnsiStyle) {
    if text.is_empty() {
        return;
    }
    let escaped = html_escape(text);
    text.clear();
    if style.fg.is_none() && !style.bold && !style.dim {
        out.push_str(&escaped);
        return;
    }
    let mut class = String::new();
    if let Some(fg) = style.fg {
        class.push_str(&format!("ansi-{fg} "));
    }
    if style.bold {
        class.push_str("ansi-b ");
    }
    if style.dim {
        class.push_str("ansi-d ");
    }
    out.push_str(&format!("<span class=\"{}\">{escaped}</span>", class.trim_end()));
}

/// Converts a log line with ANSI colour codes to safe HTML.
pub fn ansi_to_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    let mut text = String::new();
    let mut style = AnsiStyle::default();
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            let mut params = String::new();
            let mut last = None;
            for n in chars.by_ref() {
                if n.is_ascii_digit() || n == ';' {
                    params.push(n);
                } else {
                    last = Some(n);
                    break;
                }
            }
            if last == Some('m') {
                flush(&mut out, &mut text, &style);
                let codes: Vec<u32> = if params.is_empty() {
                    vec![0]
                } else {
                    params.split(';').map(|p| p.parse().unwrap_or(0)).collect()
                };
                let mut i = 0;
                while i < codes.len() {
                    match codes[i] {
                        0 => style = AnsiStyle::default(),
                        1 => style.bold = true,
                        2 => style.dim = true,
                        22 => {
                            style.bold = false;
                            style.dim = false;
                        }
                        30..=37 | 90..=97 => style.fg = Some(codes[i] as u8),
                        39 => style.fg = None,
                        38 => {
                            i += match codes.get(i + 1) {
                                Some(5) => 2,
                                Some(2) => 4,
                                _ => 0,
                            };
                        }
                        _ => {}
                    }
                    i += 1;
                }
            }
        } else if c != '\u{1b}' {
            text.push(c);
        }
    }
    flush(&mut out, &mut text, &style);
    out
}
