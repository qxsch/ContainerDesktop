//! Tiny SVG chart generators. Charts are plain strings rendered with `inner_html`, drawn in a
//! stretched viewBox; strokes use `vector-effect: non-scaling-stroke` to stay crisp.

pub const PALETTE: [&str; 7] = [
    "var(--chart-1)",
    "var(--chart-2)",
    "var(--chart-3)",
    "var(--chart-4)",
    "var(--chart-5)",
    "var(--chart-6)",
    "var(--chart-7)",
];
pub const OTHER: &str = "var(--chart-other)";

pub fn color(i: usize) -> &'static str {
    PALETTE[i % PALETTE.len()]
}

/// Rounds a maximum up to a "nice" axis value (1, 2, 2.5, 5, 10 × 10^k).
pub fn nice_max(v: f64) -> f64 {
    if v <= 0.0 {
        return 1.0;
    }
    let target = v * 1.12;
    let exp = target.log10().floor();
    let base = 10f64.powf(exp);
    let frac = target / base;
    let nice = if frac <= 1.0 {
        1.0
    } else if frac <= 2.0 {
        2.0
    } else if frac <= 2.5 {
        2.5
    } else if frac <= 5.0 {
        5.0
    } else {
        10.0
    };
    nice * base
}

fn x_at(i: usize, n: usize, width: f64, window: usize) -> f64 {
    let offset = window.saturating_sub(n);
    (offset + i) as f64 / (window.saturating_sub(1).max(1)) as f64 * width
}

/// A filled sparkline. `values` is right-aligned inside `window` slots.
pub fn sparkline(values: &[f64], max: Option<f64>, window: usize) -> String {
    let n = values.len();
    if n < 2 {
        return "<svg viewBox='0 0 100 30' preserveAspectRatio='none'></svg>".to_string();
    }
    let top = max.unwrap_or_else(|| nice_max(values.iter().cloned().fold(0.0, f64::max)));
    let top = if top <= 0.0 { 1.0 } else { top };
    let pts: Vec<(f64, f64)> = values
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let x = x_at(i, n, 100.0, window);
            let y = 28.0 - (v / top).clamp(0.0, 1.0) * 26.0;
            (x, y)
        })
        .collect();
    let line: String = pts.iter().map(|(x, y)| format!("{x:.2},{y:.2} ")).collect();
    let first = pts.first().map(|p| p.0).unwrap_or(0.0);
    let last = pts.last().map(|p| p.0).unwrap_or(100.0);
    format!(
        "<svg viewBox='0 0 100 30' preserveAspectRatio='none'>\
         <polygon points='{first:.2},30 {line}{last:.2},30' fill='currentColor' fill-opacity='.16'/>\
         <polyline points='{line}' fill='none' stroke='currentColor' stroke-width='1.6' \
         stroke-linejoin='round' vector-effect='non-scaling-stroke'/></svg>"
    )
}

pub struct Series {
    pub color: String,
    pub values: Vec<f64>,
}

fn grid(rows: usize) -> String {
    (0..=rows)
        .map(|i| {
            let y = i as f64 / rows as f64 * 300.0;
            format!(
                "<line x1='0' x2='1000' y1='{y:.1}' y2='{y:.1}' stroke='var(--grid)' \
                 stroke-width='1' vector-effect='non-scaling-stroke' {}/>",
                if i == rows { "" } else { "stroke-dasharray='3 5'" }
            )
        })
        .collect()
}

/// Stacked area chart over `window` time slots, right-aligned.
pub fn stacked_area(series: &[Series], ymax: f64, window: usize) -> String {
    let ymax = if ymax <= 0.0 { 1.0 } else { ymax };
    let n = series.iter().map(|s| s.values.len()).max().unwrap_or(0);
    let mut out = format!("<svg viewBox='0 0 1000 300' preserveAspectRatio='none'>{}", grid(4));
    if n >= 2 {
        let mut base = vec![0.0f64; n];
        for s in series {
            let offset = n - s.values.len();
            let mut tops = base.clone();
            for (i, v) in s.values.iter().enumerate() {
                tops[offset + i] += v.max(0.0);
            }
            let to_y = |v: f64| 300.0 - (v / ymax).clamp(0.0, 1.0) * 300.0;
            let upper: String = tops
                .iter()
                .enumerate()
                .map(|(i, v)| format!("{:.1},{:.1} ", x_at(i, n, 1000.0, window), to_y(*v)))
                .collect();
            let lower: String = base
                .iter()
                .enumerate()
                .rev()
                .map(|(i, v)| format!("{:.1},{:.1} ", x_at(i, n, 1000.0, window), to_y(*v)))
                .collect();
            out.push_str(&format!(
                "<polygon points='{upper}{lower}' fill='{c}' fill-opacity='.30'/>\
                 <polyline points='{upper}' fill='none' stroke='{c}' stroke-width='1.6' \
                 stroke-linejoin='round' vector-effect='non-scaling-stroke'/>",
                c = s.color
            ));
            base = tops;
        }
    }
    out.push_str("</svg>");
    out
}

/// Multi-line chart (not stacked) with a soft fill under the first series.
pub fn lines(series: &[Series], ymax: f64, window: usize) -> String {
    let ymax = if ymax <= 0.0 { 1.0 } else { ymax };
    let mut out = format!("<svg viewBox='0 0 1000 300' preserveAspectRatio='none'>{}", grid(4));
    for (idx, s) in series.iter().enumerate() {
        let n = s.values.len();
        if n < 2 {
            continue;
        }
        let pts: String = s
            .values
            .iter()
            .enumerate()
            .map(|(i, v)| {
                let y = 300.0 - (v / ymax).clamp(0.0, 1.0) * 300.0;
                format!("{:.1},{:.1} ", x_at(i, n, 1000.0, window), y)
            })
            .collect();
        if idx == 0 {
            let first = x_at(0, n, 1000.0, window);
            let last = x_at(n - 1, n, 1000.0, window);
            out.push_str(&format!(
                "<polygon points='{first:.1},300 {pts}{last:.1},300' fill='{c}' fill-opacity='.14'/>",
                c = s.color
            ));
        }
        out.push_str(&format!(
            "<polyline points='{pts}' fill='none' stroke='{c}' stroke-width='1.8' \
             stroke-linejoin='round' vector-effect='non-scaling-stroke'/>",
            c = s.color
        ));
    }
    out.push_str("</svg>");
    out
}
