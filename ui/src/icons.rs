//! Inline SVG icon set (24x24, stroke based).

pub fn inner(name: &str) -> &'static str {
    match name {
        "dashboard" => "<rect x='3.5' y='3.5' width='7.5' height='9.5' rx='2'/><rect x='13' y='3.5' width='7.5' height='5.5' rx='2'/><rect x='13' y='11' width='7.5' height='9.5' rx='2'/><rect x='3.5' y='15' width='7.5' height='5.5' rx='2'/>",
        "box" => "<path d='M12 3l8 4.5v9L12 21l-8-4.5v-9z'/><path d='M12 12l8-4.5M12 12v9M12 12L4 7.5'/>",
        "layers" => "<path d='M12 3l9 5-9 5-9-5z'/><path d='M3 12.5l9 5 9-5'/><path d='M3 16.5l9 5 9-5' opacity='.55'/>",
        "database" => "<ellipse cx='12' cy='5.5' rx='8' ry='3'/><path d='M4 5.5v6.5c0 1.7 3.6 3 8 3s8-1.3 8-3V5.5'/><path d='M4 12v6.5c0 1.7 3.6 3 8 3s8-1.3 8-3V12'/>",
        "network" => "<circle cx='12' cy='5' r='2.2'/><circle cx='5' cy='19' r='2.2'/><circle cx='19' cy='19' r='2.2'/><path d='M12 7.2v4.3M12 11.5l-6 5.5M12 11.5l6 5.5'/>",
        "hammer" => "<path d='M14.5 4.5l5 5-3 3-5-5z'/><path d='M12.5 9.5L5 17l2 2 7.5-7.5'/><path d='M4 21h6'/>",
        "sliders" => "<path d='M4 7h8M16 7h4M4 12h3M11 12h9M4 17h10M18 17h2'/><circle cx='14' cy='7' r='2'/><circle cx='9' cy='12' r='2'/><circle cx='16' cy='17' r='2'/>",
        "search" => "<circle cx='11' cy='11' r='6.5'/><path d='M20 20l-4.2-4.2'/>",
        "play" => "<path d='M7 5l12 7-12 7z'/>",
        "stop" => "<rect x='6.5' y='6.5' width='11' height='11' rx='2'/>",
        "pause" => "<path d='M8.5 5.5v13M15.5 5.5v13'/>",
        "restart" => "<path d='M20 11a8 8 0 10-2.4 5.8'/><path d='M20 4.5V11h-6.5'/>",
        "trash" => "<path d='M4 7h16M9.5 7V4.5h5V7M6.5 7l1 13h9l1-13M10.5 11v6M13.5 11v6'/>",
        "terminal" => "<path d='M4 6.5l5.5 5.5L4 17.5M12.5 18H20'/>",
        "external" => "<path d='M14 4h6v6M20 4l-9 9M18 14.5V20H4V6h5.5'/>",
        "chevron-right" => "<path d='M9 5l7 7-7 7'/>",
        "chevron-down" => "<path d='M5 9l7 7 7-7'/>",
        "x" => "<path d='M6 6l12 12M18 6L6 18'/>",
        "check" => "<path d='M5 12.5l4.5 4.5L19 7.5'/>",
        "sun" => "<circle cx='12' cy='12' r='4'/><path d='M12 2.5v2.5M12 19v2.5M2.5 12H5M19 12h2.5M5.3 5.3l1.8 1.8M16.9 16.9l1.8 1.8M5.3 18.7l1.8-1.8M16.9 7.1l1.8-1.8'/>",
        "moon" => "<path d='M20 14.5A8 8 0 019.5 4a8 8 0 1010.5 10.5z'/>",
        "refresh" => "<path d='M20 11a8 8 0 00-14.5-3.5M4 4v4h4'/><path d='M4 13a8 8 0 0014.5 3.5M20 20v-4h-4'/>",
        "cpu" => "<rect x='7' y='7' width='10' height='10' rx='2'/><path d='M9.5 3v4M14.5 3v4M9.5 17v4M14.5 17v4M3 9.5h4M3 14.5h4M17 9.5h4M17 14.5h4'/>",
        "memory" => "<rect x='3' y='8' width='18' height='8' rx='2'/><path d='M7 8v8M11 8v8M15 8v8M19 8v8' opacity='.5'/><path d='M6 19v1.5M10 19v1.5M14 19v1.5M18 19v1.5'/>",
        "activity" => "<path d='M3 12h4l3-8 4 16 3-8h4'/>",
        "arrow-down" => "<path d='M12 4.5v14M6 13l6 6 6-6'/>",
        "arrow-up" => "<path d='M12 19.5v-14M6 11l6-6 6 6'/>",
        "disk" => "<rect x='3.5' y='5' width='17' height='14' rx='3'/><path d='M3.5 14h17'/><circle cx='7.5' cy='16.5' r='.6'/>",
        "code" => "<path d='M8 7l-5 5 5 5M16 7l5 5-5 5M13.5 5l-3 14'/>",
        "plug" => "<path d='M9 3v5M15 3v5M6.5 8h11v3a5.5 5.5 0 01-11 0zM12 16.5V21'/>",
        "alert" => "<path d='M12 3.5l9.5 16.5h-19z'/><path d='M12 10v4.5M12 17.5v.2'/>",
        "info" => "<circle cx='12' cy='12' r='9'/><path d='M12 11v5.5M12 7.8v.2'/>",
        "copy" => "<rect x='8.5' y='8.5' width='11' height='11' rx='2'/><path d='M15.5 8.5V6a2 2 0 00-2-2H6a2 2 0 00-2 2v7.5a2 2 0 002 2h2.5'/>",
        "sidebar" => "<rect x='3' y='4.5' width='18' height='15' rx='3'/><path d='M9.5 4.5v15'/>",
        "folder" => "<path d='M3.5 7a2 2 0 012-2H10l2 2.5h6.5a2 2 0 012 2V17a2 2 0 01-2 2h-13a2 2 0 01-2-2z'/>",
        "eye" => "<path d='M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z'/><circle cx='12' cy='12' r='2.8'/>",
        "eye-off" => "<path d='M3 3l18 18M10.6 6a9 9 0 011.4-.1c6 0 9.5 6.1 9.5 6.1a16 16 0 01-3 3.7M6.4 6.9A16 16 0 002.5 12S6 18.1 12 18.1a8.7 8.7 0 003.6-.8'/>",
        "clock" => "<circle cx='12' cy='12' r='9'/><path d='M12 7v5.5l3.5 2'/>",
        "tag" => "<path d='M3.5 12.2V4.5a1 1 0 011-1h7.7a1 1 0 01.7.3l7.6 7.6a1 1 0 010 1.4l-7.7 7.7a1 1 0 01-1.4 0l-7.6-7.6a1 1 0 01-.3-.7z'/><circle cx='8' cy='8' r='1.3'/>",
        "wrench" => "<path d='M14.5 6.5a4 4 0 005 5L20 13l-3 3-4-4-7 7a2 2 0 01-3-3l7-7-1-1 3-3z'/>",
        "file" => "<path d='M7 3.5h6.5l5 5V19a1.5 1.5 0 01-1.5 1.5H7A1.5 1.5 0 015.5 19V5A1.5 1.5 0 017 3.5z'/><path d='M13.5 3.5v5h5'/>",
        "link" => "<path d='M10 14a4 4 0 005.7 0l3-3a4 4 0 00-5.7-5.7l-1 1'/><path d='M14 10a4 4 0 00-5.7 0l-3 3a4 4 0 005.7 5.7l1-1'/>",
        "upload" => "<path d='M12 16V4.5M6.5 10L12 4.5 17.5 10M4.5 19.5h15'/>",
        "download" => "<path d='M12 4.5V16M6.5 11L12 16.5 17.5 11M4.5 19.5h15'/>",
        "edit" => "<path d='M4 20h4L19 9l-4-4L4 16z'/><path d='M13.5 6.5l4 4'/>",
        "folder-plus" => "<path d='M3.5 7a2 2 0 012-2H10l2 2.5h6.5a2 2 0 012 2V17a2 2 0 01-2 2h-13a2 2 0 01-2-2z'/><path d='M12 10.5v5M9.5 13h5'/>",
        "plus" => "<path d='M12 5v14M5 12h14'/>",
        "arrow-left" => "<path d='M19.5 12h-15M10.5 6l-6 6 6 6'/>",
        "kube" => "<circle cx='12' cy='12' r='2.8'/><circle cx='12' cy='12' r='8.5'/><path d='M12 3.5v5.7M12 14.8v5.7M3.5 12h5.7M14.8 12h5.7M6 6l3.7 3.7M14.3 14.3L18 18M18 6l-3.7 3.7M9.7 14.3L6 18'/>",
        "power" => "<path d='M12 3.5v8M7 6.5a7.5 7.5 0 1010 0'/>",
        "save" => "<path d='M5 4.5h11l3.5 3.5V19a.5.5 0 01-.5.5H5a.5.5 0 01-.5-.5V5a.5.5 0 01.5-.5z'/><path d='M8 4.5v4.5h7V4.5M8 19.5v-6h8v6'/>",
        "globe" => "<circle cx='12' cy='12' r='9'/><path d='M3 12h18M12 3c3.2 3 3.2 15 0 18M12 3c-3.2 3-3.2 15 0 18'/>",
        "gauge" => "<path d='M4.5 17a8.5 8.5 0 1115 0'/><path d='M12 17l4-5.5'/><circle cx='12' cy='17' r='1.2'/>",
        "tray" => "<path d='M4 14l2.5-7.5A1.5 1.5 0 018 5.5h8a1.5 1.5 0 011.5 1L20 14v4.5a1 1 0 01-1 1H5a1 1 0 01-1-1z'/><path d='M4 14h4.5a1.5 1.5 0 001.5 1.5h4a1.5 1.5 0 001.5-1.5H20'/>",
        _ => "<circle cx='12' cy='12' r='8'/>",
    }
}

pub fn svg(name: &str, size: u32) -> String {
    format!(
        "<svg viewBox='0 0 24 24' width='{size}' height='{size}' aria-hidden='true'>{}</svg>",
        inner(name)
    )
}

/// The brand mark, drawn inline so it follows the accent colours.
pub const LOGO: &str = "<svg viewBox='0 0 1024 1024' class='brand-logo'><defs><linearGradient id='lg' x1='0' y1='0' x2='1' y2='1'><stop offset='0' stop-color='var(--accent)'/><stop offset='1' stop-color='var(--accent-2)'/></linearGradient></defs><rect width='1024' height='1024' rx='232' fill='url(#lg)'/><g stroke='#0b1020' stroke-opacity='.22' stroke-width='12' stroke-linejoin='round'><polygon points='512,176 802,344 512,512 222,344' fill='#fff' fill-opacity='.97'/><polygon points='222,344 512,512 512,848 222,680' fill='#fff' fill-opacity='.64'/><polygon points='802,344 512,512 512,848 802,680' fill='#fff' fill-opacity='.36'/></g></svg>";
