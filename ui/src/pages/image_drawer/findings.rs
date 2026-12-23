//! Project the same evidence into grouped findings and individual scanner matches.

use super::*;
use crate::pages::scanners::{advisory_url, fix_label};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Row {
    group: usize,
    raw: Option<usize>,
    pub rank: u8,
    fix: FixStatus,
    duplicate: bool,
}

impl Row {
    pub fn matches(&self, groups: &[FindingGroup], query: &str, comparison: &str, fix: &str) -> bool {
        let group = &groups[self.group];
        let (t, g) = group.ratings();
        let included = match comparison {
            "different" => t.is_some() && g.is_some() && t != g,
            "both" => t.is_some() && g.is_some(),
            "trivy" => t.is_some() && g.is_none(),
            "grype" => g.is_some() && t.is_none(),
            "duplicates" => self.duplicate,
            _ => true,
        };
        let fix_matches = match fix {
            "" => true,
            "reported" => self.fix.reported(),
            label => fix_label(self.fix) == label,
        };
        included && fix_matches && (query.is_empty() || group.matches.iter().enumerate().any(|(i, (_, f))| {
            self.raw.is_none_or(|index| i == index)
                && [&f.id, &f.package, &f.title, &f.installed_version].iter().any(|s| s.to_lowercase().contains(query))
        }))
    }
}

pub(super) fn rows(groups: &[FindingGroup], source: &str, raw: bool) -> Vec<Row> {
    let mut rows = Vec::new();
    for (group, g) in groups.iter().enumerate() {
        let repeated = |scanner| g.for_source(scanner).nth(1).is_some();
        if raw {
            for (i, (scanner, f)) in g.matches.iter().enumerate() {
                if source == "combined" || scanner == source {
                    rows.push(Row { group, raw: Some(i), rank: severity_rank(&f.severity), fix: f.fix_status(), duplicate: repeated(scanner) });
                }
            }
        } else if let Some(f) = g.highest(source) {
            let duplicate = if source == "combined" { repeated("trivy") || repeated("grype") } else { repeated(source) };
            rows.push(Row { group, raw: None, rank: severity_rank(&f.severity), fix: g.fix_status(source), duplicate });
        }
    }
    // Groups already have a stable advisory/package order; keep it within each severity.
    rows.sort_by_key(|r| r.rank);
    rows
}

pub(super) fn selected(severities: &[bool; 5], rank: u8) -> bool {
    !severities.contains(&true) || severities[rank as usize]
}

fn match_count(n: usize) -> String {
    format!("{n} {}", if n == 1 { "match" } else { "matches" })
}

fn provided(value: &str) -> String {
    if value.trim().is_empty() { "Not provided".into() } else { value.to_string() }
}

pub(super) fn metadata(reports: &ImageReports) -> impl IntoView {
    let scans = reports.scans.iter().map(|s| {
        let scanned = s.generated.parse::<i64>().ok().filter(|n| *n > 0)
            .map(|n| String::from(js_sys::Date::new(&((n as f64) * 1000.).into()).to_iso_string()))
            .unwrap_or_default();
        view! {
            <div>
                <strong>{scanners::title(&s.source)}</strong>
                <span>{format!("Version: {} · Scan: {}", provided(&s.scanner_version), provided(&scanned))}</span>
                <span>{format!("Database timestamp: {}", provided(&s.database_built))}</span>
                {(!s.ignored.is_empty()).then(|| view! { <span>{format!("{} ignored by the scanner, excluded from counts", match_count(s.ignored.len()))}</span> })}
            </div>
        }
    }).collect_view();
    view! {
        <div class="scan-meta">
            {scans}
            <span class="mono">{format!("Image ID: {}", reports.image_id)}</span>
        </div>
    }
}

fn badge(rank: u8) -> impl IntoView {
    view! { <span class=format!("sev-pill {}", sev_class(rank))>{severity_label(rank)}</span> }
}

fn rating(rank: Option<u8>, scanned: bool, ignored: bool) -> impl IntoView {
    if let Some(rank) = rank {
        return badge(rank).into_any();
    }
    let text = if !scanned { "Not scanned" } else if ignored { "Ignored" } else { "Not reported" };
    view! { <span class="rating-none" title=text>{text}</span> }.into_any()
}

fn match_label(package_type: &str) -> &str {
    match package_type {
        "deb" => "Debian package",
        "rpm" => "RPM package",
        "apk" => "APK package",
        "binary" => "Binary",
        "os-pkgs" => "OS package",
        "lang-pkgs" => "Language package",
        "" => "Not provided",
        other => other,
    }
}

fn evidence(matches: &[(String, VulnerabilityFinding)]) -> impl IntoView {
    let field = |name: &'static str, value: fn(&VulnerabilityFinding) -> String| {
        let cells = matches.iter().map(|(_, f)| view! { <td>{provided(&value(f))}</td> }).collect_view();
        view! { <tr><th scope="row">{name}</th>{cells}</tr> }
    };
    let columns = matches.chunk_by(|a, b| a.0 == b.0).map(|records| {
        let name = scanners::title(&records[0].0);
        let n = records.len();
        let label = if n == 1 { name.into() } else { format!("{name} · {n} matches") };
        view! { <th scope="colgroup" colspan=n.to_string()>{label}</th> }
    }).collect_view();
    let ratings = matches.iter().map(|(_, f)| {
        let class = format!("sev-pill {}", sev_class(severity_rank(&f.severity)));
        view! { <td><span class=class>{provided(&f.severity)}</span></td> }
    }).collect_view();
    view! {
        <div class="evidence-wrap">
            <table class="match-evidence" aria-label="Original scanner matches" style=format!("min-width:{}px", 112 + 132 * matches.len())>
                <thead><tr><th scope="col">"Scanner"</th>{columns}</tr></thead>
                <tbody>
                    {field("Matched as", |f| match_label(&f.evidence.package_type).into())}
                    {field("Installed", |f| f.installed_version.clone())}
                    <tr><th scope="row">"Rating"</th>{ratings}</tr>
                    {field("Rating source", |f| f.evidence.severity_source.clone())}
                    {field("CVSS", |f| f.evidence.cvss.join("\n"))}
                    {field("Data source", |f| f.evidence.namespace.clone())}
                    {field("Match / class", |f| f.evidence.method.clone())}
                    {field("Fix report", |f| if has_fix(f) {
                        format!("{} · {}", fix_label(f.fix_status()), f.fixed_version)
                    } else {
                        fix_label(f.fix_status()).to_string()
                    })}
                    {field("Status", |f| f.evidence.fix_state.clone())}
                </tbody>
            </table>
        </div>
    }
}

pub(super) fn finding_row(store: Store, row: Row, groups: &[FindingGroup], source: &str, scanned: [bool; 2], open: RwSignal<Option<Row>>) -> impl IntoView {
    let group = &groups[row.group];
    let raw = row.raw.map(|i| &group.matches[i]);
    let f = raw.map(|(_, f)| f).unwrap_or_else(|| group.highest(source).unwrap());
    let title = provided(&f.title);
    let id = f.id.clone();
    let package = f.package.clone();
    let installed = if raw.is_none() && group.for_source(source).any(|m| m.installed_version != f.installed_version) {
        "Multiple versions".to_string()
    } else {
        provided(&f.installed_version)
    };
    let (t, g) = group.ratings();
    let ignored = group.grype_ignored;
    let ratings = match raw {
        Some((scanner, m)) => view! {
            <td>{scanners::title(scanner)}</td><td title=m.evidence.package_type.clone()>{provided(&m.evidence.package_type)}</td>
        }.into_any(),
        None => view! {
            <td>{rating(t, scanned[0], false)}</td><td>{rating(g, scanned[1], ignored)}</td>
        }.into_any(),
    };
    let mut detail = match raw {
        Some(m) => vec![m.clone()],
        None => group.matches.clone(),
    };
    detail.sort_by_key(|(scanner, _)| scanner != "trivy");
    let multiple = detail.windows(2).any(|w| w[0].0 == w[1].0);
    let primary = if raw.is_some() { row.rank } else { t.into_iter().chain(g).min().unwrap_or(row.rank) };
    let status = fix_label(row.fix);
    let versions = group.for_source(source).filter(|m| m.fix_status() == row.fix && has_fix(m)).map(|f| f.fixed_version.as_str()).collect::<Vec<_>>();
    let version = if let Some((_, m)) = raw {
        m.fixed_version.clone()
    } else if versions.windows(2).any(|w| w[0] != w[1]) {
        "Multiple".into()
    } else {
        versions.first().copied().unwrap_or_default().to_string()
    };
    view! {
        <tr class=format!("row clickable {}", sev_class(row.rank)) class:open=move || open.get() == Some(row)
            on:click=move |_| open.update(|o| *o = if *o == Some(row) { None } else { Some(row) })>
            <td>
                <div class="adv-cell">
                    <button class="link-button mono" aria-expanded=move || (open.get() == Some(row)).to_string() title=id.clone()>{id.clone()}</button>
                    <span class="faint adv-title" title=title.clone()>{title.clone()}</span>
                </div>
            </td>
            <td><div class="adv-cell"><span class="mono ellipsis" title=package.clone()>{package.clone()}</span><span class="faint adv-title" title=installed.clone()>{installed.clone()}</span></div></td>
            <td>{badge(primary)}</td>
            {ratings}
            <td><div class="adv-cell"><span class="fix-kind" title=status>{status}</span>
                <span class="mono faint adv-title" title=version.clone()>{version.clone()}</span>
            </div></td>
        </tr>
        {move || (open.get() == Some(row)).then(|| {
            let url = advisory_url(&id);
            let id_copy = id.clone();
            let explanation = if row.raw.is_some() {
                "Original scanner match"
            } else if t.is_some() && g.is_some() && t != g {
                "Different ratings · Combined uses the higher severity"
            } else if g.is_none() && ignored {
                "Grype explicitly ignored this advisory and package"
            } else {
                "Scanner evidence"
            };
            view! {
                <tr class=format!("detail-row {}", sev_class(row.rank))><td colspan="6">
                    <div class="vuln-detail">
                        <strong>{explanation}</strong>
                        {multiple.then(|| view! {
                            <span>{format!("{} from the same advisory and package name count as one finding. Each column preserves a separate match.", match_count(detail.len()))}</span>
                        })}
                        {evidence(&detail)}
                        {detail.iter().any(|(_, f)| f.fix_status() == FixStatus::Upstream).then(|| view! {
                            <span class="muted">"An upstream version does not confirm that a distribution update is available."</span>
                        })}
                        <span class="muted">{title.clone()}</span>
                        <div class="vuln-actions">
                            {url.map(|u| view! { <button class="btn sm" on:click=move |_| open_external(store, u.clone())><Icon name="external" size=14/>"Open advisory"</button> })}
                            <button class="btn sm ghost" on:click=move |_| { api::copy_text(&id_copy); store.toast(ToastKind::Info, format!("{id_copy} copied")); }><Icon name="copy" size=14/>"Copy ID"</button>
                        </div>
                    </div>
                </td></tr>
            }
        })}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(source: &str, matches: &[(usize, &str)]) -> VulnerabilityReport {
        let findings = matches.iter().map(|(i, severity)| VulnerabilityFinding {
            id: format!("demo-{}", i / 2),
            package: format!("package-{i}"),
            severity: severity.to_string(),
            ..Default::default()
        }).collect();
        VulnerabilityReport { source: source.into(), findings, ..Default::default() }
    }

    #[test]
    fn critical_counts_distinguish_raw_matches_from_grouped_findings() {
        let grype: Vec<_> = (0..28).chain(0..8).map(|i| (i, "Critical")).collect();
        let groups = group_findings(&[report("trivy", &[(0, "CRITICAL"), (1, "MEDIUM"), (28, "CRITICAL")]), report("grype", &grype)]);
        let critical = [true, false, false, false, false];
        let critical_count = |source, raw| rows(&groups, source, raw).iter().filter(|r| selected(&critical, r.rank)).count();
        assert_eq!((critical_count("combined", true), critical_count("combined", false)), (38, 29));
        assert_eq!((critical_count("grype", true), critical_count("grype", false)), (36, 28));
        assert_eq!(critical_count("trivy", false), 2);
        let all = rows(&groups, "combined", false);
        assert_eq!(all.iter().filter(|r| r.matches(&groups, "", "different", "")).count(), 1);
        assert_eq!(all.iter().filter(|r| r.matches(&groups, "", "duplicates", "")).count(), 8);
        assert_eq!(all.iter().filter(|r| r.matches(&groups, "", "both", "")).count(), 2);
        let raw = rows(&groups, "grype", true);
        assert_eq!(raw.len(), 36);
        assert!(raw[0] != raw[1], "duplicate raw rows must open independently");
    }
}
