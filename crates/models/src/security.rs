//! Image security: the SBOM and vulnerability scans kept for each image, and the overview across all of them.

use crate::{ImageSbom, VulnerabilityFinding, VulnerabilityReport};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

pub const SEVERITIES: [&str; 5] = ["Critical", "High", "Medium", "Low", "Other"];

/// 0 for critical up to 4 for anything below low (negligible, unknown). Scanners spell severities differently.
pub fn severity_rank(severity: &str) -> u8 {
    match severity.trim().to_ascii_lowercase().as_str() {
        "critical" => 0,
        "high" => 1,
        "medium" | "moderate" => 2,
        "low" => 3,
        _ => 4,
    }
}

pub fn severity_label(rank: u8) -> &'static str {
    SEVERITIES[rank.min(4) as usize]
}

pub fn has_fix(finding: &VulnerabilityFinding) -> bool {
    !finding.fixed_version.trim().is_empty()
}

/// In display priority order. A version reported for a binary is not proof of a distribution update.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
pub enum FixStatus {
    Distribution,
    Upstream,
    Unspecified,
    Deferred,
    WontFix,
    #[default]
    Unknown,
}

impl FixStatus {
    pub fn reported(self) -> bool {
        matches!(self, Self::Distribution | Self::Upstream | Self::Unspecified)
    }
}

impl VulnerabilityFinding {
    pub fn fix_status(&self) -> FixStatus {
        if has_fix(self) {
            return match self.evidence.package_type.as_str() {
                "deb" | "rpm" | "apk" | "os-pkgs" => FixStatus::Distribution,
                "binary" | "generic" | "npm" | "pypi" | "python" | "gomod" | "golang" | "go-module"
                | "cargo" | "gem" | "maven" | "nuget" | "composer" | "lang-pkgs" => FixStatus::Upstream,
                _ => FixStatus::Unspecified,
            };
        }
        match self.evidence.fix_state.as_str() {
            "fix_deferred" | "fix-deferred" => FixStatus::Deferred,
            "will_not_fix" | "wont-fix" => FixStatus::WontFix,
            _ => FixStatus::Unknown,
        }
    }
}

/// All original matches for one advisory and package name. Never splice a version from one match
/// into another: the same package can be identified by both its binary and its distribution record.
#[derive(Debug, Clone, PartialEq)]
pub struct FindingGroup {
    pub matches: Vec<(String, VulnerabilityFinding)>,
    pub grype_ignored: bool,
}

impl FindingGroup {
    pub fn for_source<'a>(&'a self, source: &'a str) -> impl Iterator<Item = &'a VulnerabilityFinding> {
        self.matches.iter().filter(move |(s, _)| source == "combined" || s == source).map(|(_, f)| f)
    }

    pub fn highest<'a>(&'a self, source: &'a str) -> Option<&'a VulnerabilityFinding> {
        self.for_source(source).min_by_key(|f| severity_rank(&f.severity))
    }

    pub fn ratings(&self) -> (Option<u8>, Option<u8>) {
        let rank = |s| self.highest(s).map(|f| severity_rank(&f.severity));
        (rank("trivy"), rank("grype"))
    }

    pub fn fix_status(&self, source: &str) -> FixStatus {
        self.for_source(source).map(VulnerabilityFinding::fix_status).min().unwrap_or_default()
    }
}

pub fn group_findings(scans: &[VulnerabilityReport]) -> Vec<FindingGroup> {
    let ignored: HashSet<_> = scans.iter().filter(|s| s.source == "grype")
        .flat_map(|s| s.ignored.iter().map(|(id, package)| (id, package))).collect();
    let mut groups = BTreeMap::new();
    for scan in scans {
        for f in &scan.findings {
            let key = (&f.id, &f.package);
            let group = groups.entry(key).or_insert_with(|| FindingGroup {
                matches: Vec::new(),
                grype_ignored: ignored.contains(&key),
            });
            group.matches.push((scan.source.clone(), f.clone()));
        }
    }
    groups.into_values().collect()
}

fn grouped_totals(groups: &[FindingGroup], source: &str) -> (SeverityCounts, u32) {
    let mut counts = SeverityCounts::default();
    let mut versions = 0;
    for group in groups {
        if let Some(f) = group.highest(source) {
            counts.add(severity_rank(&f.severity));
            versions += u32::from(group.fix_status(source).reported());
        }
    }
    (counts, versions)
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SeverityCounts {
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    /// Negligible, unknown and anything else below low.
    pub other: u32,
}

impl SeverityCounts {
    pub fn of(findings: &[VulnerabilityFinding]) -> SeverityCounts {
        let mut counts = SeverityCounts::default();
        for f in findings {
            counts.add(severity_rank(&f.severity));
        }
        counts
    }

    pub fn add(&mut self, rank: u8) {
        match rank {
            0 => self.critical += 1,
            1 => self.high += 1,
            2 => self.medium += 1,
            3 => self.low += 1,
            _ => self.other += 1,
        }
    }

    pub fn merge(&mut self, other: &SeverityCounts) {
        self.critical += other.critical;
        self.high += other.high;
        self.medium += other.medium;
        self.low += other.low;
        self.other += other.other;
    }

    /// In the order of [`SEVERITIES`].
    pub fn as_array(&self) -> [u32; 5] {
        [self.critical, self.high, self.medium, self.low, self.other]
    }

    pub fn total(&self) -> u32 {
        self.as_array().iter().sum()
    }

    /// The rank of the worst severity found, `None` without findings.
    pub fn worst(&self) -> Option<u8> {
        self.as_array().iter().position(|n| *n > 0).map(|i| i as u8)
    }

    /// Orders images by risk: one critical outweighs any number of highs that fit on a screen, and so on.
    pub fn risk(&self) -> u64 {
        self.critical as u64 * 1_000_000 + self.high as u64 * 10_000 + self.medium as u64 * 100 + self.low as u64
    }
}

/// The last SBOM, and the last scan of each scanner, of one image.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ImageReports {
    pub image_id: String,
    #[serde(default)]
    pub sbom: Option<ImageSbom>,
    #[serde(default)]
    pub scans: Vec<VulnerabilityReport>,
}

fn unix(text: &str) -> i64 {
    text.trim().parse().unwrap_or_default()
}

impl ImageReports {
    pub fn scan(&self, scanner: &str) -> Option<&VulnerabilityReport> {
        self.scans.iter().find(|s| s.source == scanner)
    }

    /// Keeps `report` as the latest scan of its scanner.
    pub fn put_scan(&mut self, report: VulnerabilityReport) {
        self.scans.retain(|s| s.source != report.source);
        self.scans.push(report);
        self.scans.sort_by(|a, b| a.source.cmp(&b.source));
    }

    pub fn image_name(&self) -> String {
        self.scans.iter().map(|s| s.image_name.clone()).chain(self.sbom.iter().map(|s| s.image_name.clone())).find(|n| !n.is_empty()).unwrap_or_default()
    }

    pub fn summary(&self) -> ImageSecurity {
        self.summarize(&group_findings(&self.scans))
    }

    fn summarize(&self, groups: &[FindingGroup]) -> ImageSecurity {
        let (combined, fixable) = grouped_totals(groups, "combined");
        ImageSecurity {
            image_id: self.image_id.clone(),
            image_name: self.image_name(),
            packages: self.sbom.as_ref().map(|s| s.packages.len() as u32),
            sbom_generated: self.sbom.as_ref().map(|s| s.generated.clone()).unwrap_or_default(),
            scans: self
                .scans
                .iter()
                .map(|s| {
                    let (counts, fixable) = grouped_totals(groups, &s.source);
                    ScanSummary { scanner: s.source.clone(), generated: s.generated.clone(), counts, fixable }
                })
                .collect(),
            combined,
            fixable,
        }
    }
}

impl VulnerabilityReport {
    pub fn finding_counts(&self) -> SeverityCounts {
        grouped_totals(&group_findings(std::slice::from_ref(self)), &self.source).0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ScanSummary {
    pub scanner: String,
    /// Unix seconds.
    pub generated: String,
    pub counts: SeverityCounts,
    pub fixable: u32,
}

/// What is known about the security of one image, for lists and charts.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ImageSecurity {
    pub image_id: String,
    pub image_name: String,
    /// Packages in the last SBOM, `None` without one.
    pub packages: Option<u32>,
    pub sbom_generated: String,
    pub scans: Vec<ScanSummary>,
    /// Every scanner's findings together, each advisory once per package.
    pub combined: SeverityCounts,
    pub fixable: u32,
}

impl ImageSecurity {
    pub fn scanned(&self) -> bool {
        !self.scans.is_empty()
    }

    /// Unix seconds of the newest scan, 0 when never scanned.
    pub fn last_scan(&self) -> i64 {
        self.scans.iter().map(|s| unix(&s.generated)).max().unwrap_or_default()
    }
}

/// One advisory across every image it affects.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct FindingRollup {
    pub id: String,
    pub severity: String,
    pub package: String,
    pub fix_status: FixStatus,
    pub mixed_fixes: bool,
    pub title: String,
    /// Image IDs.
    pub images: Vec<String>,
}

/// One package across images: how many advisories hit it, and where.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct PackageRollup {
    pub name: String,
    pub counts: SeverityCounts,
    pub fixable: u32,
    pub images: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct KeyCount {
    pub key: String,
    pub count: u32,
}

/// Severity agreement is measured only on advisory/package pairs reported by both scanners.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ScannerComparison {
    pub image_id: String,
    pub trivy_only: u32,
    pub grype_only: u32,
    pub both: u32,
    pub same_severity: u32,
}

/// Every kept report rolled up, for the Security page.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct SecurityOverview {
    /// Riskiest first.
    pub images: Vec<ImageSecurity>,
    /// Each image's combined findings, added up.
    pub totals: SeverityCounts,
    pub fixable: u32,
    pub distribution_fixes: u32,
    pub upstream_fixes: u32,
    /// Distinct advisories across all images.
    pub advisories: u32,
    /// The most severe and widespread advisories.
    pub findings: Vec<FindingRollup>,
    /// The packages with the most advisories.
    pub packages: Vec<PackageRollup>,
    /// Package types in the SBOMs (apk, deb, npm, python, …), most common first.
    pub ecosystems: Vec<KeyCount>,
    pub sbom_packages: u32,
    pub comparisons: Vec<ScannerComparison>,
}

pub fn security_overview(reports: &[ImageReports]) -> SecurityOverview {
    let mut out = SecurityOverview::default();
    let mut advisories: HashMap<String, FindingRollup> = HashMap::new();
    let mut packages: HashMap<String, PackageRollup> = HashMap::new();
    let mut ecosystems: HashMap<String, u32> = HashMap::new();
    for report in reports {
        let groups = group_findings(&report.scans);
        let summary = report.summarize(&groups);
        out.totals.merge(&summary.combined);
        out.fixable += summary.fixable;
        let mut comparison = ScannerComparison { image_id: report.image_id.clone(), ..Default::default() };
        for group in &groups {
            let finding = group.highest("combined").expect("each group starts with a match");
            let fix = group.fix_status("combined");
            match fix {
                FixStatus::Distribution => out.distribution_fixes += 1,
                FixStatus::Upstream => out.upstream_fixes += 1,
                _ => {}
            }
            match group.ratings() {
                (Some(t), Some(g)) => {
                    comparison.both += 1;
                    comparison.same_severity += u32::from(t == g);
                }
                (Some(_), None) => comparison.trivy_only += 1,
                (None, Some(_)) => comparison.grype_only += 1,
                _ => {}
            }
            let rank = severity_rank(&finding.severity);
            let entry = advisories.entry(finding.id.clone()).or_insert_with(|| FindingRollup {
                id: finding.id.clone(),
                severity: severity_label(rank).to_string(),
                package: finding.package.clone(),
                fix_status: fix,
                mixed_fixes: false,
                title: finding.title.clone(),
                images: Vec::new(),
            });
            entry.mixed_fixes |= entry.fix_status != fix;
            entry.fix_status = entry.fix_status.min(fix);
            if rank < severity_rank(&entry.severity) {
                entry.severity = severity_label(rank).to_string();
            }
            if !entry.images.contains(&report.image_id) {
                entry.images.push(report.image_id.clone());
            }
            let package = packages.entry(finding.package.clone()).or_insert_with(|| PackageRollup { name: finding.package.clone(), ..Default::default() });
            package.counts.add(rank);
            if fix.reported() {
                package.fixable += 1;
            }
            if !package.images.contains(&report.image_id) {
                package.images.push(report.image_id.clone());
            }
        }
        if let Some(sbom) = &report.sbom {
            out.sbom_packages += sbom.packages.len() as u32;
            for p in &sbom.packages {
                let key = if p.package_type.is_empty() { "other".to_string() } else { p.package_type.to_ascii_lowercase() };
                *ecosystems.entry(key).or_default() += 1;
            }
        }
        if report.scan("trivy").is_some() && report.scan("grype").is_some() {
            out.comparisons.push(comparison);
        }
        out.images.push(summary);
    }
    out.images.sort_by(|a, b| b.combined.risk().cmp(&a.combined.risk()).then(a.image_name.cmp(&b.image_name)));
    out.advisories = advisories.len() as u32;
    let mut findings: Vec<FindingRollup> = advisories.into_values().collect();
    findings.sort_by(|a, b| severity_rank(&a.severity).cmp(&severity_rank(&b.severity)).then(b.images.len().cmp(&a.images.len())).then(a.id.cmp(&b.id)));
    findings.truncate(50);
    out.findings = findings;
    let mut packages: Vec<PackageRollup> = packages.into_values().collect();
    packages.sort_by(|a, b| b.counts.risk().cmp(&a.counts.risk()).then(b.counts.total().cmp(&a.counts.total())).then(a.name.cmp(&b.name)));
    packages.truncate(15);
    out.packages = packages;
    let mut ecosystems: Vec<KeyCount> = ecosystems.into_iter().map(|(key, count)| KeyCount { key, count }).collect();
    ecosystems.sort_by(|a, b| b.count.cmp(&a.count).then(a.key.cmp(&b.key)));
    out.ecosystems = ecosystems;
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(id: &str, severity: &str, package: &str, fixed: &str) -> VulnerabilityFinding {
        VulnerabilityFinding { id: id.into(), severity: severity.into(), package: package.into(), fixed_version: fixed.into(), ..Default::default() }
    }

    fn scan(source: &str, findings: Vec<VulnerabilityFinding>) -> VulnerabilityReport {
        VulnerabilityReport { source: source.into(), findings, ..Default::default() }
    }

    #[test]
    fn scanners_are_combined_once_per_advisory_at_the_worst_severity() {
        let mut reports = ImageReports { image_id: "a".into(), ..Default::default() };
        reports.put_scan(scan("trivy", vec![finding("CVE-1", "MEDIUM", "openssl", ""), finding("CVE-2", "LOW", "zlib", "1.3")]));
        reports.put_scan(scan("grype", vec![finding("CVE-1", "High", "openssl", "3.0.9"), finding("GHSA-x", "Negligible", "lodash", "")]));
        reports.put_scan(scan("grype", vec![finding("CVE-1", "High", "openssl", "3.0.9")]));
        assert_eq!(reports.scans.len(), 2, "a newer scan replaces the scanner's last one");

        let groups = group_findings(&reports.scans);
        let combined = groups.iter().filter_map(|g| g.highest("combined"));
        assert_eq!(combined.map(|f| (f.id.as_str(), f.severity.as_str(), f.fixed_version.as_str())).collect::<Vec<_>>(), [("CVE-1", "High", "3.0.9"), ("CVE-2", "LOW", "1.3")]);
        let summary = reports.summary();
        assert_eq!((summary.combined.high, summary.combined.low, summary.combined.total(), summary.fixable), (1, 1, 2, 2));
        assert_eq!(summary.combined.worst(), Some(1));
    }

    #[test]
    fn the_overview_ranks_images_advisories_and_packages() {
        let mut a = ImageReports { image_id: "a".into(), ..Default::default() };
        a.put_scan(scan("trivy", vec![finding("CVE-9", "CRITICAL", "openssl", "3.1"), finding("CVE-2", "LOW", "zlib", "")]));
        a.put_scan(scan("grype", vec![finding("CVE-9", "Critical", "openssl", "3.1"), finding("CVE-5", "Medium", "curl", "")]));
        let mut b = ImageReports { image_id: "b".into(), ..Default::default() };
        b.put_scan(scan("trivy", vec![finding("CVE-2", "LOW", "zlib", ""), finding("CVE-3", "HIGH", "zlib", "1.3.1")]));
        b.sbom = Some(ImageSbom {
            packages: vec![
                crate::SbomPackage { name: "zlib".into(), package_type: "apk".into(), ..Default::default() },
                crate::SbomPackage { name: "express".into(), package_type: "npm".into(), ..Default::default() },
                crate::SbomPackage { name: "busybox".into(), package_type: "apk".into(), ..Default::default() },
            ],
            ..Default::default()
        });

        let o = security_overview(&[b, a]);
        assert_eq!(o.images.iter().map(|i| i.image_id.as_str()).collect::<Vec<_>>(), ["a", "b"], "the image with a critical comes first");
        assert_eq!((o.totals.critical, o.totals.high, o.totals.medium, o.totals.low, o.fixable, o.advisories), (1, 1, 1, 2, 2, 4));
        assert_eq!(o.findings[0].id, "CVE-9");
        let shared = o.findings.iter().find(|f| f.id == "CVE-2").unwrap();
        assert_eq!(shared.images.len(), 2);
        assert_eq!(o.packages[0].name, "openssl");
        assert_eq!(o.packages.iter().find(|p| p.name == "zlib").map(|p| (p.counts.total(), p.images.len())), Some((3, 2)));
        assert_eq!(o.ecosystems, [KeyCount { key: "apk".into(), count: 2 }, KeyCount { key: "npm".into(), count: 1 }]);
        assert_eq!(o.comparisons, [ScannerComparison { image_id: "a".into(), trivy_only: 1, grype_only: 1, both: 1, same_severity: 1 }]);
    }

    #[test]
    fn grouped_counts_keep_duplicate_evidence_and_distinguish_overlap_from_agreement() {
        let mut binary = finding("A", "Critical", "pkg", "2");
        binary.evidence.package_type = "binary".into();
        let mut deb = finding("A", "Critical", "pkg", "");
        deb.evidence.package_type = "deb".into();
        deb.evidence.fix_state = "wont-fix".into();
        let mut grype = scan("grype", vec![deb.clone(), binary]);
        grype.ignored.push(("B".into(), "other".into()));
        let trivy = scan("trivy", vec![finding("A", "MEDIUM", "pkg", ""), finding("B", "CRITICAL", "other", "")]);
        let report = ImageReports { scans: vec![grype, trivy], ..Default::default() };
        let groups = group_findings(&report.scans);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].matches.len(), 3);
        assert_eq!(groups[0].ratings(), (Some(2), Some(0)));
        assert_eq!(groups[0].highest("grype"), Some(&deb));
        assert_eq!(groups[0].fix_status("combined"), FixStatus::Upstream);
        assert_eq!(deb.fix_status(), FixStatus::WontFix);
        assert!(groups[1].grype_ignored);
        let overview = security_overview(&[report]);
        assert_eq!(overview.images[0].scans[0].counts.critical, 1);
        assert_eq!((overview.totals.critical, overview.distribution_fixes, overview.upstream_fixes), (2, 0, 1));
        assert_eq!((overview.comparisons[0].both, overview.comparisons[0].same_severity), (1, 0));
    }

    #[test]
    fn older_reports_keep_their_matches_without_guessing_fix_provenance() {
        let old = r#"{"source":"trivy","image_name":"app","image_id":"a","generated":"1","findings":[{"id":"A","severity":"HIGH","package":"p","installed_version":"1","fixed_version":"2","title":"old"}],"critical":0,"high":1,"medium":0,"low":0,"identity_verified":true}"#;
        let report: VulnerabilityReport = serde_json::from_str(old).unwrap();
        assert_eq!(report.findings[0].fix_status(), FixStatus::Unspecified);
        assert!(report.scanner_version.is_empty());
    }
}
