//! Local image analysis shared by the desktop and browser demo.

use crate::{FsChange, FsKind, ImageReports, ImageSbom, SeverityCounts, VulnerabilityReport};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PathRevision {
    pub layer: u32,
    pub change: FsChange,
    pub kind: FsKind,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ImageSnapshot {
    pub id: String,
    pub platform: String,
    pub size: u64,
    /// Diff IDs in build order, including repeated layers.
    pub layers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ImageComparison {
    pub base: ImageSnapshot,
    pub target: ImageSnapshot,
    pub reports: Vec<ReportDelta>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReportDelta {
    pub source: String,
    pub base_time: Option<String>,
    pub target_time: Option<String>,
    pub severity: Option<(SeverityCounts, SeverityCounts)>,
    /// Absent unless both reports belong to the selected images.
    pub changes: Option<ReportChanges>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReportChanges {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub added_count: usize,
    pub removed_count: usize,
}

impl ImageReports {
    pub fn inventory_for(&self, id: &str) -> Option<&ImageSbom> {
        self.sbom.as_ref().filter(|s| self.image_id == id && s.image_id == id)
    }

    pub fn verified_scan(&self, id: &str, source: &str) -> Option<&VulnerabilityReport> {
        self.scan(source)
            .filter(|s| self.image_id == id && s.image_id == id && s.identity_verified)
    }
}

fn packages(s: &ImageSbom) -> BTreeSet<(&str, &str, &str)> {
    s.packages
        .iter()
        .map(|p| {
            let kind = if p.package_type.is_empty() {
                p.purl
                    .strip_prefix("pkg:")
                    .and_then(|s| s.split_once('/'))
                    .map(|(k, _)| k)
                    .unwrap_or("")
            } else {
                &p.package_type
            };
            (kind, p.name.as_str(), p.version.as_str())
        })
        .collect()
}

fn findings(scan: &VulnerabilityReport) -> BTreeSet<(&str, &str)> {
    scan.findings.iter().map(|f| (f.id.as_str(), f.package.as_str())).collect()
}

fn changes<T: Ord>(left: BTreeSet<T>, right: BTreeSet<T>, render: impl Fn(&T) -> String) -> ReportChanges {
    const LIMIT: usize = 200;
    ReportChanges {
        added: right.difference(&left).take(LIMIT).map(&render).collect(),
        removed: left.difference(&right).take(LIMIT).map(render).collect(),
        added_count: right.difference(&left).count(),
        removed_count: left.difference(&right).count(),
    }
}

impl ImageComparison {
    pub fn new(base: ImageSnapshot, target: ImageSnapshot, left: &ImageReports, right: &ImageReports) -> Self {
        let a = left.inventory_for(&base.id);
        let b = right.inventory_for(&target.id);
        let mut reports = vec![ReportDelta {
            source: "Syft packages".into(),
            base_time: a.map(|s| s.generated.clone()),
            target_time: b.map(|s| s.generated.clone()),
            severity: None,
            changes: a.zip(b).map(|(a, b)| {
                changes(packages(a), packages(b), |(kind, name, version)| {
                    format!("{name} {version} {kind}").trim_end().to_string()
                })
            }),
        }];
        for (source, label) in [("trivy", "Trivy findings"), ("grype", "Grype findings")] {
            let a = left.verified_scan(&base.id, source);
            let b = right.verified_scan(&target.id, source);
            reports.push(ReportDelta {
                source: label.into(),
                base_time: a.map(|s| s.generated.clone()),
                target_time: b.map(|s| s.generated.clone()),
                severity: a.zip(b).map(|(a, b)| (a.finding_counts(), b.finding_counts())),
                changes: a
                    .zip(b)
                    .map(|(a, b)| changes(findings(a), findings(b), |(id, package)| format!("{id}  {package}"))),
            });
        }
        Self { base, target, reports }
    }

    pub fn shared_base(&self) -> usize {
        self.base
            .layers
            .iter()
            .zip(&self.target.layers)
            .take_while(|(a, b)| a == b)
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SbomPackage, VulnerabilityFinding};

    #[test]
    fn comparisons_use_matching_inventories_and_verified_scans_only() {
        let snapshot = |id: &str| ImageSnapshot {
            id: id.into(),
            platform: "linux/amd64".into(),
            size: 100,
            layers: vec!["base".into(), id.into(), "same".into()],
        };
        let reports = |id: &str| ImageReports {
            image_id: id.into(),
            sbom: Some(ImageSbom {
                image_id: id.into(),
                packages: vec![SbomPackage {
                    name: "pkg".into(),
                    purl: "pkg:apk/pkg".into(),
                    version: id.into(),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            scans: vec![VulnerabilityReport {
                image_id: id.into(),
                source: "trivy".into(),
                identity_verified: true,
                findings: vec![VulnerabilityFinding {
                    id: "CVE-1".into(),
                    package: id.into(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
        };
        let compare = |r: &ImageReports| ImageComparison::new(snapshot("1"), snapshot("2"), &reports("1"), r);
        let mut target = reports("2");
        let result = compare(&target);
        assert_eq!(result.shared_base(), 1);
        let pkgs = result.reports[0].changes.as_ref().unwrap();
        assert_eq!(pkgs.removed, ["pkg 1 apk"]);
        assert_eq!(pkgs.added, ["pkg 2 apk"]);
        assert_eq!(result.reports[1].changes.as_ref().unwrap().removed, ["CVE-1  1"]);
        assert_eq!(result.reports[1].severity.unwrap().1.total(), 1);
        assert!(result.reports[2].changes.is_none());
        assert!(result.reports[2].severity.is_none());
        target.sbom.as_mut().unwrap().image_id = "wrong".into();
        target.scans[0].identity_verified = false;
        assert!(compare(&target).reports.iter().all(|r| r.changes.is_none()));
    }
}
