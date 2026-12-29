use super::*;
use cd_models::{
    severity_rank, ImageLayers, ImageSbom, SbomPackage, SeverityCounts, VulnerabilityReport,
};
use serde::Deserialize;

const SCANNERS: [&str; 2] = ["trivy", "grype"];
const PACKAGE_LIMIT: usize = 500;

pub(super) fn digest(s: &str) -> bool {
    let hash = s.strip_prefix("sha256:").unwrap_or(s);
    hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

fn select<'a>(containers: &'a [ContainerSummary], image: &str) -> Result<&'a str> {
    ensure!(!image.is_empty(), "Image reference required");
    let mut ids = containers
        .iter()
        .filter(|c| c.image == image || c.image_id == image)
        .map(|c| c.image_id.as_str());
    let id = ids.next().context("Image not in shared project")?;
    ensure!(digest(id), "Immutable image ID unavailable");
    ensure!(
        ids.all(|other| other == id),
        "Ambiguous project image reference; use an image ID"
    );
    Ok(id)
}

pub(super) async fn report(
    engine: &Engine,
    containers: &[ContainerSummary],
    app: &Path,
    call: Call,
) -> Result<Value> {
    let image = match &call {
        Call::ImageAnalyze { image, .. }
        | Call::ImageEfficiency { image, .. }
        | Call::ImagePackages { image, .. }
        | Call::ImageSbom { image, .. }
        | Call::ImageScanReport { image, .. }
        | Call::ImageCompare { image, .. } => image,
        _ => bail!("Invalid image report"),
    };
    let id = select(containers, image)?;
    if matches!(call, Call::ImageAnalyze { .. }) {
        return Ok(layers(
            engine
                .image_layers(id)
                .await
                .context("Image layers unavailable")?,
            None,
        ));
    }
    if matches!(call, Call::ImageEfficiency { .. }) {
        let (info, visible) = engine
            .image_efficiency(id)
            .await
            .context("Image efficiency unavailable")?;
        return Ok(layers(info, Some(visible)));
    }
    let comparison = if let Call::ImageCompare { other, .. } = &call {
        // Resolve both against the same project snapshot before reading either.
        let other = select(containers, other)?;
        Some((metadata(engine, id).await?, metadata(engine, other).await?))
    } else {
        None
    };
    let (app, id) = (app.to_owned(), id.to_owned());
    tokio::task::spawn_blocking(move || match call {
        Call::ImageScanReport { .. } => scans(&app, &id),
        Call::ImagePackages { .. } | Call::ImageSbom { .. } => {
            packages(&app, &id, matches!(call, Call::ImageSbom { .. }))
        }
        _ => {
            let (a, b) = comparison.context("Image comparison unavailable")?;
            Ok(compare(&app, a, b))
        }
    })
    .await
    .context("Unable to load desktop image reports")?
}

fn layers(info: ImageLayers, visible: Option<u64>) -> Value {
    let mut rows: Vec<_> = info
        .layers
        .iter()
        .map(|l| {
            json!({
                "index":l.index,"digest":if digest(&l.digest) {&l.digest} else {""},
                "bytes":l.size,"files":l.files,"created":field(&l.created)
            })
        })
        .collect();
    rows.sort_by_key(|l| std::cmp::Reverse(l["bytes"].as_u64()));
    rows.truncate(256);
    let mut result = json!({"id":info.id,"platform":field(&info.platform),"totalBytes":info.total_size,
        "largestFirst":rows,"truncated":info.layers.len()>rows.len()});
    if let Some(visible) = visible {
        let hidden = info.total_size.saturating_sub(visible);
        let percent =
            (info.total_size > 0).then(|| visible as f64 * 100.0 / info.total_size as f64);
        result["efficiency"] = json!({"visibleBytes":visible,"overwrittenOrDeletedBytes":hidden,
            "visiblePercent":percent,"basis":"Uncompressed file bytes; not reclaimable disk space.",
            "remedy":if hidden>0 {"Use multi-stage builds or remove transient files in the layer creating them."}
                else {"Review the largest layers and exclude unnecessary build context."}});
    }
    result
}

// Image reports are content-addressed, not tag-addressed. Only read the
// exact folder for an immutable image ID returned by the shared engine.
fn read<T: serde::de::DeserializeOwned>(app: &Path, id: &str, file: &str) -> Option<T> {
    if !digest(id) {
        return None;
    }
    let folder = id.to_ascii_lowercase().replace(':', "-");
    records::read(app, &["insights", &folder, file])
}

fn sbom(app: &Path, id: &str) -> Option<ImageSbom> {
    read::<ImageSbom>(app, id, "sbom.json").filter(|s| s.image_id == id)
}

fn scan(app: &Path, id: &str, scanner: &str) -> Option<VulnerabilityReport> {
    read::<VulnerabilityReport>(app, id, &format!("{scanner}.json"))
        .filter(|r| r.image_id == id && r.source == scanner && r.identity_verified)
}

/// Package identifiers may include a namespace but not absolute paths,
/// URL credentials, query parameters or arbitrary free-form annotations.
fn field(s: &str) -> &str {
    if s.len() <= 192
        && !s.starts_with(['/', '~'])
        && !s.contains("..")
        && !s.contains(":/")
        && !s.contains(" /")
        && !s.trim_start_matches('@').contains('@')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-.+_:/@~, ".contains(&b))
        && redact(s) == s
    {
        s
    } else {
        "[redacted]"
    }
}

fn kind(p: &SbomPackage) -> &str {
    if !p.package_type.is_empty() {
        return field(&p.package_type);
    }
    p.purl
        .strip_prefix("pkg:")
        .and_then(|p| p.split_once('/'))
        .map(|(k, _)| field(k))
        .unwrap_or("")
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Spdx {
    spdx_version: String,
    data_license: String,
    packages: Vec<SpdxPackage>,
}

#[derive(Deserialize)]
struct SpdxPackage {
    #[serde(rename = "SPDXID")]
    id: String,
    name: String,
    #[serde(rename = "versionInfo", default)]
    version: String,
}

fn spdx_projection(s: &ImageSbom, doc: Spdx) -> Result<Value> {
    ensure!(
        doc.spdx_version.starts_with("SPDX-")
            && doc.packages.len() == s.packages.len()
            && doc
                .packages
                .iter()
                .zip(&s.packages)
                .all(|(a, b)| a.name == b.name && a.version == b.version),
        "Recorded SPDX document does not match the image inventory"
    );
    // The raw SPDX can include source locations, unrelated tags, command
    // strings, URLs and creator identities. Return an explicit projection.
    let packages: Vec<_> = doc
        .packages
        .iter()
        .take(PACKAGE_LIMIT)
        .map(|p| {
            json!({
                "SPDXID":field(&p.id),"name":field(&p.name),"versionInfo":field(&p.version)
            })
        })
        .collect();
    Ok(
        json!({"spdxVersion":field(&doc.spdx_version),"dataLicense":field(&doc.data_license),
        "packages":packages}),
    )
}

fn packages(app: &Path, id: &str, document: bool) -> Result<Value> {
    let s = sbom(app, id).context("Recorded Syft package inventory unavailable for this image")?;
    let mut result = json!({"imageId":id,"source":"syft","generated":s.generated.parse::<u64>().ok(),
        "totalPackages":s.packages.len(),"truncated":s.packages.len()>PACKAGE_LIMIT});
    if document {
        let doc = read(app, id, "sbom.spdx.json")
            .context("Recorded SPDX document unavailable for this image")?;
        result["format"] = json!("SPDX JSON");
        result["projection"] = json!("package metadata only");
        result["document"] = spdx_projection(&s, doc)?;
    } else {
        let packages: Vec<_> = s
            .packages
            .iter()
            .take(PACKAGE_LIMIT)
            .map(|p| {
                json!({
                    "name":field(&p.name),"version":field(&p.version),"type":kind(p)
                })
            })
            .collect();
        result["packages"] = Value::Array(packages);
    }
    Ok(result)
}

fn scan_summary(scan: &VulnerabilityReport) -> Value {
    json!({"source":scan.source,"generated":scan.generated.parse::<u64>().ok(),
        "scannerVersion":field(&scan.scanner_version),"databaseBuilt":field(&scan.database_built),
        "counts":SeverityCounts::of(&scan.findings),"total":scan.findings.len()})
}

fn scans(app: &Path, id: &str) -> Result<Value> {
    let mut reports = Vec::new();
    let mut unavailable = Vec::new();
    for scanner in SCANNERS {
        let Some(mut r) = scan(app, id, scanner) else {
            unavailable.push(scanner);
            continue;
        };
        let mut result = scan_summary(&r);
        r.findings.sort_by_key(|f| severity_rank(&f.severity));
        let findings:Vec<_> = r.findings.iter().take(100).map(|f|json!({
            "id":field(&f.id),"severity":field(&f.severity),"package":field(&f.package),
            "installedVersion":field(&f.installed_version),"fixedVersion":field(&f.fixed_version),
            "packageType":field(&f.evidence.package_type),"fixStatus":f.fix_status()
        })).collect();
        result["truncated"] = json!(r.findings.len() > findings.len());
        result["findings"] = Value::Array(findings);
        reports.push(result);
    }
    ensure!(
        !reports.is_empty(),
        "No verified Trivy or Grype report available for this image"
    );
    Ok(json!({"imageId":id,"scans":reports,"unavailable":unavailable}))
}

struct Metadata {
    id: String,
    size: i64,
    layers: Vec<String>,
}

async fn metadata(engine: &Engine, id: &str) -> Result<Metadata> {
    let i = engine
        .docker()
        .inspect_image(id)
        .await
        .context("Local image metadata unavailable")?;
    ensure!(
        i.id.as_deref() == Some(id),
        "Image changed during comparison"
    );
    let size = i
        .size
        .filter(|s| *s >= 0)
        .context("Image size unavailable")?;
    let layers = i
        .root_fs
        .and_then(|fs| fs.layers)
        .context("Image layer digests unavailable")?;
    ensure!(
        layers.iter().all(|s| digest(s)),
        "Image layer digests unavailable"
    );
    Ok(Metadata {
        id: id.to_owned(),
        size,
        layers,
    })
}

fn difference<T: Ord>(a: &BTreeSet<T>, b: &BTreeSet<T>, render: impl Fn(&T) -> Value) -> Value {
    let total = a.difference(b).count();
    let items: Vec<_> = a.difference(b).take(100).map(render).collect();
    json!({"count":total,"items":items,"truncated":total>items.len()})
}

fn package_set(s: &ImageSbom) -> BTreeSet<(&str, &str, &str)> {
    s.packages
        .iter()
        .map(|p| (kind(p), p.name.as_str(), p.version.as_str()))
        .collect()
}

fn compare(app: &Path, a: Metadata, b: Metadata) -> Value {
    let base = a
        .layers
        .iter()
        .zip(&b.layers)
        .take_while(|(x, y)| x == y)
        .count();
    let left: BTreeSet<_> = a.layers.iter().collect();
    let right: BTreeSet<_> = b.layers.iter().collect();
    let packages = match (sbom(app, &a.id), sbom(app, &b.id)) {
        (Some(x), Some(y)) => {
            let (l, r) = (package_set(&x), package_set(&y));
            let render = |&(kind, name, version): &(&str, &str, &str)| json!({"type":kind,"name":field(name),"version":field(version)});
            json!({"available":true,"added":difference(&r,&l,render),"removed":difference(&l,&r,render)})
        }
        _ => {
            json!({"available":false,"reason":"A recorded Syft inventory is required for both images"})
        }
    };
    let mut reports = Vec::new();
    for source in SCANNERS {
        let (x, y) = (scan(app, &a.id, source), scan(app, &b.id, source));
        let mut report = json!({"source":source,"image":x.as_ref().map(scan_summary),
            "other":y.as_ref().map(scan_summary),"available":x.is_some() && y.is_some()});
        if let (Some(x), Some(y)) = (x, y) {
            let keys = |r: VulnerabilityReport| {
                r.findings
                    .into_iter()
                    .map(|f| (f.id, f.package))
                    .collect::<BTreeSet<_>>()
            };
            let (l, r) = (keys(x), keys(y));
            let render =
                |(id, package): &(String, String)| json!({"id":field(id),"package":field(package)});
            report["added"] = difference(&r, &l, render);
            report["removed"] = difference(&l, &r, render);
        } else {
            report["reason"] =
                json!("A verified report from this scanner is required for both images");
        }
        reports.push(report);
    }
    json!({"image":{"id":a.id,"sizeBytes":a.size,"layers":a.layers.len()},
        "other":{"id":b.id,"sizeBytes":b.size,"layers":b.layers.len()},
        "deltaBytes":b.size-a.size,"sharedBaseLayers":base,
        "layers":{"added":difference(&right,&left,|d|json!(d)),"removed":difference(&left,&right,|d|json!(d))},
        "packages":packages,"scans":reports})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selection_rejects_unshared_ambiguous_and_non_digest_references() {
        let a = ContainerSummary {
            image: "web".into(),
            image_id: format!("sha256:{}", "a".repeat(64)),
            ..Default::default()
        };
        let b = ContainerSummary {
            image: "web".into(),
            image_id: format!("sha256:{}", "b".repeat(64)),
            ..Default::default()
        };
        let containers = [
            a,
            b,
            ContainerSummary {
                image: "bad".into(),
                image_id: "../other".into(),
                ..Default::default()
            },
        ];
        for name in ["private", "web", "bad", ""] {
            assert!(select(&containers, name).is_err());
        }
        assert_eq!(
            select(&containers, &containers[1].image_id).unwrap(),
            containers[1].image_id
        );
    }

    #[test]
    fn spdx_omits_locations_and_rejects_inventory_mismatch() {
        let doc = json!({"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0",
            "packages":[{"SPDXID":"SPDXRef-Package","name":"lib","versionInfo":"1","downloadLocation":"private"}],
            "files":[{"fileName":"/private"}],"name":"private"});
        let mut s = ImageSbom {
            packages: vec![SbomPackage {
                name: "lib".into(),
                version: "1".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let result = spdx_projection(&s, serde_json::from_value(doc.clone()).unwrap()).unwrap();
        assert!(!result.to_string().contains("private"));
        assert_eq!(result["packages"][0]["name"], "lib");
        s.packages[0].version = "2".into();
        assert!(spdx_projection(&s, serde_json::from_value(doc).unwrap()).is_err());
    }

    #[test]
    fn comparison_is_directional_and_missing_reports_are_not_clean_scans() {
        let left = Metadata {
            id: "a".repeat(64),
            size: 20,
            layers: vec!["base".into(), "old".into()],
        };
        let right = Metadata {
            id: "b".repeat(64),
            size: 15,
            layers: vec!["base".into(), "new".into()],
        };
        let result = compare(Path::new(env!("CARGO_MANIFEST_DIR")), left, right);
        assert_eq!(result["deltaBytes"], -5);
        assert_eq!(result["sharedBaseLayers"], 1);
        assert_eq!(result["layers"]["added"]["items"], json!(["new"]));
        assert_eq!(result["layers"]["removed"]["items"], json!(["old"]));
        assert_eq!(result["packages"]["available"], false);
        assert_eq!(result["scans"][0]["available"], false);
        assert!(result["scans"][0].get("added").is_none());
    }
}
