//! Demo backend for image details and the reports of Syft, Trivy and Grype. The advisories are made up for the demo.

use crate::demo::{arg_str, ok, with};
use cd_models::*;
use serde_json::Value;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Web,
    Api,
    ApiOld,
    Postgres,
    Redis,
    Prometheus,
    Grafana,
    Python,
    Nginx,
    Bare,
}

use Kind::*;

fn kind_of(id: &str) -> Kind {
    match id.trim_start_matches("sha256:").get(..6).unwrap_or_default() {
        "a1f3c9" => Web,
        "b27d41" => Api,
        "b27d40" => ApiOld,
        "c3e058" => Postgres,
        "d49a72" => Redis,
        "e5b183" => Prometheus,
        "f6c294" => Grafana,
        "0a7d3f" => Python,
        "1b8e40" => Nginx,
        _ => Bare,
    }
}

const ALPINE: &[(&str, &str, &str)] = &[
    ("alpine-baselayout", "3.6.8-r1", "apk"),
    ("apk-tools", "2.14.9-r2", "apk"),
    ("busybox", "1.37.0-r12", "apk"),
    ("ca-certificates", "20250911-r0", "apk"),
    ("libcrypto3", "3.5.1-r0", "apk"),
    ("libssl3", "3.5.1-r0", "apk"),
    ("libexpat", "2.7.1-r0", "apk"),
    ("musl", "1.2.5-r10", "apk"),
    ("musl-utils", "1.2.5-r10", "apk"),
    ("scanelf", "1.3.8-r1", "apk"),
    ("ssl_client", "1.37.0-r12", "apk"),
    ("zlib", "1.3.1-r2", "apk"),
];

const DEBIAN: &[(&str, &str, &str)] = &[
    ("base-files", "12.4+deb12u11", "deb"),
    ("bash", "5.2.15-2+b8", "deb"),
    ("coreutils", "9.1-1", "deb"),
    ("curl", "7.88.1-10+deb12u12", "deb"),
    ("gzip", "1.12-1", "deb"),
    ("libc6", "2.36-9+deb12u10", "deb"),
    ("libcurl4", "7.88.1-10+deb12u12", "deb"),
    ("libexpat1", "2.5.0-1+deb12u1", "deb"),
    ("libgnutls30", "3.7.9-2+deb12u4", "deb"),
    ("libsqlite3-0", "3.40.1-2+deb12u1", "deb"),
    ("libssl3", "3.0.16-1~deb12u1", "deb"),
    ("libxml2", "2.9.14+dfsg-1.3~deb12u1", "deb"),
    ("openssl", "3.0.16-1~deb12u1", "deb"),
    ("perl-base", "5.36.0-7+deb12u2", "deb"),
    ("tar", "1.34+dfsg-1.2+deb12u1", "deb"),
    ("tzdata", "2025b-0+deb12u1", "deb"),
    ("zlib1g", "1:1.2.13.dfsg-1", "deb"),
];

/// What Syft finds in each demo image: (name, version, type).
fn packages(kind: Kind) -> Vec<(&'static str, &'static str, &'static str)> {
    let mut list: Vec<(&str, &str, &str)> = match kind {
        Nginx | Python => DEBIAN.to_vec(),
        Prometheus => vec![("busybox", "1.36.1", "binary")],
        _ => ALPINE.to_vec(),
    };
    let extra: &[(&str, &str, &str)] = match kind {
        Web => &[
            ("nodejs", "22.15.0", "binary"),
            ("@babel/runtime", "7.26.10", "npm"),
            ("axios", "1.8.4", "npm"),
            ("body-parser", "2.2.0", "npm"),
            ("cookie", "0.7.2", "npm"),
            ("cross-spawn", "7.0.6", "npm"),
            ("express", "5.1.0", "npm"),
            ("jsonwebtoken", "9.0.2", "npm"),
            ("nanoid", "3.3.11", "npm"),
            ("next", "15.3.1", "npm"),
            ("path-to-regexp", "8.2.0", "npm"),
            ("postcss", "8.5.3", "npm"),
            ("react", "19.1.0", "npm"),
            ("react-dom", "19.1.0", "npm"),
            ("semver", "7.7.2", "npm"),
            ("sharp", "0.34.1", "npm"),
            ("undici", "6.21.2", "npm"),
            ("ws", "8.18.1", "npm"),
        ],
        Api => &[
            ("stdlib", "go1.24.2", "go-module"),
            ("github.com/go-chi/chi/v5", "v5.2.1", "go-module"),
            ("github.com/golang-jwt/jwt/v5", "v5.2.1", "go-module"),
            ("github.com/jackc/pgx/v5", "v5.7.4", "go-module"),
            ("github.com/redis/go-redis/v9", "v9.7.1", "go-module"),
            ("github.com/prometheus/client_golang", "v1.21.1", "go-module"),
            ("golang.org/x/crypto", "v0.38.0", "go-module"),
            ("golang.org/x/net", "v0.38.0", "go-module"),
            ("golang.org/x/text", "v0.23.0", "go-module"),
            ("google.golang.org/grpc", "v1.71.1", "go-module"),
            ("google.golang.org/protobuf", "v1.36.6", "go-module"),
        ],
        ApiOld => &[
            ("stdlib", "go1.23.4", "go-module"),
            ("github.com/go-chi/chi/v5", "v5.1.0", "go-module"),
            ("github.com/golang-jwt/jwt/v5", "v5.2.0", "go-module"),
            ("github.com/jackc/pgx/v5", "v5.7.1", "go-module"),
            ("github.com/redis/go-redis/v9", "v9.7.0", "go-module"),
            ("github.com/prometheus/client_golang", "v1.20.5", "go-module"),
            ("golang.org/x/crypto", "v0.31.0", "go-module"),
            ("golang.org/x/net", "v0.33.0", "go-module"),
            ("golang.org/x/text", "v0.21.0", "go-module"),
            ("google.golang.org/grpc", "v1.68.0", "go-module"),
            ("google.golang.org/protobuf", "v1.35.2", "go-module"),
        ],
        Postgres => &[
            ("postgresql17", "17.4-r0", "apk"),
            ("postgresql17-client", "17.4-r0", "apk"),
            ("icu-libs", "76.1-r0", "apk"),
            ("krb5-libs", "1.21.3-r0", "apk"),
            ("libxml2", "2.13.6-r0", "apk"),
            ("lz4-libs", "1.10.0-r0", "apk"),
            ("zstd-libs", "1.5.6-r2", "apk"),
            ("gosu", "1.17", "binary"),
            ("stdlib", "go1.22.10", "go-module"),
        ],
        Redis => &[("redis", "7.4.2", "binary"), ("gosu", "1.17", "binary"), ("stdlib", "go1.22.10", "go-module"), ("tzdata", "2025b-r0", "apk")],
        Prometheus => &[
            ("prometheus", "3.1.0", "binary"),
            ("stdlib", "go1.23.8", "go-module"),
            ("github.com/golang-jwt/jwt/v5", "v5.2.1", "go-module"),
            ("github.com/prometheus/common", "v0.61.0", "go-module"),
            ("golang.org/x/net", "v0.34.0", "go-module"),
            ("golang.org/x/oauth2", "v0.24.0", "go-module"),
            ("google.golang.org/grpc", "v1.69.2", "go-module"),
            ("k8s.io/client-go", "v0.32.0", "go-module"),
        ],
        Grafana => &[
            ("grafana", "11.4.0", "binary"),
            ("stdlib", "go1.23.4", "go-module"),
            ("github.com/golang-jwt/jwt/v4", "v4.5.1", "go-module"),
            ("golang.org/x/crypto", "v0.31.0", "go-module"),
            ("golang.org/x/net", "v0.33.0", "go-module"),
            ("google.golang.org/grpc", "v1.68.0", "go-module"),
            ("dompurify", "3.2.3", "npm"),
            ("moment", "2.30.1", "npm"),
        ],
        Python => &[
            ("python", "3.12.10", "binary"),
            ("certifi", "2025.1.31", "python"),
            ("cryptography", "44.0.1", "python"),
            ("django", "5.1.6", "python"),
            ("gunicorn", "23.0.0", "python"),
            ("h11", "0.14.0", "python"),
            ("idna", "3.10", "python"),
            ("jinja2", "3.1.5", "python"),
            ("pip", "25.0.1", "python"),
            ("pyyaml", "6.0.2", "python"),
            ("requests", "2.32.3", "python"),
            ("setuptools", "75.8.0", "python"),
            ("sqlparse", "0.5.3", "python"),
            ("urllib3", "2.3.0", "python"),
        ],
        Nginx => &[("nginx", "1.27.5-1~bookworm", "deb"), ("nginx-module-njs", "1.27.5+0.8.10-1~bookworm", "deb")],
        Bare => &[],
    };
    list.extend_from_slice(extra);
    list
}

/// Which scanner reports an advisory.
#[derive(Clone, Copy, PartialEq, Eq)]
enum By {
    Both,
    Trivy,
    Grype,
}

/// A made-up advisory: ID, Trivy severity, Grype severity (empty when the same), package, fixed version, title, who
/// reports it and the images whose package is affected.
type Advisory = (&'static str, &'static str, &'static str, &'static str, &'static str, &'static str, By, &'static [Kind]);

const ALPINE_KINDS: &[Kind] = &[Web, Api, ApiOld, Postgres, Redis, Grafana, Bare];
const GOSU_KINDS: &[Kind] = &[Postgres, Redis];

const ADVISORIES: &[Advisory] = &[
    ("CVE-2026-0410", "HIGH", "", "libssl3", "3.5.2-r0", "OpenSSL: out-of-bounds read in X.509 name constraint checks", By::Both, ALPINE_KINDS),
    ("CVE-2026-0410", "HIGH", "", "libcrypto3", "3.5.2-r0", "OpenSSL: out-of-bounds read in X.509 name constraint checks", By::Both, ALPINE_KINDS),
    ("CVE-2026-1187", "MEDIUM", "", "busybox", "", "BusyBox: heap buffer overflow in the awk applet", By::Both, &[Web, Api, ApiOld, Postgres, Redis, Grafana, Bare, Prometheus]),
    ("CVE-2026-2290", "MEDIUM", "", "libexpat", "2.7.2-r0", "Expat: excessive memory use when parsing nested entities", By::Trivy, ALPINE_KINDS),
    ("CVE-2026-3315", "LOW", "", "musl", "1.2.5-r11", "musl: out-of-bounds write in iconv with crafted EUC-KR input", By::Both, ALPINE_KINDS),
    ("CVE-2026-0777", "LOW", "Negligible", "zlib", "", "zlib: integer overflow in inflateGetHeader with a large extra field", By::Grype, ALPINE_KINDS),
    ("CVE-2026-0410", "HIGH", "", "openssl", "3.0.17-1~deb12u1", "OpenSSL: out-of-bounds read in X.509 name constraint checks", By::Both, &[Nginx, Python]),
    ("CVE-2026-0410", "HIGH", "", "libssl3", "3.0.17-1~deb12u1", "OpenSSL: out-of-bounds read in X.509 name constraint checks", By::Both, &[Nginx, Python]),
    ("CVE-2026-1873", "HIGH", "", "libxml2", "2.9.14+dfsg-1.3~deb12u2", "libxml2: use-after-free in xmlXIncludeAddNode", By::Both, &[Nginx, Python]),
    ("CVE-2026-1874", "MEDIUM", "", "libxml2", "2.13.8-r0", "libxml2: NULL pointer dereference in xmlSchemaValidateStream", By::Both, &[Postgres]),
    ("CVE-2026-2654", "MEDIUM", "", "curl", "7.88.1-10+deb12u13", "curl: netrc credentials leak on cross-origin redirect", By::Both, &[Nginx, Python]),
    ("CVE-2026-2654", "MEDIUM", "", "libcurl4", "7.88.1-10+deb12u13", "curl: netrc credentials leak on cross-origin redirect", By::Both, &[Nginx, Python]),
    ("CVE-2026-4021", "CRITICAL", "High", "perl-base", "", "Perl: heap buffer overflow in tr/// with multibyte characters", By::Both, &[Nginx, Python]),
    ("CVE-2026-3378", "MEDIUM", "", "libgnutls30", "3.7.9-2+deb12u5", "GnuTLS: timing side channel in RSA-PSK key exchange", By::Trivy, &[Nginx, Python]),
    ("CVE-2026-0988", "LOW", "Negligible", "libc6", "", "glibc: assertion failure in getaddrinfo on a crafted DNS reply", By::Both, &[Nginx, Python]),
    ("CVE-2026-1510", "LOW", "Negligible", "tar", "", "GNU tar: one-byte out-of-bounds read with crafted archives", By::Grype, &[Nginx, Python]),
    ("CVE-2026-1777", "MEDIUM", "", "libsqlite3-0", "3.40.1-2+deb12u2", "SQLite: integer overflow in the concat_ws function", By::Both, &[Python]),
    ("CVE-2026-2299", "HIGH", "", "nginx", "1.27.6-1~bookworm", "nginx: memory disclosure in the ngx_http_mp4_module", By::Both, &[Nginx]),
    ("CVE-2026-27109", "CRITICAL", "", "next", "15.3.4", "Next.js: authorization bypass in middleware", By::Both, &[Web]),
    ("GHSA-7q4h-9x2c-r8mf", "HIGH", "", "ws", "8.18.3", "ws: denial of service when a request has many HTTP headers", By::Both, &[Web]),
    ("GHSA-3fvg-4m8p-c2wq", "HIGH", "", "axios", "1.12.0", "axios: SSRF and credential leakage through absolute URLs", By::Both, &[Web]),
    ("GHSA-h5c3-5r3r-rr8q", "MEDIUM", "", "undici", "6.21.3", "undici: unbounded memory use with bad certificates", By::Both, &[Web]),
    ("GHSA-9wv6-86v2-598j", "MEDIUM", "", "path-to-regexp", "8.2.1", "path-to-regexp: backtracking regular expressions", By::Grype, &[Web]),
    ("GHSA-pxg6-pf52-xh8x", "LOW", "", "cookie", "", "cookie: name, path and domain accept out-of-bounds characters", By::Trivy, &[Web]),
    ("GHSA-968p-4wvh-cqc8", "MEDIUM", "", "@babel/runtime", "7.26.11", "Babel: inefficient RegExp complexity in generated code", By::Both, &[Web]),
    ("CVE-2026-1146", "HIGH", "", "stdlib", "go1.24.5", "net/http: request smuggling through invalid chunked extensions", By::Both, &[Api, ApiOld, Prometheus, Grafana, Postgres, Redis]),
    ("CVE-2026-1192", "MEDIUM", "", "stdlib", "go1.24.4", "crypto/x509: excessive CPU use on certificates with many policies", By::Both, &[ApiOld, Prometheus, Grafana, Postgres, Redis]),
    ("CVE-2026-1193", "LOW", "", "stdlib", "go1.23.10", "os: inconsistent handling of O_CREATE|O_EXCL on symlinks", By::Trivy, GOSU_KINDS),
    ("GO-2026-3514", "MEDIUM", "", "golang.org/x/net", "v0.42.0", "x/net/html: quadratic parsing of some unclosed tags", By::Both, &[Api, ApiOld, Prometheus, Grafana]),
    ("CVE-2026-22871", "CRITICAL", "", "golang.org/x/crypto", "v0.40.0", "x/crypto/ssh: authorization bypass through misuse of PublicKeyCallback", By::Both, &[ApiOld, Grafana]),
    ("GHSA-mh63-6h87-95cp", "HIGH", "", "github.com/golang-jwt/jwt/v5", "v5.2.2", "jwt-go: excessive memory allocation while parsing headers", By::Both, &[Api, ApiOld, Prometheus]),
    ("CVE-2026-30204", "HIGH", "", "github.com/golang-jwt/jwt/v4", "v4.5.2", "jwt-go: excessive memory allocation while parsing headers", By::Both, &[Grafana]),
    ("GHSA-prjq-f4q3-fvxr", "MEDIUM", "", "google.golang.org/grpc", "v1.71.2", "gRPC-Go: private tokens may be logged on connection failures", By::Grype, &[ApiOld, Grafana]),
    ("GO-2026-3611", "CRITICAL", "", "github.com/jackc/pgx/v5", "v5.7.4", "pgx: SQL injection through placeholder confusion with dollar-quoted strings", By::Both, &[ApiOld]),
    ("CVE-2026-0233", "LOW", "", "github.com/redis/go-redis/v9", "v9.7.3", "go-redis: out-of-order responses when the CLIENT SETINFO command times out", By::Both, &[Api, ApiOld]),
    ("CVE-2026-24486", "HIGH", "", "django", "5.1.9", "Django: SQL injection in column aliases of QuerySet.values()", By::Both, &[Python]),
    ("CVE-2026-22195", "MEDIUM", "", "jinja2", "3.1.6", "Jinja: sandbox breakout through the attr filter", By::Both, &[Python]),
    ("CVE-2026-0147", "MEDIUM", "", "urllib3", "2.5.0", "urllib3: redirects are not disabled when retries are disabled on PoolManager", By::Trivy, &[Python]),
    ("CVE-2026-1001", "HIGH", "", "setuptools", "78.1.1", "setuptools: path traversal in PackageIndex.download", By::Both, &[Python]),
    ("CVE-2026-28131", "CRITICAL", "", "h11", "0.16.0", "h11: request smuggling through lenient chunked-encoding parsing", By::Both, &[Python]),
    ("CVE-2026-1588", "MEDIUM", "", "requests", "2.32.4", "Requests: .netrc credentials leak to third parties via crafted URLs", By::Grype, &[Python]),
    ("CVE-2026-21099", "HIGH", "", "redis", "7.4.3", "Redis: out-of-bounds write in hyperloglog commands", By::Both, &[Redis]),
    ("CVE-2026-1094", "HIGH", "", "postgresql17", "17.5-r0", "PostgreSQL: quoting bypass in libpq string escaping functions", By::Both, &[Postgres]),
    ("CVE-2026-1095", "MEDIUM", "", "krb5-libs", "1.21.3-r1", "Kerberos: memory leak in GSS message token handling", By::Both, &[Postgres]),
    ("GHSA-vhxf-7vqr-mrjg", "MEDIUM", "", "dompurify", "3.2.4", "DOMPurify: mutation XSS through nesting-based mXSS", By::Both, &[Grafana]),
    ("GHSA-8hfj-j24r-96c4", "HIGH", "", "moment", "", "Moment.js: inefficient parsing of RFC 2822 dates", By::Grype, &[Grafana]),
];

fn capitalized(severity: &str) -> String {
    let lower = severity.to_ascii_lowercase();
    let mut chars = lower.chars();
    chars.next().map(|c| c.to_ascii_uppercase().to_string() + chars.as_str()).unwrap_or_default()
}

fn now_s() -> i64 {
    (js_sys::Date::now() / 1000.0) as i64
}

fn name_of(id: &str) -> String {
    with(|d| d.images.iter().find(|i| i.id == id).and_then(|i| i.repo_tags.first().cloned())).unwrap_or_else(|| short_id(id))
}

fn scan(id: &str, scanner: &str, generated: i64) -> VulnerabilityReport {
    let kind = kind_of(id);
    let pkgs = packages(kind);
    let mut findings: Vec<VulnerabilityFinding> = ADVISORIES
        .iter()
        .filter(|a| a.7.contains(&kind))
        .filter(|a| match a.6 {
            By::Both => true,
            By::Trivy => scanner == "trivy",
            By::Grype => scanner == "grype",
        })
        .filter_map(|&(adv, trivy, grype, package, fixed, title, _, _)| {
            let &(_, installed, package_type) = pkgs.iter().find(|p| p.0 == package)?;
            let severity = match (scanner, grype) {
                ("trivy", _) => trivy.to_string(),
                (_, "") => capitalized(trivy),
                (_, g) => g.to_string(),
            };
            let evidence = MatchEvidence {
                package_type: package_type.into(),
                severity_source: if scanner == "trivy" { "Demo vendor".into() } else { String::new() },
                namespace: format!("demo:{package_type}"),
                method: if scanner == "trivy" { "Package inventory" } else { "exact-direct-match" }.into(),
                fix_state: if !fixed.is_empty() { "fixed" } else if scanner == "trivy" { "fix_deferred" } else { "not-fixed" }.into(),
                ..Default::default()
            };
            Some(VulnerabilityFinding { id: adv.into(), severity, package: package.into(), installed_version: installed.into(), fixed_version: fixed.into(), title: title.into(), evidence })
        })
        .collect();
    // Two catalog entries for one package, with a version reported only for the binary.
    if matches!(kind, Nginx | Python) {
        if let Some(package) = findings.iter_mut().find(|f| f.package == "curl") {
            package.fixed_version.clear();
            package.evidence.fix_state = "will_not_fix".into();
            if scanner == "grype" {
                package.severity = "Critical".into();
                package.evidence.fix_state = "wont-fix".into();
                let mut binary = package.clone();
                binary.installed_version = "7.88.1".into();
                binary.fixed_version = "8.1.0".into();
                binary.evidence = MatchEvidence {
                    package_type: "binary".into(), namespace: "demo:cpe".into(), method: "cpe-match".into(),
                    cvss: vec!["v3.1 9.1 · Demo".into()], fix_state: "fixed".into(), ..Default::default()
                };
                findings.push(binary);
            }
        }
    }
    let counts = SeverityCounts::of(&findings);
    VulnerabilityReport {
        source: scanner.into(),
        image_name: name_of(id),
        image_id: id.into(),
        generated: generated.to_string(),
        scanner_version: "Demo".into(),
        database_built: String::from(js_sys::Date::new(&(((generated - 3600) * 1000) as f64).into()).to_iso_string()),
        ignored: if scanner == "grype" && matches!(kind, Nginx | Python) { vec![("CVE-2026-3378".into(), "libgnutls30".into())] } else { Vec::new() },
        critical: counts.critical,
        high: counts.high,
        medium: counts.medium,
        low: counts.low,
        findings,
        identity_verified: true,
    }
}

fn purl(kind: &str, name: &str, version: &str) -> String {
    match kind {
        "apk" => format!("pkg:apk/alpine/{name}@{version}?arch=x86_64"),
        "deb" => format!("pkg:deb/debian/{name}@{version}?arch=amd64&distro=debian-12"),
        "npm" => format!("pkg:npm/{}@{version}", name.replace('@', "%40")),
        "go-module" => format!("pkg:golang/{name}@{version}"),
        "python" => format!("pkg:pypi/{name}@{version}"),
        _ => format!("pkg:generic/{name}@{version}"),
    }
}

fn sbom(id: &str, generated: i64) -> ImageSbom {
    let packages: Vec<SbomPackage> = packages(kind_of(id)).into_iter().map(|(name, version, kind)| SbomPackage { name: name.into(), version: version.into(), package_type: kind.into(), purl: purl(kind, name, version) }).collect();
    let image_name = name_of(id);
    let document = serde_json::json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": image_name,
        "creationInfo": { "creators": ["Tool: syft", "Organization: Container Desktop demo"] },
        "packages": packages.iter().map(|p| serde_json::json!({ "name": p.name, "versionInfo": p.version, "externalRefs": [{ "referenceType": "purl", "referenceLocator": p.purl }] })).collect::<Vec<_>>(),
    })
    .to_string();
    ImageSbom { image_id: id.into(), image_name, format: "SPDX JSON".into(), generated: generated.to_string(), packages, document }
}

thread_local! {
    static REPORTS: RefCell<Option<HashMap<String, ImageReports>>> = const { RefCell::new(None) };
}

/// Some images come scanned already, so the drawer and the Security page have something to show.
fn seeded() -> HashMap<String, ImageReports> {
    let full = |short: &str| format!("sha256:{short}{}", "9f8e7d6c5b4a3210".repeat(3));
    let now = now_s();
    let hours = |h: i64| now - h * 3600;
    let mut m = HashMap::new();
    for (short, trivy, grype, syft) in [
        ("a1f3c9", Some(20), Some(20), Some(20)),
        ("b27d41", Some(3), None, Some(3)),
        ("b27d40", Some(9 * 24), Some(9 * 24), Some(9 * 24)),
        ("c3e058", None, Some(26), None),
        ("1b8e40", Some(50), Some(50), Some(50)),
        ("f6c294", Some(5), None, None),
    ] {
        let id = full(short);
        let mut r = ImageReports { image_id: id.clone(), sbom: syft.map(|h| sbom(&id, hours(h))), scans: Vec::new() };
        if let Some(h) = trivy {
            r.put_scan(scan(&id, "trivy", hours(h)));
        }
        if let Some(h) = grype {
            r.put_scan(scan(&id, "grype", hours(h)));
        }
        m.insert(id, r);
    }
    m
}

fn reports<R>(f: impl FnOnce(&mut HashMap<String, ImageReports>) -> R) -> R {
    REPORTS.with(|r| f(r.borrow_mut().get_or_insert_with(seeded)))
}

fn present() -> Vec<String> {
    with(|d| d.images.iter().map(|i| i.id.clone()).collect())
}

fn iso(secs: i64) -> String {
    String::from(js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(secs as f64 * 1000.0)).to_iso_string())
}

fn strings(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

fn inspect(id: &str) -> Result<ImageDetail, String> {
    let image = with(|d| d.images.iter().find(|i| i.id == id).cloned()).ok_or_else(|| format!("No such image: {}", short_id(id)))?;
    let kind = kind_of(id);
    let hex: String = id.trim_start_matches("sha256:").chars().rev().collect();
    let digests = image
        .repo_tags
        .iter()
        .filter(|t| t.contains('/') || matches!(kind, Postgres | Redis | Nginx))
        .map(|t| format!("{}@sha256:{hex}", t.rsplit_once(':').map(|(repo, _)| repo).unwrap_or(t)))
        .take(1)
        .collect();
    let path = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    let oci = |source: &str, version: &str| -> BTreeMap<String, String> {
        BTreeMap::from([
            ("org.opencontainers.image.source".to_string(), source.to_string()),
            ("org.opencontainers.image.version".to_string(), version.to_string()),
            ("org.opencontainers.image.revision".to_string(), "4f9c2e1b7a03d5c86e21f0b94a7d3c5e81b6f2a0".to_string()),
            ("org.opencontainers.image.licenses".to_string(), "Apache-2.0".to_string()),
        ])
    };
    let mut d = ImageDetail {
        id: image.id.clone(),
        repo_tags: image.repo_tags.clone(),
        repo_digests: digests,
        created: iso(image.created),
        size: image.size,
        os: "linux".into(),
        architecture: "amd64".into(),
        layers: 4,
        env: vec![path.into()],
        cmd: strings(&["/bin/sh"]),
        ..Default::default()
    };
    match kind {
        Web => {
            d.entrypoint = strings(&["docker-entrypoint.sh"]);
            d.cmd = strings(&["node", "server.js"]);
            d.working_dir = "/app".into();
            d.user = "node".into();
            d.env = strings(&[path, "NODE_VERSION=22.15.0", "NODE_ENV=production", "PORT=3000", "NEXT_TELEMETRY_DISABLED=1"]);
            d.exposed_ports = strings(&["3000/tcp"]);
            d.healthcheck = strings(&["CMD-SHELL", "wget -qO- http://localhost:3000/healthz || exit 1"]);
            d.labels = oci("https://github.com/acme/shop-web", "2.4.1");
        }
        Api | ApiOld => {
            let version = if kind == Api { "2.4.1" } else { "2.4.0" };
            d.entrypoint = strings(&["/usr/local/bin/shop-api"]);
            d.cmd = strings(&["serve", "--addr=:8080"]);
            d.user = "65532:65532".into();
            d.env = strings(&[path, "SHOP_ENV=production", "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt"]);
            d.exposed_ports = strings(&["8080/tcp", "9102/tcp"]);
            d.healthcheck = strings(&["CMD", "/usr/local/bin/shop-api", "healthcheck"]);
            d.labels = oci("https://github.com/acme/shop-api", version);
        }
        Postgres => {
            d.entrypoint = strings(&["docker-entrypoint.sh"]);
            d.cmd = strings(&["postgres"]);
            d.env = strings(&[path, "GOSU_VERSION=1.17", "LANG=en_US.utf8", "PG_MAJOR=17", "PG_VERSION=17.4", "PGDATA=/var/lib/postgresql/data"]);
            d.exposed_ports = strings(&["5432/tcp"]);
            d.volumes = strings(&["/var/lib/postgresql/data"]);
            d.stop_signal = "SIGINT".into();
        }
        Redis => {
            d.entrypoint = strings(&["docker-entrypoint.sh"]);
            d.cmd = strings(&["redis-server"]);
            d.working_dir = "/data".into();
            d.env = strings(&[path, "GOSU_VERSION=1.17", "REDIS_VERSION=7.4.2"]);
            d.exposed_ports = strings(&["6379/tcp"]);
            d.volumes = strings(&["/data"]);
        }
        Prometheus => {
            d.entrypoint = strings(&["/bin/prometheus"]);
            d.cmd = strings(&["--config.file=/etc/prometheus/prometheus.yml", "--storage.tsdb.path=/prometheus"]);
            d.working_dir = "/prometheus".into();
            d.user = "nobody".into();
            d.exposed_ports = strings(&["9090/tcp"]);
            d.volumes = strings(&["/prometheus"]);
            d.author = "The Prometheus Authors <prometheus-developers@googlegroups.com>".into();
            d.labels = BTreeMap::from([
                ("maintainer".to_string(), "The Prometheus Authors <prometheus-developers@googlegroups.com>".to_string()),
                ("org.opencontainers.image.source".to_string(), "https://github.com/prometheus/prometheus".to_string()),
            ]);
        }
        Grafana => {
            d.entrypoint = strings(&["/run.sh"]);
            d.working_dir = "/usr/share/grafana".into();
            d.user = "472".into();
            d.cmd = Vec::new();
            d.env = strings(&[path, "GF_PATHS_CONFIG=/etc/grafana/grafana.ini", "GF_PATHS_DATA=/var/lib/grafana", "GF_PATHS_HOME=/usr/share/grafana", "GF_PATHS_LOGS=/var/log/grafana", "GF_PATHS_PLUGINS=/var/lib/grafana/plugins"]);
            d.exposed_ports = strings(&["3000/tcp"]);
            d.labels = BTreeMap::from([("maintainer".to_string(), "Grafana Labs <hello@grafana.com>".to_string()), ("org.opencontainers.image.source".to_string(), "https://github.com/grafana/grafana".to_string())]);
        }
        Python => {
            d.cmd = strings(&["sleep", "infinity"]);
            d.working_dir = "/workspaces/ledger-service".into();
            d.user = "vscode".into();
            d.env = strings(&[path, "PYTHON_VERSION=3.12.10", "PYTHONUNBUFFERED=1", "PIP_DISABLE_PIP_VERSION_CHECK=1"]);
            d.labels = BTreeMap::from([
                ("devcontainer.local_folder".to_string(), "C:\\src\\ledger-service".to_string()),
                ("devcontainer.metadata".to_string(), "[{\"remoteUser\":\"vscode\"}]".to_string()),
            ]);
        }
        Nginx => {
            d.entrypoint = strings(&["/docker-entrypoint.sh"]);
            d.cmd = strings(&["nginx", "-g", "daemon off;"]);
            d.env = strings(&[path, "NGINX_VERSION=1.27.5", "NJS_VERSION=0.8.10", "PKG_RELEASE=1~bookworm"]);
            d.exposed_ports = strings(&["80/tcp"]);
            d.stop_signal = "SIGQUIT".into();
            d.labels = BTreeMap::from([("maintainer".to_string(), "NGINX Docker Maintainers <docker-maint@nginx.com>".to_string())]);
        }
        Bare => {}
    }
    Ok(d)
}

pub(super) fn comparison(id: &str, other: &str) -> Result<ImageComparison, String> {
    let snapshot = |id: &str| -> Result<ImageSnapshot, String> {
        let d = inspect(id)?;
        let layers = crate::demo_extra::image_layers(id);
        Ok(ImageSnapshot {
            id: id.into(), platform: layers.platform, size: d.size,
            layers: layers.layers.into_iter().filter(|l| l.index.is_some()).map(|l| l.digest).collect(),
        })
    };
    let (base, target) = (snapshot(id)?, snapshot(other)?);
    reports(|m| {
        let empty = ImageReports::default();
        Ok(ImageComparison::new(base, target, m.get(id).unwrap_or(&empty), m.get(other).unwrap_or(&empty)))
    })
}

pub fn handle(cmd: &str, args: &Value) -> Result<String, String> {
    match cmd {
        "inspect_image" => inspect(&arg_str(args, "id")).and_then(ok),
        "image_reports" => {
            let id = arg_str(args, "image_id");
            ok(reports(|m| m.get(&id).cloned()).unwrap_or(ImageReports { image_id: id, ..Default::default() }))
        }
        "image_security" => ok(reports(|m| m.values().map(ImageReports::summary).collect::<Vec<_>>())),
        "image_security_overview" => {
            let ids = present();
            let kept: Vec<ImageReports> = reports(|m| m.values().filter(|r| ids.contains(&r.image_id)).cloned().collect());
            ok(security_overview(&kept))
        }
        "image_scan" => {
            let (scanner, id) = (arg_str(args, "scanner"), arg_str(args, "image_id"));
            if !present().contains(&id) {
                return Err(format!("No such image: {}", short_id(&id)));
            }
            let report = scan(&id, &scanner, now_s());
            reports(|m| m.entry(id.clone()).or_insert_with(|| ImageReports { image_id: id.clone(), ..Default::default() }).put_scan(report.clone()));
            ok(report)
        }
        "image_sbom_generate" => {
            let id = arg_str(args, "image_id");
            if !present().contains(&id) {
                return Err(format!("No such image: {}", short_id(&id)));
            }
            let doc = sbom(&id, now_s());
            reports(|m| m.entry(id.clone()).or_insert_with(|| ImageReports { image_id: id.clone(), ..Default::default() }).sbom = Some(doc.clone()));
            ok(doc)
        }
        other => Err(format!("demo backend: unknown command {other}")),
    }
}
