use super::{bind_runtime_file, checked};
use anyhow::{ensure, Result};
use std::{
    fs::{self, File},
    io::{self, Write},
    path::Path,
    process::Command,
};

pub(super) const BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";
const MAX_PEM: usize = 192 * 1024;
const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const END: &str = "-----END CERTIFICATE-----";

// Do not feed keys or mixed PEM files to a general-purpose OpenSSL reader.
fn certificate_count(pem: &str) -> Result<usize> {
    ensure!(pem.len() <= MAX_PEM, "guest trust bundle too large");
    let mut count = 0;
    let mut inside = false;
    for line in pem.lines() {
        match line {
            BEGIN if !inside => inside = true,
            END if inside => {
                count += 1;
                inside = false;
            }
            "" => {}
            _ => ensure!(
                inside
                    && line
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')),
                "guest trust must contain only PEM certificates"
            ),
        }
    }
    ensure!(count > 0 && !inside, "incomplete guest trust bundle");
    Ok(count)
}

pub(super) fn install(pem: &str) -> Result<()> {
    let count = certificate_count(pem)?;
    let target = format!("/guest{BUNDLE}");
    ensure!(
        fs::canonicalize(&target)? == Path::new(&target)
            && fs::metadata(&target)?.is_file()
            && fs::metadata(&target)?.len() <= 8 * 1024 * 1024,
        "invalid guest CA bundle"
    );

    // Decode every certificate and re-emit only the public X.509 objects.
    fs::write("/run/roots.pem", pem)?;
    checked(Command::new("openssl").args([
        "crl2pkcs7",
        "-nocrl",
        "-certfile",
        "/run/roots.pem",
        "-out",
        "/run/roots.p7b",
    ]))?;
    checked(Command::new("openssl").args([
        "pkcs7",
        "-in",
        "/run/roots.p7b",
        "-print_certs",
        "-quiet",
        "-out",
        "/run/public.pem",
    ]))?;
    let roots = fs::read_to_string("/run/public.pem")?;
    ensure!(
        certificate_count(&roots)? == count,
        "invalid guest certificates"
    );
    let mut combined = File::create_new("/run/ca-certificates.crt")?;
    io::copy(&mut File::open(&target)?, &mut combined)?;
    writeln!(combined, "\n{roots}")?;
    drop(combined);
    bind_runtime_file("/run/ca-certificates.crt", &target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_bounded_certificate_blocks_reach_openssl() {
        let block = format!("{BEGIN}\r\nAQI=\r\n{END}\r\n");
        assert_eq!(certificate_count(&block.repeat(2)).unwrap(), 2);
        for invalid in [
            format!("{block}-----BEGIN PRIVATE KEY-----\nAQI=\n-----END PRIVATE KEY-----"),
            format!("{BEGIN}\ninvalid text\n{END}"),
            format!("{BEGIN}\nAQI="),
            block.repeat(MAX_PEM / block.len() + 1),
        ] {
            assert!(certificate_count(&invalid).is_err());
        }
    }
}
