//! The public certificates of the roots that an administrator or a device management profile trusts on this Mac: the
//! ones with trust settings in the admin domain, like the `.Enterprise` and `.GroupPolicy` stores on Windows.
//! Apple's own root collection and the current user's trust settings are left out.
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use core_foundation::{
    array::CFArray,
    base::{CFType, TCFType},
};
use security_framework::{
    certificate::SecCertificate,
    trust_settings::{Domain, TrustSettings, TrustSettingsForCertificate},
};
use security_framework_sys::{
    base::errSecSuccess,
    trust_settings::{SecTrustSettingsCopyTrustSettings, kSecTrustSettingsDomainAdmin},
};
use x509_parser::{certificate::X509Certificate, prelude::FromDer};

const MAX_PEM: usize = 180_000;

fn append(pem: &mut String, der: &[u8]) -> Result<()> {
    ensure!(der.len() <= MAX_PEM, "enterprise certificate too large");
    let mut block = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in STANDARD.encode(der).as_bytes().chunks(64) {
        block.push_str(std::str::from_utf8(line)?);
        block.push('\n');
    }
    block.push_str("-----END CERTIFICATE-----\n");
    if !pem.contains(&block) {
        ensure!(
            pem.len() + block.len() <= MAX_PEM,
            "enterprise root bundle too large"
        );
        pem.push_str(&block);
    }
    Ok(())
}

/// A self-signed certificate authority that is valid now.
fn is_root(der: &[u8]) -> bool {
    let Ok((rest, cert)) = X509Certificate::from_der(der) else {
        return false;
    };
    rest.is_empty()
        && cert.is_ca()
        && cert.subject().as_raw() == cert.issuer().as_raw()
        && cert.validity().is_valid()
        && cert.verify_signature(None).is_ok()
}

/// Whether the root is trusted for TLS servers. An entry can also distrust a certificate or limit it to other uses, and
/// the user can distrust what an administrator trusts.
fn trusted_for_tls(cert: &SecCertificate) -> bool {
    let setting = |domain| TrustSettings::new(domain).tls_trust_settings_for_certificate(cert);
    let trusts = |setting| {
        matches!(
            setting,
            TrustSettingsForCertificate::TrustRoot | TrustSettingsForCertificate::TrustAsRoot
        )
    };
    let Ok(admin) = setting(Domain::Admin) else {
        return false;
    };
    // The user domain has no entry for most certificates, which macOS reports as an error.
    let user = setting(Domain::User).ok().flatten();
    // `None` is an entry without restrictions, but also one that is only about other uses, such as code signing.
    admin.map_or_else(|| unrestricted(cert), trusts) && user.is_none_or(trusts)
}

/// Whether the administrator's entry is empty, which means that the root is trusted for everything.
fn unrestricted(cert: &SecCertificate) -> bool {
    let mut settings = std::ptr::null();
    let status = unsafe {
        SecTrustSettingsCopyTrustSettings(
            cert.as_concrete_TypeRef(),
            kSecTrustSettingsDomainAdmin,
            &mut settings,
        )
    };
    if status != errSecSuccess || settings.is_null() {
        return false;
    }
    unsafe { CFArray::<CFType>::wrap_under_create_rule(settings) }.is_empty()
}

pub(super) fn export() -> Result<String> {
    let mut pem = String::new();
    let certificates = TrustSettings::new(Domain::Admin)
        .iter()
        .context("read the Mac's administrator trust settings")?;
    for cert in certificates {
        let der = cert.to_der();
        if is_root(&der) && trusted_for_tls(&cert) {
            append(&mut pem, &der)?;
        }
    }
    ensure!(
        !pem.is_empty(),
        "no eligible enterprise TLS roots on this Mac"
    );
    Ok(pem)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
    };

    fn authority(name: &str) -> CertificateParams {
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
    }

    #[test]
    fn only_valid_self_signed_authorities_in_a_bounded_bundle() {
        let key = KeyPair::generate().unwrap();
        let root = authority("root").self_signed(&key).unwrap();
        assert!(is_root(root.der()));
        let leaf = CertificateParams::default().self_signed(&key).unwrap();
        assert!(!is_root(leaf.der()));
        let mut expired = authority("expired");
        expired.not_after = rcgen::date_time_ymd(2001, 1, 1);
        assert!(!is_root(expired.self_signed(&key).unwrap().der()));
        // The same name as its issuer, but signed by another key.
        let issuer = Issuer::new(authority("root"), key);
        let other = KeyPair::generate().unwrap();
        let impostor = authority("root").signed_by(&other, &issuer).unwrap();
        assert!(!is_root(impostor.der()));
        assert!(!is_root(b"not a certificate"));

        // A root that nobody trusted is no enterprise root, whatever it says about itself.
        assert!(!trusted_for_tls(
            &SecCertificate::from_der(root.der()).unwrap()
        ));

        let mut pem = String::new();
        append(&mut pem, root.der()).unwrap();
        append(&mut pem, root.der()).unwrap();
        assert_eq!(pem, root.pem().replace("\r\n", "\n"));
        assert!(append(&mut pem, &vec![0; MAX_PEM]).is_err());
    }

    #[test]
    #[ignore = "needs a root that an administrator or a profile trusts on this Mac"]
    fn exports_this_macs_enterprise_roots() {
        let pem = export().unwrap();
        println!("{} roots", pem.matches("BEGIN CERTIFICATE").count());
    }
}
