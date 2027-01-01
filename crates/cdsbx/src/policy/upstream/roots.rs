//! Only the public certificate bytes of roots installed by machine policy or AD.
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{
    io,
    ptr::{null, null_mut},
};
use windows_sys::{
    core::w,
    Win32::{
        Foundation::{GetLastError, CRYPT_E_NOT_FOUND, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND},
        Security::Cryptography::*,
    },
};

const MAX_PEM: usize = 180_000;

fn append(pem: &mut String, der: &[u8]) -> Result<()> {
    ensure!(der.len() <= MAX_PEM, "enterprise certificate too large");
    let mut block = String::from("-----BEGIN CERTIFICATE-----\n");
    let encoded = STANDARD.encode(der);
    for line in encoded.as_bytes().chunks(64) {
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

unsafe fn is_root(cert: &CERT_CONTEXT) -> bool {
    let info = &*cert.pCertInfo;
    let extension = CertFindExtension(szOID_BASIC_CONSTRAINTS2, info.cExtension, info.rgExtension);
    if extension.is_null()
        || CertCompareCertificateName(X509_ASN_ENCODING, &info.Subject, &info.Issuer) == 0
    {
        return false;
    }
    let mut constraints = CERT_BASIC_CONSTRAINTS2_INFO::default();
    let mut size = std::mem::size_of_val(&constraints) as u32;
    let mut checks = CERT_STORE_SIGNATURE_FLAG | CERT_STORE_TIME_VALIDITY_FLAG;
    CryptDecodeObjectEx(
        X509_ASN_ENCODING,
        X509_BASIC_CONSTRAINTS2,
        (*extension).Value.pbData,
        (*extension).Value.cbData,
        0,
        null(),
        std::ptr::from_mut(&mut constraints).cast(),
        &mut size,
    ) != 0
        && constraints.fCA != 0
        && CertVerifySubjectCertificateContext(cert, cert, &mut checks) != 0
        && checks == 0
}

// Don't promote a locally distrusted or usage-restricted root to a TLS trust anchor.
unsafe fn trusted_for_tls(cert: &CERT_CONTEXT) -> bool {
    let mut oid = szOID_PKIX_KP_SERVER_AUTH.cast_mut();
    let params = CERT_CHAIN_PARA {
        cbSize: std::mem::size_of::<CERT_CHAIN_PARA>() as u32,
        RequestedUsage: CERT_USAGE_MATCH {
            dwType: USAGE_MATCH_TYPE_AND,
            Usage: CTL_USAGE {
                cUsageIdentifier: 1,
                rgpszUsageIdentifier: &mut oid,
            },
        },
        ..Default::default()
    };
    let mut chain = null_mut();
    if CertGetCertificateChain(
        null_mut(),
        cert,
        null(),
        null_mut(),
        &params,
        CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL
            | CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE
            | CERT_CHAIN_DISABLE_AIA,
        null(),
        &mut chain,
    ) == 0
    {
        return false;
    }
    let Some(context) = chain.as_ref() else {
        return false;
    };
    let trusted = context.TrustStatus.dwErrorStatus == CERT_TRUST_NO_ERROR;
    CertFreeCertificateChain(chain);
    trusted
}

unsafe fn read_store(store: HCERTSTORE, pem: &mut String) -> Result<()> {
    let mut current = null_mut();
    loop {
        // Each enumeration releases the previous certificate. Release it ourselves only
        // if we leave before the next iteration.
        current = CertEnumCertificatesInStore(store, current);
        if current.is_null() {
            let error = GetLastError();
            if error != CRYPT_E_NOT_FOUND as u32 {
                return Err(io::Error::from_raw_os_error(error as i32))
                    .context("enumerate enterprise roots");
            }
            return Ok(());
        }
        let cert = &*current;
        if is_root(cert) && trusted_for_tls(cert) {
            let der = std::slice::from_raw_parts(cert.pbCertEncoded, cert.cbCertEncoded as usize);
            if let Err(err) = append(pem, der) {
                CertFreeCertificateContext(current);
                return Err(err);
            }
        }
    }
}

pub(super) fn export() -> Result<String> {
    let mut pem = String::new();
    for name in [w!("ROOT\\.Enterprise"), w!("ROOT\\.GroupPolicy")] {
        unsafe {
            let store = CertOpenStore(
                CERT_STORE_PROV_PHYSICAL_W,
                0,
                0,
                CERT_SYSTEM_STORE_LOCAL_MACHINE
                    | CERT_STORE_READONLY_FLAG
                    | CERT_STORE_OPEN_EXISTING_FLAG,
                name.cast(),
            );
            if store.is_null() {
                let error = GetLastError();
                if matches!(error, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND)
                    || error == CRYPT_E_NOT_FOUND as u32
                {
                    continue;
                }
                return Err(io::Error::from_raw_os_error(error as i32))
                    .context("open enterprise root store");
            }
            let result = read_store(store, &mut pem);
            CertCloseStore(store, 0);
            result?;
        }
    }
    ensure!(
        !pem.is_empty(),
        "no eligible enterprise TLS roots on this machine"
    );
    Ok(pem)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

    #[test]
    fn public_ca_only_and_bounded_bundle() {
        for ca in [false, true] {
            let mut params = CertificateParams::default();
            if ca {
                params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            }
            let key = KeyPair::generate().unwrap();
            let certificate = params.self_signed(&key).unwrap();
            let der = certificate.der();
            unsafe {
                let cert =
                    CertCreateCertificateContext(X509_ASN_ENCODING, der.as_ptr(), der.len() as u32);
                assert!(!cert.is_null());
                assert_eq!(is_root(&*cert), ca);
                assert!(!trusted_for_tls(&*cert), "no store vouches for a generated certificate");
                CertFreeCertificateContext(cert);
            }
            let mut pem = String::new();
            append(&mut pem, der).unwrap();
            append(&mut pem, der).unwrap();
            assert_eq!(pem, certificate.pem().replace("\r\n", "\n"));
            assert!(append(&mut pem, &vec![0; MAX_PEM]).is_err());
        }
    }
}
