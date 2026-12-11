use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
pub fn create_root_store() -> Result<RootCertStore, rustls::Error> {
    let mut roots = RootCertStore::empty();

    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let test_ca = CertificateDer::from(
        include_bytes!("../../../CSLv2/test-certs/ca.der").to_vec()
    );

    roots.add(test_ca)?;

    Ok(roots)
}