use rustls::RootCertStore;
pub fn create_root_store() -> RootCertStore{
    let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    
    roots


}