// ponytail: helper bersama integration tests. Integration test adalah crate
// terpisah — `#[cfg(test)]` di lib tidak pernah aktif untuk mereka, jadi
// helper ini hidup di tests/, bukan lib::test_support.
use std::io::BufReader;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

fn test_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

pub fn root_store_with_test_cert() -> Arc<rustls::RootCertStore> {
    let cert_pem = std::fs::read(test_dir().join("test-cert.pem")).unwrap();
    let mut store = rustls::RootCertStore::empty();
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut BufReader::new(&cert_pem[..]))
            .collect::<Result<_, _>>()
            .unwrap();
    store.add_parsable_certificates(certs);
    Arc::new(store)
}

pub fn load_test_cert_key() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let cert_pem = std::fs::read(test_dir().join("test-cert.pem")).unwrap();
    let key_pem = std::fs::read(test_dir().join("test-key.pem")).unwrap();
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut BufReader::new(&cert_pem[..]))
            .collect::<Result<_, _>>()
            .unwrap();
    let key: PrivateKeyDer<'static> = rustls_pemfile::pkcs8_private_keys(
        &mut BufReader::new(&key_pem[..]),
    )
    .collect::<Result<Vec<_>, _>>()
    .unwrap()
    .into_iter()
    .next()
    .map(PrivatePkcs8KeyDer::from)
    .map(PrivateKeyDer::Pkcs8)
    .expect("test key in PKCS8");
    (certs, key)
}

pub fn tls_acceptor(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> tokio_rustls::TlsAcceptor {
    let cfg = rustls::ServerConfig::builder_with_provider(mydns_core::pq::crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("test cert/key");
    tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
}
