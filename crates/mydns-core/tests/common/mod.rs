// ponytail: helper bersama integration tests. Integration test adalah crate
// terpisah — `#[cfg(test)]` di lib tidak pernah aktif untuk mereka, jadi
// helper ini hidup di tests/, bukan lib::test_support.
use std::sync::Arc;

use mydns_core::pem;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

fn test_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

pub fn root_store_with_test_cert() -> Arc<rustls::RootCertStore> {
    let cert_pem = std::fs::read(test_dir().join("test-cert.pem")).unwrap();
    let mut store = rustls::RootCertStore::empty();
    let certs: Vec<CertificateDer<'static>> = pem::certs(&cert_pem);
    assert!(!certs.is_empty(), "test cert PEM must parse");
    store.add_parsable_certificates(certs);
    Arc::new(store)
}

pub fn load_test_cert_key() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let cert_pem = std::fs::read(test_dir().join("test-cert.pem")).unwrap();
    let certs: Vec<CertificateDer<'static>> = pem::certs(&cert_pem);
    assert!(!certs.is_empty(), "test cert PEM must parse");
    let key_pem = std::fs::read(test_dir().join("test-key.pem")).unwrap();
    let key: PrivateKeyDer<'static> = pem::pkcs8_key(&key_pem).expect("test key PKCS8");
    (certs, key)
}

#[allow(dead_code)] // unused in crates that do not spawn a TLS server (e.g. QUIC test)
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

/// Classical-only acceptor (X25519 + SECP256R1, no ML-KEM): proves the
/// PQC-only client refuses a non-PQ server instead of downgrading.
#[allow(dead_code)]
pub fn tls_acceptor_classical_only(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> tokio_rustls::TlsAcceptor {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
    ];
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("test cert/key");
    tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
}
