// ponytail: helper bersama integration tests. Integration test adalah crate
// terpisah — `#[cfg(test)]` di lib tidak pernah aktif untuk mereka, jadi
// helper ini hidup di tests/, bukan lib::test_support.
use std::sync::Arc;

use mydns_core::pem;
use mydns_core::upstream::{Proto, UpstreamCfg};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

#[allow(dead_code)]
pub fn wire_query(id: u16) -> Vec<u8> {
    let mut p = vec![
        (id >> 8) as u8,
        id as u8,
        0x01,
        0x00,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    p.extend([7, b'e', b'x', b'a', b'm', b'p', b'l', b'e']);
    p.extend([3, b'c', b'o', b'm']);
    p.push(0);
    p.extend([0, 1, 0, 1]);
    p
}

#[allow(dead_code)]
pub fn wire_response(query: &[u8]) -> Vec<u8> {
    let mut r = query.to_vec();
    r[2] |= 0x80;
    r[3] = 0x80;
    r
}

#[allow(dead_code)]
pub fn is_servfail(resp: &[u8]) -> bool {
    resp.len() >= 12 && resp[2] & 0x80 != 0 && resp[3] & 0x0F == 2
}

#[allow(dead_code)]
pub fn upstream_cfg(
    protocol: Proto,
    host: &str,
    port: u16,
    root_store: Arc<rustls::RootCertStore>,
) -> UpstreamCfg {
    UpstreamCfg {
        protocol,
        host: host.into(),
        addr: std::sync::Arc::new(std::sync::Mutex::new(None)),
        port,
        path: "/dns-query".into(),
        sni: "localhost".into(),
        root_store,
    }
}

#[allow(dead_code)]
fn test_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

#[allow(dead_code)]
pub fn root_store_with_test_cert() -> Arc<rustls::RootCertStore> {
    let cert_pem = std::fs::read(test_dir().join("test-cert.pem")).unwrap();
    let mut store = rustls::RootCertStore::empty();
    let certs: Vec<CertificateDer<'static>> = pem::certs(&cert_pem);
    assert!(!certs.is_empty(), "test cert PEM must parse");
    store.add_parsable_certificates(certs);
    Arc::new(store)
}

#[allow(dead_code)]
pub fn load_test_cert_key() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let cert_pem = std::fs::read(test_dir().join("test-cert.pem")).unwrap();
    let certs: Vec<CertificateDer<'static>> = pem::certs(&cert_pem);
    assert!(!certs.is_empty(), "test cert PEM must parse");
    let key_pem = std::fs::read(test_dir().join("test-key.pem")).unwrap();
    // ponytail: test-only key load; production never parses private keys,
    // so this stays in tests/ instead of a production `pem::pkcs8_key` API.
    let key = {
        let body: String = String::from_utf8_lossy(&key_pem)
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect::<Vec<_>>()
            .join("");
        let der = decode_b64(&body).expect("test key b64");
        PrivateKeyDer::Pkcs8(der.into())
    };
    (certs, key)
}

#[allow(dead_code)]
fn decode_b64(s: &str) -> Option<Vec<u8>> {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut vals = Vec::new();
    for &c in s.as_bytes() {
        if c == b'=' {
            continue;
        }
        vals.push(B64.iter().position(|&x| x == c)? as u32);
    }
    let mut out = Vec::new();
    for chunk in vals.chunks(4) {
        let mut n = 0u32;
        for &v in chunk {
            n = (n << 6) | v;
        }
        n <<= 24 - chunk.len() * 6;
        for k in 0..(chunk.len() * 6 / 8) {
            out.push(((n >> (16 - k * 8)) & 0xff) as u8);
        }
    }
    Some(out)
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
