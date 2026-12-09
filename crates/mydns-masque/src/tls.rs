//! TLS for the WARP MASQUE edge.
//!
//! - Key exchange: `tunnel_crypto_provider` below - PQ hybrids first, then
//!   classical groups. This is a documented carve-out for the tunnel hop
//!   only; every DNS upstream keeps the strict PQ-only provider from
//!   `mydns-core::pq`.
//! - Client authentication: a self-signed P-256 certificate generated
//!   from the enrolled private key (the edge only checks the key).
//! - Server authentication: the edge certificate's SPKI is pinned to
//!   the enrolled endpoint public key; CA validation is skipped because
//!   the certificate name does not match the dialed SNI (usque does the
//!   same, with Go's `InsecureSkipVerify` + key pin).

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};

use crate::config::MasqueConfig;
use crate::spki;
use crate::MasqueError;

/// Build the rustls client config for the MASQUE edge (ALPN `h2`).
pub fn client_config(cfg: &MasqueConfig) -> Result<Arc<ClientConfig>, MasqueError> {
    let key_pem = std::fs::read(&cfg.private_key)
        .map_err(|e| MasqueError::Io(format!("private key {}: {e}", cfg.private_key.display())))?;
    let pinned_pem = std::fs::read(&cfg.endpoint_pub_key).map_err(|e| {
        MasqueError::Io(format!(
            "endpoint public key {}: {e}",
            cfg.endpoint_pub_key.display()
        ))
    })?;
    let pinned = mydns_core::pem::blocks(&pinned_pem, "PUBLIC KEY")
        .into_iter()
        .next()
        .ok_or_else(|| MasqueError::Tls("endpoint_pub_key has no PUBLIC KEY block".into()))?;
    build_client_config(private_key(&key_pem)?, pinned)
}

fn build_client_config(
    key_der: PrivateKeyDer<'static>,
    pinned_spki: Vec<u8>,
) -> Result<Arc<ClientConfig>, MasqueError> {
    let key_pair = rcgen::KeyPair::try_from(&key_der)
        .map_err(|e| MasqueError::Tls(format!("client key: {e}")))?;
    let params = rcgen::CertificateParams::default();
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| MasqueError::Tls(format!("client cert: {e}")))?;
    let cert_der = cert.der().clone();

    let provider = tunnel_crypto_provider();
    let verifier = Arc::new(PinnedKeyVerifier {
        spki: pinned_spki,
        sig_algs: provider.signature_verification_algorithms,
    });
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        // Unused: the pinned verifier replaces chain validation.
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_client_auth_cert(vec![cert_der], key_der)?;
    cfg.dangerous().set_certificate_verifier(verifier);
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(cfg))
}

/// Key-exchange policy for the MASQUE tunnel hop ONLY (carve-out,
/// documented in the crate README):
///
/// - PQ hybrids are offered FIRST, so an edge that supports them still
///   negotiates `X25519MLKEM768` (observed supported by some WARP nodes).
/// - Classical groups follow: `secp256r1` because WARP's anycast edge
///   often sends a HelloRetryRequest for it, plus `X25519`/`secp384r1`
///   as generic fallbacks a heterogeneous edge may pick. (PQ-only
///   failed 0-50% of attempts; the full offer succeeded reliably.)
///
/// This does NOT weaken the DNS path: the DNS payload is protected
/// end-to-end by MyDns's own PQ-only TLS to the resolver
/// (`mydns_core::pq::crypto_provider()`), and the tunnel hop already
/// authenticates with a classical P-256 client certificate. The tunnel
/// only hides IP metadata.
pub fn tunnel_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    use rustls::crypto::aws_lc_rs::kx_group;
    use std::sync::OnceLock;
    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            let mut provider = rustls::crypto::aws_lc_rs::default_provider();
            provider.kx_groups = vec![
                kx_group::X25519MLKEM768,
                kx_group::SECP256R1MLKEM768,
                kx_group::X25519,
                kx_group::SECP256R1,
                kx_group::SECP384R1,
            ];
            Arc::new(provider)
        })
        .clone()
}

/// First `EC PRIVATE KEY` (SEC1) or `PRIVATE KEY` (PKCS#8) block.
fn private_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>, MasqueError> {
    if let Some(der) = mydns_core::pem::blocks(pem, "EC PRIVATE KEY")
        .into_iter()
        .next()
    {
        return Ok(PrivateKeyDer::Sec1(der.into()));
    }
    if let Some(der) = mydns_core::pem::blocks(pem, "PRIVATE KEY")
        .into_iter()
        .next()
    {
        return Ok(PrivateKeyDer::Pkcs8(der.into()));
    }
    Err(MasqueError::Tls(
        "private_key has no EC PRIVATE KEY or PRIVATE KEY block".into(),
    ))
}

/// Accepts exactly the certificate whose SPKI equals the pinned key.
struct PinnedKeyVerifier {
    spki: Vec<u8>,
    sig_algs: WebPkiSupportedAlgorithms,
}

impl std::fmt::Debug for PinnedKeyVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinnedKeyVerifier")
            .field("spki_len", &self.spki.len())
            .finish()
    }
}

impl ServerCertVerifier for PinnedKeyVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let got = spki::subject_public_key_info(end_entity.as_ref()).ok_or_else(|| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        if got == self.spki.as_slice() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "MASQUE edge certificate public key does not match endpoint_pub_key".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.sig_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.sig_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.sig_algs.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{KeyPair, PublicKeyData};

    #[test]
    fn builds_pq_client_config_with_generated_cert() {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let key_der = PrivateKeyDer::Pkcs8(key.serialize_der().into());
        let cfg = build_client_config(key_der, key.subject_public_key_info()).unwrap();
        assert_eq!(cfg.alpn_protocols, vec![b"h2".to_vec()]);
    }

    #[test]
    fn tunnel_provider_prefers_pq_then_allows_classical() {
        let provider = tunnel_crypto_provider();
        let names: Vec<rustls::NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            names.first(),
            Some(&rustls::NamedGroup::X25519MLKEM768),
            "PQ must stay first so capable edges still negotiate it"
        );
        assert!(
            names.contains(&rustls::NamedGroup::X25519),
            "classical X25519 must be available for HelloRetryRequest"
        );
        // The strict DNS policy is untouched: core offers no classical group.
        let dns: Vec<rustls::NamedGroup> = mydns_core::pq::crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert!(dns.iter().all(|n| matches!(
            n,
            rustls::NamedGroup::X25519MLKEM768 | rustls::NamedGroup::secp256r1MLKEM768
        )));
    }

    #[test]
    fn rejects_pem_without_private_key() {
        let err = private_key(b"-----BEGIN CERTIFICATE-----\nTWFu\n-----END CERTIFICATE-----\n")
            .unwrap_err();
        assert!(err.to_string().contains("PRIVATE KEY"), "{err}");
    }
}
