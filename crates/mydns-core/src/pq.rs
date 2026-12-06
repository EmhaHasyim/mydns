use std::sync::Arc;

use rustls::crypto::CryptoProvider;

/// Build the single aws-lc-rs CryptoProvider used by every TLS/QUIC handshake
/// in MyDns (DoT and DoH over tokio-rustls, DoQ and DoH3 through quinn).
///
/// PQC-ONLY (user policy 2026-12-06): the provider offers ONLY the two
/// hybrid post-quantum groups — `X25519MLKEM768` first, then
/// `secp256r1MLKEM768`. No classical group is offered at all, so a
/// server that cannot negotiate a hybrid handshake fails the ClientHello
/// instead of silently downgrading. Both hybrids keep a classical leg
/// (X25519 / P-256) beside the ML-KEM-768 leg: the connection is
/// post-quantum-secure (an attacker must break *both* legs) while no
/// pure-PQ group is forced on servers — pure `MLKEM768` exists in
/// aws-lc-rs but is not offered (the hybrid draft is the deployed one).
/// ponytail: two filter arms instead of a policy enum — if a third
/// hybrid group appears in rustls defaults, accept it explicitly here.
pub fn crypto_provider() -> Arc<CryptoProvider> {
    use std::sync::OnceLock;
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            let mut provider = rustls::crypto::aws_lc_rs::default_provider();
            // Explicit list, not a filter over defaults: rustls'
            // DEFAULT_KX_GROUPS omits secp256r1MLKEM768 (it lives in
            // ALL_KX_GROUPS), so filtering defaults would silently
            // offer only one hybrid group.
            provider.kx_groups = vec![
                rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
                rustls::crypto::aws_lc_rs::kx_group::SECP256R1MLKEM768,
            ];
            Arc::new(provider)
        })
        .clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    #[test]
    fn pq_only_groups_offered() {
        let provider = crypto_provider();
        let names: Vec<NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            names.first(),
            Some(&NamedGroup::X25519MLKEM768),
            "X25519MLKEM768 must be the first offered group"
        );
        assert!(
            names.iter().all(|n| matches!(
                n,
                NamedGroup::X25519MLKEM768 | NamedGroup::secp256r1MLKEM768
            )),
            "PQC-only: no classical group may be offered, got {names:?}"
        );
        assert!(
            names.len() >= 2,
            "both hybrid PQ groups must be offered, got {names:?}"
        );
    }
}
