use std::sync::Arc;

use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::NamedGroup;

/// Build the single aws-lc-rs CryptoProvider used by every TLS/QUIC handshake
/// in MyDns (DoT and DoH over tokio-rustls, DoQ and DoH3 through quinn). The
/// provider puts the hybrid post-quantum `X25519MLKEM768` group first, so it
/// is the client's first preference; servers that do not offer it fall back
/// to a classical group and negotiation proceeds (§8 of the v1 design).
/// ponytail: manual reorder instead of rustls `prefer-post-quantum` default —
/// docs conflict on whether the default enables ML-KEM-768; reorder is proven
/// by the test below, upgrade path is to drop it when a test shows the default
/// already puts the hybrid group first.
pub fn crypto_provider() -> Arc<CryptoProvider> {
    use std::sync::OnceLock;
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            let mut provider = rustls::crypto::aws_lc_rs::default_provider();
            provider.kx_groups = reorder_pq_first(provider.kx_groups);
            Arc::new(provider)
        })
        .clone()
}

/// Move `X25519MLKEM768` to the front of the client's offered key-exchange
/// groups; leave every other group's relative order unchanged.
fn reorder_pq_first(
    mut groups: Vec<&'static dyn SupportedKxGroup>,
) -> Vec<&'static dyn SupportedKxGroup> {
    if let Some(pos) = groups
        .iter()
        .position(|g| g.name() == NamedGroup::X25519MLKEM768)
    {
        let g = groups.remove(pos);
        groups.insert(0, g);
    }
    groups
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pq_group_is_offered_first() {
        let provider = crypto_provider();
        let first = provider
            .kx_groups
            .first()
            .expect("provider must offer at least one key-exchange group");
        assert_eq!(
            first.name(),
            NamedGroup::X25519MLKEM768,
            "X25519MLKEM768 must be the first offered group (§8 downgrade policy)"
        );
    }
}
