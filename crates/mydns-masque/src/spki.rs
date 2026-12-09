//! Minimal DER walk to pull `SubjectPublicKeyInfo` (SPKI) out of an
//! X.509 certificate. The WARP MASQUE edge presents a certificate whose
//! name does not match the SNI we dial, so instead of CA validation we
//! pin the endpoint's public key (same policy as usque). Comparing the
//! full SPKI DER is exact: a PEM `PUBLIC KEY` block *is* SPKI DER.
//!
//! Only the one structure we need is parsed, with bounds checks on
//! every length; malformed input is `None`, never a panic.

/// Return the full SPKI TLV (tag + length + value) of `cert_der`.
pub fn subject_public_key_info(cert_der: &[u8]) -> Option<&[u8]> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (tag, pos, end) = tlv(cert_der, 0)?;
    if tag != TAG_SEQUENCE {
        return None;
    }
    // tbsCertificate ::= SEQUENCE { ... }
    let (tag, mut pos, tbs_end) = tlv(cert_der, pos)?;
    if tag != TAG_SEQUENCE || tbs_end > end {
        return None;
    }
    // version [0] EXPLICIT is optional.
    let (tag, _, next) = tlv(cert_der, pos)?;
    if tag == TAG_VERSION {
        pos = next;
    }
    // serialNumber, signature, issuer, validity, subject: five TLVs.
    for _ in 0..5 {
        let (_, _, next) = tlv(cert_der, pos)?;
        if next > tbs_end {
            return None;
        }
        pos = next;
    }
    // subjectPublicKeyInfo: return the whole TLV starting at its tag.
    let (tag, _, next) = tlv(cert_der, pos)?;
    if tag != TAG_SEQUENCE || next > tbs_end {
        return None;
    }
    Some(&cert_der[pos..next])
}

const TAG_SEQUENCE: u8 = 0x30;
const TAG_VERSION: u8 = 0xA0;

/// Parse one DER TLV at `pos`: returns (tag, value start, value end).
fn tlv(b: &[u8], pos: usize) -> Option<(u8, usize, usize)> {
    let tag = *b.get(pos)?;
    let first = *b.get(pos + 1)?;
    let (len, len_bytes) = if first & 0x80 == 0 {
        (first as usize, 1)
    } else {
        let n = (first & 0x7f) as usize;
        // DER forbids indefinite and lengths over 4 bytes here.
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *b.get(pos + 2 + i)? as usize;
        }
        (len, 1 + n)
    };
    let start = pos + 1 + len_bytes;
    let end = start.checked_add(len)?;
    if end > b.len() {
        return None;
    }
    Some((tag, start, end))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, KeyPair, PublicKeyData};

    #[test]
    fn extracts_spki_from_real_certificate() {
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = CertificateParams::default().self_signed(&key).unwrap();
        let spki = subject_public_key_info(cert.der()).expect("SPKI present");
        assert_eq!(spki, key.subject_public_key_info());
    }

    #[test]
    fn malformed_der_is_none_not_panic() {
        assert_eq!(subject_public_key_info(&[]), None);
        assert_eq!(subject_public_key_info(&[0x30]), None);
        assert_eq!(subject_public_key_info(&[0x30, 0x82, 0xff]), None);
        // Truncated copy of a valid certificate.
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = CertificateParams::default().self_signed(&key).unwrap();
        let der = cert.der();
        assert_eq!(subject_public_key_info(&der[..der.len() / 2]), None);
    }
}
