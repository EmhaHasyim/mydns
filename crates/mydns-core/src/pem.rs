//! Minimal PEM extraction, replacing the unmaintained `rustls-pemfile`
//! (RUSTSEC-2025-0134 — the only audit warning) with std-only code.
//!
//! Only what MyDns actually needs: `CERTIFICATE` blocks for
//! `MYDNS_EXTRA_ROOT`, and `PRIVATE KEY` (PKCS#8) for test fixtures.
//! No header/legacy-encryption support — an encrypted key PEM is an
//! error, not a silent skip. ponytail: ceiling is exactly these two
//! labels; upgrade path is a maintained parser if a real need appears.

use rustls::pki_types::{CertificateDer, PrivateKeyDer};

/// Decode every `CERTIFICATE` block in `pem` (no base64 crate — the
/// decoder below is the smallest correct one: alphabet + padding).
pub fn certs(pem: &[u8]) -> Vec<CertificateDer<'static>> {
    blocks(pem, "CERTIFICATE")
        .into_iter()
        .map(CertificateDer::from)
        .collect()
}

/// First `PRIVATE KEY` (PKCS#8) block, if any.
pub fn pkcs8_key(pem: &[u8]) -> Option<PrivateKeyDer<'static>> {
    blocks(pem, "PRIVATE KEY")
        .into_iter()
        .next()
        .map(|der| PrivateKeyDer::Pkcs8(der.into()))
}

fn blocks(pem: &[u8], label: &str) -> Vec<Vec<u8>> {
    let text = String::from_utf8_lossy(pem);
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut out = Vec::new();
    let mut rest = text.as_ref();
    while let Some(i) = rest.find(&begin) {
        let after = &rest[i + begin.len()..];
        let Some(j) = after.find(&end) else { break }; // unterminated block: stop, never guess
        let body: String = after[..j].chars().filter(|c| !c.is_whitespace()).collect();
        if let Some(der) = b64_decode(&body) {
            out.push(der);
        }
        rest = &after[j + end.len()..];
    }
    out
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_val(c: u8) -> Option<u32> {
    B64.iter().position(|&x| x == c).map(|p| p as u32)
}

/// Standard base64 (with `=` padding) → bytes. Any non-alphabet char
/// (after whitespace strip) ⇒ None: invalid input is skipped by the
/// caller, never partially decoded.
fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    let mut vals = Vec::with_capacity(bytes.len());
    let mut pad = 0usize;
    for &c in bytes {
        if c == b'=' {
            pad += 1;
            continue;
        }
        if pad > 0 {
            return None; // data after padding
        }
        vals.push(b64_val(c)?);
    }
    // Total length incl. padding must be a multiple of 4; unpadded
    // input is accepted if the tail is decodable (PEM writers always
    // pad, but be liberal here — the DER parse downstream validates).
    match vals.len() % 4 {
        0 => {}
        2 | 3 => {}
        _ => return None,
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4 + 3);
    for chunk in vals.chunks(4) {
        // Standard decode: 4 chars → 24 bits → 3 bytes. A short tail
        // chunk (1 char rejected above; 2 chars → 1 byte; 3 chars →
        // 2 bytes) is LEFT-aligned: its bits occupy the top of the
        // 24-bit field, so byte i comes from bits [23-8i .. 16-8i].
        let mut n = 0u32;
        for &v in chunk {
            n = (n << 6) | v;
        }
        n <<= 24 - chunk.len() * 6;
        let nbytes = chunk.len() * 6 / 8;
        for k in 0..nbytes {
            out.push(((n >> (16 - k * 8)) & 0xff) as u8);
        }
    }
    // Drop padding-derived trailing zero bytes is NOT done here: with
    // '=' stripped, a 2-char tail yields 1 byte and a 3-char tail 2
    // bytes via the bit math above, which is exactly right.
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_known_vectors() {
        // "Man" / "Ma" / "M" canonical base64 vectors.
        assert_eq!(b64_decode("TWFu").unwrap(), b"Man");
        assert_eq!(b64_decode("TWE=").unwrap(), b"Ma");
        assert_eq!(b64_decode("TQ==").unwrap(), b"M");
        assert_eq!(b64_decode("aGVsbG8=").unwrap(), b"hello");
        assert!(b64_decode("T!Fu").is_none());
        assert!(b64_decode("T===Fu").is_none());
    }

    #[test]
    fn extracts_cert_block_with_newlines() {
        let pem = b"junk\n-----BEGIN CERTIFICATE-----\nTWFu\n-----END CERTIFICATE-----\ntrailer";
        let certs = certs(pem);
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].as_ref(), b"Man");
    }

    #[test]
    fn unterminated_block_is_skipped_not_guessed() {
        let pem = b"-----BEGIN CERTIFICATE-----\nTWFu\n";
        assert!(certs(pem).is_empty());
    }
}
