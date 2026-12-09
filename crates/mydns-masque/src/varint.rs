//! QUIC variable-length integers (RFC 9000 §16) used by HTTP capsules.
//!
//! Smallest encoding is always chosen on write; the decoder accepts the
//! non-minimal forms (a peer is allowed to send them, and rejecting
//! them would break interoperability for no security gain).

/// Largest value representable in the 62-bit varint space.
pub const MAX: u64 = (1 << 62) - 1;

/// Append `v` in its shortest varint form.
pub fn encode(out: &mut Vec<u8>, v: u64) {
    debug_assert!(v <= MAX, "varint value out of range");
    if v < 0x40 {
        out.push(v as u8);
    } else if v < 0x4000 {
        out.extend_from_slice(&(0x4000u16 | v as u16).to_be_bytes());
    } else if v < 0x4000_0000 {
        out.extend_from_slice(&(0x8000_0000u32 | v as u32).to_be_bytes());
    } else {
        out.extend_from_slice(&(0xC000_0000_0000_0000u64 | v).to_be_bytes());
    }
}

/// Decode one varint from the front of `b`. `None` when the buffer is
/// truncated or the value would exceed 62 bits.
pub fn decode(b: &[u8]) -> Option<(u64, usize)> {
    let first = *b.first()?;
    let len = 1usize << (first >> 6);
    if b.len() < len {
        return None;
    }
    let mut v = (first & 0x3f) as u64;
    for &byte in &b[1..len] {
        v = (v << 8) | byte as u64;
    }
    Some((v, len))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(v: u64) -> usize {
        let mut buf = Vec::new();
        encode(&mut buf, v);
        let (got, n) = decode(&buf).expect("just encoded");
        assert_eq!(got, v);
        assert_eq!(n, buf.len());
        buf.len()
    }

    #[test]
    fn shortest_encoding_per_range() {
        assert_eq!(roundtrip(0), 1);
        assert_eq!(roundtrip(63), 1);
        assert_eq!(roundtrip(64), 2);
        assert_eq!(roundtrip(16383), 2);
        assert_eq!(roundtrip(16384), 4);
        assert_eq!(roundtrip(0x3fff_ffff), 4);
        assert_eq!(roundtrip(0x4000_0000), 8);
        assert_eq!(roundtrip(MAX), 8);
    }

    #[test]
    fn truncated_and_non_minimal() {
        assert_eq!(decode(&[]), None);
        assert_eq!(decode(&[0x40]), None, "2-byte form needs its second byte");
        // Non-minimal: 0 encoded in the 4-byte form is legal on the wire.
        assert_eq!(decode(&[0x80, 0, 0, 0]), Some((0, 4)));
    }
}
