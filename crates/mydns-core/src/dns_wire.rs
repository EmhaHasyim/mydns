//! Wire-format DNS validator. This is the ONLY module that touches raw
//! bytes from the network; everything upstream of it sees opaque `Vec<u8>`.
//!
//! Trust boundary (§Review Focus #1/#2 of the v1 plan): compression pointers
//! must be backward, in-bounds, and loop-free before any byte is forwarded.
//! The validator never rewrites a packet — it only returns `Ok` or rejects.

#[derive(Debug, PartialEq, Eq)]
pub enum WireError {
    /// Packet shorter than the 12-byte header (or a section running past the end).
    TooShort,
    /// A compression pointer targets itself/an ancestor (loop), or a forward pointer.
    PointerLoop,
    /// Pointer at/past packet end, or reserved label type (01/10 except 11 pointer).
    BadPointer,
    /// Response transaction ID does not match the query we sent.
    IdMismatch,
    /// TC bit set on a response — treated as failure in v1 (retry on next upstream).
    Truncated,
}

const HEADER: usize = 12;

/// Validate a query received from localhost before forwarding it.
/// Checks the header fits, QDCOUNT >= 1, and every name in the question
/// section is well-formed (pointers backward/in-bounds/loop-free per RFC 1035).
pub fn validate_query(bytes: &[u8]) -> Result<(), WireError> {
    if bytes.len() < HEADER {
        return Err(WireError::TooShort);
    }
    let qd = u16::from_be_bytes([bytes[4], bytes[5]]);
    if qd == 0 {
        return Err(WireError::TooShort);
    }
    let mut off = HEADER;
    for _ in 0..qd {
        off = read_name(bytes, off)?;
        off = skip(bytes, off, 4)?; // QTYPE + QCLASS
    }
    Ok(())
}

/// Validate a response from an upstream before passing it to the caller.
/// Adds over `validate_query`: QR=1, ID must match, TC=1 is a failure.
/// Answer/authority/additional names are walked too — a pointer loop in
/// ANY section rejects the whole packet; RDATA contents are not interpreted.
pub fn validate_response(bytes: &[u8], expected_id: u16) -> Result<(), WireError> {
    if bytes.len() < HEADER {
        return Err(WireError::TooShort);
    }
    if u16::from_be_bytes([bytes[0], bytes[1]]) != expected_id {
        return Err(WireError::IdMismatch);
    }
    if bytes[2] & 0x80 == 0 {
        return Err(WireError::TooShort); // QR=0: not a response
    }
    if bytes[2] & 0x02 != 0 {
        return Err(WireError::Truncated);
    }
    walk_sections(bytes)
}

/// Local SERVFAIL: copy ID + question from the query, set QR=1/RCODE=2,
/// zero the answer sections. For queries too short to hold a header, emit a
/// minimal 12-byte header (ID 0) so the caller always has something to send.
pub fn servfail_response(query: &[u8]) -> Vec<u8> {
    if query.len() < HEADER {
        let mut h = vec![0u8; HEADER];
        h[2] = 0x80;
        h[3] = 0x02;
        return h;
    }
    let mut out = query.to_vec();
    out[2] = (out[2] | 0x80) & !0x02; // QR=1, TC=0
    out[3] = (out[3] & 0xF0) | 0x02; // RCODE=SERVFAIL, keep other flags
    out[6..12].copy_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR = 0
    out
}

fn walk_sections(bytes: &[u8]) -> Result<(), WireError> {
    let (qd, an, ns, ar) = (
        u16::from_be_bytes([bytes[4], bytes[5]]),
        u16::from_be_bytes([bytes[6], bytes[7]]),
        u16::from_be_bytes([bytes[8], bytes[9]]),
        u16::from_be_bytes([bytes[10], bytes[11]]),
    );
    let mut off = HEADER;
    for _ in 0..qd {
        off = read_name(bytes, off)?;
        off = skip(bytes, off, 4)?;
    }
    for _ in 0..(an + ns + ar) {
        off = read_name(bytes, off)?;
        // TYPE(2) CLASS(2) TTL(4) RDLENGTH(2), then RDATA skipped, not parsed.
        let fixed = skip(bytes, off, 10)?;
        let rdlen = u16::from_be_bytes([bytes[fixed - 2], bytes[fixed - 1]]) as usize;
        off = skip(bytes, fixed, rdlen)?;
    }
    Ok(())
}

fn skip(bytes: &[u8], off: usize, n: usize) -> Result<usize, WireError> {
    if off + n > bytes.len() {
        return Err(WireError::TooShort);
    }
    Ok(off + n)
}

/// Walk one domain name at `off`; return offset just past it (past the
/// pointer itself when a pointer ends the name, per RFC 1035 §4.1.4).
/// Compression pointers: must point strictly backward (< current position),
/// in-bounds, and the target chain must terminate without revisiting an
/// offset. Label types 01/10 (top bits) are reserved and rejected.
fn read_name(bytes: &[u8], mut off: usize) -> Result<usize, WireError> {
    let mut visited: Vec<usize> = Vec::new();
    let mut end: Option<usize> = None;
    loop {
        if off >= bytes.len() {
            return Err(WireError::BadPointer);
        }
        let len = bytes[off];
        match len & 0xC0 {
            0xC0 => {
                // pointer: two bytes, 14-bit offset
                if off + 1 >= bytes.len() {
                    return Err(WireError::BadPointer);
                }
                let target = (((len & 0x3F) as usize) << 8) | bytes[off + 1] as usize;
                if target >= off {
                    return Err(WireError::PointerLoop); // forward or self: loop-capable
                }
                if visited.contains(&target) {
                    return Err(WireError::PointerLoop);
                }
                visited.push(target);
                if end.is_none() {
                    end = Some(off + 2);
                }
                off = target;
            }
            0x00 => {
                if len == 0 {
                    return Ok(end.unwrap_or(off + 1));
                }
                let next = off + 1 + len as usize;
                if next > bytes.len() {
                    return Err(WireError::TooShort);
                }
                off = next;
            }
            _ => return Err(WireError::BadPointer), // 01/10 reserved label types
        }
    }
}
