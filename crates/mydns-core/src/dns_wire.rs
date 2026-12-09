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
}

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            WireError::TooShort => "packet too short",
            WireError::PointerLoop => "compression pointer loop",
            WireError::BadPointer => "bad compression pointer",
            WireError::IdMismatch => "transaction ID mismatch",
        };
        write!(f, "{s}")
    }
}
impl std::error::Error for WireError {}

const HEADER: usize = 12;

/// Validate a query received from localhost before forwarding it.
/// Checks the header fits, QDCOUNT >= 1, and every name in EVERY section
/// (question/answer/authority/additional — additional carries the
/// client's EDNS OPT record, RFC 6891) is well-formed: pointers
/// backward/in-bounds/loop-free per RFC 1035.
pub fn validate_query(bytes: &[u8]) -> Result<(), WireError> {
    if bytes.len() < HEADER {
        return Err(WireError::TooShort);
    }
    if u16::from_be_bytes([bytes[4], bytes[5]]) == 0 {
        return Err(WireError::TooShort); // QDCOUNT=0: nothing to ask
    }
    walk_sections(bytes)
}

/// Validate a response from an upstream before passing it to the caller.
/// Adds over `validate_query`: QR=1 and ID must match the query we sent.
/// TC=1 is NOT an error: it is the upstream asking the client to retry
/// over TCP (RFC 1035 §6.1) — structurally a valid packet, forwarded
/// unchanged so the client receives the signal instead of a SERVFAIL.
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
    // TC (bytes[2] & 0x02) deliberately NOT rejected — see doc comment.
    walk_sections(bytes)
}

/// Local SERVFAIL: copy ID + question from the query, set QR=1/RCODE=2,
/// zero the answer sections, and TRUNCATE everything past the question
/// (a query's trailing junk never echoes back) — except the client's
/// EDNS OPT record, carried over verbatim: RFC 6891 expects OPT in
/// responses to EDNS queries.
/// If the question itself does not walk cleanly, fall back to a bare
/// header with the same ID and QDCOUNT=0 so the shape stays valid.
/// For queries too short to hold a header, emit a minimal 12-byte header
/// (ID 0) so the caller always has something to send.
pub fn servfail_response(query: &[u8]) -> Vec<u8> {
    if query.len() < HEADER {
        let mut h = vec![0u8; HEADER];
        h[2] = 0x80;
        h[3] = 0x02;
        return h;
    }
    let qd = u16::from_be_bytes([query[4], query[5]]) as usize;
    let end = question_end(query, qd);
    let mut out: Vec<u8> = match end {
        Some(end) => query[..end].to_vec(),
        None => {
            let mut h = query[..HEADER].to_vec();
            h[4] = 0;
            h[5] = 0; // QDCOUNT=0: no question survived the walk
            h
        }
    };
    out[2] = (out[2] | 0x80) & !0x02; // QR=1, TC=0
    out[3] = (out[3] & 0xF0) | 0x02; // RCODE=SERVFAIL, keep other flags
    out[6..12].copy_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR = 0
    // EDNS: carry the client's OPT over when present and the query
    // walks cleanly to it (find_opt returns None otherwise, e.g. the
    // bare-header fallback above). out[10] is already 0.
    if let Some((s, _size, e)) = find_opt(query) {
        out.extend_from_slice(&query[s..e]);
        out[11] = 1; // ARCOUNT=1
    }
    out
}

/// EDNS UDP payload size the client advertised in its OPT record
/// (RFC 6891 §6.2.3 — the OPT RR's CLASS field). No OPT (plain
/// RFC 1035 client) → 512. Advertised sizes below 512 clamp to 512.
pub fn udp_payload_size(query: &[u8]) -> usize {
    match find_opt(query) {
        Some((_, size, _)) => size.max(512),
        None => 512,
    }
}

/// Shrink `response` for a UDP client that advertised `max` bytes
/// (see `udp_payload_size`): fits → returned unchanged; else rebuild
/// as header + question (+ OPT if present) with TC=1 and zero answer
/// sections — the legal truncated form (RFC 1035 §6.1) that makes the
/// client retry over TCP. A response we cannot walk degrades to a
/// bare TC header (ID preserved, QDCOUNT=0) instead of an oversized
/// datagram the client announced it cannot receive.
pub fn truncate_for_udp(response: &[u8], max: usize) -> Vec<u8> {
    if response.len() <= max || response.len() < HEADER {
        return response.to_vec();
    }
    let qd = u16::from_be_bytes([response[4], response[5]]) as usize;
    let Some(qend) = question_end(response, qd) else {
        let mut h = response[..HEADER].to_vec();
        h[2] |= 0x02; // TC=1
        h[4] = 0;
        h[5] = 0; // QDCOUNT=0
        h[6..12].copy_from_slice(&[0, 0, 0, 0, 0, 0]);
        return h;
    };
    let mut out = response[..qend].to_vec();
    out[2] |= 0x02; // TC=1: retry over TCP for the full answer
    out[6..12].copy_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR = 0
    if let Some((s, _size, e)) = find_opt(response) {
        out.extend_from_slice(&response[s..e]);
        out[11] = 1; // ARCOUNT=1 (out[10] already 0)
    }
    out
}

/// Locate the first OPT record (TYPE 41, RFC 6891) in the additional
/// section: returns (start, advertised UDP size, end). None when the
/// packet is too short, does not walk that far, or carries no OPT.
/// Counts are cast per-component to usize first (same u16-overflow
/// guard as `walk_sections`).
fn find_opt(bytes: &[u8]) -> Option<(usize, usize, usize)> {
    if bytes.len() < HEADER {
        return None;
    }
    let (qd, an, ns, ar) = (
        u16::from_be_bytes([bytes[4], bytes[5]]) as usize,
        u16::from_be_bytes([bytes[6], bytes[7]]) as usize,
        u16::from_be_bytes([bytes[8], bytes[9]]) as usize,
        u16::from_be_bytes([bytes[10], bytes[11]]) as usize,
    );
    let mut off = question_end(bytes, qd)?;
    for _ in 0..(an + ns) {
        off = read_name(bytes, off).ok()?;
        let fixed = skip(bytes, off, 10).ok()?;
        let rdlen = u16::from_be_bytes([bytes[fixed - 2], bytes[fixed - 1]]) as usize;
        off = skip(bytes, fixed, rdlen).ok()?;
    }
    for _ in 0..ar {
        let start = off;
        off = read_name(bytes, off).ok()?;
        let fixed = skip(bytes, off, 10).ok()?;
        let rtype = u16::from_be_bytes([bytes[off], bytes[off + 1]]);
        let udp_size = u16::from_be_bytes([bytes[off + 2], bytes[off + 3]]) as usize;
        let rdlen = u16::from_be_bytes([bytes[fixed - 2], bytes[fixed - 1]]) as usize;
        off = skip(bytes, fixed, rdlen).ok()?;
        if rtype == 41 {
            return Some((start, udp_size, off));
        }
    }
    None
}

/// Offset just past the question section, or None if it does not walk
/// (bad pointer, truncation, …) — mirrors validate_query's walk.
fn question_end(bytes: &[u8], qd: usize) -> Option<usize> {
    let mut off = HEADER;
    for _ in 0..qd {
        off = read_name(bytes, off).ok()?;
        off = skip(bytes, off, 4).ok()?;
    }
    Some(off)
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
    // Cast per-component to usize BEFORE summing: three large u16 counts
    // overflow u16 (panic in debug, wrap in release) and could slip a
    // hostile header past the walk.
    let rest = an as usize + ns as usize + ar as usize;
    for _ in 0..rest {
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
    // Bitmap instead of Vec::contains: visited targets are attacker-chosen
    // offsets; a 64 KiB bitmap is O(1) per pointer and cannot go O(n^2).
    let mut visited = vec![false; bytes.len().min(16384)];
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
                // Loop guard: strictly-backward pointers already guarantee
                // termination (targets strictly decrease), and the visited
                // bitmap (sized to the packet, capped) additionally rejects
                // any immediate revisit of the same target. Pointers beyond
                // the bitmap cap are still bounded by the strict decrease.
                if target < visited.len() && visited[target] {
                    return Err(WireError::PointerLoop);
                }
                if target < visited.len() {
                    visited[target] = true;
                }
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
