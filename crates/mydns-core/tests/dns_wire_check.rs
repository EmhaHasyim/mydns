//! Self-check untuk crates/mydns-core/src/dns_wire.rs — assert-based, no framework.
//! Jalankan: cargo test -p mydns-core --test dns_wire_check
//!
//! ponytail: satu file assert sederhana untuk Task 2; perluas hanya bila
//! kasus uji bertambah melewati beberapa file.

use mydns_core::dns_wire::{
    servfail_response, truncate_for_udp, udp_payload_size, validate_query, validate_response,
    WireError,
};

// header 12 byte + QNAME "example.com" + QTYPE A + QCLASS IN
fn valid_query() -> Vec<u8> {
    let mut p = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    p.extend([7, b'e', b'x', b'a', b'm', b'p', b'l', b'e']);
    p.extend([3, b'c', b'o', b'm']);
    p.push(0);
    p.extend([0, 1, 0, 1]);
    p
}

#[test]
fn rejects_pointer_loop() {
    // QNAME = pointer ke dirinya sendiri (offset 12 -> 12)
    let pkt = [
        0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 1, 0, 1,
    ];
    assert!(matches!(
        validate_query(&pkt),
        Err(WireError::PointerLoop) | Err(WireError::BadPointer)
    ));
}

#[test]
fn rejects_out_of_bounds_pointer() {
    let pkt = [
        0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0xFF, 0, 1, 0, 1,
    ];
    assert!(matches!(
        validate_query(&pkt),
        Err(WireError::PointerLoop) | Err(WireError::BadPointer)
    ));
}

#[test]
fn rejects_forward_pointer_and_reserved_label() {
    // pointer menunjuk ke depan (12 -> 16), melanggar RFC 1035 (backward only)
    let fwd = [
        0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x10, 0, 1, 0, 1, 0, 1,
    ];
    assert!(validate_query(&fwd).is_err());
    // label type 01 (0x40) reserved — tolak
    let rsv = [
        0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0x40, 0, 1, 0, 1,
    ];
    assert!(validate_query(&rsv).is_err());
}

#[test]
fn valid_query_passes() {
    assert!(validate_query(&valid_query()).is_ok());
}

#[test]
fn servfail_preserves_id_and_shape() {
    let q = valid_query();
    let s = servfail_response(&q);
    assert_eq!(
        &s[0..2],
        &[0x12, 0x34],
        "transaction ID harus dipertahankan"
    );
    assert_eq!(s[2] & 0x80, 0x80, "QR harus 1 (response)");
    assert_eq!(s[3] & 0x0F, 2, "RCODE harus 2 (SERVFAIL)");
    assert_eq!(&s[4..6], &[0, 1], "QDCOUNT dari query dipertahankan");
    assert_eq!(&s[6..12], &[0, 0, 0, 0, 0, 0], "tidak ada section jawaban");
    // question section query ikut (agar resolver cocokkan); panjang sama query valid
    assert_eq!(s.len(), q.len());
    assert_eq!(&s[12..], &q[12..]);
}

#[test]
fn servfail_on_short_query_is_minimal_header() {
    // query cacat < header: tetap hasilkan respons valid 12 byte, id 0
    let s = servfail_response(&[1, 2, 3]);
    assert_eq!(s.len(), 12);
    assert_eq!(&s[0..2], &[0, 0]);
    assert_eq!(s[3] & 0x0F, 2);
}

#[test]
fn response_id_mismatch_rejected_tc_forwarded() {
    let mut resp = valid_query();
    resp[2] |= 0x80; // QR=1
    resp[6] = 0;
    resp[7] = 1; // ANCOUNT=1 (answer walked by validate_response)
    // ID beda -> ditolak (Review Focus #2)
    let mut bad_id = resp.clone();
    bad_id[0] = 0x99;
    assert!(matches!(
        validate_response(&bad_id, 0x1234),
        Err(WireError::IdMismatch)
    ));
    // TC=1 -> BUKAN error: upstream minta retry TCP (RFC 1035 §6.1);
    // packet diteruskan apa adanya ke client, bukan SERVFAIL.
    let mut tc = resp.clone();
    tc[2] |= 0x02;
    tc[6] = 0;
    tc[7] = 0; // TC packets typically carry no answers; counts zeroed to walk clean
    assert!(validate_response(&tc, 0x1234).is_ok(), "TC=1 must validate");
}

#[test]
fn response_pointer_loop_in_answer_rejected() {
    // respons dengan ANCOUNT=1, NAME = pointer loop (offset 12 -> 12)
    let mut r = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    r.extend([
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
    ]);
    r.extend([0, 1, 0, 1]); // question
    r.extend([0xC0, 0x0C]); // answer NAME -> pointer ke question (valid backward)
    r.extend([0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]); // A IN TTL RDlen 4 data
    assert!(
        validate_response(&r, 0x1234).is_ok(),
        "backward pointer valid harus lolos"
    );
    // answer NAME mulai di 29 (12 header + 13 "example.com" + 4 qtype/qclass)
    let ans_off = 29;
    r[ans_off] = 0xC0;
    r[ans_off + 1] = ans_off as u8;
    assert!(
        validate_response(&r, 0x1234).is_err(),
        "answer pointer loop harus ditolak"
    );
}

/// Query dengan additional OPT (EDNS, RFC 6891): ARCOUNT=1, OPT record
/// NAME=root, TYPE=41, CLASS=4096 (advertised UDP size), TTL=0, RDLEN=0.
fn query_with_opt(id: u16, udp_size: u16) -> Vec<u8> {
    let mut p = vec![(id >> 8) as u8, id as u8, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1];
    p.extend([7, b'e', b'x', b'a', b'm', b'p', b'l', b'e']);
    p.extend([3, b'c', b'o', b'm']);
    p.push(0);
    p.extend([0, 1, 0, 1]); // question
    p.push(0); // OPT NAME = root
    p.extend([0, 41]); // TYPE OPT
    p.extend(udp_size.to_be_bytes()); // CLASS = UDP payload size
    p.extend([0, 0, 0, 0]); // TTL
    p.extend([0, 0]); // RDLEN
    p
}

#[test]
fn edns_query_validates_and_size_read() {
    let q = query_with_opt(0x1234, 4096);
    assert!(validate_query(&q).is_ok(), "EDNS query must walk clean");
    assert_eq!(udp_payload_size(&q), 4096);
    // No OPT -> classic 512.
    assert_eq!(udp_payload_size(&valid_query()), 512);
    // Advertised < 512 clamps to 512 (RFC 6891 §6.2.3).
    assert_eq!(udp_payload_size(&query_with_opt(0x1234, 256)), 512);
    // OPT with a pointer loop NAME must be rejected like any section.
    let mut bad = query_with_opt(0x1234, 4096);
    let opt_name_at = bad.len() - 11;
    bad[opt_name_at] = 0xC0;
    bad[opt_name_at + 1] = opt_name_at as u8;
    assert!(validate_query(&bad).is_err());
}

#[test]
fn servfail_carries_opt_and_drops_junk() {
    let q = query_with_opt(0x7777, 4096);
    let s = servfail_response(&q);
    assert_eq!(&s[0..2], &[0x77, 0x77], "ID kept");
    assert_eq!(s[3] & 0x0F, 2, "SERVFAIL");
    assert_eq!(&s[10..12], &[0, 1], "ARCOUNT=1: OPT carried over");
    assert_eq!(&s[6..10], &[0, 0, 0, 0], "AN/NS zero");
    assert_eq!(
        &s[s.len() - 11..],
        &q[q.len() - 11..],
        "OPT bytes verbatim (incl. advertised 4096)"
    );
    assert!(validate_response(&s, 0x7777).is_ok(), "SERVFAIL+OPT must validate");
}

#[test]
fn truncate_for_udp_sets_tc_and_keeps_shape() {
    // Response: header + question + one A answer + OPT(4096), > 512 total
    // is not needed — max is a parameter; use 64 to force the branch.
    let mut r = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 1];
    r.extend([
        7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
    ]);
    r.extend([0, 1, 0, 1]); // question (ends at 29)
    r.extend([0xC0, 0x0C]); // answer NAME -> question
    r.extend([0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]); // A record
    r.push(0); // OPT
    r.extend([0, 41, 0x10, 0x00, 0, 0, 0, 0, 0, 0]);
    assert!(validate_response(&r, 0x1234).is_ok());
    // Fits -> unchanged.
    assert_eq!(truncate_for_udp(&r, 4096), r);
    // r is 56 bytes; max=48 forces the branch (truncated form is 40).
    let t = truncate_for_udp(&r, 48);
    assert_eq!(t.len(), 29 + 11, "header+question only, plus OPT");
    assert_eq!(t[2] & 0x02, 0x02, "TC must be set");
    assert_eq!(&t[6..12], &[0, 0, 0, 0, 0, 1], "AN/NS=0, AR=1 (OPT)");
    assert_eq!(&t[0..2], &[0x12, 0x34], "ID kept");
    assert!(validate_response(&t, 0x1234).is_ok());
}
