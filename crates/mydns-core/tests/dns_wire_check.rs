//! Self-check untuk crates/mydns-core/src/dns_wire.rs — assert-based, no framework.
//! Jalankan: cargo test -p mydns-core --test dns_wire_check
//!
//! ponytail: satu file assert sederhana untuk Task 2; perluas hanya bila
//! kasus uji bertambah melewati beberapa file.

use mydns_core::dns_wire::{servfail_response, validate_query, validate_response, WireError};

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
    let rsv = [0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0x40, 0, 1, 0, 1];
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
    assert_eq!(&s[0..2], &[0x12, 0x34], "transaction ID harus dipertahankan");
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
fn response_id_mismatch_and_truncated_rejected() {
    let mut resp = valid_query();
    resp[2] |= 0x80; // QR=1
    resp[6] = 0;
    resp[7] = 1; // ANCOUNT=1 (isi jawaban tidak divalidasi penuh di v1... ditambahkan di bawah)
    // ID beda
    let mut bad_id = resp.clone();
    bad_id[0] = 0x99;
    assert!(matches!(
        validate_response(&bad_id, 0x1234),
        Err(WireError::IdMismatch)
    ));
    // TC set -> dianggap gagal (Review Focus #2)
    let mut tc = resp.clone();
    tc[2] |= 0x02;
    assert!(matches!(
        validate_response(&tc, 0x1234),
        Err(WireError::Truncated)
    ));
}

#[test]
fn response_pointer_loop_in_answer_rejected() {
    // respons dengan ANCOUNT=1, NAME = pointer loop (offset 12 -> 12)
    let mut r = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    r.extend([7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0]);
    r.extend([0, 1, 0, 1]); // question
    r.extend([0xC0, 0x0C]); // answer NAME -> pointer ke question (valid backward)
    r.extend([0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]); // A IN TTL RDlen 4 data
    assert!(validate_response(&r, 0x1234).is_ok(), "backward pointer valid harus lolos");
    // answer NAME mulai di 29 (12 header + 13 "example.com" + 4 qtype/qclass)
    let ans_off = 29;
    r[ans_off] = 0xC0;
    r[ans_off + 1] = ans_off as u8;
    assert!(validate_response(&r, 0x1234).is_err(), "answer pointer loop harus ditolak");
}
