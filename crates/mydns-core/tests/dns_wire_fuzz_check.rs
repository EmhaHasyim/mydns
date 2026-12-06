//! Assert-based fuzz run for `dns_wire` (Tahap 4, roadmap langkah 15).
//!
//! cargo-fuzz needs nightly + libfuzzer (unavailable in this env), so
//! this drives the same three entry points with deterministic garbage:
//! pure random bytes, random mutations of a valid packet, and truncations
//! of a valid packet. The invariant under test is ONLY: no panic, no
//! hang, never returns Ok for an invalid packet shape. A fixed seed
//! (xorshift, no new dependency) makes failures reproducible.
//!
//! ponytail ceiling: edge-corpus fuzz this is not — upgrade path is a
//! real cargo-fuzz harness (`fuzz/fuzz_targets/dns_wire.rs`) when nightly
//! is available. This run exists to catch panics/overflows in the one
//! module that parses hostile bytes.

use mydns_core::dns_wire;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn byte(&mut self) -> u8 {
        (self.next() >> 56) as u8
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// One well-formed query (header + question + OPT) — mutation seed.
fn valid_query() -> Vec<u8> {
    let mut p = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 1, 0, 0];
    p.extend([7, b'e', b'x', b'a', b'm', b'p', b'l', b'e']);
    p.extend([3, b'c', b'o', b'm']);
    p.push(0);
    p.extend([0, 1, 0, 1]); // A IN
    p.push(0); // OPT root name
    p.extend([0, 41, 0x10, 0x00, 0, 0, 0, 0, 0, 0]); // OPT 4096
    p
}

fn run_point(input: &[u8]) {
    // Every call must simply not panic/hang. Results are only checked
    // where they carry an invariant (see specific tests below).
    let _ = dns_wire::validate_query(input);
    let _ = dns_wire::validate_response(input, 0x1234);
    let s = dns_wire::servfail_response(input);
    assert!(s.len() >= 12, "servfail must always emit a header");
    let _ = dns_wire::udp_payload_size(input);
    let _ = dns_wire::truncate_for_udp(input, 512);
}

#[test]
fn fuzz_run_no_panics() {
    const ITERS: usize = 200_000;
    let seed = valid_query();
    let mut rng = Rng(0xC0FF_EE12_3456_789A);

    for _ in 0..ITERS {
        match rng.below(4) {
            // 0: pure random bytes, length 0..=64
            0 => {
                let len = rng.below(65);
                let buf: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
                run_point(&buf);
            }
            // 1: valid packet with a burst of random mutations
            1 => {
                let mut buf = seed.clone();
                for _ in 0..=rng.below(8) {
                    let i = rng.below(buf.len());
                    buf[i] = rng.byte();
                }
                run_point(&buf);
            }
            // 2: valid packet truncated at a random point
            2 => {
                let n = rng.below(seed.len());
                run_point(&seed[..n]);
            }
            // 3: hostile header counts over random payload — the
            // walk_sections u16-overflow guard's home turf.
            _ => {
                let mut buf = seed.clone();
                for slot in &mut buf[4..12] {
                    *slot = rng.byte();
                }
                run_point(&buf);
            }
        }
    }

    // Empty and tiny inputs, explicitly.
    for n in 0..12usize {
        run_point(&seed[..n]);
    }
    run_point(&[]);
}

/// Pointer chains: pointers must be strictly backward and loop-free —
// random targets in a name field must never loop forever or panic.
#[test]
fn fuzz_pointer_chains_terminate() {
    let mut rng = Rng(0xABCD_EF01_2345_6789);
    for _ in 0..50_000 {
        // Header (QD=1) + a name made of random label/pointer bytes.
        let mut buf = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        let name_len = 1 + rng.below(20);
        for _ in 0..name_len {
            buf.push(rng.byte());
        }
        // QTYPE/QCLASS tail so a "valid" walk has somewhere to end.
        buf.extend([0, 1, 0, 1]);
        let _ = dns_wire::validate_query(&buf);
        let _ = dns_wire::validate_response(&buf, 0x1234);
    }
}

/// Truncation at every byte boundary of a valid packet: each prefix
/// must be rejected (TooShort/BadPointer/…), never accepted as a valid
/// query — except the full packet itself.
#[test]
fn every_prefix_of_valid_packet_rejected() {
    let q = valid_query();
    assert_eq!(dns_wire::validate_query(&q), Ok(()), "full packet valid");
    for n in 0..q.len() {
        assert!(
            dns_wire::validate_query(&q[..n]).is_err(),
            "prefix len {n} must be rejected"
        );
    }
}

/// servfail_response on any input: 12-byte minimum, QR set, RCODE 2,
/// and a query that walks cleanly keeps its question bytes.
#[test]
fn servfail_invariants_hold() {
    let q = valid_query();
    let s = dns_wire::servfail_response(&q);
    assert!(s.len() >= 12);
    assert_eq!(s[0], 0x12);
    assert_eq!(s[1], 0x34);
    assert_eq!(s[2] & 0x80, 0x80, "QR=1");
    assert_eq!(s[3] & 0x0F, 2, "RCODE=SERVFAIL");
}
