//! Wire-format checks (capsule framing, checksum, TCP summary, MTU/DNS tunnel primitives).

use std::net::{Ipv4Addr, Ipv6Addr};

use mydns_masque::icmp::checksum;

const PROTO_UDP: u8 = 17;

/// Parsed IP packet, transport payload only.
#[derive(Debug, PartialEq, Eq)]
pub enum IpPacket<'a> {
    V4 {
        src: Ipv4Addr,
        dst: Ipv4Addr,
        protocol: u8,
        payload: &'a [u8],
    },
    V6 {
        src: Ipv6Addr,
        dst: Ipv6Addr,
        next_header: u8,
        payload: &'a [u8],
    },
}

#[derive(Debug, PartialEq, Eq)]
pub struct Udp<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

/// Parse an IPv4 or IPv6 packet. Anything malformed or truncated is None.
pub fn parse(pkt: &[u8]) -> Option<IpPacket<'_>> {
    match pkt.first()? >> 4 {
        4 => parse_v4(pkt),
        6 => parse_v6(pkt),
        _ => None,
    }
}

fn parse_v4(pkt: &[u8]) -> Option<IpPacket<'_>> {
    if pkt.len() < 20 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if ihl < 20 || total < ihl || pkt.len() < total {
        return None;
    }
    Some(IpPacket::V4 {
        src: Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]),
        dst: Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]),
        protocol: pkt[9],
        payload: &pkt[ihl..total],
    })
}

fn parse_v6(pkt: &[u8]) -> Option<IpPacket<'_>> {
    if pkt.len() < 40 {
        return None;
    }
    let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    if pkt.len() < 40 + payload_len {
        return None;
    }
    let src = <[u8; 16]>::try_from(&pkt[8..24]).ok()?;
    let dst = <[u8; 16]>::try_from(&pkt[24..40]).ok()?;
    // Walk the extension-header chain so a DNS packet behind Hop-by-Hop /
    // Routing / Fragment headers still classifies as UDP/TCP instead of
    // slipping past the intercept into the tunnel as plaintext.
    let (next_header, payload) = walk_v6_ext(pkt[6], &pkt[40..40 + payload_len]);
    Some(IpPacket::V6 {
        src: Ipv6Addr::from(src),
        dst: Ipv6Addr::from(dst),
        next_header,
        payload,
    })
}

/// Follow IPv6 extension headers (Hop-by-Hop 0, Routing 43, Fragment 44,
/// AH 51, ESP 50, Destination Options 60) to the upper-layer protocol.
/// Returns the raw (header, rest) unchanged on anything unrecognized or
/// truncated — callers then treat it as non-UDP/TCP, the safe default.
fn walk_v6_ext(mut proto: u8, mut rest: &[u8]) -> (u8, &[u8]) {
    loop {
        let unit = match proto {
            0 | 43 | 60 => 8usize, // (hdr-ext-len + 1) * 8 bytes
            44 => 8usize,          // fixed-size fragment header
            51 => 4usize,          // AH: (payload-len + 2) * 4 bytes
            _ => return (proto, rest),
        };
        if rest.len() < 2 {
            return (proto, rest);
        }
        let next = rest[0];
        let hdr_len = if proto == 51 {
            (rest[1] as usize + 2) * 4
        } else if proto == 44 {
            8
        } else {
            (rest[1] as usize + 1) * unit
        };
        if hdr_len == 0 || rest.len() < hdr_len {
            return (proto, rest);
        }
        rest = &rest[hdr_len..];
        proto = next;
    }
}

/// UDP view of a packet, if it is UDP and well-formed.
pub fn udp<'a>(pkt: &IpPacket<'a>) -> Option<Udp<'a>> {
    let (protocol, payload) = match pkt {
        IpPacket::V4 {
            protocol, payload, ..
        } => (*protocol, *payload),
        IpPacket::V6 {
            next_header,
            payload,
            ..
        } => (*next_header, *payload),
    };
    if protocol != PROTO_UDP || payload.len() < 8 {
        return None;
    }
    let len = u16::from_be_bytes([payload[4], payload[5]]) as usize;
    if len < 8 || payload.len() < len {
        return None;
    }
    Some(Udp {
        src_port: u16::from_be_bytes([payload[0], payload[1]]),
        dst_port: u16::from_be_bytes([payload[2], payload[3]]),
        payload: &payload[8..len],
    })
}

/// Build the UDP reply for `req` (addresses and ports swapped) carrying
/// `payload`. Returns None when `req` is not a well-formed UDP packet,
/// or when the reply would exceed the IP length fields (65535 bytes).
pub fn udp_reply(req: &IpPacket<'_>, payload: &[u8]) -> Option<Vec<u8>> {
    let udp = udp(req)?;
    // Guard before any `as u16` cast: an oversized payload must drop the
    // reply, never wrap the length fields and emit a corrupt packet.
    if payload.len() > u16::MAX as usize - 28 {
        return None;
    }
    match req {
        IpPacket::V4 { src, dst, .. } => {
            Some(build_v4(*dst, *src, udp.dst_port, udp.src_port, payload))
        }
        IpPacket::V6 { src, dst, .. } => {
            Some(build_v6(*dst, *src, udp.dst_port, udp.src_port, payload))
        }
    }
}

fn build_v4(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total = 20 + udp_len;
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64; // TTL
    p[9] = PROTO_UDP;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    let ck = checksum(&p[..20]);
    p[10..12].copy_from_slice(&ck.to_be_bytes());

    p[20..22].copy_from_slice(&src_port.to_be_bytes());
    p[22..24].copy_from_slice(&dst_port.to_be_bytes());
    p[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    p[28..].copy_from_slice(payload);
    let mut pseudo = Vec::with_capacity(12 + udp_len);
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&[0, PROTO_UDP]);
    pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&p[20..]);
    // UDP checksum 0 means "not computed" in IPv4; send 0xffff instead.
    let ck = checksum(&pseudo);
    let ck = if ck == 0 { 0xffff } else { ck };
    p[26..28].copy_from_slice(&ck.to_be_bytes());
    p
}

fn build_v6(src: Ipv6Addr, dst: Ipv6Addr, src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let mut p = vec![0u8; 40 + udp_len];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    p[6] = PROTO_UDP;
    p[7] = 64; // hop limit
    p[8..24].copy_from_slice(&src.octets());
    p[24..40].copy_from_slice(&dst.octets());

    p[40..42].copy_from_slice(&src_port.to_be_bytes());
    p[42..44].copy_from_slice(&dst_port.to_be_bytes());
    p[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
    p[48..].copy_from_slice(payload);
    // IPv6 UDP checksum is mandatory; pseudo header includes the length.
    let mut pseudo = Vec::with_capacity(40 + udp_len);
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&(udp_len as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, PROTO_UDP]);
    pseudo.extend_from_slice(&p[40..]);
    let ck = checksum(&pseudo);
    let ck = if ck == 0 { 0xffff } else { ck };
    p[46..48].copy_from_slice(&ck.to_be_bytes());
    p
}

/// Validate IPv4 header and TCP/UDP checksums of a packet. Returns the
/// name of the first invalid checksum. A software TUN adapter must never
/// receive offload-marked packets (incomplete checksums), so a failure
/// here proves the offload hypothesis instead of guessing it.
pub fn checksum_problem(pkt: &[u8]) -> Option<String> {
    let parsed = parse(pkt)?;
    match &parsed {
        IpPacket::V4 {
            protocol, payload, ..
        } => {
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if checksum(&pkt[..ihl]) != 0 {
                return Some("ipv4 header".into());
            }
            transport_checksum(&parsed, *protocol, payload)
        }
        IpPacket::V6 {
            next_header,
            payload,
            ..
        } => transport_checksum(&parsed, *next_header, payload),
    }
}

fn transport_checksum(pkt: &IpPacket<'_>, proto: u8, payload: &[u8]) -> Option<String> {
    if proto != 6 && proto != 17 {
        return None;
    }
    // IPv4 UDP with checksum 0 means "not computed".
    if proto == 17
        && payload.len() >= 8
        && payload[6] == 0
        && payload[7] == 0
        && matches!(pkt, IpPacket::V4 { .. })
    {
        return None;
    }
    let mut pseudo = Vec::with_capacity(40 + payload.len());
    match pkt {
        IpPacket::V4 { src, dst, .. } => {
            pseudo.extend_from_slice(&src.octets());
            pseudo.extend_from_slice(&dst.octets());
            pseudo.extend_from_slice(&[0, proto]);
            pseudo.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        IpPacket::V6 { src, dst, .. } => {
            pseudo.extend_from_slice(&src.octets());
            pseudo.extend_from_slice(&dst.octets());
            pseudo.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, proto]);
        }
    }
    pseudo.extend_from_slice(payload);
    if checksum(&pseudo) != 0 {
        return Some(if proto == 6 { "tcp" } else { "udp" }.into());
    }
    None
}

/// One-line TCP summary for diagnostics (`sport->dport flags=0x.. len=..`).
pub fn tcp_summary(pkt: &[u8]) -> Option<String> {
    let (protocol, payload) = match parse(pkt)? {
        IpPacket::V4 {
            protocol, payload, ..
        } => (protocol, payload),
        IpPacket::V6 {
            next_header,
            payload,
            ..
        } => (next_header, payload),
    };
    if protocol != 6 || payload.len() < 20 {
        return None;
    }
    Some(format!(
        "{}->{} flags={:#04x} len={}",
        u16::from_be_bytes([payload[0], payload[1]]),
        u16::from_be_bytes([payload[2], payload[3]]),
        payload[13],
        pkt.len()
    ))
}

/// Destination port of a TCP packet, if it is TCP and well-formed.
pub fn tcp_dst_port(pkt: &[u8]) -> Option<u16> {
    let (protocol, payload) = match parse(pkt)? {
        IpPacket::V4 {
            protocol, payload, ..
        } => (protocol, payload),
        IpPacket::V6 {
            next_header,
            payload,
            ..
        } => (next_header, payload),
    };
    if protocol != 6 || payload.len() < 20 {
        return None;
    }
    Some(u16::from_be_bytes([payload[2], payload[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal IPv4/UDP packet: src 10.0.0.2:40000 -> dst 9.9.9.9:53.
    fn v4_query() -> Vec<u8> {
        build_v4(
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(9, 9, 9, 9),
            40000,
            53,
            &[0xAB, 0xCD, 1, 2],
        )
    }

    fn v6_query() -> Vec<u8> {
        build_v6(
            "fd00::2".parse().unwrap(),
            "2620:fe::9".parse().unwrap(),
            40001,
            53,
            &[0xAB, 0xCD, 3, 4, 5],
        )
    }

    #[test]
    fn parses_v4_and_v6_udp() {
        let q = v4_query();
        let pkt = parse(&q).unwrap();
        let u = udp(&pkt).unwrap();
        assert_eq!((u.src_port, u.dst_port), (40000, 53));
        assert_eq!(u.payload, &[0xAB, 0xCD, 1, 2]);

        let q = v6_query();
        let pkt = parse(&q).unwrap();
        let u = udp(&pkt).unwrap();
        assert_eq!((u.src_port, u.dst_port), (40001, 53));
        assert_eq!(u.payload, &[0xAB, 0xCD, 3, 4, 5]);
    }

    #[test]
    fn v4_reply_swaps_addresses_ports_and_has_valid_checksums() {
        let q = v4_query();
        let req = parse(&q).unwrap();
        let resp = [9u8, 9, 9];
        let reply = udp_reply(&req, &resp).unwrap();

        let pkt = parse(&reply).unwrap();
        let IpPacket::V4 {
            src, dst, payload, ..
        } = &pkt
        else {
            panic!("v4 reply");
        };
        assert_eq!(*src, Ipv4Addr::new(9, 9, 9, 9));
        assert_eq!(*dst, Ipv4Addr::new(10, 0, 0, 2));
        let u = udp(&pkt).unwrap();
        assert_eq!((u.src_port, u.dst_port), (53, 40000));
        assert_eq!(u.payload, &resp);

        // A completed checksum field makes the header sum to zero.
        assert_eq!(checksum(&reply[..20]), 0);
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&reply[12..20]);
        pseudo.extend_from_slice(&[0, PROTO_UDP]);
        pseudo.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(&reply[20..]);
        assert_eq!(checksum(&pseudo), 0);
    }

    #[test]
    fn v6_reply_swaps_addresses_ports_and_has_valid_checksum() {
        let q = v6_query();
        let req = parse(&q).unwrap();
        let resp = [7u8, 7, 7, 7];
        let reply = udp_reply(&req, &resp).unwrap();

        let pkt = parse(&reply).unwrap();
        let IpPacket::V6 { src, dst, .. } = &pkt else {
            panic!("v6 reply");
        };
        assert_eq!(*src, "2620:fe::9".parse::<Ipv6Addr>().unwrap());
        assert_eq!(*dst, "fd00::2".parse::<Ipv6Addr>().unwrap());
        let u = udp(&pkt).unwrap();
        assert_eq!((u.src_port, u.dst_port), (53, 40001));

        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&reply[8..40]);
        pseudo.extend_from_slice(&((8 + resp.len()) as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, PROTO_UDP]);
        pseudo.extend_from_slice(&reply[40..]);
        assert_eq!(checksum(&pseudo), 0);
    }

    #[test]
    fn checksum_problem_detects_corruption() {
        assert_eq!(checksum_problem(&v4_query()), None);
        assert_eq!(checksum_problem(&v6_query()), None);
        let mut bad = v4_query();
        bad[30] ^= 0xff; // payload byte -> UDP checksum invalid
        assert_eq!(checksum_problem(&bad), Some("udp".into()));
        let mut bad_hdr = v4_query();
        bad_hdr[8] ^= 0xff; // TTL change -> IPv4 header checksum invalid
        assert_eq!(checksum_problem(&bad_hdr), Some("ipv4 header".into()));
    }

    #[test]
    fn rejects_malformed() {
        assert!(parse(&[]).is_none());
        assert!(parse(&[0x45]).is_none());
        // IPv4 total length larger than the buffer.
        let mut q = v4_query();
        q[2..4].copy_from_slice(&9999u16.to_be_bytes());
        assert!(parse(&q).is_none());
        // Non-UDP protocol.
        let mut q = v4_query();
        q[9] = 6;
        let pkt = parse(&q).unwrap();
        assert!(udp(&pkt).is_none());
        assert!(udp_reply(&pkt, &[1]).is_none());
        // UDP length shorter than its header.
        let mut q = v4_query();
        q[24..26].copy_from_slice(&4u16.to_be_bytes());
        let pkt = parse(&q).unwrap();
        assert!(udp(&pkt).is_none());
    }

    #[test]
    fn udp_reply_rejects_oversized_payload() {
        // Payload that would overflow the IPv4 total-length / UDP-length
        // u16 fields must yield None, never a wrapped corrupt packet.
        let q4 = v4_query();
        let req = parse(&q4).unwrap();
        let big = vec![0u8; 65535];
        assert!(udp_reply(&req, &big).is_none());
        let q6 = v6_query();
        let req6 = parse(&q6).unwrap();
        assert!(udp_reply(&req6, &big).is_none());
    }

    #[test]
    fn v6_ext_headers_are_walked() {
        // IPv6 packet with a Hop-by-Hop header (8 bytes) in front of UDP.
        let inner = v6_query();
        let mut pkt = vec![0u8; 48 + (inner.len() - 40)];
        pkt[0] = 0x60;
        // payload = hop-by-hop (8) + UDP datagram built by v6_query minus its 40-byte header
        let payload_len = (inner.len() - 40 + 8) as u16;
        pkt[4..6].copy_from_slice(&payload_len.to_be_bytes());
        pkt[6] = 0; // next header: Hop-by-Hop
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&inner[8..24]);
        pkt[24..40].copy_from_slice(&inner[24..40]);
        pkt[40] = 17; // hop-by-hop's next header: UDP
        pkt[41] = 0; // hdr ext len 0 -> (0+1)*8 = 8 bytes
        pkt[48..].copy_from_slice(&inner[40..]);
        let parsed = parse(&pkt).unwrap();
        let u = udp(&parsed).expect("UDP behind Hop-by-Hop must classify");
        assert_eq!((u.src_port, u.dst_port), (40001, 53));
        assert_eq!(u.payload, &[0xAB, 0xCD, 3, 4, 5]);
    }

    #[test]
    fn tcp_dst_port_detects_dns_tcp() {
        // A real TCP header is 20 bytes; build one (sport 40000 -> dport 53).
        let mut q = vec![0u8; 20 + 20]; // 20-byte IP hdr + 20-byte TCP hdr
        q[0] = 0x45;
        let qlen = q.len() as u16;
        q[2..4].copy_from_slice(&qlen.to_be_bytes());
        q[8] = 64;
        q[9] = 6;
        q[12..16].copy_from_slice(&[10, 0, 0, 2]);
        q[16..20].copy_from_slice(&[9, 9, 9, 9]);
        q[20..22].copy_from_slice(&40000u16.to_be_bytes());
        q[22..24].copy_from_slice(&53u16.to_be_bytes());
        assert_eq!(tcp_dst_port(&q), Some(53));
        let mut q6 = vec![0u8; 40 + 20];
        q6[0] = 0x60;
        q6[4..6].copy_from_slice(&20u16.to_be_bytes());
        q6[6] = 6;
        q6[7] = 64;
        q6[40..42].copy_from_slice(&40001u16.to_be_bytes());
        q6[42..44].copy_from_slice(&53u16.to_be_bytes());
        assert_eq!(tcp_dst_port(&q6), Some(53));
        assert_eq!(tcp_dst_port(&v4_query()), None);
    }
}
