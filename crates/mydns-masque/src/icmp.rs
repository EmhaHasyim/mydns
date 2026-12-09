//! Minimal ICMPv4 echo for the live spike: build a request carrying an
//! IP packet (CONNECT-IP transports full IP packets), and recognize the
//! matching reply.

use std::net::Ipv4Addr;

const ICMP_ECHO_REQUEST: u8 = 8;
const ICMP_ECHO_REPLY: u8 = 0;
const PROTO_ICMP: u8 = 1;

/// IPv4 + ICMP echo request from `src` to `dst`.
pub fn echo_request(src: Ipv4Addr, dst: Ipv4Addr, seq: u16) -> Vec<u8> {
    let payload = b"mydns-masque";
    let mut icmp = Vec::with_capacity(8 + payload.len());
    icmp.extend_from_slice(&[ICMP_ECHO_REQUEST, 0, 0, 0]);
    icmp.extend_from_slice(&0x4D44u16.to_be_bytes()); // identifier
    icmp.extend_from_slice(&seq.to_be_bytes());
    icmp.extend_from_slice(payload);
    let ck = checksum(&icmp);
    icmp[2..4].copy_from_slice(&ck.to_be_bytes());

    let mut pkt = vec![0u8; 20];
    pkt[0] = 0x45; // IPv4, IHL 5
    pkt[2..4].copy_from_slice(&((20 + icmp.len()) as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&0x4D44u16.to_be_bytes());
    pkt[6] = 0x40; // don't fragment
    pkt[8] = 64; // TTL
    pkt[9] = PROTO_ICMP;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let ck = checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ck.to_be_bytes());
    pkt.extend_from_slice(&icmp);
    pkt
}

/// If `packet` is an ICMP echo reply, return (source, destination, seq).
pub fn echo_reply(packet: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr, u16)> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let ihl = ((packet[0] & 0x0f) as usize) * 4;
    if ihl < 20 || packet.len() < ihl + 8 || packet[9] != PROTO_ICMP {
        return None;
    }
    let icmp = &packet[ihl..];
    if icmp[0] != ICMP_ECHO_REPLY {
        return None;
    }
    Some((
        Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
        u16::from_be_bytes([icmp[6], icmp[7]]),
    ))
}

/// Internet checksum (RFC 1071): one's complement of the 16-bit
/// one's complement sum, odd trailing byte padded with zero.
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (pairs, rest) = data.as_chunks::<2>();
    for c in pairs {
        sum += u16::from_be_bytes(*c) as u32;
    }
    if let [last] = rest {
        sum += (*last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_checksums_are_self_consistent() {
        let src = Ipv4Addr::new(172, 16, 0, 2);
        let pkt = echo_request(src, Ipv4Addr::new(1, 1, 1, 1), 7);
        // A completed checksum field makes the whole unit sum to zero.
        assert_eq!(checksum(&pkt[..20]), 0);
        assert_eq!(checksum(&pkt[20..]), 0);
        assert_eq!(echo_reply(&pkt), None, "a request is not a reply");
    }

    #[test]
    fn recognizes_reply() {
        let src = Ipv4Addr::new(172, 16, 0, 2);
        let dst = Ipv4Addr::new(1, 1, 1, 1);
        let mut pkt = echo_request(src, dst, 7);
        pkt[20] = ICMP_ECHO_REPLY;
        pkt[22..24].copy_from_slice(&[0, 0]);
        let ck = checksum(&pkt[20..]);
        pkt[22..24].copy_from_slice(&ck.to_be_bytes());
        assert_eq!(echo_reply(&pkt), Some((src, dst, 7)));
    }

    #[test]
    fn rejects_truncated_or_foreign_packets() {
        assert_eq!(echo_reply(&[]), None);
        assert_eq!(echo_reply(&[0x60; 40]), None); // IPv6
        let mut pkt = echo_request(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, 1);
        pkt[9] = 17; // UDP, not ICMP
        assert_eq!(echo_reply(&pkt), None);
    }
}
