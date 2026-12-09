//! CONNECT-IP capsules (RFC 9484) framed with the Capsule Protocol
//! (RFC 9297): `type` and `length` are QUIC varints, followed by `length`
//! payload bytes.
//!
//! Wire formats implemented here (mirroring Cloudflare's WARP client):
//! - `DATAGRAM` (0): one raw IP packet.
//! - `ADDRESS_ASSIGN` (1) / `ADDRESS_REQUEST` (2): repeated
//!   `request_id` (varint), IP version (4 or 6), address, prefix length.
//! - `ROUTE_ADVERTISEMENT` (3): repeated IP version, start address,
//!   end address, IP protocol number.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bytes::{Buf, BytesMut};

use crate::varint;

pub const DATAGRAM: u64 = 0;
pub const ADDRESS_ASSIGN: u64 = 1;
pub const ADDRESS_REQUEST: u64 = 2;
pub const ROUTE_ADVERTISEMENT: u64 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpPrefix {
    pub addr: IpAddr,
    pub prefix_len: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssignedAddress {
    pub request_id: u64,
    pub prefix: IpPrefix,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpRoute {
    pub start: IpAddr,
    pub end: IpAddr,
    /// IP protocol number the route carries (0 = all protocols).
    pub protocol: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Capsule {
    Datagram(Vec<u8>),
    AddressAssign(Vec<AssignedAddress>),
    AddressRequest(Vec<AssignedAddress>),
    RouteAdvertisement(Vec<IpRoute>),
    Unknown { typ: u64, payload: Vec<u8> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapsuleError {
    Truncated,
    BadIpVersion(u8),
    PrefixTooLong { len: u8, max: u8 },
    HostBitsSet,
    BadRange,
    /// Declared payload length exceeds the hard cap (see MAX_CAPSULE_BYTES).
    Oversized { len: usize },
}

impl std::fmt::Display for CapsuleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CapsuleError::Truncated => write!(f, "capsule payload truncated"),
            CapsuleError::BadIpVersion(v) => write!(f, "invalid IP version {v}"),
            CapsuleError::PrefixTooLong { len, max } => {
                write!(f, "prefix length {len} exceeds {max}")
            }
            CapsuleError::HostBitsSet => write!(f, "prefix has host bits set"),
            CapsuleError::BadRange => write!(f, "route range start is greater than end"),
            CapsuleError::Oversized { len } => {
                write!(f, "capsule length {len} exceeds {MAX_CAPSULE_BYTES}")
            }
        }
    }
}
impl std::error::Error for CapsuleError {}

/// Hard cap on one capsule's declared payload. The largest legitimate
/// capsule is a DATAGRAM holding one IP packet (≤65535 bytes); control
/// capsules are far smaller. Without this cap a hostile/broken edge can
/// declare a varint length near 2^62 and grow the receive buffer forever
/// waiting for bytes that never arrive.
pub const MAX_CAPSULE_BYTES: usize = 65535;

/// One `DATAGRAM` capsule carrying a raw IP packet.
pub fn encode_datagram(packet: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(packet.len() + 8);
    varint::encode(&mut out, DATAGRAM);
    varint::encode(&mut out, packet.len() as u64);
    out.extend_from_slice(packet);
    out
}

/// Pop one complete capsule from `buf`, or `None` when it holds only a
/// partial capsule (the caller reads more bytes and retries).
pub fn parse(buf: &mut BytesMut) -> Result<Option<Capsule>, CapsuleError> {
    let Some((typ, n)) = varint::decode(buf) else {
        return Ok(None);
    };
    let Some((len, m)) = varint::decode(&buf[n..]) else {
        return Ok(None);
    };
    let header = n + m;
    let len = usize::try_from(len).map_err(|_| CapsuleError::Truncated)?;
    if len > MAX_CAPSULE_BYTES {
        return Err(CapsuleError::Oversized { len });
    }
    if buf.len() < header + len {
        return Ok(None);
    }
    buf.advance(header);
    let payload = buf.split_to(len);
    let capsule = match typ {
        DATAGRAM => Capsule::Datagram(payload.to_vec()),
        ADDRESS_ASSIGN => Capsule::AddressAssign(parse_addresses(&payload)?),
        ADDRESS_REQUEST => Capsule::AddressRequest(parse_addresses(&payload)?),
        ROUTE_ADVERTISEMENT => Capsule::RouteAdvertisement(parse_routes(&payload)?),
        other => Capsule::Unknown {
            typ: other,
            payload: payload.to_vec(),
        },
    };
    Ok(Some(capsule))
}

fn parse_addresses(mut p: &[u8]) -> Result<Vec<AssignedAddress>, CapsuleError> {
    let mut out = Vec::new();
    while !p.is_empty() {
        let (request_id, n) = varint::decode(p).ok_or(CapsuleError::Truncated)?;
        p = &p[n..];
        let (addr, prefix_len, used) = parse_prefix(p)?;
        p = &p[used..];
        out.push(AssignedAddress {
            request_id,
            prefix: IpPrefix { addr, prefix_len },
        });
    }
    Ok(out)
}

fn parse_routes(mut p: &[u8]) -> Result<Vec<IpRoute>, CapsuleError> {
    let mut out = Vec::new();
    while !p.is_empty() {
        let (version, rest) = p.split_first().ok_or(CapsuleError::Truncated)?;
        let (start, end, protocol, used) = match version {
            4 => {
                let start = rest.get(..4).ok_or(CapsuleError::Truncated)?;
                let end = rest.get(4..8).ok_or(CapsuleError::Truncated)?;
                let protocol = *rest.get(8).ok_or(CapsuleError::Truncated)?;
                (
                    IpAddr::V4(Ipv4Addr::new(start[0], start[1], start[2], start[3])),
                    IpAddr::V4(Ipv4Addr::new(end[0], end[1], end[2], end[3])),
                    protocol,
                    10,
                )
            }
            6 => {
                let start = rest.get(..16).ok_or(CapsuleError::Truncated)?;
                let end = rest.get(16..32).ok_or(CapsuleError::Truncated)?;
                let protocol = *rest.get(32).ok_or(CapsuleError::Truncated)?;
                (
                    IpAddr::V6(Ipv6Addr::from(
                        <[u8; 16]>::try_from(start).expect("16 bytes"),
                    )),
                    IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(end).expect("16 bytes"))),
                    protocol,
                    34,
                )
            }
            other => return Err(CapsuleError::BadIpVersion(*other)),
        };
        if start > end {
            return Err(CapsuleError::BadRange);
        }
        p = &p[used..];
        out.push(IpRoute {
            start,
            end,
            protocol,
        });
    }
    Ok(out)
}

/// Parse `[version][addr bytes][prefix_len]`, returning the address,
/// prefix length and bytes consumed. Prefix host bits must be zero.
fn parse_prefix(p: &[u8]) -> Result<(IpAddr, u8, usize), CapsuleError> {
    let (&version, rest) = p.split_first().ok_or(CapsuleError::Truncated)?;
    let (addr, max): (IpAddr, u8) = match version {
        4 => {
            let b = rest.get(..4).ok_or(CapsuleError::Truncated)?;
            (IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])), 32)
        }
        6 => {
            let b = rest.get(..16).ok_or(CapsuleError::Truncated)?;
            (
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(b).expect("16 bytes"))),
                128,
            )
        }
        other => return Err(CapsuleError::BadIpVersion(other)),
    };
    let addr_len = if addr.is_ipv4() { 4 } else { 16 };
    let prefix_len = *p.get(1 + addr_len).ok_or(CapsuleError::Truncated)?;
    if prefix_len > max {
        return Err(CapsuleError::PrefixTooLong {
            len: prefix_len,
            max,
        });
    }
    if !prefix_is_masked(addr, prefix_len) {
        return Err(CapsuleError::HostBitsSet);
    }
    Ok((addr, prefix_len, 1 + addr_len + 1))
}

fn prefix_is_masked(addr: IpAddr, prefix_len: u8) -> bool {
    match addr {
        IpAddr::V4(a) => {
            let mask = if prefix_len == 0 {
                0
            } else {
                u32::MAX << (32 - prefix_len as u32)
            };
            u32::from(a) & !mask == 0
        }
        IpAddr::V6(a) => {
            let mask = if prefix_len == 0 {
                0u128
            } else {
                u128::MAX << (128 - prefix_len as u128)
            };
            u128::from(a) & !mask == 0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn buf(bytes: &[u8]) -> BytesMut {
        BytesMut::from(bytes)
    }

    #[test]
    fn datagram_roundtrip() {
        let packet = [0x45u8, 0, 0, 20, 1, 2, 3, 4];
        let mut b = buf(&encode_datagram(&packet));
        assert_eq!(
            parse(&mut b).unwrap(),
            Some(Capsule::Datagram(packet.to_vec()))
        );
        assert!(b.is_empty());
        assert_eq!(parse(&mut b).unwrap(), None);
    }

    #[test]
    fn partial_capsule_waits_for_more() {
        let full = encode_datagram(&[9u8; 300]);
        let mut b = buf(&full[..100]);
        assert_eq!(parse(&mut b).unwrap(), None);
        b.extend_from_slice(&full[100..]);
        assert_eq!(
            parse(&mut b).unwrap(),
            Some(Capsule::Datagram(vec![9; 300]))
        );
    }

    #[test]
    fn address_assign_parses_v4_and_v6() {
        // type=1, payload: [req=0][ver=4][172.16.0.2][/32] [req=1][ver=6][fd00::1][/128]
        let mut payload = Vec::new();
        varint::encode(&mut payload, 0);
        payload.extend_from_slice(&[4, 172, 16, 0, 2, 32]);
        varint::encode(&mut payload, 1);
        payload.push(6);
        payload.extend_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1).octets());
        payload.push(128);
        let mut frame = Vec::new();
        varint::encode(&mut frame, ADDRESS_ASSIGN);
        varint::encode(&mut frame, payload.len() as u64);
        frame.extend_from_slice(&payload);

        let mut b = buf(&frame);
        let Some(Capsule::AddressAssign(addrs)) = parse(&mut b).unwrap() else {
            panic!("expected ADDRESS_ASSIGN");
        };
        assert_eq!(addrs.len(), 2);
        assert_eq!(addrs[0].request_id, 0);
        assert_eq!(
            addrs[0].prefix.addr,
            IpAddr::V4(Ipv4Addr::new(172, 16, 0, 2))
        );
        assert_eq!(addrs[0].prefix.prefix_len, 32);
        assert_eq!(addrs[1].prefix.prefix_len, 128);
    }

    #[test]
    fn route_advertisement_parses() {
        let mut payload = Vec::new();
        payload.push(4);
        payload.extend_from_slice(&[0, 0, 0, 0]);
        payload.extend_from_slice(&[255, 255, 255, 255]);
        payload.push(0);
        let mut frame = Vec::new();
        varint::encode(&mut frame, ROUTE_ADVERTISEMENT);
        varint::encode(&mut frame, payload.len() as u64);
        frame.extend_from_slice(&payload);

        let mut b = buf(&frame);
        let Some(Capsule::RouteAdvertisement(routes)) = parse(&mut b).unwrap() else {
            panic!("expected ROUTE_ADVERTISEMENT");
        };
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].start, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(routes[0].end, IpAddr::V4(Ipv4Addr::BROADCAST));
    }

    #[test]
    fn rejects_bad_prefix_and_version() {
        // Prefix length 33 on IPv4.
        let mut payload = Vec::new();
        varint::encode(&mut payload, 0);
        payload.extend_from_slice(&[4, 172, 16, 0, 2, 33]);
        let mut frame = Vec::new();
        varint::encode(&mut frame, ADDRESS_ASSIGN);
        varint::encode(&mut frame, payload.len() as u64);
        frame.extend_from_slice(&payload);
        assert_eq!(
            parse(&mut buf(&frame)).unwrap_err(),
            CapsuleError::PrefixTooLong { len: 33, max: 32 }
        );

        // Host bits set: 172.16.0.2/24.
        let mut payload = Vec::new();
        varint::encode(&mut payload, 0);
        payload.extend_from_slice(&[4, 172, 16, 0, 2, 24]);
        let mut frame = Vec::new();
        varint::encode(&mut frame, ADDRESS_ASSIGN);
        varint::encode(&mut frame, payload.len() as u64);
        frame.extend_from_slice(&payload);
        assert_eq!(
            parse(&mut buf(&frame)).unwrap_err(),
            CapsuleError::HostBitsSet
        );

        // Unknown IP version.
        let mut frame = Vec::new();
        varint::encode(&mut frame, ADDRESS_ASSIGN);
        varint::encode(&mut frame, 2);
        frame.extend_from_slice(&[0, 5]);
        assert_eq!(
            parse(&mut buf(&frame)).unwrap_err(),
            CapsuleError::BadIpVersion(5)
        );
    }

    #[test]
    fn unknown_capsule_is_preserved() {
        let mut frame = Vec::new();
        varint::encode(&mut frame, 99);
        varint::encode(&mut frame, 3);
        frame.extend_from_slice(&[1, 2, 3]);
        assert_eq!(
            parse(&mut buf(&frame)).unwrap(),
            Some(Capsule::Unknown {
                typ: 99,
                payload: vec![1, 2, 3]
            })
        );
    }
}
