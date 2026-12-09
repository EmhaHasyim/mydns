//! Live WARP spike: CONNECT-IP over HTTP/2, then one ICMP echo to 1.1.1.1.
//!
//! Usage: `cargo run -p mydns-masque --example spike -- masque.conf`
//!
//! Needs an enrolled MASQUE device (P-256 key + pinned edge key), e.g.
//! exported from usque's config.json. See the crate README.
//!
//! Retries the connect: the anycast endpoint is served by heterogeneous
//! edges (some present a certificate that does not match the pinned key,
//! and the PQ-only group offer is not accepted by every node), so one
//! attempt is a coin flip. The pin is never relaxed, only retried.

use std::net::Ipv4Addr;
use std::time::Duration;

use mydns_masque::h2_connect::{Event, MasqueSession};
use mydns_masque::icmp;

const ATTEMPTS: usize = 10;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args().nth(1).ok_or("usage: spike <config file>")?;
    let cfg = mydns_masque::config::load(std::path::Path::new(&path))?;
    let src = cfg
        .ipv4
        .ok_or("config needs ipv4 (the tunnel address) for the ICMP spike")?;

    let mut last_err = None;
    let mut session = None;
    for attempt in 1..=ATTEMPTS {
        match MasqueSession::open(&cfg).await {
            Ok(s) => {
                println!("CONNECT-IP up after {attempt} attempt(s): {} authority {}", cfg.endpoint, cfg.authority);
                session = Some(s);
                break;
            }
            Err(e) => {
                eprintln!("attempt {attempt}/{ATTEMPTS} failed: {e}");
                last_err = Some(e);
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
    let mut session = match session {
        Some(s) => s,
        None => return Err(last_err.expect("at least one attempt ran").into()),
    };

    let dst = Ipv4Addr::new(1, 1, 1, 1);
    session.send_packet(&icmp::echo_request(src, dst, 1)).await?;

    loop {
        match tokio::time::timeout(Duration::from_secs(10), session.recv_event()).await {
            Ok(Ok(Event::Packet(p))) => {
                if let Some((from, to, seq)) = icmp::echo_reply(&p) {
                    println!("ICMP echo reply {from} -> {to} seq={seq} ({} bytes)", p.len());
                    return Ok(());
                }
                println!("tunnel packet ({} bytes, ignored)", p.len());
            }
            Ok(Ok(Event::AddressAssign(a))) => println!("address assign: {a:?}"),
            Ok(Ok(Event::RouteAdvertisement(r))) => println!("route advertisement: {r:?}"),
            Ok(Ok(Event::Closed)) => return Err("tunnel closed before a reply".into()),
            Ok(Ok(other)) => println!("{other:?}"),
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => return Err("no ICMP reply within 10s".into()),
        }
    }
}
