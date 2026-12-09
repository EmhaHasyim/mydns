//! VPN + DNS tunnel for Windows: a Wintun TUN adapter carries EVERYTHING
//! through a MASQUE CONNECT-IP session to WARP, while UDP/53 DNS packets
//! seen on the TUN are answered by the local MyDns core (user-selected
//! DNS). TCP/53 is NOT intercepted: it rides the tunnel to WARP like any
//! other traffic (detected and logged in the pump) — the intercept is
//! UDP-only, so a client that insists on TCP DNS sends its query through
//! the VPN endpoint, not to plaintext ISP DNS.
//!
//! Egress IP is the WARP IP; DNS is the user's resolver. The MASQUE
//! endpoint itself is excluded from the TUN with a host route so the
//! tunnel never loops into itself.
//!
//! Everything here needs an elevated process (adapter + routes); the pure
//! script builders are unit-tested, the live path is verified on a real
//! admin run.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use mydns_masque::h2_connect::{Event, MasqueReceiver, MasqueSender, MasqueSession};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Semaphore};

use crate::packet;
use crate::wintun::WintunDevice;

/// `masque.conf` next to `config.toml` turns on VPN mode.
pub fn masque_conf_path(config_path: &Path) -> PathBuf {
    match config_path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.join("masque.conf"),
        _ => PathBuf::from("masque.conf"),
    }
}

pub fn is_enabled(config_path: &Path) -> bool {
    masque_conf_path(config_path).is_file()
}

/// Interface name of the TUN adapter (fixed so crash leftovers are reused).
pub const TUN_NAME: &str = "MyDns";

/// What the route scripts need to know about the environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutePlan {
    pub tun_name: String,
    /// IP:port of the MASQUE edge (host route keeps it off the TUN).
    pub endpoint: SocketAddr,
    /// Interface index of the current IPv4 default route.
    pub phys_ifindex: u32,
    /// Next hop of the default route, if any.
    pub phys_gateway: Option<Ipv4Addr>,
    pub tun_ipv4: Option<Ipv4Addr>,
    pub tun_ipv6: Option<Ipv6Addr>,
    /// TUN MTU: taken from `masque.conf` (clamped to 1280..=9000 here;
    /// the config parser already enforces 1280..=65535) so the adapter
    /// and the MASQUE sender agree. Jumbo frames above 9000 are
    /// rejected: the physical NIC cannot carry them.
    pub mtu: u16,
}

fn ps(s: &str) -> String {
    s.to_string()
}

/// PowerShell to bring the TUN up as the default route (half routes win
/// over the existing 0.0.0.0/0 without deleting it).
pub fn setup_scripts(p: &RoutePlan) -> Vec<String> {
    let name = &p.tun_name;
    // Endpoint host route first: must exist before the default route moves.
    // ErrorAction Stop: a failed host route means the tunnel would loop
    // into itself — start() rolls back instead of running half-configured.
    let gw = p
        .phys_gateway
        .map(|g| g.to_string())
        .unwrap_or_else(|| "0.0.0.0".into());
    let ep_prefix = if p.endpoint.is_ipv4() { 32 } else { 128 };
    let mut out = vec![ps(&format!(
        "New-NetRoute -DestinationPrefix '{}/{}' -InterfaceIndex {} -NextHop {} -RouteMetric 1 -ErrorAction Stop | Out-Null",
        p.endpoint.ip(), ep_prefix, p.phys_ifindex, gw
    ))];
    if let Some(ip) = p.tun_ipv4 {
        out.push(ps(&format!(
            "Get-NetIPAddress -InterfaceAlias '{name}' -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue; New-NetIPAddress -InterfaceAlias '{name}' -IPAddress {ip} -PrefixLength 32 -ErrorAction Stop | Out-Null"
        )));
        out.push(ps(&format!(
            "netsh interface ipv4 set subinterface \"{name}\" mtu={} store=active | Out-Null",
            p.mtu
        )));
        out.push(ps(&format!(
            "foreach ($p in '0.0.0.0/1','128.0.0.0/1') {{ New-NetRoute -DestinationPrefix $p -InterfaceAlias '{name}' -RouteMetric 1 -ErrorAction Stop | Out-Null }}"
        )));
    }
    if let Some(ip) = p.tun_ipv6 {
        out.push(ps(&format!(
            "Get-NetIPAddress -InterfaceAlias '{name}' -AddressFamily IPv6 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue; New-NetIPAddress -InterfaceAlias '{name}' -IPAddress {ip} -PrefixLength 128 -ErrorAction Stop | Out-Null"
        )));
        out.push(ps(&format!(
            "netsh interface ipv6 set subinterface \"{name}\" mtu={} store=active | Out-Null",
            p.mtu
        )));
        out.push(ps(&format!(
            "foreach ($p in '::/1','8000::/1') {{ New-NetRoute -DestinationPrefix $p -InterfaceAlias '{name}' -RouteMetric 1 -ErrorAction Stop | Out-Null }}"
        )));
    }
    // DNS on the TUN also points at the local core (Windows may prefer the
    // TUN's DNS once it owns the default route).
    out.push(ps(&format!(
        "Set-DnsClientServerAddress -InterfaceAlias '{name}' -ServerAddresses 127.0.0.1 -ErrorAction SilentlyContinue"
    )));
    out
}

/// Best-effort teardown; closing the adapter removes its remaining state.
/// The endpoint host route is scoped to the physical interface + next hop
/// this run installed it with, so teardown can never delete an unrelated
/// route a user (or another app) created for the same prefix.
pub fn teardown_scripts(p: &RoutePlan) -> Vec<String> {
    let name = &p.tun_name;
    let ep_prefix = if p.endpoint.is_ipv4() { 32 } else { 128 };
    let gw = p
        .phys_gateway
        .map(|g| g.to_string())
        .unwrap_or_else(|| "0.0.0.0".into());
    let mut out = vec![ps(&format!(
        "Remove-NetRoute -DestinationPrefix '{}/{}' -InterfaceIndex {} -NextHop {} -Confirm:$false -ErrorAction SilentlyContinue | Out-Null",
        p.endpoint.ip(), ep_prefix, p.phys_ifindex, gw
    ))];
    if p.tun_ipv4.is_some() {
        out.push(ps(&format!(
            "foreach ($p in '0.0.0.0/1','128.0.0.0/1') {{ Remove-NetRoute -DestinationPrefix $p -InterfaceAlias '{name}' -Confirm:$false -ErrorAction SilentlyContinue | Out-Null }}"
        )));
    }
    if p.tun_ipv6.is_some() {
        out.push(ps(&format!(
            "foreach ($p in '::/1','8000::/1') {{ Remove-NetRoute -DestinationPrefix $p -InterfaceAlias '{name}' -Confirm:$false -ErrorAction SilentlyContinue | Out-Null }}"
        )));
    }
    out
}

type LogFn = Arc<dyn Fn(String) + Send + Sync>;

pub struct TunnelHandle {
    device: Option<WintunDevice>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    route_plan: RoutePlan,
    lost: Arc<AtomicBool>,
}

impl TunnelHandle {
    /// True when the pump stopped on its own (tunnel lost) or the TUN
    /// threads died: the app stops the tunnel so traffic is not
    /// blackholed into a dead TUN.
    pub fn is_lost(&self) -> bool {
        self.lost.load(Ordering::SeqCst)
            || self
                .device
                .as_ref()
                .map(WintunDevice::is_failed)
                .unwrap_or(false)
    }

    /// Stop the pump, close the adapter, remove the routes (reverse of start).
    pub fn stop(mut self) {
        for t in self.tasks.drain(..) {
            t.abort();
        }
        if let Some(d) = self.device.take() {
            d.shutdown();
        }
        for script in teardown_scripts(&self.route_plan) {
            let _ = crate::dns::run_powershell(&script);
        }
    }
}

/// Start the tunnel: MASQUE session (retried), Wintun adapter, routes,
/// packet pump. Any failure after a partial setup is rolled back before
/// returning the error.
pub async fn start(
    masque_conf: &Path,
    core_addr: SocketAddr,
    log: LogFn,
) -> Result<TunnelHandle, String> {
    let cfg = mydns_masque::config::load(masque_conf).map_err(|e| format!("masque config: {e}"))?;
    // A TUN with no address is a blackhole: traffic would route into it
    // and nowhere. Refuse before touching any route when neither family
    // has an address; a single-family config is loud but legitimate.
    if cfg.ipv4.is_none() && cfg.ipv6.is_none() {
        return Err(
            "masque.conf sets neither ipv4 nor ipv6: the TUN would have no address - refusing to start"
                .into(),
        );
    }
    if cfg.ipv4.is_none() || cfg.ipv6.is_none() {
        log(format!(
            "mydns: WARNING masque.conf configures only one address family (ipv4={:?}, ipv6={:?}); the other family's traffic stays on the physical network",
            cfg.ipv4, cfg.ipv6
        ));
    }
    let mtu = cfg.mtu.clamp(1280, 9000);

    let mut last = String::new();
    let mut session = None;
    for attempt in 1..=10 {
        match MasqueSession::open(&cfg).await {
            Ok(s) => {
                log(format!(
                    "mydns: MASQUE tunnel up after {attempt} attempt(s)"
                ));
                session = Some(s);
                break;
            }
            Err(e) => {
                last = e.to_string();
                log(format!("mydns: MASQUE attempt {attempt}/10 failed: {e}"));
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
    let session = session.ok_or_else(|| format!("MASQUE connect failed: {last}"))?;
    let (sender, receiver) = session.split();

    let mut device = WintunDevice::create(TUN_NAME, Arc::clone(&log))?;
    log(format!("mydns: TUN adapter {TUN_NAME} ready"));
    let inbound = match device.take_inbound() {
        Some(rx) => rx,
        None => {
            device.shutdown();
            return Err("TUN inbound already taken".into());
        }
    };
    let tun_tx = device.sender()?;

    let phys_ifindex =
        crate::dns::default_route_ifindex().map_err(|e| format!("physical interface: {e}"))?;
    let phys_gateway = crate::dns::default_route_gateway().ok();
    let route_plan = RoutePlan {
        tun_name: TUN_NAME.to_string(),
        endpoint: cfg.endpoint,
        phys_ifindex,
        phys_gateway,
        tun_ipv4: cfg.ipv4,
        tun_ipv6: cfg.ipv6,
        mtu,
    };
    // Clear leftovers from a previously crashed run before installing
    // fresh state (best effort; failures here are not fatal).
    for script in teardown_scripts(&route_plan) {
        let _ = crate::dns::run_powershell(&script);
    }
    let scripts = setup_scripts(&route_plan);
    for (i, script) in scripts.iter().enumerate() {
        log(format!(
            "mydns: route setup step {}/{} (takes a few seconds)…",
            i + 1,
            scripts.len()
        ));
        if let Err(e) = crate::dns::run_powershell(script) {
            // Roll back whatever was applied, then the adapter.
            for s in teardown_scripts(&route_plan) {
                let _ = crate::dns::run_powershell(&s);
            }
            device.shutdown();
            return Err(format!("configure TUN routes: {e}"));
        }
    }
    log(format!(
        "mydns: TUN {TUN_NAME} up ({}), default route via tunnel",
        cfg.endpoint
    ));
    // Verification is a HARD gate, not just a log line: the two things
    // that silently break the VPN are a wrong MTU and the default half
    // routes not actually pointing at the TUN. Anything off → rollback.
    let mtu_ok = match crate::dns::run_powershell(
        "(Get-NetIPInterface -InterfaceAlias 'MyDns' -AddressFamily IPv4 -ErrorAction SilentlyContinue).NlMtu",
    ) {
        Ok(out) => match out.trim().parse::<u16>() {
            Ok(n) if n == route_plan.mtu => true,
            Ok(n) => {
                log(format!(
                    "mydns: TUN MTU mismatch: configured {}, adapter reports {n}",
                    route_plan.mtu
                ));
                false
            }
            Err(_) => {
                log(format!("mydns: TUN MTU unreadable: {:?}", out.trim()));
                false
            }
        },
        Err(e) => {
            log(format!("mydns: TUN MTU verification failed: {e}"));
            false
        }
    };
    let half_ok = if route_plan.tun_ipv4.is_some() {
        match crate::dns::run_powershell(
            "(Get-NetRoute -DestinationPrefix '0.0.0.0/1','128.0.0.0/1' -ErrorAction SilentlyContinue | Where-Object InterfaceAlias -eq 'MyDns' | Measure-Object).Count",
        ) {
            Ok(out) => match out.trim().parse::<u32>() {
                Ok(2) => true,
                other => {
                    log(format!(
                        "mydns: TUN IPv4 half-routes active: {other:?}/2 (expected 2)"
                    ));
                    false
                }
            },
            Err(e) => {
                log(format!("mydns: TUN half-route verification failed: {e}"));
                false
            }
        }
    } else if route_plan.tun_ipv6.is_some() {
        match crate::dns::run_powershell(
            "(Get-NetRoute -DestinationPrefix '::/1','8000::/1' -ErrorAction SilentlyContinue | Where-Object InterfaceAlias -eq 'MyDns' | Measure-Object).Count",
        ) {
            Ok(out) => match out.trim().parse::<u32>() {
                Ok(2) => true,
                other => {
                    log(format!(
                        "mydns: TUN IPv6 half-routes active: {other:?}/2 (expected 2)"
                    ));
                    false
                }
            },
            Err(e) => {
                log(format!("mydns: TUN IPv6 half-route verification failed: {e}"));
                false
            }
        }
    } else {
        true
    };
    if !mtu_ok || !half_ok {
        for s in teardown_scripts(&route_plan) {
            let _ = crate::dns::run_powershell(&s);
        }
        device.shutdown();
        return Err(
            "TUN verification failed (MTU/half-routes) - see log above; rolled back".into(),
        );
    }
    log(format!(
        "mydns: TUN verified (mtu={}, half-routes active)",
        route_plan.mtu
    ));

    let lost = Arc::new(AtomicBool::new(false));

    let tasks = spawn_pump(
        sender,
        receiver,
        inbound,
        tun_tx,
        core_addr,
        log,
        Arc::clone(&lost),
    );
    Ok(TunnelHandle {
        device: Some(device),
        tasks,
        route_plan,
        lost,
    })
}

fn spawn_pump(
    mut sender: MasqueSender,
    mut receiver: MasqueReceiver,
    mut inbound: mpsc::Receiver<Vec<u8>>,
    tun_tx: mpsc::Sender<Vec<u8>>,
    core_addr: SocketAddr,
    log: LogFn,
    lost: Arc<AtomicBool>,
) -> Vec<tokio::task::JoinHandle<()>> {
    let mut tasks = Vec::new();
    let in_count = Arc::new(AtomicU64::new(0));
    let out_count = Arc::new(AtomicU64::new(0));

    // Periodic packet counters: tells "traffic stalled" apart from
    // "traffic is flowing but the internet is still broken".
    {
        let log = Arc::clone(&log);
        let in_count = Arc::clone(&in_count);
        let out_count = Arc::clone(&out_count);
        tasks.push(tokio::spawn(async move {
            let mut last = (0u64, 0u64);
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                let cur = (
                    in_count.load(Ordering::Relaxed),
                    out_count.load(Ordering::Relaxed),
                );
                if cur != last {
                    log(format!("mydns: TUN packets in={} out={}", cur.0, cur.1));
                    last = cur;
                }
            }
        }));
    }

    // TUN -> tunnel, with DNS (UDP/53) redirected to the local core.
    {
        let tun_tx = tun_tx.clone();
        let log = Arc::clone(&log);
        let lost = Arc::clone(&lost);
        let permits = Arc::new(Semaphore::new(64));
        tasks.push(tokio::spawn(async move {
            let mut first_out = true;
            let mut bad_checksums = 0u32;
            let mut tcp_logs = 0u32;
            let mut tcp53_logs = 0u32;
            let mut dropped_dns = 0u64;
            while let Some(pkt) = inbound.recv().await {
                in_count.fetch_add(1, Ordering::Relaxed);
                if tcp_logs < 4 {
                    if let Some(s) = packet::tcp_summary(&pkt) {
                        tcp_logs += 1;
                        log(format!("mydns: TUN TCP out {s}"));
                    }
                }
                if bad_checksums < 3 {
                    if let Some(problem) = packet::checksum_problem(&pkt) {
                        bad_checksums += 1;
                        log(format!(
                            "mydns: TUN packet with invalid {problem} checksum (offload?) - {pkt:02x?}"
                        ));
                    }
                }
                if first_out {
                    log(format!("mydns: first TUN packet ({} bytes) -> tunnel", pkt.len()));
                    first_out = false;
                }
                if tcp53_logs < 4 && packet::tcp_dst_port(&pkt) == Some(53) {
                    tcp53_logs += 1;
                    log("mydns: TUN TCP/53 seen - NOT intercepted (UDP/53 only); it rides the tunnel to WARP".into());
                }
                if is_dns_udp(&pkt) {
                    // Non-blocking: a saturated core (64 DNS queries in
                    // flight) must never freeze the forward loop. Drop
                    // just this packet; the client retries. Never
                    // forward it into the tunnel (would leak plaintext).
                    match permits.clone().try_acquire_owned() {
                        Ok(permit) => {
                            let tun_tx = tun_tx.clone();
                            let log = Arc::clone(&log);
                            tokio::spawn(async move {
                                let _permit = permit;
                                if let Err(e) = answer_dns(&pkt, core_addr, &tun_tx).await {
                                    log(format!("mydns: DNS intercept failed: {e}"));
                                }
                            });
                        }
                        Err(_) => {
                            dropped_dns += 1;
                            if dropped_dns == 1 || dropped_dns.is_multiple_of(64) {
                                log(format!(
                                    "mydns: DNS intercept saturated (64 in flight), dropped DNS packet #{dropped_dns}"
                                ));
                            }
                        }
                    }
                    continue;
                }
                match sender.send_packet(&pkt).await {
                    Ok(()) => {}
                    Err(e) => {
                        let msg = e.to_string();
                        if msg.contains("exceeds mtu") {
                            // One oversized packet must not kill the VPN:
                            // drop it and let the OS retransmit smaller.
                            log(format!("mydns: dropped oversized TUN packet: {msg}"));
                            continue;
                        }
                        log(format!("mydns: tunnel send failed: {msg}"));
                        lost.store(true, Ordering::SeqCst);
                        return;
                    }
                }
            }
        }));
    }

    // Tunnel -> TUN.
    {
        let log = Arc::clone(&log);
        tasks.push(tokio::spawn(async move {
            let mut first_in = true;
            let mut tcp_logs = 0u32;
            let mut bad_checksums = 0u32;
            loop {
                match receiver.recv_event().await {
                    Ok(Event::Packet(p)) => {
                        out_count.fetch_add(1, Ordering::Relaxed);
                        if bad_checksums < 3 {
                            if let Some(problem) = packet::checksum_problem(&p) {
                                bad_checksums += 1;
                                log(format!(
                                    "mydns: TUNNEL packet with invalid {problem} checksum - {p:02x?}"
                                ));
                            }
                        }
                        if tcp_logs < 4 {
                            if let Some(s) = packet::tcp_summary(&p) {
                                tcp_logs += 1;
                                log(format!("mydns: TUN TCP in {s}"));
                            }
                        }
                        if first_in {
                            log(format!("mydns: first tunnel packet ({} bytes) -> TUN", p.len()));
                            first_in = false;
                        }
                        if tun_tx.send(p).await.is_err() {
                            lost.store(true, Ordering::SeqCst);
                            return;
                        }
                    }
                    Ok(Event::Closed) => {
                        log("mydns: MASQUE tunnel closed".into());
                        lost.store(true, Ordering::SeqCst);
                        return;
                    }
                    Ok(Event::AddressAssign(a)) => log(format!("mydns: address assign: {a:?}")),
                    Ok(Event::RouteAdvertisement(r)) => {
                        log(format!("mydns: route advertisement: {r:?}"))
                    }
                    Ok(_) => {}
                    Err(e) => {
                        log(format!("mydns: tunnel receive failed: {e}"));
                        lost.store(true, Ordering::SeqCst);
                        return;
                    }
                }
            }
        }));
    }
    tasks
}

fn is_dns_udp(pkt: &[u8]) -> bool {
    packet::parse(pkt)
        .as_ref()
        .and_then(packet::udp)
        .map(|u| u.dst_port == 53)
        .unwrap_or(false)
}

/// Send the DNS payload to the local core and write the reply back to TUN.
async fn answer_dns(
    pkt: &[u8],
    core_addr: SocketAddr,
    tun_tx: &mpsc::Sender<Vec<u8>>,
) -> Result<(), String> {
    let parsed = packet::parse(pkt).ok_or("not an IP packet")?;
    let udp = packet::udp(&parsed).ok_or("not UDP")?;
    let payload = udp.payload.to_vec();
    let req = parsed;
    let sock = UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    sock.connect(core_addr).await.map_err(|e| e.to_string())?;
    sock.send(&payload).await.map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 65535];
    let n = tokio::time::timeout(Duration::from_secs(5), sock.recv(&mut buf))
        .await
        .map_err(|_| "core DNS timeout".to_string())?
        .map_err(|e| e.to_string())?;
    let reply = packet::udp_reply(&req, &buf[..n]).ok_or("build DNS reply")?;
    tun_tx
        .send(reply)
        .await
        .map_err(|_| "TUN closed".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan() -> RoutePlan {
        RoutePlan {
            tun_name: "MyDns".into(),
            endpoint: "162.159.198.2:443".parse().unwrap(),
            phys_ifindex: 12,
            phys_gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
            tun_ipv4: Some(Ipv4Addr::new(172, 16, 0, 2)),
            tun_ipv6: Some("2606:4700:110::2".parse().unwrap()),
            mtu: 1280,
        }
    }

    #[test]
    fn setup_orders_endpoint_route_before_default_route() {
        let scripts = setup_scripts(&plan());
        let endpoint = scripts
            .iter()
            .position(|s| s.contains("162.159.198.2/32") && s.contains("192.168.1.1"))
            .expect("endpoint host route");
        let default = scripts
            .iter()
            .position(|s| s.contains("0.0.0.0/1"))
            .expect("default half route");
        assert!(endpoint < default, "endpoint must bypass the TUN first");
    }

    #[test]
    fn setup_covers_v4_v6_and_mtu() {
        let joined = setup_scripts(&plan()).join("\n");
        assert!(joined.contains(
            "New-NetIPAddress -InterfaceAlias 'MyDns' -IPAddress 172.16.0.2 -PrefixLength 32"
        ));
        assert!(joined.contains("mtu=1280"));
        // MTU comes from the plan, not a hardcoded literal.
        let p2 = RoutePlan {
            mtu: 1400,
            ..plan()
        };
        assert!(setup_scripts(&p2).join("\n").contains("mtu=1400"));
        assert!(joined.contains("::/1"));
        assert!(joined.contains("Set-DnsClientServerAddress -InterfaceAlias 'MyDns'"));
    }

    #[test]
    fn endpoint_route_is_host_sized_and_teardown_is_scoped() {
        let joined = setup_scripts(&plan()).join("\n");
        assert!(
            joined.contains("'162.159.198.2/32' -InterfaceIndex 12 -NextHop 192.168.1.1 -RouteMetric 1 -ErrorAction Stop"),
            "endpoint route must be a /32 host route with -ErrorAction Stop (non-IPv4 endpoints get /128)"
        );
        let td = teardown_scripts(&plan()).join("\n");
        assert!(
            td.contains("'162.159.198.2/32' -InterfaceIndex 12 -NextHop 192.168.1.1"),
            "teardown must be scoped to the route this run installed"
        );
        // IPv6 endpoint: /128, not /32.
        let p6 = RoutePlan {
            endpoint: "[2606:4700:4700::1111]:443".parse().unwrap(),
            ..plan()
        };
        assert!(setup_scripts(&p6)
            .join("\n")
            .contains("'2606:4700:4700::1111/128'"));
    }

    #[test]
    fn no_addresses_means_only_endpoint_route() {
        let p = RoutePlan {
            tun_ipv4: None,
            tun_ipv6: None,
            ..plan()
        };
        let scripts = setup_scripts(&p);
        assert_eq!(scripts.len(), 2, "endpoint route + DNS redirect");
        assert!(scripts[0].contains("162.159.198.2/32"));
        assert!(scripts[1].contains("Set-DnsClientServerAddress"));
        let teardown = teardown_scripts(&p);
        assert_eq!(teardown.len(), 1);
    }

    #[test]
    fn teardown_removes_half_routes() {
        let joined = teardown_scripts(&plan()).join("\n");
        assert!(joined.contains("0.0.0.0/1"));
        assert!(joined.contains("128.0.0.0/1"));
        assert!(joined.contains("::/1"));
        assert!(joined.contains("8000::/1"));
        assert!(joined.contains("162.159.198.2/32"));
    }

    fn udp_query(sport: u16, dport: u16) -> Vec<u8> {
        let mut q = vec![0u8; 31];
        q[0] = 0x45;
        q[2..4].copy_from_slice(&31u16.to_be_bytes());
        q[8] = 64;
        q[9] = 17;
        q[12..16].copy_from_slice(&[10, 0, 0, 2]);
        q[16..20].copy_from_slice(&[9, 9, 9, 9]);
        q[20..22].copy_from_slice(&sport.to_be_bytes());
        q[22..24].copy_from_slice(&dport.to_be_bytes());
        q[24..26].copy_from_slice(&11u16.to_be_bytes());
        q[28..31].copy_from_slice(&[0xAB, 0xCD, 1]);
        q
    }

    #[test]
    fn dns_udp_classification() {
        assert!(is_dns_udp(&udp_query(40000, 53)));
        assert!(!is_dns_udp(&udp_query(40000, 443)));
        assert!(!is_dns_udp(&[0x60]));
    }

    #[tokio::test]
    async fn dns_packets_are_answered_by_core() {
        // Mock core: one UDP socket that checks the payload and answers.
        let core = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let core_addr = core.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = core.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], &[0xAB, 0xCD, 1]);
            core.send_to(&[0xAB, 0xCD, 0x81, 0x80], peer).await.unwrap();
        });

        let (tun_tx, mut tun_rx) = mpsc::channel(8);
        answer_dns(&udp_query(40000, 53), core_addr, &tun_tx)
            .await
            .unwrap();
        let reply = tun_rx.recv().await.unwrap();
        let pkt = packet::parse(&reply).unwrap();
        let u = packet::udp(&pkt).unwrap();
        assert_eq!(
            (u.src_port, u.dst_port),
            (53, 40000),
            "reply comes from the queried server"
        );
        assert_eq!(u.payload, &[0xAB, 0xCD, 0x81, 0x80]);
        server.await.unwrap();
    }
}
