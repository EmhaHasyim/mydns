# MyDns

Local DNS forwarder: listens on `127.0.0.1:53` (UDP+TCP), validates every
packet, and relays it — unchanged — to encrypted upstreams, strictly in
config order. Supports DNS-over-TLS (DoT), DNS-over-HTTPS (DoH/DoH3), and
DNS-over-QUIC (DoQ), with **post-quantum-only** key exchange
(X25519MLKEM768 and SECP256R1MLKEM768, via aws-lc-rs). There is no
classical fallback: an upstream that only offers classical groups fails
the TLS handshake instead of silently downgrading.

PQ negotiation is reported honestly: DoT, DoH, DoQ, and DoH3 log the
negotiated key-exchange group (`mydns: upstream … negotiated
tls:X25519MLKEM768`) after each successful handshake (via `rustls` and
`quinn`'s `__rustls-post-quantum-test` handshake inspection) and surface
it in both the Windows TUI and Android UI.

By design (v1): no cache, no query racing, no load balancing. DoH/QUIC
upstreams multiplex concurrent streams over one connection; DoT keeps
a small pool (4). Spec: `docs/superpowers/specs/`.

## Workspace

| Crate | What |
|---|---|
| `crates/mydns-core` | Shared engine: config parser, pool, transports, local server |
| `crates/mydns-masque` | MASQUE (CONNECT-IP over HTTP/2) client used for the optional Windows VPN debut tunnel |
| `crates/mydns-windows` | Windows shell: ratatui TUI (start/stop, upstream stats, log) over the DNS swap |
| `crates/mydns-android` | Android shell: JNI shim + `VpnService` (Kotlin) |

## Install (Windows)

One-liner (per-user, no administrator needed to install):

```powershell
powershell -c "irm https://raw.githubusercontent.com/EmhaHasyim/mydns/main/install.ps1 | iex"
```

This downloads the latest GitHub Release, puts `mydns.exe` in
`%LOCALAPPDATA%\Programs\MyDns`, and adds that folder to your user PATH.
Open a **new** PowerShell/cmd window afterwards so the PATH change is seen.

## Quick start (Windows)

1. Copy `config.example.toml` to `config.toml` and adjust upstreams.
2. Run **as Administrator** (required to swap DNS settings):

   ```powershell
   mydns config.toml
   ```

   Or from source: `cargo build --release -p mydns-windows`, then
   `.\target\release\mydns.exe config.toml`.

3. The TUI opens stopped. Press `S` to start (it reloads the config,
   records the current DNS, points the interface at 127.0.0.1, and starts
   the core) and `S` again to stop (core shutdown, then DNS restored).
   Press `Q` to quit. Keys: `A` add a DNS upstream (type any format
   below, live preview), `Del` twice to remove the selected row, `[/]` or
   `Shift+↑`/`Shift+↓` reorder priority, `↑`/`↓` select, `PgUp`/`PgDn`/`End`
   scroll logs, `Esc` dismiss header error. Upstream counters and the log
   tail update live. Examples you can type or write in `mydns-dns.txt`:
   `quic://doh.tiar.app`, `doh.tiar.app`, `dot.tiar.app`,
   `https://doh.tiar.app/dns-query`, `tls://8.8.8.8?sni=dns.google`
   (IP literal needs `?sni=`).

   Healing note: restore failure is a hard error (exit != 0), never a
   silent success. If you kill the process without `Q`, reset manually:

   ```powershell
   Set-DnsClientServerAddress -InterfaceIndex <idx> -ResetServerAddresses
   ```

## VPN mode (Windows, optional)

Placing a `masque.conf` next to `config.toml` turns on VPN mode: on Start,
after DNS is swapped to the local core, MyDns brings up a Wintun TUN via a
MASQUE (CONNECT-IP/HTTP/2) tunnel to Cloudflare WARP and routes the default
traffic through it (IPv4 + IPv6 half-routes). DNS still terminates at the
local core — UDP/53 is intercepted before the tunnel — but TCP/53 is **not**
intercepted and rides the tunnel plaintext to WARP. Requires `wintun.dll`
next to `mydns.exe` (the release zip ships it; otherwise download from
https://www.wintun.net) and an enrolled device (`private_key` +
`endpoint_pub_key` PEMs, see `masque.example.conf`). If the TUN dies while
running, the toggle flips back to stopped and DNS keeps running on the
physical network until you press `S` again. Stopping MyDns always restores
the original DNS servers (even if the tunnel stop itself fails).

## Config

See `config.example.toml`. Malformed config fails at startup with a
line-numbered error. Extra root CA (private CA / local resolver):
set `MYDNS_EXTRA_ROOT=<path.pem>` environment variable.

Alternatively, put one free-form DNS address per line in
`mydns-dns.txt` next to `config.toml` (formats as in Quick start;
`#` comments and blank lines ignored). When the file exists and is
non-empty it replaces the `[[upstreams]]` list; edits made in the TUI
(`A`/`Del`) are saved there — `config.toml` itself is never rewritten.
Changes while running apply at the next Start, never mid-flight.

## Develop

```powershell
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

*(Note: format only Rust files you touch via `rustfmt <file>` — untouched files carry pre-existing `cargo fmt` drift; see `AGENTS.md`.)*

Dependency audit (`cargo audit`, 2026-12-09): the async-compression RUSTSEC-2024-0421
vulnerability is fixed (no async-compression in the tree). Remaining warnings are
transitive and pinned by two locked dependencies, not direct deps:
`lru 0.12.5` (RUSTSEC-2026-0002 / -0253, unsound `IterMut` — via `ratatui` (pulled in by the Windows TUI)) and
`serde 1.0.229` (yanked — via `time`/`bit-vec`, pulled in transitively). They clear
when those upstreams update their locks; re-run `cargo audit` before each release.

Cut a release by tagging `v*` — `.github/workflows/release.yml` builds
`mydns.exe` and attaches the zip:

```powershell
git tag v0.3.0; git push origin v0.3.0
```

## Platform notes

- **Windows**: needs Administrator at run time (PowerShell
  `Set-DnsClientServerAddress` for both IPv4 and IPv6 DNS on the default
  route adapter — `127.0.0.1` and `::1`); installing does not. The local
  core binds both loopback families when configured on loopback, so a
  client asking `::1` reaches it too.
- **Android**: `VpnService` establishes a DNS-only TUN (`fd00::2/128`
  interface, DNS advertised as `fd00::3/128`) and forwards IPv6
  UDP/TCP packets for `fd00::3:53` to the core on `[::1]:15353`; all
  other TUN traffic is dropped and core outbound sockets bypass the
  TUN. Android uses a single selected upstream (`mydns-dns.txt`, with all
  options stored in `mydns-profiles.txt` — no ordered fallback);
  Windows failover across `[[upstreams]]` remains config-ordered.
