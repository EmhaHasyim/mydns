# MyDns

Local DNS forwarder: listens on `127.0.0.1:53` (UDP+TCP), validates every
packet, and relays it — unchanged — to encrypted upstreams, strictly in
config order. Supports DNS-over-TLS (DoT), DNS-over-HTTPS (DoH/DoH3), and
DNS-over-QUIC (DoQ), preferring post-quantum key exchange (X25519MLKEM768)
when the server offers it, with silent fallback to classical groups.

PQ negotiation is reported honestly: DoT/DoH log the negotiated group
(`mydns: upstream … negotiated tls:X25519MLKEM768`) to stderr after each
successful handshake. QUIC (DoQ/DoH3) still offers the PQ group in its
ClientHello, but quinn does not expose the negotiated group, so MyDns
makes no claim there — the absence is documented, not hidden.

By design (v1): no cache, no query racing, no load balancing. DoH/QUIC
upstreams multiplex concurrent streams over one connection; DoT keeps
a small pool (4). Spec: `docs/superpowers/specs/`.

## Workspace

| Crate | What |
|---|---|
| `crates/mydns-core` | Shared engine: config parser, pool, transports, local server |
| `crates/mydns-windows` | Windows shell: records DNS, points the interface at 127.0.0.1, restores on Ctrl-C |
| `crates/mydns-android` | Android shell: JNI shim + `VpnService` (Kotlin) |

## Quick start (Windows)

1. Copy `config.example.toml` to `config.toml` and adjust upstreams.
2. Build: `cargo build --release -p mydns-windows`
3. Run **as Administrator**: `mydns-windows.exe config.toml`
4. Ctrl-C stops the core and restores the interface DNS. If you kill the
   process any other way, reset manually:
   `Set-DnsClientServerAddress -InterfaceIndex <idx> -ResetServerAddresses`

## Config

See `config.example.toml`. Malformed config fails at startup with a
line-numbered error. Extra root CA (private CA / local resolver):
set `MYDNS_EXTRA_ROOT=<path.pem>` environment variable.

## Develop

```powershell
cargo fmt
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Platform notes

- **Windows**: needs Administrator (PowerShell `Set-DnsClientServerAddress`).
- **Android**: `VpnService` is declared but the TUN descriptor is never
  read traffic-wise in v1 — core sockets go out the physical route. The
  Android target is not compiled on host builds.
