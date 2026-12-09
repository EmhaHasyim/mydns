# mydns-masque (spike)

MASQUE **CONNECT-IP** client spike for the Cloudflare WARP edge, isolated
from `mydns-core` on purpose (see the core audit: "don't mix MASQUE into
the core before an isolated spike passes").

What is implemented:

- QUIC varints and the CONNECT-IP capsule codec (`DATAGRAM`,
  `ADDRESS_ASSIGN`, `ADDRESS_REQUEST`, `ROUTE_ADVERTISEMENT`).
- CONNECT-IP over **HTTP/2** (TLS + client certificate + pinned edge key).
- Tunnel-hop key exchange: PQ hybrids first, then classical groups
  (documented carve-out; DNS upstreams keep the strict PQ-only provider).
- A `spike` example that opens the tunnel and sends one ICMP echo.

Why HTTP/2 and not HTTP/3 yet: WARP's CONNECT-IP carries IP packets in
HTTP datagrams. The workspace `h3 0.0.8` has no public API for HTTP
datagrams, so H3 needs an h3 patch/upgrade first. H2 mode sends the same
packets as `DATAGRAM` capsules on the request stream.

## Getting an enrolled config

The WARP registration API is unofficial. The practical route is to enroll
a device with [usque](https://github.com/Diniboy1123/usque) (`usque register
-a`, then optionally `usque enroll`), which writes `config.json`. usque is
an external helper only - nothing in this repo is Go. Then create the two
PEM files (pure PowerShell, no OpenSSL needed):

```powershell
$cfg = Get-Content .\config.json | ConvertFrom-Json
$der = [Convert]::FromBase64String($cfg.private_key)   # SEC1 DER
$b64 = [Convert]::ToBase64String($der, [Base64FormattingOptions]::InsertLineBreaks)
"-----BEGIN EC PRIVATE KEY-----`n$b64`n-----END EC PRIVATE KEY-----" |
    Set-Content warp-key.pem
$cfg.endpoint_pub_key | Set-Content warp-endpoint.pem   # PUBLIC KEY
```

`config.json` holds the device private key and access token: treat it as
confidential.

- `endpoint`: usque `endpoint_h2_v4` (default `162.159.198.2`) plus `:443`.
- `ipv4` / `ipv6`: usque `ipv4` / `ipv6` (tunnel addresses).

There is no WARP username or password: registration creates a device whose
P-256 public key is enrolled with Cloudflare, and the API returns the pinned
endpoint key plus the tunnel addresses.

## Observed against WARP (2026-12-08)

- **CONNECT-IP over h2 works end-to-end**: ICMP echo sent through the tunnel
  to `1.1.1.1` and its reply received back on the capsule stream (verified
  with a temporary diagnostic build that allowed classical groups).
- **The PQ-only policy is the current blocker.** WARP's anycast edge often
  answers with a HelloRetryRequest for `secp256r1` (classical). With a normal
  group set (incl. X25519/P-256) handshakes were 6/6; the PQ-only offer
  succeeded only intermittently (0-50% per attempt across runs).
  `X25519MLKEM768` itself is supported by some edge nodes (observed negotiated).
- `162.159.198.2:443` is served by heterogeneous edges: at least two different
  P-256 server certificate keys were observed, only one matching the enrolled
  `endpoint_pub_key`. Pinning stays strict; the client retries instead.
- Decision (2026-12-09): the tunnel hop uses `tls::tunnel_crypto_provider()`
  - PQ hybrids first, then classical groups - while every DNS upstream keeps
  the strict PQ-only `mydns_core::pq::crypto_provider()`. Rationale: the DNS
  payload stays PQ-protected end-to-end, the tunnel hop already authenticates
  with a classical P-256 certificate, and pinning a PQ-capable anycast node is
  not something we control.

## Config

```ini
# masque.conf
endpoint = "162.159.198.2:443"
private_key = "warp-key.pem"
endpoint_pub_key = "warp-endpoint.pem"
ipv4 = "172.16.0.2"        # optional: needed by the ICMP spike
# sni = "consumer-masque.cloudflareclient.com"   # default
# authority = "cloudflareaccess.com:443"          # default
# mtu = 1280                                     # default
```

## Run

```powershell
cargo run -p mydns-masque --example spike -- masque.conf
```

All tests (capsule codec, config, SPKI pinning, h2 CONNECT-IP against a
local mock server):

```powershell
cargo test -p mydns-masque
```
