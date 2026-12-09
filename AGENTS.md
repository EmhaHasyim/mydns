# AGENTS.md

Operational guide for coding agents working in MyDns. Keeps only non-inferable rules, exact verification commands, and architectural boundaries not obvious from `Cargo.toml` or directory layout.

## Commands & Build Gotchas

Run these before reporting Rust changes complete:

```powershell
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

- **Formatting (`cargo fmt`)**: Existing Rust files carry pre-existing `rustfmt` drift (`cargo fmt --check` fails on untouched files). Format only the files you intentionally touch or rewrite rather than running repo-wide `cargo fmt` inside unrelated PRs.

- **Windows release binary & MSVC quirk**: `crates/mydns-windows` builds `target/release/mydns.exe` (not `mydns-windows.exe`). If parallel MSVC release builds hit an `aws-lc-sys` `fatal error C1056` timestamp race, rerun sequentially:
  ```powershell
  $env:CARGO_BUILD_JOBS = "1"; cargo build --release -p mydns-windows
  ```
- **Host vs. Android targets**: `cargo test --workspace` compiles `mydns-android` as `rlib` without `jni` (`cfg(target_os = "android")`) and skips `.so`/APK builds. Gradle (`android/`) packages prebuilt `jniLibs/` and does not invoke Cargo.
- **Android Windows NDK linker**: Set `CARGO_TARGET_<TRIPLE>_LINKER` to the `.cmd` wrapper (e.g., `aarch64-linux-android21-clang.cmd`); extensionless files are POSIX scripts and fail with Win32 error 193. Keep both `arm64-v8a` and `x86_64` `.so` files updated when changing Rust JNI code.
- **Live runtime boundaries**: Windows DNS swap and port `53` bind require elevated Administrator rights (the binary auto-elevates via `ShellExecuteW("runas")`); Android TUN requires a device or emulator. Report unrun elevated/device checks as unverified rather than extrapolating.

## Core Architectural Invariants

- **PQC-only strict TLS/QUIC (`crates/mydns-core/src/pq.rs`)**: `crypto_provider()` uses `aws-lc-rs` and restricts `kx_groups` strictly to `[X25519MLKEM768, SECP256R1MLKEM768]`. Classical-only upstreams must fail the handshake (never add classical fallback or `ring`). Keep `quinn` feature `__rustls-post-quantum-test` enabled so DoQ/DoH3 report `tls:<group>` like DoT/DoH. Tunnel-hop carve-out: `mydns-masque`'s MASQUE TLS (`tls::tunnel_crypto_provider`) offers PQ first plus classical groups because WARP's anycast edge often HelloRetryRequests `secp256r1`; DNS upstreams never use that provider and the DNS payload stays PQ-protected end-to-end.
- **Blind wire relay & trust boundary (`dns_wire.rs`, `local_server.rs`, `pool.rs`)**: `dns_wire` is the sole module allowed to inspect raw DNS bytes. Validate queries (`validate_query`) before `Pool::query`, validate responses (`validate_response` checking ID, QR, and backward/loop-free compression pointers across all sections), and forward valid responses byte-unchanged (TCP verbatim; UDP shrinks via `truncate_for_udp` only when exceeding EDNS/512 size, preserving OPT). Enforce `MAX_RESPONSE_BODY` (65,535 bytes) on all upstreams. Never add DNS caching or response rewriting.
- **Config-ordered failover & keepalive (`pool.rs`, `keepalive.rs`)**: Try upstreams strictly in config order (never race or load-balance). Per-entry circuit breaker cools down `5s -> 10s -> 20s -> 40s -> 60s`. `keepalive_ping()` probes only already-open connections (never dials fresh ones) and retries unresolved bootstrap entries on tick.
- **Dependency minimalism**: Keep `mydns-core` free of `serde`, `toml`, `json`, `base64`, `hickory`, and `rustls-pemfile` (use `src/pem.rs` for PEM). Keep `android/app/build.gradle` free of AndroidX and Jetpack Compose (framework `Activity` + Views + XML resources only).
- **Operator logging**: Use `crate::log!(...)` inside `mydns-core` (never bare `eprintln!`) so logs reach both `stderr` and any UI `set_log_sink`.

## Config & Platform Shell Contracts

- **`config.toml` vs. `mydns-dns.txt` (`config.rs`, `upstream/mod.rs`)**: Never rewrite `config.toml`; keep `[[upstreams]]` mandatory and preserve its legacy `443` default port across protocols. Free-form `parse_dns_url` defaults to `443` (DoH/DoH3), `853` (DoT), `784` (DoQ), gives explicit port precedence over hostname prefix hints, rejects unknown query params (`?sni=` only) and `#` fragments loudly, and writes atomically (`.tmp` + rename) to sibling `mydns-dns.txt` via canonical `dns_url_for`. On Android, `mydns-profiles.txt` holds all saved DNS options while `mydns-dns.txt` holds only the single selected upstream (no fallback). UI edits while running apply on the next Start, never mid-flight.
- **Windows DNS safety (`plan.rs`, `dns.rs`, `main.rs`)**: Start executes strictly `RecordCurrentDns -> SetDns(127.0.0.1) -> StartCore` with immediate DNS rollback on `StartCore` failure; Stop executes `ShutdownCore -> RestoreDns` unconditionally (restore failure exits non-zero). Validate IP strings with `IpAddr` before PowerShell interpolation. Join TUI `EntryStats` to rows by pool index (not `EntryStats.label`, which omits `sni`/`path`), and suppress stats join while `pending_restart` is true.
- **Android DNS-only TUN (`MyDnsService.kt`, `crates/mydns-android/src/lib.rs`)**: Keep TUN interface `fd00::2/128` distinct from advertised DNS `fd00::3/128` (`VpnService.Builder` rejects loopback, and packets to the interface's own address bypass TUN). Forward IPv6 UDP/TCP packets targeting `fd00::3:53` onto `ANDROID_BIND` (`[::1]:15353`), write crafted IPv6 responses back, and drop all other TUN traffic. Core outbound sockets bypass TUN (`protect()` unused).

## Reference Pointers

- **UI tokens, colors, typography, layout, and component rules** -> read [`DESIGN.md`](DESIGN.md) before touching `crates/mydns-windows/src/tui/` or `android/app/src/main/res/` / `MainActivity.kt`.
- **Android `.so` cross-compile, Gradle APK build, and emulator test workflow** -> read [`android/README-ANDROID.md`](android/README-ANDROID.md) before modifying JNI or Android build files.
- **Audit evidence, roadmap, and specs** -> read [`docs/research/2026-12-06-core-audit-scorecard.md`](docs/research/2026-12-06-core-audit-scorecard.md) and [`docs/superpowers/specs/`](docs/superpowers/specs/). Note: `README.md` and early specs contain superseded v1 notes (classical PQ fallback, no-op TUN, Compose UI); current source code and commits `8ada816`, `fdf85df`, and `f75c5d3` are authoritative.
