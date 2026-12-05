# MyDns v1 (DNS-only) Implementasi Plan

> **Untuk AI agent worker:** Sub-skill wajib: subagent-driven-development (recommended) atau executing-plans, per task. Lacak progress dengan checkbox (`- [ ]`) di tiap langkah.

**Goal:** Client DNS terenkripsi Rust (DoH/DoH3/DoT/DoQ) yang ringan, upstream bebas dipilih pengguna, PQ ditawarkan duluan (`X25519MLKEM768`) dengan turun-kelas bila server menolak, berjalan di Windows (Set-DnsClientServerAddress) dan Android (VpnService DNS-only) dari core yang sama.

**Architecture:** Core library `mydns-core` (tanpa platform code): server DNS lokal 127.0.0.1:53 UDP+TCP → validasi wire DNS → forwarder byte-ke-byte ke pool upstream (satu koneksi per upstream, reuse): DoT (tokio-rustls), DoH (h2 di atas TLS, ALPN h2), DoQ (quinn, ALPN doq), DoH3 (h3+h3-quinn, ALPN h3). Runtime tokio `current_thread`. Shell Windows memakai core langsung; shell Android Kotlin `VpnService` DNS-only + JNI membawa `.so` core.

**Tech Stack:** Rust, tokio (current_thread, feature terprune), quinn 0.11 (rustls-aws-lc-rs), rustls 0.23 (aws-lc-rs, prefer-post-quantum), tokio-rustls, h2 0.4, h3 0.0.8 + h3-quinn 0.0.10, webpki-roots. Target direct deps ≤ 8, transitif ≤ ~60 (dibuktikan Tugas 1 via cargo tree, bukan diklaim).

**Spec:** `docs/superpowers/specs/2026-12-05-mydns-v1-design.md`; riset: `docs/research/2026-12-05-rust-dns-stack.md`.

## Global Constraints

- Direct deps ≤ 8; tokio hanya feature `rt, net, time, sync, io-util` (bukan full/multi-thread).
- Semua handshake TLS/QUIC memakai `aws-lc-rs`, bukan `ring`; `X25519MLKEM768` grup pertama yang ditawarkan; turun kelas ke klasik diizinkan bila server menolak.
- Wireformat DNS diteruskan sebagai byte; parser hanya memvalidasi, tidak pernah menulis ulang respons upstream (encoder hanya untuk SERVFAIL lokal).
- Keep-alive: hanya koneksi yang sudah terbuka; interval default 30 detik, 0 = nonaktif; tidak pernah membuka koneksi baru; redial selalu lazy pada query berikutnya.
- Pemilihan upstream: urutan config; sehat pertama dipakai, timeout/gagal → berikutnya. Tanpa racing, tanpa load-balancing, tanpa cache di v1.
- Bootstrap hostname upstream: IP literal diutamakan; hostname diresolve sekali lewat plain-DNS langsung ke IP publik di config default (1.1.1.1/8.8.8.8), hasil boleh di-cache di memori selama proses hidup, bukan di disk.
- Log tidak pernah menyebut koneksi "post-quantum" tanpa bukti grup ternegosiasi; grup hasil negosiasi dicatat per koneksi.
- Parser DNS wajib menolak pointer kompresi loop dan pointer keluar-batas sebelum query/respons diteruskan (trust boundary).

## Review Focus

Lima input/kondisi paling mungkin melukai pengguna (tiap baris dipin oleh test di task pemiliknya):

1. **Pointer kompresi loop / keluar-batas** dari upstream jahat atau query lokal cacat → parser menolak, query tidak diteruskan, respons lokal SERVFAIL; proses tidak crash/hang.
2. **Respons upstream terpotong/rusak** (truncated, length salah, ID transaction tidak cocok) → dianggap gagal, turun ke upstream berikutnya; tidak diteruskan apa adanya ke OS.
3. **Timeout upstream saat koneksi sudah mati diam-diam** (FIN/RST tak terlihat) → query berikutnya dial-ulang lazy dan berhasil; keep-alive tidak boleh menyembunyikan ini dengan membuka koneksi terus-menerus.
4. **Windows stop saat DNS sistem sedang kita arahkan** → `Set-DnsClientServerAddress` pengembalian berjalan sebelum proses keluar; bila gagal, error dilaporkan eksplisit (bukan senyap), tidak mengklaim sukses.
5. **Upstream menolak semua grup PQ** → handshake turun ke X25519 klasik dan log mencatat grup klasik ternegosiasi; aplikasi tetap berfungsi, klaim "PQ" tidak muncul.

## File Structure

```
Cargo.toml                     # workspace root (members tidak wajib; core + 2 shell)
crates/mydns-core/
  Cargo.toml                   # deps inti (target ≤8 direct)
  src/
    lib.rs                     # re-export + start/stop API core
    dns_wire.rs                # parser/validator wire DNS + encoder SERVFAIL lokal
    config.rs                  # parse config TOML upstream + keepalive
    upstream.rs                # trait Upstream + 4 impl (dot/doh/doq/doh3)
    pool.rs                    # session pool: 1 koneksi/upstream, reuse, timeout, lazy redial
    local_server.rs            # server UDP+TCP 127.0.0.1:53
    keepalive.rs               # timer ping per koneksi terbuka
    bootstrap.rs               # resolve hostname upstream via plain-DNS langsung (sebelum redirect)
    pq.rs                      # CryptoProvider aws-lc-rs + urutan grup + pencatatan grup ternegosiasi
crates/mydns-windows/
  Cargo.toml
  src/main.rs                  # CLI: set DNS sistem 127.0.0.1 (PowerShell), jalankan core, kembalikan saat stop
android/
  app/src/main/java/.../VpnService.kt   # DNS-only tunnel (route 127.0.0.0/8 + addDnsServer)
  (JNI: crates/mydns-android cdylib, diexpose start/stop ke Kotlin)
crates/mydns-android/
  Cargo.toml                   # cdylib; start/stop core via JNI murni (tanpa crate jni bila memungkinkan, atau satu crate jni kecil — keputusan builder tercatat)
tests/selfcheck/               # assert-based checks (bukan framework test besar)
```

Catatan nama: folder `crates/` adalah konvensi builder (§10 spec); yang kontrak adalah nama modul dan batasnya. `upstream.rs` menampung trait + 4 impl dalam satu file di v1 (ponytail: pisahkan bila file > ~600 baris).

---
### Task 1: Scaffold workspace + bukti awal (check §9 bagian 1)

**Files:**
- Create: `Cargo.toml`, `crates/mydns-core/Cargo.toml`, `crates/mydns-core/src/lib.rs`

**Interfaces:**
- Produces: workspace yang build; `mydns_core::pq::crypto_provider()` -> `Arc<rustls::crypto::CryptoProvider>` (Task 3 memakai).
- Bukti: output `cargo tree` nyata yang dicatat ke `docs/research/2026-12-05-cargo-tree-check.md`.

- [ ] **Step 1: Scaffold**

```toml
# crates/mydns-core/Cargo.toml (deps persis target §Global; feature tokio diprune)
[dependencies]
tokio = { version = "1", default-features = false, features = ["rt", "net", "time", "sync", "io-util"] }
quinn = { version = "0.11", default-features = false, features = ["rustls-aws-lc-rs"] }
rustls = { version = "0.23", default-features = false, features = ["aws_lc_rs", "prefer-post-quantum", "std", "tls12"] }
tokio-rustls = "0.26"
h2 = "0.4"
h3 = { version = "0.0.8", default-features = false }
h3-quinn = "0.0.10"
webpki-roots = "1"
```

- [ ] **Step 2: cargo tree nyata**

Run: `cargo tree | wc -l` dan `cargo tree -e normal --prefix none | sort -u | wc -l`
Expected: direct = 8; transitif ≤ ~60. Bila melebihi, catat penyebabnya di file check dan STOP — jangan tambah/hapus diam-diam; keputusan ada di review Task 1.

- [ ] **Step 3: pq.rs stub + assert grup PQ**

`crypto_provider()` memasang CryptoProvider aws-lc-rs dengan `X25519MLKEM768` pertama di `key_exchange_groups`. Self-check `check_pq_groups_first()` meng-assert urutan itu (Review Focus #5). Gagal assert = temuan status-default rustls (§8 spec), catat dan STOP untuk keputusan.

- [ ] **Step 4: Commit**

```bash
git add Cargo.toml crates/mydns-core docs/research/2026-12-05-cargo-tree-check.md
git commit -m "feat: scaffold mydns-core + cargo tree & pq group checks"
```

### Task 2: dns_wire — parser/validator + encoder SERVFAIL lokal

**Files:**
- Create: `crates/mydns-core/src/dns_wire.rs`
- Test: `tests/selfcheck/dns_wire_check.rs`

**Interfaces:**
- Produces: `validate_query(bytes: &[u8]) -> Result<(), WireError>`, `validate_response(bytes: &[u8], expected_id: u16) -> Result<(), WireError>`, `servfail_response(query: &[u8]) -> Vec<u8>`.
- Consumes: tidak ada (pure byte).

- [ ] **Step 1: Tulis test gagal (Review Focus #1, #2)**

```rust
#[test]
fn rejects_pointer_loop() {
    // header + QNAME = pointer ke dirinya sendiri (offset 12 -> 12)
    let pkt = [0x12,0x34, 0x01,0x00, 0,1, 0,0, 0,0, 0,0, 0xC0,0x0C, 0,1, 0,1];
    assert!(validate_query(&pkt).is_err());
}
#[test]
fn rejects_out_of_bounds_pointer() {
    let pkt = [0x12,0x34, 0x01,0x00, 0,1, 0,0, 0,0, 0,0, 0xC0,0xFF, 0,1, 0,1];
    assert!(validate_query(&pkt).is_err());
}
#[test]
fn rejects_id_mismatch() {
    let q = servfail_response(&[0x12,0x34,0x01,0x00,0,1,0,0,0,0,0,0]);
    assert_eq!(&q[0..2], &[0x12,0x34]); // id dipertahankan
}
```

- [ ] **Step 2: Run, expect FAIL** (`validate_query` not defined / stub Err untuk semua).

- [ ] **Step 3: Implementasi minimal**

Parse header 12 byte; jalan QNAME dengan deteksi loop (visited offsets + batas langkah ≤ panjang paket); tolak pointer ≥ len; cek QDCOUNT konsisten dengan isi. `validate_response` menambah: QR=1, ID cocok, tidak truncated-flag tanpa TC handling di v1 (TC=1 dianggap gagal §Review #2). `servfail_response`: header dengan QR=1 RCODE=2, QDCOUNT dari query, tanpa section jawaban.

- [ ] **Step 4: Run, expect PASS** (3 test di atas + kasus valid normal lolos).

- [ ] **Step 5: Commit**

```bash
git add crates/mydns-core/src/dns_wire.rs tests/selfcheck/dns_wire_check.rs
git commit -m "feat: dns_wire validator + local SERVFAIL encoder"
```

### Task 3: upstream trait + DoT + DoH (jalur TLS/TCP)

**Files:**
- Create: `crates/mydns-core/src/upstream.rs` (trait + dot + doh), `crates/mydns-core/src/pq.rs` (penuh dari stub Task 1)

**Interfaces:**
- Produces: `trait Upstream: Send+Sync { async fn query(&self, wire: &[u8]) -> Result<Vec<u8>, UpError>; async fn keepalive_ping(&self) -> Result<(), UpError>; fn negotiated_group(&self) -> Option<&'static str>; }`
- Consumes: `config::UpstreamCfg` (Task 4 struct didefinisikan duluan di sini sebagai struct lokal bila config.rs belum ada — builder memilih urutan, nama field harus sama dengan §6 spec: protocol/host/port/path/sni), `pq::crypto_provider()`, `dns_wire` tidak dipakai di lapis ini (byte diteruskan).

- [ ] **Step 1: Test gagal untuk DoT echo lokal**

Test memakai listener TLS lokal dengan sertifikat self-signed yang di-pin sebagai root di test config (bukan webpki-roots): kirim wire query, terima balasan yang sama dari server test.
Expected sebelum implementasi: FAIL (trait/impl belum ada).

- [ ] **Step 2: Implementasi DoT**

`tokio-rustls` TCP connect (SNI dari config, ALPN `dot` wajib; server root dari `webpki-roots`); tulis 2-byte BE length + wire; baca 2-byte length + wire; satu koneksi dipertahankan di struct (reuse). `keepalive_ping`: kirim query `example.com/A` lewat jalur yang sama (§7 spec).

- [ ] **Step 3: Implementasi DoH**

Satu koneksi TLS (ALPN `h2`) per stream via `h2::client::handshake`; POST `path` body=wire, header `content-type: application/dns-message`; baca body respons; status bukan 200 = `UpError`. `keepalive_ping` sama seperti DoT.

- [ ] **Step 4: Run test DoT + DoH lokal, expect PASS.** Tambah test: server test menutup koneksi di tengah → `query` berikutnya berhasil setelah redial lazy (Review Focus #3 untuk jalur TCP).

- [ ] **Step 5: Commit**

```bash
git add crates/mydns-core/src/upstream.rs crates/mydns-core/src/pq.rs
git commit -m "feat: upstream trait + DoT + DoH over shared TLS path"
```

### Task 4: config + bootstrap

**Files:**
- Create: `crates/mydns-core/src/config.rs`, `crates/mydns-core/src/bootstrap.rs`
- Test: `tests/selfcheck/config_check.rs`

**Interfaces:**
- Produces: `Config { upstreams: Vec<UpstreamCfg>, keepalive_interval: Duration }`, `load(path) -> Result<Config, CfgError>`; `bootstrap::resolve_host(host: &str, fallback_dns: [IpAddr;2]) -> Result<IpAddr, BootError>` (IP literal lolos tanpa jaringan).
- TOML: pakai satu crate kecil (`toml` + `serde`) — dihitung ke anggaran direct deps di Task 1 review ulang; bila menolak, format seksi sederhana buatan sendiri (keputusan builder, §10 spec). Pilihan + alasan dicatat di file check Task 1.

- [ ] **Step 1: Test gagal**

```rust
#[test]
fn ip_literal_needs_no_network() {
    assert_eq!(resolve_host("1.1.1.1", FALLBACK).unwrap(), "1.1.1.1".parse().unwrap());
}
#[test]
fn config_example_parses() { /* §6 spec: 1 upstream doh + keepalive 30 */ }
```

- [ ] **Step 2: Implementasi config parser sesuai contoh §6 spec persis.**

- [ ] **Step 3: Implementasi bootstrap:** IP literal → langsung; hostname → satu query plain-DNS UDP ke 1.1.1.1 (timeout 3 dtk), cache di memori proses (HashMap, bukan disk). Gagal total → `BootError` diteruskan ke pool sebagai upstream tidak sehat (bukan panic).

- [ ] **Step 4: Run, expect PASS. Step 5: Commit**

```bash
git add crates/mydns-core/src/config.rs crates/mydns-core/src/bootstrap.rs tests/selfcheck/config_check.rs
git commit -m "feat: config TOML + bootstrap DNS resolution"
```

### Task 5: DoQ + DoH3 (satu QUIC endpoint)

**Files:**
- Modify: `crates/mydns-core/src/upstream.rs` (tambah impl quinn/h3)

**Interfaces:**
- Produces: impl `Upstream` untuk DoQ dan DoH3 berbagi satu `quinn::Endpoint` (dibuat sekali di pool, Task 6).
- Koneksi DoH3 = koneksi QUIC terpisah dari DoQ (ALPN berbeda) — wajib, tidak multiplex.

- [ ] **Step 1: Test gagal** — server QUIC lokal (quinn, sertifikat test): DoQ ALPN `doq` echo satu stream; DoH3 ALPN `h3` via h3-quinn server minimal. Expected FAIL sebelum impl.

- [ ] **Step 2: Implementasi DoQ**

quinn connect ALPN `doq`; per query: open_bi stream, tulis wire mentah (tanpa length-prefix), finish, baca sampai EOF. `keepalive_ping`: `conn.send_ping()`; transport `max_idle_timeout` = max(2× interval, 60 dtk).

- [ ] **Step 3: Implementasi DoH3**

Koneksi quinn ALPN `h3` + `h3_quinn::Connection`; POST seperti DoH (Task 3) tetapi di atas stream H3. `keepalive_ping` sama seperti DoQ.

- [ ] **Step 4: Run, expect PASS.** Tambah evidence §9: catat grup ternegosiasi dari handshake lokal (test cert endpoint may or may not offer hybrid — catat apa adanya).

- [ ] **Step 5: Commit**

```bash
git add crates/mydns-core/src/upstream.rs
git commit -m "feat: DoQ + DoH3 over shared quinn endpoint"
```

### Task 6: pool + local_server + keepalive (core berfungsi end-to-end)

**Files:**
- Create: `crates/mydns-core/src/pool.rs`, `crates/mydns-core/src/local_server.rs`, `crates/mydns-core/src/keepalive.rs`
- Modify: `crates/mydns-core/src/lib.rs`

**Interfaces:**
- Produces: `mydns_core::start(config: Config) -> Result<CoreHandle, CoreError>`, `CoreHandle::shutdown().await`.
- Consumes: Task 2 (validator), Task 3/5 (impl upstream), Task 4 (config/bootstrap), Task 1 (`pq::crypto_provider()`).

- [ ] **Step 1: Test gagal end-to-end lokal**

Server lokal `127.0.0.1:0` (port test) + upstream DoT palsu lokal (dari Task 3 test helper): query UDP masuk → `validate_query` → pool mengembalikan respons upstream apa adanya. Query cacat (pointer loop, Review Focus #1) → SERVFAIL lokal, upstream tidak menerima apa pun. Expected FAIL sebelum impl.

- [ ] **Step 2: Implementasi pool**

Satu `Box<dyn Upstream>` per entry config; query: iterasi urutan config, coba yang sehat, timeout per query 5 dtk, gagal → berikutnya; semua gagal → SERVFAIL lokal. "Sehat" = koneksi ada atau target redial-able; redial lazy saat query (bukan background loop). Upstream yang bootstrap-nya gagal ditandai tidak sehat tanpa panic.

- [ ] **Step 3: Implementasi local_server**

UDP + TCP di alamat bind config (default `127.0.0.1:53`); TCP memakai length-prefix 2-byte; respons selalu byte apa adanya dari upstream. Keluar dari scope v1: handle EDNS/ukuran >512 — UDP diteruskan apa adanya termasuk truncation bit upstream.

- [ ] **Step 4: Implementasi keepalive**

Tokio interval task (di runtime yang sama): tiap interval, `keepalive_ping()` hanya pada koneksi yang sudah ada (`Option` di pool = belum pernah dial → skip). Gagal ping → tandai koneksi busuk (drop), tanpa dial baru. Interval 0 = task tidak dibuat.

- [ ] **Step 5: Run test end-to-end lokal, expect PASS. Tambah test Review Focus #2** (respons ID-mismatch dari upstream palsu → turun ke upstream berikutnya).

- [ ] **Step 6: Commit**

```bash
git add crates/mydns-core/src/pool.rs crates/mydns-core/src/local_server.rs crates/mydns-core/src/keepalive.rs crates/mydns-core/src/lib.rs
git commit -m "feat: pool + local DNS server + keepalive (core e2e)"
```

### Task 7: Shell Windows (CLI + set DNS sistem)

**Files:**
- Create: `crates/mydns-windows/Cargo.toml`, `crates/mydns-windows/src/main.rs`

**Interfaces:**
- Produces: binary CLI `mydns-windows`: `mydns-windows <config.toml>`; exit bersih mengembalikan DNS.

- [ ] **Step 1: Test gagal untuk urutan start/stop (fungsi murni)**

Ekstrak logika urutan menjadi fungsi murni `plan_start(iface) -> Vec<Step>` yang bisa di-test tanpa admin: langkah = [catat DNS sekarang, set 127.0.0.1, start core]; `plan_stop` = [shutdown core, kembalikan DNS lama]. Test meng-assert urutan dan bahwa stop selalu mengembalikan (§Review Focus #4).

- [ ] **Step 2: Implementasi main**

Deteksi interface aktif (IPv4 default route) via PowerShell `Get-NetRoute`/`Get-DnsClientServerAddress`; catat DNS lama; `Set-DnsClientServerAddress -InterfaceIndex <idx> -ServerAddresses 127.0.0.1`; jalan `mydns_core::start`; tunggu Ctrl-C; `shutdown`; kembalikan DNS lama; kegagalan pengembalian → pesan error eksplisit + exit code ≠ 0 (tidak pernah klaim sukses senyap).
Catatan jujur di output CLI: butuh privilege administrator; berhenti di tengah jalan tanpa Ctrl-C bisa meninggalkan DNS ke 127.0.0.1 — pengguna diberitahu cara reset manual (`Set-DnsClientServerAddress -ResetServerAddresses`) di pesan yang sama.

- [ ] **Step 3: Run test urutan, expect PASS. Step 4: Smoke manual fakultatif** (tidak wajib CI): jalankan sebagai admin, `nslookup` lewat MyDns, Ctrl-C, verifikasi DNS kembali.

- [ ] **Step 5: Commit**

```bash
git add crates/mydns-windows
git commit -m "feat: windows CLI shell with system DNS set/restore"
```

### Task 8: Shell Android (VpnService DNS-only + JNI)

**Files:**
- Create: `crates/mydns-android/Cargo.toml` (cdylib), `crates/mydns-android/src/lib.rs`
- Create: `android/app/src/main/java/com/mydns/VpnService.kt` (nama package builder, sesuaikan)

**Interfaces:**
- Produces: JNI `start(configPath) -> bool` / `stop()`; Kotlin `VpnService` dengan `Builder.addAddress("127.0.0.1", 32)`? — TIDAK: route DNS-only = `addRoute("127.0.0.0", 8)` + `addDnsServer("127.0.0.1")` + `allowFamily` default; TUN fd **tidak dibaca** (loop receive diabaikan/ditutup setelah establish — paket 127/8 yang masuk dibuang kernel-side via tidak dibaca; core membaca query dari socket UDP localhost biasa). Builder wajib memverifikasi perilaku "tidak membaca TUN" ini di device/emulator dan mencatat hasil di file check — bila Android memaksa pembacaan, fallback: baca dan buang paket (cost tercatat, bukan diam-diam).
- `protect()` **tidak** diperlukan di v1 (core tidak membuka socket lewat TUN; socket upstream memakai route fisik biasa). Bila build membuktikan sebaliknya, catat sebagai temuan.

- [ ] **Step 1: Test gagal JNI lokal** — muat cdylib di test host, panggil start/stop dengan config localhost test, assert tidak panic (bukan test Android penuh).

- [ ] **Step 2: Implementasi JNI tipis** (satu fungsi start, satu stop; error → false + log). Crate `jni` kecil diizinkan sebagai direct dep tambahan hanya untuk shell ini, tidak masuk core — catat di check Task 1 bila diadopsi.

- [ ] **Step 3: Implementasi Kotlin VpnService** DNS-only sesuai Interfaces; consent dialog adalah jalur `VpnService.prepare()` standar.

- [ ] **Step 4: Build check** — `cargo build` untuk target `aarch64-linux-android` bila NDK tersedia di mesin; bila tidak tersedia, catat `[UNVERIFIED]` dengan perintah persis yang belum jalan (jangan klaim berhasil).

- [ ] **Step 5: Commit**

```bash
git add crates/mydns-android android
git commit -m "feat: android VpnService DNS-only shell + JNI core"
```

### Task 9: Bukti ukuran §9 (binary + RAM) — tutup spec §9

**Files:**
- Create: `docs/research/2026-12-05-binary-ram-check.md`

- [ ] **Step 1: Ukuran binary rilis** Windows x86_64 (`cargo build --release`, catat byte) dan Android arm64 bila toolchain ada (bila tidak, `[UNVERIFIED]` + perintah).

- [ ] **Step 2: RAM** — proses Windows idle 60 dtk dan ≥20 query beruntun ke upstream test lokal; catat working set. Tidak ada angka target di spec — hanya pengukuran apa adanya.

- [ ] **Step 3: Handshake PQ nyata** — query DoH/doT entry point publik yang mendukungnya bila ada / server test dengan aws-lc-rs hybrid: catat grup ternegosiasi; bila semua publik menolak hybrid, tulis persis itu (bukan kegagalan diam-diam).

- [ ] **Step 4: Commit**

```bash
git add docs/research/2026-12-05-binary-ram-check.md
git commit -m "docs: binary size + RAM + PQ handshake evidence (§9)"
```
