# Rust Encrypted-DNS Stack Research — DoH / DoH3 / DoT / DoQ

Tanggal: 2026-12-05. Pertanyaan: tumpukan Rust paling optimal untuk aplikasi DNS terenkripsi
(DoH, DoH3, DoT, DoQ) yang ringan (RAM/CPU), minim dependensi, mendukung post-quantum
`X25519MLKEM768`, dan bisa dibangun untuk Windows + Android. MASQUE/WARP hanya
dinilai kelayakannya untuk tahap berikutnya.

Catatan metode: semua angka dependensi transitif adalah estimasi dari listing
crates.io, **bukan** hasil `cargo tree` — ditandai `[UNVERIFIED]`. Klaim PQ di sisi
server tidak ditemukan di sumber primer untuk endpoint DNS mana pun yang diperiksa.

## Kandidat A — Custom thin core: quinn + rustls(aws-lc-rs) + h3 + h2, parser DNS sendiri

| Crate | Versi (diambil 2026-12-05) | Lisensi | Catatan |
|---|---|---|---|
| `quinn` | 0.11.12 | MIT OR Apache-2.0 | Default menyertakan `rustls-ring`; ganti ke `aws-lc-rs` |
| `quinn-proto` | 0.11.19 | MIT OR Apache-2.0 | QUIC sans-I/O; feature `aws-lc-rs` menarik `aws-lc-rs` + `prebuilt-nasm` |
| `rustls` | 0.23.48 | Apache-2.0 OR ISC OR MIT | Default = `aws_lc_rs, logging, prefer-post-quantum, std, tls12` |
| `aws-lc-rs` | 1.19.0 (`aws-lc-sys` 0.47.0) | ISC AND (Apache-2.0 OR ISC) | Build C/asm vendored |
| `ring` | 0.17.14 | Apache-2.0 AND ISC | Alternatif provider — **tanpa PQ** (lihat bawah) |
| `h3` | 0.0.8 | MIT | HTTP/3, tanpa default feature; README: "still very experimental" |
| `h3-quinn` | 0.0.10 | MIT | Backend quinn untuk `h3` |
| `h2` | 0.4.21 | MIT | Client HTTP/2; TLS disuplai sendiri |
| `tokio` | 1.54.1 | MIT | Pakai `current_thread`, feature diprune (`rt, net, time, sync, io-util`) |
| `webpki-roots` | 1.0.12 | CDLA-Permissive-2.0 | Satu dependensi `rustls-pki-types`; alternatif `rustls-platform-verifier` lebih berat |

Direct deps ≈ 8 (`tokio, quinn, rustls, h2, h3, h3-quinn, tokio-rustls, webpki-roots`).
Transitive ≈ 35–55 setelah pruning `[UNVERIFIED — belum ada cargo tree]`.

Kelengkapan protokol (upaya DIY):

- **DoT (RFC 7858):** trivial. `tokio-rustls` di atas TCP/853, prefix panjang 2 byte, ALPN `dot`. ~50 baris.
- **DoQ (RFC 9250):** kecil. Koneksi quinn, ALPN `doq`, satu stream QUIC per query (tanpa length-prefix; maks 65535 octet). Retry/address validation (RFC 9000 §8) ditangani transport quinn internal.
- **DoH (RFC 8484) via HTTP/2:** kecil–sedang. `h2` diperlukan (HPACK+frame tidak layak ditulis tangan). Tambahkan pseudo-header `:method GET/POST`, `:path /dns-query?dns=<base64url>` atau body POST, media type `application/dns-message` (RFC 8484 §4.1/§5). ALPN `h2` dinegosiasikan rustls.
- **DoH3:** sedang. `h3` + `h3-quinn` di koneksi QUIC **terpisah** (ALPN `h3`; DoQ+DoH3 tidak bisa satu koneksi). Risiko utama: `h3` 0.0.8 eksperimental dan jarang diperbarui, bukan besarnya upaya.

Penilaian: satu-satunya kandidat yang memberi keempat protokol + PQ dari satu tumpukan QUIC/TLS tanpa bawaan library DNS. Parser wire DNS ditulis sendiri — risiko kebenaran (compression pointer loop, EDNS) berpindah ke kita dan wajib ditangani.

## Kandidat B — Hickory DNS (`hickory-resolver` / `hickory-net`) 0.26.4

Dukungan protokol out-of-box per README `hickory-resolver`: DoT (`tls-aws-lc-rs`/`tls-ring`),
DoH (`https-aws-lc-rs`/`https-ring`), DoQ (`quic-aws-lc-rs`/`quic-ring`), DoH3 (`h3-aws-lc-rs`/`h3-ring`).
Plus caching (termasuk NXDOMAIN), DNSSEC, pool nameserver, `/etc/resolv.conf` — tidak diminta.

Biaya dependensi: `hickory-net` menarik `h2, h3, h3-quinn, quinn, rustls, tokio-rustls, http`
plus `url, idna, ipnet, moka, parking_lot, async-trait, data-encoding, smallvec, tinyvec`;
`hickory-resolver` menambah `ipconfig/resolv-conf/system-configuration` dan, di Android, `jni/ndk-context`.
Direct ≈ 15–20, transitive ≈ 80–120 dengan semua feature protokol `[UNVERIFIED]`.
Pruning (buang `system-config`, DNSSEC, recursor) membantu, tapi lantainya tetap jauh di atas Kandidat A.

PQ `[UNVERIFIED]`: Hickory bergantung pada `rustls` dengan `default_features=false`
(feature `logging, std, tls12`), jadi default `prefer-post-quantum` rustls kemungkinan
**tidak** mengalir otomatis; apakah feature `*-aws-lc-rs` memasang `CryptoProvider`
PQ-ordered perlu verifikasi sumber di `hickory-net` sebelum diklaim.

Verdict: tercepat *lengkap* (termasuk DNSSEC/caching yang tidak diminta), terberat pada
kriteria dependensi/RAM. Pilih hanya jika DNSSEC/caching/system-config menjadi syarat.

## Kandidat C — quiche (Cloudflare) 0.30.1 + BoringSSL — ditolak

`quiche` tidak memakai rustls; backend default BoringSSL via crate `boring`
(`boring-sys >=4.19 <6`, terbaru 5.6.1).

1. **Sans-I/O:** quiche adalah state machine; loop I/O, timer, dan glue ditulis sendiri. Lebih DIY dari quinn.
2. **Tidak lengkap sendiri:** quiche memberi QUIC + lapisan HTTP/3, tetapi **tanpa HTTP/2 dan tanpa tumpukan TLS 1.2** — DoH-over-H2 dan DoT tetap butuh `h2` + `rustls`. Kandidat ini secara diam-diam memuat tumpukan TLS Kandidat A **plus** BoringSSL.
3. **Beban build:** `boring-sys` butuh `cmake` di host; di Windows juga NASM. Android terdokumentasi (`cargo-ndk -p 21 build --features ffi`, min API 21) tetapi berarti build C BoringSSL per ABI — paling lambat dan rapuh.
4. **PQ:** DIY. `boring-sys` 5.6.1 punya feature opsional `mlkem`; contoh quiche menyetel `Config::set_curves_list("X25519MLKEM768:X25519:P-256:P-384")`. Apakah build hasil resolusi mengaktifkan `mlkem` secara default `[UNVERIFIED]`.

Verdict: risiko build terberat, tanpa keunggulan kelengkapan. Ditolak.

## Kandidat lain yang dipertimbangkan dan ditolak

- **`hyper` + `h3`:** feature `http2` hyper menarik `h2` + `http-body-util`. Lebih banyak dependensi dari `h2` polos untuk client DoH single-purpose.
- **`s2n-quic` / `msquic`:** berbasis AWS/C; tidak lebih ringan dalam build Rust-only.
- **`hickory-proto` saja:** tetap menyeret `url/idna/ipnet/rand` dan hanya memberi parser tanpa transport — trade terburuk.
- **`trust-dns` legacy:** digantikan Hickory; tanpa keunggulan maintenance.
- **`madsim`:** framework simulasi, bukan tumpukan transport produksi.

## Post-quantum `X25519MLKEM768` — mekanisme persis

Sisi client (terverifikasi dari dok rustls 0.23.48):

- Manual rustls menyebut "Post-quantum hybrid key exchange with X25519MLKEM768", tersedia **saat memakai provider aws-lc-rs**. Provider ring secara eksplisit **tidak mendukung algoritma post-quantum** (dok lib rustls) — jadi `ring`/`rustls-ring` (default quinn) = tanpa ML-KEM-768. Terverifikasi.
- crates.io menunjukkan default rustls 0.23.48 memuat `prefer-post-quantum = ["aws_lc_rs"]`, **tetapi** manual rustls juga mengatakan ML-KEM-768 "is not currently enabled by default out of conservatism." Kedua sumber primer ini tampak bertentangan (manual mungkin tertinggal, atau "enabled" merujuk urutan grup di dalam provider). Anggap `[UNVERIFIED]` sampai urutan `CryptoProvider::key_exchange_groups` diperiksa saat runtime — jangan diasumsikan.
- quinn mewarisi PQ **jika** dibangun dengan `rustls-aws-lc-rs` (fitur `__rustls-post-quantum-test` quinn mengaktifkan `rustls/prefer-post-quantum` + `rustls-aws-lc-rs`). Dengan default `rustls-ring`, quinn tanpa PQ. Terverifikasi dari daftar feature quinn/quinn-proto.

Sisi server — caveat yang menentukan: **server** yang memilih grup key exchange dari daftar yang ditawarkan client. Menawarkan `X25519MLKEM768` dengan preferensi pertama mengaktifkan PQ bila server mendukung; tidak pernah menjamin. Docs DoH Cloudflare 1.1.1.1, Google Public DNS, Quad9, dan NextDNS diperiksa: **tidak ditemukan pernyataan primer bahwa endpoint DNS (DoH/DoT/DoQ) mereka mengiklankan `X25519MLKEM768`**. Dukungan PQ server untuk keempat provider: `[UNVERIFIED]`.

MASQUE CONNECT-IP (satu baris): layak nanti di atas tumpukan Kandidat A — CONNECT-UDP adalah RFC 9298 (terverifikasi); CONNECT-IP menjalankan IP-in-capsules di atas HTTP/3 Extended CONNECT pada koneksi quinn/`h3` yang sama, butuh framing capsule + konfigurasi addressing; nomor RFC CONNECT-IP persis `[UNVERIFIED]` di sumber yang diambil (RFC 9433 ternyata topik lain), jadi tidak dicantumkan.

## Build: Windows + Android

| | quinn+rustls+aws-lc-rs | ring (tanpa PQ) | quiche/BoringSSL |
|---|---|---|---|
| Tool host (non-FIPS) | Compiler C/C++ saja. CMake/Go/bindgen **tidak pernah wajib** (FAQ README aws-lc-rs; binding pra-generate). Windows x86_64: NASM untuk asm, fallback `prebuilt-nasm` bila tidak ada | Compiler C saja (`cc`) | **cmake wajib**; Windows juga NASM |
| Windows MSVC (x86_64/aarch64) | Build ✓ per `platform_support.html` aws-lc-rs | ✓ | ✓ tetapi paling lambat |
| Android | ✓ build+test di `aarch64/arm/x86_64-linux-android`; tier FIPS butuh bindgen (hindari FIPS di Android) | ✓ | Terdokumentasi via `cargo-ndk`, min API 21, build C per ABI — terberat |
| Perl | Hanya build FIPS | Tidak | Untuk generasi asm BoringSSL di beberapa konfigurasi `[UNVERIFIED]` |

## RAM / CPU / ukuran binary

**Tidak ditemukan angka benchmark primer** untuk ukuran binary atau RAM steady-state
aws-lc-sys vs ring vs boring di dok yang diambil — tidak diestimasi. Yang ada: rustls
punya harness `BENCHMARKING.md` dan halaman performa (rustls.dev/perf, arsip Dec 2023)
untuk throughput/memori-per-koneksi vs OpenSSL, tetapi angka spesifik tidak diekstrak.
README quinn menyebut benchmark dasar disertakan, tanpa angka yang diambil. Satu-satunya
datum ukuran keras: tarball sumber `boring-sys` 5.6.1 = 5.765.542 byte di crates.io
(sumber, bukan binary).

## Lisensi / maintenance

quinn/rustls/hickory: MIT-atau-Apache, aktif (rilis akhir 2026 seperti di atas).
`h3` 0.0.8 terakhir dirilis 2025-05-06 — kebusukan/risiko API adalah concern umur panjang
utama Kandidat A. `ring` 0.17.14 (2025-03-11) stabil tetapi kini terdiskualifikasi PQ.
`boring` 5.6.1 aktif.

## Perbandingan

| Kandidat | DoH (H2) | DoH3 | DoT | DoQ | Direct deps | Transitive `[UNVERIFIED]` | Mekanisme PQ | Risiko build |
|---|---|---|---|---|---|---|---|---|
| **A. quinn+rustls(aws-lc-rs)+h3+h2 (custom)** | DIY kecil (di atas `h2`) | DIY sedang (`h3` 0.0.8 eksperimental) | DIY trivial | DIY kecil (quinn, ALPN `doq`) | ≈8 | ≈35–55 diprune | Warisan via rustls aws-lc-rs, **jika** `rustls-aws-lc-rs` + urutan grup PQ terverifikasi | Sedang: C/asm aws-lc-sys, NASM/prebuilt-nasm di Win, clang NDK di Android |
| B. Hickory 0.26.4 | Out-of-box (`https-*`) | Out-of-box (`h3-*`) | Out-of-box (`tls-*`) | Out-of-box (`quic-*`) | ≈15–20 | ≈80–120 semua feature | `[UNVERIFIED]` — `default_features=false` rustls bisa memblokir `prefer-post-quantum` | Sedang: aws-lc-sys atau ring yang sama; jni Android hanya via system-config (prune) |
| C. quiche 0.30.1 + BoringSSL | **Tidak disediakan** (tetap butuh h2+rustls) | DIY di h3 quiche, sans-I/O | **Tidak disediakan** (butuh tumpukan TLS) | DIY sans-I/O | ≈3 direct tetapi + tumpukan TLS untuk lengkap | Tinggi (boring-sys C) | DIY: aktifkan `mlkem` boring + `set_curves_list(...)`; default-enable `[UNVERIFIED]` | **Tinggi**: host cmake+NASM, build BoringSSL per ABI di Android |

## Rekomendasi

Diurutkan terhadap kriteria (1) dependensi+RAM/CPU minimal, (2) lengkap 4 protokol,
(3) PQ `X25519MLKEM768`, (4) build Windows+Android:

1. **Kandidat A (custom thin core)** — memenangkan (1), (3), (4); kriteria (2) adalah
   "lengkap dengan DIY terbatas" bukan out-of-box. Tokio single-thread (`current_thread`),
   prune quinn ke `aws-lc-rs` saja (buang default `rustls-ring`), rustls diprune ke
   `aws_lc_rs + prefer-post-quantum + std + tls12`, pakai `webpki-roots` daripada
   `rustls-platform-verifier` di Android/Windows kecuali semantik OS-store memang wajib.
   Verifikasi urutan grup PQ saat runtime sebagai satu check yang bisa dijalankan.
2. **Hickory** — hanya jika DNSSEC/caching/system-config menjadi syarat; verifikasi ulang
   jalur provider PQ-nya di sumber dulu `[UNVERIFIED]`.
3. **quiche** — ditolak: tidak lengkap sendiri, build terberat, PQ adalah DIY opt-in.

## Klaim belum terverifikasi (daftar lengkap)

- Semua hitungan dependensi transitif (belum ada run `cargo tree`).
- Default PQ rustls: daftar feature vs redaksi manual bertentangan; perlu cek urutan grup runtime.
- Warisan PQ Hickory melalui dependensi rustls `default_features=false`-nya.
- Keadaan default-enable `mlkem` BoringSSL di versi `boring-sys` hasil resolusi quiche.
- Dukungan `X25519MLKEM768` di **endpoint DNS** Cloudflare/Google/Quad9/NextDNS — tidak ada pernyataan primer untuk endpoint mana pun.
- Nomor RFC CONNECT-IP persis; kebutuhan perl BoringSSL di beberapa konfigurasi.
- Angka RAM/ukuran binary — tidak ada benchmark primer yang diekstrak; tidak ada yang dikarang.

## Sumber

crates.io API + docs.rs untuk quinn 0.11.12, quinn-proto 0.11.19, rustls 0.23.48,
aws-lc-rs 1.19.0 / aws-lc-sys 0.47.0, ring 0.17.14, h3 0.0.8 / h3-quinn 0.0.10,
h2 0.4.21, tokio 1.54.1, hickory-* 0.26.4, quiche 0.30.1, boring/boring-sys 5.6.1,
webpki-roots 1.0.12, rustls-platform-verifier 0.7.1; RFC 8484, RFC 7858, RFC 9250,
RFC 9298; README/platform_support aws-lc-rs; README/lib.rs quiche; README dan daftar
modul docs.rs hickory-resolver/net; dok DNS Cloudflare/Google/Quad9/NextDNS.

## Catatan Task 5 (QUIC): quinn menyembunyikan grup ternegosiasi

- `quinn` butuh feature `runtime-tokio` (+ `futures-io`, sudah ada via h3-quinn)
  agar `Endpoint::client/server` dan `default_runtime()` bekerja di dalam tokio
  `current_thread`. Ditambahkan ke feature quinn di
  `crates/mydns-core/Cargo.toml` (dependensi graph tidak berubah).
- `QuicClientConfig::new(verifier)` / `inner(verifier)` adalah `pub(crate)` di
  quinn-proto 0.11.19 — verifier tidak bisa diinjeksi langsung. Jalan publik:
  bangun `rustls::ClientConfig` dengan provider PQ Task 1
  (`pq::crypto_provider()`, TLS 1.3 saja, root store, ALPN per protokol,
  `enable_early_data = true`), lalu `QuicClientConfig::try_from(...)`, lalu
  `quinn::ClientConfig::new` + `TransportConfig`. Server QUIC di test memakai
  pola yang sama (`QuicServerConfig::try_from` + ALPN di-set — tanpa ALPN di
  server, handshake ditolak error 120).
- `HandshakeData.negotiated_key_exchange_group` hanya ada di bawah feature
  `__rustls-post-quantum-test` quinn-proto (build normal: tidak diekspos).
  Karena itu `negotiated_group()` untuk DoQ/DoH3 mengembalikan `None` jujur —
  klaim grup PQ ternegosiasi untuk QUIC TIDAK dibuktikan di build normal.
  Pendukung server DNS publik untuk X25519MLKEM768 tetap [UNVERIFIED] sampai
  Task 9; upgrade mencatat: aktifkan feature test itu atau baca state koneksi
  rustls langsung.
- `h3::client::Connection` tidak boleh dibuang setelah dial: ia memiliki
  control/QPACK stream. Membuangnya menyebabkan
  `H3_CLOSED_CRITICAL_STREAM` pada request berikut. `Doh3Upstream` menyimpan
  `Connection` di samping `SendRequest` dan membuang keduanya saat mati.
- Test lokal `crates/mydns-core/tests/upstream_quic_check.rs` 3/3 PASS
  (DoQ echo + keepalive, DoH3 echo + keepalive, server mati = error bukan
  panic); full suite 22/22. Bukti ini lokal (server quinn sendiri, sertifikat
  fixture) — bukan bukti server publik.

## Catatan Task 8 (Android shell): [UNVERIFIED] build di mesin tanpa toolchain

Fakta [[Observed]] di mesin ini (2026-12-06): tidak ada `java`, `kotlinc`,
`gradle`, `cargo-ndk`; target terinstall rust hanya
`x86_64-pc-windows-msvc` + `x86_64-unknown-linux-gnu` (tidak ada
`aarch64-linux-android`); tidak ada NDK di `%LOCALAPPDATA%/Android/Sdk/ndk`.

Yang DIVERIFIKASI di host (hijau):
- `crates/mydns-android/tests/jni_host_check.rs` 2/2 PASS — `jni_start`/
  `jni_stop` shim (fungsi yang sama yang dibungkus export JNI) tidak panic,
  config buruk → false, double-stop aman.
- Export JNI ditulis: `Java_com_mydns_MyDnsService_nativeStart` /
  `nativeStop` (`#[cfg(target_os = "android")]`, `jni` 0.21 di shell SAJA —
  bukan di core). API diverifikasi dari source jni 0.21:
  `JNIEnv::get_string(&mut self, &JString) -> Result<JavaStr>` (jnienv.rs:1629),
  `jni::objects::JString`.
- Kotlin `android/app/src/main/java/com/mydns/MyDnsService.kt`: VpnService
  DNS-only (route 127.0.0.0/8, addDnsServer 127.0.0.1), TUN fd TIDAK dibaca
  (ponytail ceiling tercatat di docstring kelas), consent flow
  `VpnService.prepare` = di luar scope v1 (UI belum ada).

Yang [UNVERIFIED] (butuh mesin Android SDK/NDK):
- `cargo ndk -t aarch64-linux-android build --release -p mydns-android`
  menghasilkan `libmydns_android.so`.
- `./gradlew assembleDebug` di `android/` (perlu `local.properties` sdk.dir).
- Perilaku `establish()` tanpa consent, fd tidak dibaca dibiarkan Android,
  query DNS sistem benar-benar mendarat di 127.0.0.1:53,
  `protect()` memang tidak diperlukan untuk socket upstream.
