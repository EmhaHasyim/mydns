# MyDns v1 — Desain: DNS Terenkripsi Ringan (Windows + Android, Rust)

> **SUPERSEDED (2026-12-09):** This spec is historical. Current behavior:
> PQC-only strict TLS/QUIC (aws-lc-rs, X25519MLKEM768 + SECP256R1MLKEM768,
> no classical fallback), blind wire relay (no cache/rewriting), Windows
> DNS-only mode plus optional MASQUE/Wintun VPN mode, Android DNS-only TUN.
> Authoritative sources: current source code, commits 8ada816/f75c5d3, and
> AGENTS.md. Do not implement from this document.


Tanggal: 2026-12-05. Status: DISETUJUI 2026-12-05 oleh pengguna (DNS-only, Kandidat A, PQ best-effort, platform §3).

## 1. Intent dan alasan

Aplikasi DNS/WARP yang sudah ada dinilai berat: boros RAM/CPU, tidak mendukung
post-quantum encryption (kemudian disebut PQ), dan tidak bebas memilih DNS
(pengguna dikunci ke DNS provider aplikasi). MyDns v1 menjawab tiga hal itu:
ringan sejak desain (single-thread, dependensi terprune), PQ diupayakan dari
sisi client (`X25519MLKEM768` ditawarkan duluan), dan DNS upstream bebas dipilih
pengguna lewat konfigurasi.

## 2. Tujuan, non-tujuan, anti-tujuan

**Tujuan v1**

- Client DNS terenkripsi untuk empat protokol: DoH (HTTP/2), DoH3 (HTTP/3), DoT, DoQ.
- Server DNS lokal di 127.0.0.1 yang melayani query UDP/TCP dari OS/aplikasi.
- Upstream bebas dipilih pengguna (daftar server per-protokol di config).
- PQ: tawarkan `X25519MLKEM768` sebagai key-exchange pilihan pertama pada semua
  handshake TLS/QUIC; turun kelas ke grup klasik hanya bila server menolak (lihat §8).
- Keep-alive: ping berkala saat idle agar koneksi tidak mati (lihat §7).
- Jalan di Windows dan Android dengan core Rust yang sama.

**Non-tujuan v1**

- VPN/WARP/MASQUE (tahap 2; QUIC endpoint dirancang untuk dipakai ulang di sana).
- Cache DNS, DNSSEC validation, pemblokiran/filter domain, UI grafis.
- Menjadi resolver rekursif; MyDns adalah forwarder ke upstream pilihan pengguna.

**Anti-tujuan** (hal yang membuat v1 gagal bila terjadi)

- Dependensi membengkak mendekati library DNS siap pakai (Hickory).
- RAM idle/aktif yang boros karena runtime multi-thread atau buffer tak terbatas.
- Kemampuan "menawarkan PQ" diklaim sebagai "PQ terjamin" — server yang memutuskan.

## 3. Kendala

- Bahasa Rust; dependensi seminimal mungkin (target ±8 direct: tokio, quinn,
  rustls, h2, h3, h3-quinn, tokio-rustls, webpki-roots).
- Laporan riset pendamping: `docs/research/2026-12-05-rust-dns-stack.md`.
- Windows: tidak ada API publik "set DNS sistem" yang bersih; jalan yang dipilih
  adalah menyetel DNS interface aktif ke `127.0.0.1` via PowerShell
  (`Set-DnsClientServerAddress`) saat start dan mengembalikannya saat stop.
  Butuh privilege administrator. Alternatif yang ditolak: hanya mendokumentasikan
  cara manual pengguna (cacat UX) dan driver filter/WFP (jauh di luar scope).
- Android: `VpnService` adalah satu-satunya jalan resmi. v1 Android menjalankan
  tunnel hanya-untuk-DNS: `Builder` dengan route `127.0.0.0/8` saja + `addDnsServer(127.0.0.1)`,
  lalu paket di TUN dibuang dan query dibaca dari socket UDP localhost biasa.
  Butuh izin VPN pengguna (consent dialog) — tidak bisa dihindari di Android.
- Nama upstream harus diresolve tanpa mengandalkan DNS sistem yang sedang kita
  redirect (bootstrap): config memakai IP literal, atau hostname diresolve sekali
  lewat jalur plain-DNS langsung ke IP publik yang di-hardcode di config default
  (mis. 1.1.1.1 / 8.8.8.8) sebelum redirect aktif. Hasil bootstrap boleh di-cache di memori selama proses hidup (bukan di disk).

## 4. Pendekatan yang dipertimbangkan

Berdasarkan riset (`docs/research/2026-12-05-rust-dns-stack.md`):

- **A. Core custom tipis di atas quinn + rustls(aws-lc-rs) + h2 + h3** — DIPILIH.
  ±8 direct deps, ±35–55 transitif terprune `[UNVERIFIED sampai cargo tree nyata]`.
  Satu QUIC endpoint untuk DoQ/DoH3 (dan MASQUE nanti); satu jalur TLS/TCP untuk
  DoT dan DoH-over-H2. Parser wire DNS ditulis sendiri.
- **B. Hickory DNS siap pakai** — ditolak: 15–20 direct / 80–120 transitif, membawa
  caching/DNSSEC/system-config yang tidak diminta; jalur PQ-nya belum terverifikasi.
- **C. quiche + BoringSSL** — ditolak: tidak lengkap sendiri (tetap butuh h2+rustls
  untuk DoH/DoT), sans-I/O lebih banyak DIY, build terberat (cmake+NASM, C per ABI
  di Android), PQ opt-in DIY.

## 5. Arsitektur

Tiga lapisan, satu binary/core per platform:

```
┌─────────────────────────────────────────────────────────┐
│ Platform shell (tipis)                                  │
│  Windows: exe CLI — set DNS sistem ke 127.0.0.1, lalu    │
│           jalankan core; kembalikan DNS saat stop.       │
│  Android: Kotlin VpnService (DNS-only) + JNI,          │
│           muat core Rust sebagai .so.                    │
├─────────────────────────────────────────────────────────┤
│ Core Rust (sama persis Windows/Android)                 │
│  Server DNS lokal (UDP+TCP 127.0.0.1:53)                 │
│    → parser wire DNS (nama, pointer kompresi, EDNS)     │
│    → dispatcher per-protokol ke upstream terpilih        │
│    → encoder respons (validasi pointer, §5)             │
│  Upstream transport:                                     │
│    DoT : tokio-rustls/TCP, prefix 2-byte, ALPN dot       │
│    DoH : h2 di atas tokio-rustls, ALPN h2,               │
│          GET /dns-query?dns=<b64url> atau POST body      │
│    DoQ : quinn, ALPN doq, satu stream per query          │
│    DoH3: h3+h3-quinn, ALPN h3, koneksi QUIC terpisah     │
│  Session pool: satu koneksi per upstream (DoT/DoH) /     │
│    satu koneksi QUIC per upstream (DoQ/DoH3), reuse,     │
│    timeout query, dial-ulang lazy saat putus.            │
│  Keep-alive: timer ping (lihat §7).                      │
│  Runtime: tokio current_thread (satu thread untuk semua).│
└─────────────────────────────────────────────────────────┘
```

Batas modul core: `dns_wire` (parser/encoder — satu-satunya yang menyentuh
byte mentah dari jaringan), `upstream` (satu trait + empat impl), `local_server`,
`pool`, `config`. Transport tidak tahu isi DNS selain `Vec<u8>`; parser tidak
tahu transport apa pun. Wireformat DNS **diteruskan sebagai byte** ke upstream;
parser hanya dibutuhkan untuk (a) memvalidasi query masuk dari localhost dan
(b) memvalidasi respons upstream sebelum diteruskan — parser **tidak** menulis
ulang respons; encoder hanya dipakai untuk respons SERVFAIL lokal (pointer
kompresi pada respons upstream tidak disentuh). Tidak ada resolusi nama
di dalam core selain bootstrap (§3).

## 6. Yang ditentukan pengguna lewat config

File config (TOML) per install, tanpa UI di v1:

```toml
[[upstreams]]
protocol = "doh"     # doh | doh3 | dot | doq
host = "1.1.1.1"     # IP literal diutamakan (bootstrap, §3)
port = 443
path = "/dns-query"  # hanya DoH/DoH3
sni = "cloudflare-dns.com"  # wajib bila host IP literal

[keepalive]
interval_secs = 30   # 0 = nonaktif
```

Strategi pemilihan upstream di v1: **urutan config** — query dikirim ke upstream
pertama yang sehat; bila timeout/gagal, turun ke berikutnya. Tidak ada racing,
tidak ada load-balancing di v1 (itu menambah CPU timer dan kompleksitas).

## 7. Keep-alive (ping)

Tujuan: koneksi upstream yang sudah terbuka tidak mati diam-diam saat idle,
sehingga query pertama pengguna tidak membayar handshake. Keep-alive tidak
membuat koneksi baru hanya benar untuk koneksi yang sudah terbentuk lewat
query nyata — koneksi pertama tetap membayar handshake (§8 log grup).

- Mekanisme per protokol:
  - DoQ/DoH3: QUIC `PING` frame berkala pada koneksi yang terbuka
    (`quinn` `send_ping`), plus `max_idle_timeout` transport yang disetel
    sedikit lebih besar dari interval (mis. 2× interval, minimum 60 detik).
  - DoT/DoH: bila tidak ada query nyata, kirim query DNS murah berkala
    (mis. `example.com`/`A` atau `NS .`) lewat jalur yang sama — memakai jalur
    query yang sudah ada, tanpa API khusus. (TCP keepalive OS saja tidak cukup
    karena putusnya TLS/QUIC session adalah kegagalan level aplikasi.)
- Interval default 30 detik, bisa 0 (nonaktif). Hanya koneksi yang **sudah**
  terbuka yang di-ping; keep-alive tidak pernah membuka koneksi baru — hemat
  baterai/RAM dan menghindari membangun ulang pool saat upstream mati.
- Kegagalan ping menandai koneksi busuk; dial-ulang terjadi malas (lazy) pada
  query berikutnya, bukan loop reconnect agresif.

## 8. Kebijakan post-quantum

- Semua handshake TLS/QUIC memakai provider `aws-lc-rs` (bukan `ring` — ring
  terbukti tidak mendukung ML-KEM-768).
- `X25519MLKEM768` dipasang sebagai grup key-exchange pertama yang ditawarkan.
  Status default `prefer-post-quantum` rustls 0.23 diverifikasi **saat runtime**
  (baca urutan `CryptoProvider::key_exchange_groups`, assert sebagai check yang
  bisa dijalankan) — laporan riset menemukan redaksi feature vs manual yang
  bertentangan, jadi tidak diasumsikan.
- **Turun kelas diizinkan**: bila server tidak menawarkan grup hybrid, handshake
  lanjut dengan grup yang tersedia (X25519). Memblokir total non-PQ akan membuat
  aplikasi tidak berguna melawan hampir semua endpoint hari ini. Konsekuensinya
  dinyatakan apa adanya: PQ adalah *best-effort dari sisi client*, bukan jaminan.
- Tidak ada klaim di UI/log yang menyebut koneksi "post-quantum" tanpa bukti
  grup yang benar-benar ternegosiasi; log mencatat grup hasil negosiasi per koneksi.

## 9. Batas ukuran yang wajib dibuktikan (bukan diklaim)

Riset tidak menemukan benchmark primer RAM/binary untuk tumpukan ini, jadi v1
mengukur sendiri pada check pertama setelah scaffold:

- `cargo tree` nyata (direct + transitif) — target ≤ 8 direct, ≤ ~60 transitif.
- Ukuran binary rilis Windows x86_64 dan Android arm64.
- RAM idle dan RAM saat melayani query beruntun kecil (ekuivalen "bukti", bukan janji).
- Hasil uji handshake PQ terhadap file server nyata — grup mana yang ternegosiasi
  dicatat apa adanya, termasuk bila semua menolak hybrid.

Detail cara ukur diserahkan pada tahap rencana implementasi.

## 10. Keputusan yang diserahkan ke builder (tidak mengubah produk)

- Nama crate/binary, layout folder workspace (core + shell Windows + shell Android).
- Format persis file config di luar contoh §6, pustaka TOML yang dipakai
  (satu kandidat kecil; bila menambah satu crate terasa berat, format seksi sederhana
  buatan sendiri diperbolehkan — keputusan builder dengan alasan tercatat).
- Pilihan `webpki-roots` (bawaan riset) vs verifikasi OS-store; riset merekomendasikan
  `webpki-roots` untuk Windows+Android kecuali semantik OS-store wajib.
- Strategi test: assert-based self-check kecil untuk parser (pointer loop,
  pointer keluar-batas, kasus tepi EDNS) dan untuk urutan grup PQ; test jaringan
  hanya sebagai smoke manual fakultatif, bukan syarat CI.

## 11. Disetujui

Dokumen ini adalah short design yang telah disetujui pengguna (2026-12-05).
Persetujuan mengesahkan: lingkup v1 DNS-only, Kandidat A, kebijakan turun-kelas
PQ (§8), dan keputusan platform §3 (PowerShell DNS Windows; VpnService DNS-only Android).
Langkah berikutnya: rencana implementasi (writing-plans), lalu scaffold + check §9
sebelum fitur ditulis.
