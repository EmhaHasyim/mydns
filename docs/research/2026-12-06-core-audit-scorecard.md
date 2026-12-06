# MyDns Core Audit — Skor Sekarang & Roadmap 10/10

Tanggal: 2026-12-06. Ruang lingkup: **core engine** (`crates/mydns-core`) +
shell tipis (`mydns-windows`, `mydns-android`) hanya sejauh memengaruhi core.
Metode: baca penuh semua modul core, jalankan `cargo test --workspace`
(31 test [[Passed]]), `cargo clippy` bersih, `cargo audit` 1 warning,
`cargo tree`, dan ukur ulang binary rilis. Semua skor di bawah adalah
**penilaian jujur terhadap standar 10/10**, bukan target pemasaran.

Fakta dasar terukur:

- Binary Windows rilis: **5,0 MB** (`target/release/mydns-windows.exe`)
- RAM sesudah 25 query lokal: **7,05 MiB** ([[Observed]] di
  `2026-12-05-binary-ram-check.md`); idle 60 dtk terpisah [[Unverified]]
- Dependensi: **12 direct** di `mydns-core/Cargo.toml`, **84 unik** transitif
  normal (spec target ≤8 direct / ≤~60 — meleset, lihat aspek 8)
- Test: **31 integration/unit test [[Passed]]**, 0 test untuk Windows shell
  selain plan (3), 0 fuzz, 0 load/concurrency test
- `cargo audit`: **1 warning** — `rustls-pemfile 2.2.0` unmaintained
  (RUSTSEC-2025-0134, tidak ada fix; dipakai hanya untuk `MYDNS_EXTRA_ROOT`
  dan fixture test)

## Tabel skor sekarang

| # | Aspek | Skor | Bukti kunci (path:line) | Yang kurang untuk 10/10 |
|---|---|---|---|---|
| 1 | Arsitektur & batas modul | **8,5** | `crates/mydns-core/src/lib.rs:14-27` expose 8 modul tipis; `dns_wire` satu-satunya yang sentuh byte mentah (`dns_wire.rs:1-10`); trait `Upstream` (`upstream.rs:119-130`) membuat transport buta isi DNS | `upstream.rs` 683 baris menampung 4 impl + dialer bersama — file terberat, sulit dirawat; pecah per-protokol file |
| 2 | Korrektness protokol DNS | **6,0** | Validator pointer backward+loop-free `dns_wire.rs:171-197`; ID+QR wajib `dns_wire.rs:65-70`; SERVFAIL truncate `dns_wire.rs:90-112` | TC=1 ditolak sebagai error (`dns_wire.rs:71-73`) padahal transport terenkripsi tak terbatas 512B — seharusnya diteruskan, client UDP retry TCP. EDNS tak diproses sama sekali; `validate_query` hanya cek question. Buffer UDP lokal 4096B (`local_server.rs:62`) memotong response sah >4096 diam-diam |
| 3 | Keamanan (trust boundary) | **7,5** | Query invalid tidak pernah sampai upstream (`local_server.rs:52-57`, dites); response ID-mismatch jatuh ke upstream berikutnya (`pool.rs:144-152`, dites); `walk_sections` cast per-komponen anti-overflow u16 (`dns_wire.rs:132-135`) | Body DoH/DoH3 dibaca tanpa cap (`upstream.rs:323-328`, `627-633`) — upstream jahat bisa OOM; DoQ sudah dibatasi `read_to_end(65535)` (`upstream.rs:493`) sebagai preseden. Bootstrap ID query tetap `0xB007` (`bootstrap.rs:110-111`) — spoofable di jaringan lokal. `MYDNS_EXTRA_ROOT` bisa `.expect()` panic di pemuatan cert invalid (`pool.rs:199`) |
| 4 | Performa & konkurensi | **5,0** | h2/quinn sender dipakai ulang ([[Passed]] roundtrip); satu QUIC endpoint bersama (`pool.rs:73-79`) hemat socket/file-descriptor | **Serialized di semua protokol**: `AsyncMutex` mengunci DoT/DoH/DoQ/DoH3 selama query (`upstream.rs:175-196, 291-312, 517-535, 596-615`). h2 `SendRequest` dan quinn `Connection` sebetulnya aman dipakai banyak stream konkuren, lock hanya perlu saat dial. DoT butuh pool kecil atau antrean sadar-batas. Keepalive ikut antre lock yang sama. Zero load/concurrent test |
| 5 | Reliability & failure handling | **6,5** | Lazy redial + drop koneksi mati konsisten di 4 impl; timeout membungkus seluruh exchange sehingga stream setengah baca tak dipakai ulang ([[Passed]] silent-close DoT test); pool SERVFAIL bila semua gagal | **Tidak ada circuit breaker**: upstream mati membayar ±5s timeout di *setiap* query selamanya (`pool.rs:127-155`, `healthy` tak pernah berubah sesudah bootstrap `:86-95`). Entry bootstrap-gagal permanen unhealthy sampai restart. Error pool berakhir senyap jadi SERVFAIL di `local_server.rs:58` tanpa log (hanya label internal) |
| 6 | Post-quantum (PQ) | **6,5** | Client menawarkan `X25519MLKEM768` pertama via aws-lc-rs, dites (`pq.rs:44-59`); fallback klasik silent sesuai spec §8; label grup dicatat DoT/DoH | Server publik belum pernah diuji menerima PQ ([[Unverified]] — diakui di `2026-12-05-binary-ram-check.md` Step 3). QUIC `negotiated_group()` selalu `None` (`upstream.rs:558, 665`) karena quinn sembunyikan grup. `negotiated_groups()` pool tidak pernah dipanggil binary mana pun — diagnostik mati |
| 7 | Testing & bukti | **6,0** | 31 test [[Passed]]: wire (8), config (4), e2e (4), per-transport h2/DoT/QUIC (3+3+3+2), PQ unit, plan Windows (3). Test pakai server lokal nyata (bukan mock) | **0 fuzz** pada `dns_wire` (modul paling rawan justru yang tak difuzz). 0 load/concurrency test (koreksi aspek 4 tak terukur). 0 smoke ke upstream publik. Android TUN tak pernah dibaca = asumsi tak terverifikasi perangkat. Coverage jalur error pool (timeout→next, bootstrap gagal→skip) tipis |
| 8 | Dependency & ukuran | **7,0** | Binary 5,0 MB rilis [[Observed]]; RAM 7,05 MiB sesudah query; tokio diprune (`rt,net,time,sync,io-util`), quinn tanpa default ring | 12 direct vs target spec ≤8; **84 transitif vs target ≤~60**. `cargo audit`: `rustls-pemfile` unmaintained (1 warning). `http` crate ditarik manual padahal `h2`/`h3` sudah pakai — pertahankan hanya bila perlu |
| 9 | Config & UX | **7,5** | Parser strict: key asing ditolak keras (`config.rs:163, 187-188`), error bernomor baris; `sni` wajib untuk IP literal (`config.rs:170-176`); default masuk akal (port 443, path `/dns-query`, keepalive 30) | Nyatakan jujur di README: header file mengklaim "key tak dikenal diabaikan" (`config.rs:5-6`) — **salah**, kode menolak. Tanpa `serde`/`toml`: tidak ada string multiline/array; upgrade path sudah dicatat di file. `strip_comment` naïf soal quote di tengah nilai |
| 10 | Bootstrap | **6,0** | IP literal zero-network ([[Passed]] test); fallback 1.1.1.1→8.8.8.8 berurutan; ID+validasi response (`bootstrap.rs:85-97`); cache in-memory | Hanya A-record IPv4 (`first_a` `bootstrap.rs:135+`): host dual-stack/AAAA-only gagal. ID tetap `0xB007` (lihat aspek 3). Cache tak pernah refresh/TTL. Satu socket per fallback, timeout 3s×2 per upstream sekuensial lambat saat start (Android JNI sampai 30s ceiling `mydns-android/src/lib.rs:70-74`) |
| 11 | Keepalive | **7,0** | Kontrak "tak pernah dial" dijaga semua impl ([[Passed]] keepalive test per protokol); QUIC pakai `keep_alive_interval` + `max_idle_timeout ≥60s` (`upstream.rs:437-450`); skip tick pertama benar (`keepalive.rs:19-21`) | Ping DoT/DoH/DoH3 adalah query nyata `MINIMAL_QUERY` lewat lock yang sama dengan query user (aspek 4) — bisa tertunda antrean. Interval 0 mematikan total termasuk idle-timeout QUIC kembali 60s (aman, tapi tak terdokumentasi) |
| 12 | Observability | **4,0** | `eprintln` untuk bootstrap gagal, extra-root, keepalive failures (`pool.rs:91,203-209`, `keepalive.rs:26`) | **Hampir nol**: tidak ada log level, metrik, atau alasan kegagalan per-query yang terlihat operator; kegagalan pool hilang di SERVFAIL; `negotiated_groups()` mati; tidak ada counter query/sukses/gagal. Di Android semua `eprintln` hilang ke logcat tanpa kanal |
| 13 | Platform shell | **7,0** | Windows: record→set→start dengan rollback bila core gagal start (`mydns-windows/src/main.rs:67-90`); restore selalu jalan; kegagalan restore = hard error [[Passed]] plan test. PowerShell divalidasi `IpAddr` sebelum interpolasi (`dns.rs:52-55`) anti-injeksi | Kill proses selain Ctrl-C meninggalkan DNS→127.0.0.1 (didokumentasikan, tak ada watchdog/file-state pemulihan). Android belum terverifikasi perangkat; `.so` arm64 [[Unverified]] (tak ada NDK) |
| 14 | Maintainability | **7,5** | Komentar `ponytail:` menandai setiap ceiling + jalur upgrade (11 kemunculan); nama modul & trait jelas; clippy `-D warnings` bersih [[Passed]] | `upstream.rs` 683 baris (4 impl + 2 dialer + konstanta) adalah beban utama. Working tree sudah berbeda 613+/316− dari commit 80222ae tanpa commit perantara yang rapi — utang git hygiene (di luar kode) |
| 15 | Kesiapan MASQUE/WARP | **3,0** | Satu QUIC endpoint bersama (`pool.rs:73-79`) + provider PQ bersama adalah fondasi yang benar untuk CONNECT-IP kelak | CONNECT-IP (RFC 9484) butuh extended CONNECT + capsule `ADDRESS_ASSIGN`, client-cert mTLS, registration API tak resmi Cloudflare — tidak ada satu pun di core. `quic_client_config` hardcode `with_no_client_auth()` (`upstream.rs:425`). **Jangan** campur ke core sebelum spike terisolasi lulus |

**Rata-rata core (aspek 1–12, 14): 6,6/10.** Angka ini diturunkan dengan
menaikkan aspek 1 dari penilaian awal 8/10 karena batas modul memang ketat,
tetapi menurunkan 12 (observability) dan 8 (over-target dependensi) yang
sebelumnya tak terlihat. [[Inferred]] — skor per aspek adalah penilaian
penulis dari bukti baris di atas, bukan pengukuran otomatis.

## Roadmap menuju 10/10 (urutan pengerjaan)

### Tahap 1 — Korrektness jaringan (aspek 2, 10) — dampak terbesar ke pengguna nyata
1. Teruskan TC=1 dari upstream ke client alih-alih error; pastikan retry TCP lokal bekerja (client UDP dapat TC, ulangi via TCP ke server lokal). Tambah test.
2. Buffer UDP lokal 4096 → 65535; truncation senyap hilang.
3. EDNS: sadari `additional` pada query (OPT) dan jangan potong di SERVFAIL lokal — SERVFAIL saat ini memotong di akhir question (`dns_wire.rs:90-112`), OPT hilang; perbaiki agar OPT ikut terbawa atau minimal tidak merusak.
4. Bootstrap: dukung AAAA (atau happy-eyeballs ganda), ID acak per query dari `getrandom`/waktu-sistem, cache dengan TTL.

### Tahap 2 — Konkurensi (aspek 4, 11)
5. DoH: lepas mutex setelah ambil/clone `SendRequest` — stream konkuren adalah desain h2.
6. DoQ/DoH3: lepas mutex setelah clone `Connection`; DoH3 sender h3 perlu diverifikasi thread-safety-nya, bila tak aman pakai pool 2–4 koneksi.
7. DoT: pool kecil (mis. 4 koneksi) atau antrean terbatas dengan timeout antri — jangan spawn tanpa batas.
8. Keepalive: probe DoT/DoH/DoH3 di luar jalur query user (atau terima antrean singkat secara sadar).
9. Load test concurrent (50–200 query paralel, hitung p50/p99) sebagai bukti sebelum-sesudah.

### Tahap 3 — Reliability (aspek 5)
10. Circuit breaker per-entry: N gagal beruntun → cooldown (mis. 30s, naik eksponensial) selama itu upstream dilewati; sukses mengembalikan. Ini membunuh pajak 5s selamanya.
11. Entry bootstrap-gagal: coba resolve ulang berkala (diikat ke keepalive tick) — tidak lagi permanen sampai restart.
12. `store.add().expect()` (`pool.rs:199`): ganti jadi error yang terlaporkan.

### Tahap 4 — Batas & ketahanan (aspek 3)
13. Cap semua body response di 65535 byte (DoH, DoH3) — samakan dengan DoQ yang sudah dibatasi.
14. Server lokal: semaphore/batas task per paket & per koneksi TCP, supaya flood lokal tak spawn tanpa batas (`local_server.rs:72, 85` — `ponytail:` di file sudah menandai jalur upgrade-nya).
15. fuzz `dns_wire::{validate_query, validate_response, servfail_response}` (cargo-fuzz atau test properti assert-based sederhana bila fuzz tak tersedia) — satu-satunya modul yang menyentuh byte musuh.

### Tahap 5 — Observability (aspek 12) & PQ jujur (aspek 6)
16. Log terstruktur per kegagalan upstream (label + alasan) di jalur pool, bukan senyap; counter query/sukses/gagal/health per upstream terekspos lewat `Pool` (dan log ringkas berkala).
17. Panggil `negotiated_groups()` saat startup sesudah dial pertama atau via endpoint diagnostik — atau hapus API mati itu.
18. Smoke test manual ke upstream publik (1.1.1.1 DoT/DoH, 8.8.8.8 DoT) mencatat grup ternegosiasi apa adanya — tutup [[Unverified]] aspek 6 sejauh server benar-benar menawarkan PQ. QUIC: bila quinn tak bisa melaporkan grup, tulis itu di log/README, jangan klaim.

### Tahap 6 — Higiene (aspek 8, 9, 14)
19. `rustls-pemfile`: ganti parser PEM mini sendiri (~20 baris) atau terima warning audit dengan alasan tercatat — keduanya lebih jujur daripada diam. Evaluasi ulang `http` crate.
20. Pecah `upstream.rs` per-protokol (`dot.rs`, `doh.rs`, `quic_common.rs`, `doq.rs`, `doh3.rs`) begitu konkurensi disentuh; pertahankan nama `upstream` sebagai modul induk.
21. Perbaiki klaim README/config yang tak sesuai kode (aspek 9); putuskan git hygiene untuk working tree yang sudah menyimpang.

### Tahap 7 — Verifikasi platform (aspek 13)
22. Android di perangkat/emulator nyata: buktikan TUN tak-dibaca aman atau ganti read-and-discard; build arm64 dengan NDK.
23. Windows: uji nyata sebagai Administrator (record→set→core→Ctrl-C→restore).

## Yang sengaja tidak dirobohkan

- Urutan fallback config-ordered tanpa racing (spec §6) — keputusan produk,
  bukan kekurangan. Circuit breaker (langkah 10) tidak melanggarnya: urutan
  tetap config, hanya upstream sakit yang dilewati sementara.
- Tanpa cache, tanpa DNSSEC validation, tanpa TOML penuh — non-tujuan v1
  yang disetujui. 10/10 untuk scope v1 tidak berarti menambah scope.
- Tanpa MASQUE di core — spike terisolasi setelah Tahap 1–5, bukan sekarang.

**Hasil smoke publik PQ (2026-12-06, binary rilis, `smoke_public` example):**

- DoT 8.8.8.8:853 (SNI dns.google): `tls:X25519MLKEM768` [[Observed]]
- DoT 1.1.1.1:853 (SNI cloudflare-dns.com): `tls:X25519MLKEM768` [[Observed]]
- DoH 1.1.1.1:443 (SNI cloudflare-dns.com): handshake `tls:X25519MLKEM768`
  [[Observed]], tetapi request POST ditolak HTTP 400 oleh Cloudflare —
  penyebab di request h2 kami, server curl dengan body sama = 200.
  [[Unverified]] ditelusuri di sesi berikutnya (bukan kegagalan PQ).

**Klarifikasi Tahap 6 (2026-12-06):** HTTP 400 DoH [[Fixed]] — akar:
request h2 kami tanpa header `content-length`; Cloudflare menolak POST
tanpa panjang terdeklarasi (bukan port, bukan isi query, bukan PQ).
Smoke sesudah perbaikan: 3/3 OK `tls:X25519MLKEM768`. [[Observed]]
Tambahan Tahap 6: `rustls-pemfile` (RUSTSEC-2025-0134) diganti parser
PEM lokal `crates/mydns-core/src/pem.rs` (std saja, 0 warning audit
pada 123 crate); `upstream.rs` 933 baris dipecah jadi
`upstream/{mod,dot,doh,quic}.rs` dengan re-export (API publik sama);
klaim palsu config.rs & README diperbaiki. 52/52 test [[Passed]].

**Status Tahap 5 selesai:** log kegagalan pool (`mydns: upstream <label>
failed: <alasan>`), counter per-entry `attempts/successes/failures` +
ringkasan berkala di keepalive tick (hanya saat berubah), grup
ternegosiasi tercatat ke stderr sesudah handshake DoT/DoH, QUIC
jujur tidak diklaim (quinn tak mengekspos grup). 49/49 test [[Passed]].

**Status Tahap 7 platform (2026-12-06):**

- Android arm64 [[Observed]]: NDK r28 diunduh dari dl.google.com ke
  `%LOCALAPPDATA%\Android\Sdk\ndk\android-ndk-r28` (749MB zip, jalur
  resmi yang sama dengan sdkmanager). Build
  `cargo build -p mydns-android --target aarch64-linux-android --release`
  selesai (40s, aws-lc-sys terkompilasi via NDK clang). Hasil
  `libmydns_android.so` 7,761,608 byte: ELF64 AArch64 DYN, NEEDED hanya
  `libdl.so`/`libc.so`, ekspor JNI `Java_com_mydns_MyDnsService_nativeStart/Stop`
  cocok dengan deklarasi Kotlin `nativeStart/nativeStop`. Catatan Windows:
  linker wajib `.cmd` wrapper (`aarch64-linux-android21-clang.cmd`) — file
  tanpa ekstensi adalah skrip shell (error 193 Win32). Ini melunasi
  klaim [[Unverified]] lama "Android .so belum pernah dibangun". Runtime
  di device/emulator tetap [[Unverified]] (tidak ada emulator/device).
- Windows non-admin [[Observed]]: binary release 5,320,704 byte
  dijalankan tanpa admin dengan `config.example.toml`. Urutan benar:
  deteksi iface 18 → catat DNS lama {1.1.1.1, 8.8.8.8} →
  `Set-DnsClientServerAddress` ditolak CIM PermissionDenied → proses
  exit 1 dengan pesan error utuh, dan DNS iface 18 [[Observed]] tidak
  berubah sesudahnya (tetap 1.1.1.1/8.8.8.8) — gagal bersih tanpa
  menyandera DNS. Jalur rollback StartCore-fail di `main.rs:66-85`
  diperiksa statis [[Inferred]] (tak terpicu di uji ini): restore
  `old_servers` dipanggil sebelum return Err, kegagalan restore
  menghasilkan instruksi reset manual.
- Windows sebagai Administrator [[Unverified]]: belum dijalankan —
  butuh shell admin nyata untuk membuktikan core bind :53 + Ctrl-C
  restore end-to-end. Langkah: elevated PowerShell →
  `.\target\release\mydns-windows.exe config.example.toml` → uji
  `nslookup example.com 127.0.0.1` → Ctrl-C → verifikasi DNS pulih ke
  {1.1.1.1, 8.8.8.8}. Core-nya sendiri **sudah** terbukti jalan normal
  tanpa admin (2026-12-06): `serve_probe` throwaway di
  `127.0.0.1:15353` menjawab UDP×2 (208ms/109ms) + TCP×2 (37ms)
  dengan rcode 0, an=2, ID cocok untuk `example.com A` via DoH
  Cloudflare (`tls:X25519MLKEM768` [[Observed]] di log), paket rusak
  → SERVFAIL dalam 0ms, shutdown bersih exit 0, dan DNS sistem
  [[Observed]] tetap {1.1.1.1, 8.8.8.8} sepanjang uji. File probe
  dihapus sesudah uji; 52/52 test tetap hijau.

## Batas dokumen ini

[[Skipped]] **Run:** fuzz penuh (cargo-fuzz butuh nightly/docker tidak ada
— pengganti assert-fuzz deterministik sudah jalan), load test, smoke
upstream publik sudah jalan, build Android arm64 selesai Tahap 7,
uji Windows **Admin nyata** dan runtime Android di device/emulator
belum dijalankan — skor aspek 4, 6, 7, 13 tidak bisa naik penuh sebelum
itu. Skor di atas adalah penilaian statis dari kode + test + bukti
platform di atas, bukan sertifikasi runtime.
