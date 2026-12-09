# Desain UI MyDns — tech stack & rancangan

> **SUPERSEDED (2026-12-09):** This spec is historical. Current behavior:
> PQC-only strict TLS/QUIC (aws-lc-rs, X25519MLKEM768 + SECP256R1MLKEM768,
> no classical fallback), blind wire relay (no cache/rewriting), Windows
> DNS-only mode plus optional MASQUE/Wintun VPN mode, Android DNS-only TUN.
> Authoritative sources: current source code, commits 8ada816/f75c5d3, and
> AGENTS.md. Do not implement from this document.


Tanggal: 2026-12-06. Status: **disetujui** (rancangan UI approved
m01000; dua [[Decision]] builder-check diputus m01043: config Android
= asset bawaan disalin, scope = Windows dulu/Android menyusul).
Konteks: core sudah stabil Tahap 1–7 (commit `f64361a`). Windows kini
CLI murni (`crates/mydns-windows/src/main.rs`: argumen config, cetak
stdout, butuh admin). Android punya `MyDnsService.kt` bare-bones
tanpa layar. Dokumen ini menentukan UI **kontrol + observasi** untuk
keduanya — bukan editor config.

## Pilihan stack

| Platform | Stack | Alasan |
|---|---|---|
| Windows | **ratatui + crossterm** (Rust, di `crates/mydns-windows`) | Satu binary, nol window system, cocok tool operator yang memang harus foreground karena DNS aktif hanya selama proses hidup |
| Android | **Kotlin + Jetpack Compose** (Activity tunggal) | Standar Android saat ini; `MyDnsService` + JNI yang sudah ada tidak perlu diganti |

Alternatif yang ditolak: tray icon Windows (proses latar persisten =
perilaku & risiko baru; user memilih TUI), GUI native (windows-rs/
WinUI/Electron — berat, non-goal), editor config di UI (scope
validasi + tulis file; config tetap TOML, diedit manual).

## Prinsip perilaku (Windows)

Keputusan sadar yang mengubah perilaku CLI lama: TUI membuka dalam
keadaan **STOPPED** — DNS sistem **belum** diubah. Core hanya berjalan
sesudah user menekan toggle:

- **S** — start/stop core. Urutan start sama persis dengan
  `plan_start` lama: catat DNS saat ini → set DNS ke 127.0.0.1 →
  start core; bila start gagal, DNS lama **direstore seketika**
  (rollback `main.rs:66-85` yang sudah ada). Stop: shutdown core
  dulu, restore DNS selalu (bahkan bila shutdown error).
  Setiap Start **memuat ulang config dari path** dan **merekam ulang
  DNS lama** — `start()` mengonsumsi `Config` (tidak `Clone`) dan
  DNS sistem bisa berubah saat core berhenti.
- **Q** / Ctrl-C — quit: stop bila running (restore DNS), lalu keluar.
  Dalam raw mode terminal, Ctrl-C tiba sebagai event tombol crossterm
  dan ditangani loop TUI yang sama.
- Deteksi interface default dilakukan **malas pada Start pertama**
  (bukan saat aplikasi dibuka); gagal → error di panel log, tetap
  STOPPED.
- Kegagalan config/DNS non-admin **tidak** mematikan aplikasi:
  error tampil di panel log, status tetap STOPPED, user bisa keluar
  normal. (CLI lama exit 1 — untuk TUI perilaku ini lebih berguna.)
  Argumen path config yang hilang tetap exit teks sebelum TUI dibuka
  (tidak ada yang bisa ditampilkan UI tanpanya).
- Butuh netizen: tetap butuh Administrator untuk set DNS + bind :53.

## Arsitektur Windows

Dua thread, satu runtime:

```
main thread ── ratatui event loop (crossterm poll, tick 250ms)
    │  perintah via mpsc: Start / Stop
    ▼
core thread ── tokio runtime: start() core, tunggu sinyal berhenti,
    │         shutdown(); pool Arc<Pool> tetap hidup di sini
    ▼
CoreHandle::pool_stats() → dibaca main thread tiap ~500ms
```

Perubahan core yang diperlukan (kecil, disengaja):

1. `CoreHandle` menyimpan clone `Arc<Pool>` dan mengekspos
   `pool_stats() -> Vec<EntryStats>` (struct `EntryStats` dengan
   label/attempts/successes/failures/unresolved/cooldown_active
   sudah ada sejak Tahap 5 di `crates/mydns-core/src/pool.rs:109`).
2. Log sink opsional: 14 `eprintln!` di core
   (`keepalive.rs:27,31`, `local_server.rs:106`, `pool.rs:226,293,299,321,415,421,427,430`,
   `upstream/doh.rs:41,98`, `upstream/dot.rs:53`) diganti macro
   `log!` yang menulis ke stderr **dan** — bila terdaftar — ke sink
   `Fn(String)` (disimpan `OnceLock`). Windows mendaftarkan sink
   sebelum Start pertama; sink mendorong baris ke ring buffer 200
   baris bersama. Tanpa sink, perilaku lama persis. `MYDNS_EXTRA_ROOT`
   dicatat saat start pertama sehingga masuk ring buffer dengan benar.

Layout layar (fullscreen alternate-screen):

```
MyDns · 127.0.0.1:53 · iface 18 · RUNNING
┌ Upstreams ─────────────────────────────────────────────┐
│ Doh 1.1.1.1:443    ok 12  fail 0   attempts 12         │
│ Dot 8.8.8.8:853    ok  3  fail 1   COOLDOWN            │
└────────────────────────────────────────────────────────┘
┌ Log ───────────────────────────────────────────────────┐
│ mydns: upstream Dot … failed: …                        │
│ mydns: DNS -> 127.0.0.1 on interface 18                │
└────────────────────────────────────────────────────────┘
 [S] start/stop   [Q] quit
```

File baru: `crates/mydns-windows/src/tui.rs` (layout + render +
event loop). `main.rs` menyusut jadi: parse argumen config
(sebelum TUI — error config tetap exit teks seperti sekarang),
bangun runtime core thread, jalankan TUI. Logika DNS di `dns.rs`
dan `plan.rs` dipakai ulang apa adanya.

## Android

- Satu Activity Compose: tombol Start/Stop, teks status
  (Running/Stopped), daftar upstream dari stats.
- Activity wajib alur consent standar: `VpnService.prepare()`
  sebelum `startService` (saat ini **belum ada Activity sama sekali**
  — komentar Manifest menyebut UI out-of-scope v1); consent ditolak
  → tetap di layar, service tidak dimulai.
- Config: `MyDnsService` sudah default ke `filesDir/config.toml`.
  [[Decision]] **diputus**: asset bawaan disalin ke `filesDir` saat
  pertama jalan (config bawaan: DoH `cloudflare-dns.com` 1.1.1.1:443 +
  DoT `dns.google` 8.8.8.8:853, bind `127.0.0.1:53` seperti
  `config.example.toml`).
- Start/stop memakai JNI yang sudah ada:
  `Java_com_mydns_MyDnsService_nativeStart/nativeStop`
  (`crates/mydns-android/src/lib.rs:110,128`).
- **Perubahan kecil**: tambah `nativeStats(): String` di JNI —
  satu baris per upstream `label|attempts|successes|failures|unresolved|cooldown`,
  diformat dari `Pool::stats()`; Activity mem-poll tiap 2 detik saat
  running. Polling langsung via JNI berfungsi karena state Rust
  (`STATE` di `crates/mydns-android/src/lib.rs:18`) proses-global —
  untuk itu `STATE` juga menyimpan `Arc<Pool>` (atau `CoreHandle`)
  di samping `JoinHandle`/stop sender yang ada. Format pipe
  disengaja: tanpa JSON dep baru.
- **Batas jujur**: folder `android/` saat ini hanya berisi
  `src/main` (Manifest + Kotlin) — belum ada Gradle build files,
  AGP, platform SDK, atau JDK di mesin ini. Fase Android meliputi
  penulisan kode Compose + Gradle files; build APK adalah
  [[Unverified]] sampai toolchain itu ada (target Rust arm64
  sendiri sudah terbukti Tahap 7). `.so` tetap dibangun dengan
  perintah NDK yang sudah tercatat.

## Non-goal

- Editor config / tambah-upstream dari UI (kedua platform).
- Tray icon, autostart, service persisten.
- Mengubah perilaku core selain dua perubahan kecil di atas.
- MASQUE (spike terisolasi, urusan terpisah setelah Tahap 1–5 —
  sudah dinyatakan scorecard; tidak disentuh dokumen ini).

## Verifikasi yang direncanakan

- Windows: non-admin tetap bisa dibuka; tekan S → error permission
  tampil, DNS tak berubah [[Observed]]; jalur admin diuji manual
  oleh user (langkah di scorecard Tahap 7) — TUI menampilkan
  RUNNING + attempted/success counters naik saat query masuk.
- Android: kode Compose ditulis; klaim build hanya sesudah APK
  benar-benar ter-build.
- Test otomatis: logika mapping `EntryStats → baris tampilan` dan
  format `nativeStats` sebagai unit test kecil di crate
  masing-masing; test lama 52/52 harus tetap hijau.
