# Rencana implementasi UI MyDns — Windows dulu

Tanggal: 2026-12-06. Sumber: `docs/superpowers/specs/2026-12-06-mydns-ui-design.md`
(commit `c78637a`, disetujui + builder-check resolved). Scope fase ini:
**Windows saja** (Android menyusul sebagai paket terpisah, [[Decision]]
m01043). MASQUE tidak disentuh.

## Prinsip pengaman (tak boleh dilanggar rencana ini)

- Urutan start/stop persis `plan.rs` lama: record → set DNS → start
  core; gagal start → restore DNS seketika. Stop: shutdown core dulu,
  restore DNS **selalu**.
- TUI membuka STOPPED; DNS sistem tak disentuh sebelum Start.
- Setiap Start memuat ulang config dari path (`config::load`, karena
  `start()` mengonsumsi `Config`) dan merekam ulang DNS lama.
- Core tetap bisa hidup tanpa UI: perubahan core bersifat aditif
  (sink opsional, `pool_stats()` baru) — 52 test lama harus hijau.

## Tugas 1 — Core: `CoreHandle::pool_stats()`

File: `crates/mydns-core/src/lib.rs`, `crates/mydns-core/src/pool.rs`.

- `Pool::stats()` sudah ada (`pool.rs:356`) →
  `Vec<EntryStats> { label, attempts, successes, failures, unresolved,
  cooldown_active }` (`pool.rs:109`).
- Tambah field `pool: Arc<Pool>` di `CoreHandle`; set di `start()`
  dari clone yang sudah dibuat di sana; method publik
  `pub fn pool_stats(&self) -> Vec<EntryStats> { self.pool.stats() }`.

Test: unit kecil di `crates/mydns-core/tests/` — build handle lewat
`start()` dengan config bind `127.0.0.1:0` + upstream IP-literal,
assert `pool_stats()` panjangnya == jumlah upstream sebelum shutdown.

## Tugas 2 — Core: log sink opsional

File: `crates/mydns-core/src/lib.rs` (definisi), 5 file pemakai.

- `pub static LOG_SINK: std::sync::OnceLock<Arc<dyn Fn(String) + Send + Sync>>`
  + `pub fn set_log_sink(f: impl Fn(String) + Send + Sync + 'static)`.
- Macro internal `crate::log!`:
  `eprintln!(...)` tetap jalan; bila sink terdaftar, format string
  diformat **sekali** dan didorong ke sink.
- Ganti 14 titik ( [[Observed]] grep): `keepalive.rs:27,31`,
  `local_server.rs:106`, `pool.rs:226,293,299,321,415,421,427,430`,
  `upstream/doh.rs:41,98`, `upstream/dot.rs:53`.
- Tanpa sink terdaftar perilaku lama persis (semua test lama tetap).

Test: unit kecil — daftar sink yang menangkap ke `Mutex<Vec<String>>`,
picu satu log (mis. lewat jalur saturasi mustahil dari luar; pakai
jalur `pool.rs` failures lewat test e2e yang sudah ada pola fake
server-nya), assert baris tertangkap **dan** stderr tak berubah
(cukup assert sink; stderr tak bisa diassert tanpa harness).

## Tugas 3 — Windows: deps + `tui.rs` (render murni)

File: `crates/mydns-windows/Cargo.toml`, `crates/mydns-windows/src/tui.rs`
(barui), `crates/mydns-windows/src/lib.rs` (export modul bila perlu).

- Tambah `ratatui = "0.29"` + `crossterm = "0.28"` (versi stabil
  terpasang; `cargo tree` verifikasi, tanpa dep transitif liar).
- `frame_upstreams(stats: &[EntryStats], running: bool) -> String`
  — fungsi murni: satu baris per upstream
  `label  ok=N fail=M attempts=K [COOLDOWN|UNRESOLVED]`, kosong →
  `(no upstreams)`. **Inilah unit yang ditest** (ponytail: logika
  non-trivial dapat satu check runnable).
- Layout fullscreen: header (bind addr + iface + RUNNING/STOPPED),
  panel Upstreams, panel Log (ring buffer 200 baris, tampilkan
  ekor), footer `[S] start/stop  [Q] quit`.

Test: unit test `frame_upstreams` di modul yang sama (2 kasus:
running dengan cooldown; stopped kosong).

## Tugas 4 — Windows: event loop + wiring core thread

File: `crates/mydns-windows/src/main.rs` (tulis ulang tipis),
`crates/mydns-windows/src/tui.rs` (loop).

- `main`: parse argumen path config (hilang → pesan teks + exit 1,
  seperti sekarang). Daftarkan log sink (closure mendorong ke
  `Arc<Mutex<VecDeque<String>>>` 200 baris). Masuk raw mode +
  alternate screen; restore terminal pada **semua** jalur keluar
  (termasuk panic — pakai guard kecil/drop).
- Event loop: `crossterm::event::poll(250ms)`; kunci `s` → kirim
  perintah ke core thread via `std::sync::mpsc`; `q` / Ctrl-C →
  quit sequence. Render dari snapshot: status bersama
  (`Arc<Mutex<UiState>>`: running/stopped/error terakhir) +
  `Pool::stats()` bila handle ada + ring buffer log.
- Core thread: `tokio::runtime::Builder::new_multi_thread()
  .enable_all().build()`; loop terima perintah:
  - **Start**: jalan persis urutan `plan_start` lama (deteksi iface
    malas di Start pertama, catat DNS, set DNS, `mydns_core::start`
    dengan config hasil `config::load(path)` segar); gagal di titik
    mana pun → restore DNS lama bila sudah diset, tulis error ke
    log + `UiState.error`, tetap STOPPED.
  - **Stop**: `handle.shutdown().await` lalu `restore_dns` **selalu**
    (error restore → log menonjol + instruksi reset manual, seperti
    `main.rs` lama).
  - **Quit**: bila running, lakukan Stop; restore terminal; keluar.
- `dns.rs`/`plan.rs` dipakai ulang apa adanya. `println!` lama di
  `main.rs` pindah ke ring buffer (sink Windows), bukan stdout
  (stdout kini milik ratatui).

Test: tidak ada test otomatis untuk loop interaktif (tak ada harness
terminal di mesin ini) — verifikasi = Tugas 5. Unit test hanya untuk
`frame_upstreams` (Tugas 3) sesuai aturan ponytail.

## Tugas 5 — Verifikasi Windows

- `cargo test --workspace` (52 lama + baru) hijau;
  `cargo clippy --workspace --all-targets -- -D warnings` bersih.
- Build release: `cargo build --release -p mydns-windows`.
- Jalan non-admin: buka TUI, tekan `s` → panel log menampilkan error
  permission `Set-DnsClientServerAddress`, status tetap STOPPED,
  DNS sistem [[Observed]] tak berubah (cek
  `Get-DnsClientServerAddress`), `q` keluar bersih.
- Jalur admin [[Unverified]] dari sini: langkah manual user di
  scorecard Tahap 7 (elevated PowerShell → `s` → `nslookup` →
  `s`/`q` → DNS pulih). TUI menampilkan RUNNING + counter naik.

## Tugas 6 — Commit

Satu commit: `feat: ratatui TUI for Windows (control+observe; core pool_stats + log sink)`.
Push ke `origin main` seperti `c78637a`.

## Di luar scope (paket Android menyusul)

Compose Activity + consent `VpnService.prepare()`, `nativeStats()`
JNI (STATE menyimpan `Arc<Pool>`), asset `config.toml` disalin ke
`filesDir`, Gradle files. Build APK [[Unverified]] sampai toolchain
JDK/SDK/AGP ada di mesin.
