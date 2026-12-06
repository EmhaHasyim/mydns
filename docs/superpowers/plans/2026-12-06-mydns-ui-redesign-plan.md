# Redesign UI MyDns (TUI + parser DNS bebas + mydns-dns.txt) — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use executing-plans to implement
> this plan inline in the current session. Steps use RED→GREEN TDD per task;
> commit after each task. User said "implementasikan" on 2026-12-06 —
> this counts as the execution go-ahead; do not stop for plan review.

**Goal:** Windows TUI dirombak (warna, tabel, panel Add DNS, status
STARTING), input DNS bebas terdeteksi otomatis dan tersimpan di
`mydns-dns.txt`, `config.toml` tidak pernah ditulis ulang.

**Architecture:** Parser murni di core (`parse_dns_url` +
`dns_url_for` + file list `load_dns_list`/`write_dns_list`) supaya
Android fase 2 memakai arti yang sama. Shell Windows membaca daftar
efektif (file bila ada, else TOML), men-seed file pada edit pertama,
dan TUI merender baris tabel terstruktur dengan stats di-join by index.

**Tech Stack:** Rust workspace, ratatui + crossterm (sudah ada),
tanpa dependensi baru. Parsing manual sejalan gaya `config.rs`.

**Spec:** docs/superpowers/specs/2026-12-06-mydns-ui-redesign-design.md
(commit 1d5426f).

## Global constraints (from spec, verbatim decisions)

- TOML dibiarkan apa adanya: port default TOML tetap 443 semua
  protokol; default per-protokol (DoT 853/DoQ 784/DoH 443/DoH3 443)
  hanya untuk parser bebas + `mydns-dns.txt`.
- Syarat `[[upstreams]]` di TOML tetap wajib (loader tidak berubah).
- Serialisasi kanonis: `scheme://host:port[/path][?sni=...]`, host
  asli, port selalu eksplisit, `?sni=` hanya bila sni ≠ host, path
  hanya DoH/DoH3. Skema kanonis: `https://`/`tls://`/`quic://`/`h3://`.
- Path pada DoT/DoQ: diterima, diabaikan, jadi `warnings`.
- Port eksplisit menang atas label awalan; label `doh3` diterima.
- Input ambigu (IP/hostname polos tanpa petunjuk) DITOLAK dengan
  contoh. Tidak pernah menebak.
- Komentar `#` di file DNS diabaikan saat baca, tidak ditulis balik.
- TAMPILAN saja yang tidak menghilangkan info: warna menambah
  teks status (●/■/◐), bukan menggantikan.
- Tanpa dependensi baru. Tanpa truecolor (warna ANSI dasar saja).

## Review Focus

1. Input `tls://8.8.8.8` (IP tanpa `?sni=`) → ditolak dengan contoh
   persis `?sni=`; tidak boleh lolos dengan SNI = IP.
2. Baris file DNS rusak saat Start → Start GAGAL fail-loud dengan
   nomor baris; tidak boleh diam-diam dibuang/ diperbarui.
3. Add pertama saat file belum ada tapi TOML punya 2 upstream →
   file hasil seed berisi KETIGA upstream (2 TOML kanonis + baru);
   tidak ada upstream hilang diam-diam.
4. Stats di-join by INDEX pool berjalan, bukan label: dua upstream
   dengan label sama (mis. dua DoH 1.1.1.1:443 port implisit) tidak
   boleh tertukar counternya.
5. `doh.tiar.app:8443/custom` → path disimpan `/custom` (bukan
   `/dns-query`); round-trip parse→kanonis→parse stabil untuk
   semua contoh spec.

## File structure

| File | Change |
|---|---|
| `crates/mydns-core/src/upstream/mod.rs` | + `ParseOutcome`, `parse_dns_url`, `dns_url_for`, `same_upstream` |
| `crates/mydns-core/src/config.rs` | + `load_dns_list`, `write_dns_list`, `dns_list_path` |
| `crates/mydns-core/tests/dns_url_check.rs` | baru: test parser + file list + round-trip |
| `crates/mydns-windows/src/tui.rs` | rombak: UiState +rows/starting/pending_restart, `upstream_rows`, `format_upstream_row`, draw tema, mode input Add, [A]/[Del]/[↑↓], timestamp log |
| `crates/mydns-windows/src/main.rs` | panggil list loader, seeding, override cfg.upstreams saat Start, Cmd::Add/Remove, status starting |
| `crates/mydns-windows/tests/dns_list_check.rs` | baru: penamaan path, efektif/seed (fungsi murni bila perlu) |
| `README.md` | seksi singkat fitur baru |

Interfaces dikunci:

```rust
// core upstream/mod.rs
pub struct ParseOutcome { pub cfg: UpstreamCfg, pub warnings: Vec<String> }
pub fn parse_dns_url(input: &str) -> Result<ParseOutcome, String>
pub fn dns_url_for(cfg: &UpstreamCfg) -> String
pub fn same_upstream(a: &UpstreamCfg, b: &UpstreamCfg) -> bool

// core config.rs
pub fn dns_list_path(config_path: &Path) -> std::path::PathBuf
pub fn load_dns_list(path: &Path) -> Result<Vec<UpstreamCfg>, CfgError> // file absen -> Ok(vec![])
pub fn write_dns_list(path: &Path, cfgs: &[UpstreamCfg]) -> Result<(), CfgError> // .tmp + rename

// windows tui.rs
pub enum Cmd { Start, Stop, Quit, Add(UpstreamCfg), Remove(usize) }
pub struct UiState { running, starting, iface, stats, rows: Vec<UpstreamCfg>,
                     pending_restart: bool, final_restore_error }
pub struct UpstreamRow { idx, proto, host, port, sni, ok, fail, attempts, state }
pub fn upstream_rows(entries: &[UpstreamCfg], stats: &[EntryStats], running: bool) -> Vec<UpstreamRow>
pub fn format_upstream_row(r: &UpstreamRow, width: usize, selected: bool) -> String
```

Catatan: `rows` harus `UpstreamCfg` dari crate core — bila boros
clone, terima apa adanya (cfg murah: string + Arc). `Add` membawa
cfg hasil parse dari TUI (TUI memanggil `parse_dns_url` untuk
pratinjau, jadi tidak parse dua kali di main).

---

### Task 1: Parser DNS bebas + serialisasi + same_upstream (core)

**Files:**
- Modify: `crates/mydns-core/src/upstream/mod.rs` (tambah di akhir, setelah `MINIMAL_QUERY`)
- Test: create `crates/mydns-core/tests/dns_url_check.rs`

- [ ] **Step 1: Tulis test gagal** — semua contoh spec + edge builder-check:

```rust
use mydns_core::upstream::{dns_url_for, parse_dns_url, same_upstream, Proto};

fn ok(input: &str) -> (Proto, String, u16, String, String) {
    let o = parse_dns_url(input).unwrap_or_else(|e| panic!("{input:?}: {e}"));
    (o.cfg.protocol, o.cfg.host.clone(), o.cfg.port, o.cfg.path.clone(), o.cfg.sni.clone())
}

#[test]
fn spec_examples() {
    assert_eq!(ok("quic://doh.tiar.app"), (Proto::Doq, "doh.tiar.app".into(), 784, "/dns-query".into(), "doh.tiar.app".into()));
    assert_eq!(ok("doh.tiar.app"), (Proto::Doh, "doh.tiar.app".into(), 443, "/dns-query".into(), "doh.tiar.app".into()));
    assert_eq!(ok("dot.tiar.app"), (Proto::Dot, "dot.tiar.app".into(), 853, "/dns-query".into(), "dot.tiar.app".into()));
    assert_eq!(ok("https://doh.tiar.app/dns-query"), (Proto::Doh, "doh.tiar.app".into(), 443, "/dns-query".into(), "doh.tiar.app".into()));
    assert_eq!(ok("doh.tiar.app:8443/custom"), (Proto::Doh, "doh.tiar.app".into(), 8443, "/custom".into(), "doh.tiar.app".into()));
    assert_eq!(ok("tls://8.8.8.8?sni=dns.google"), (Proto::Dot, "8.8.8.8".into(), 853, "/dns-query".into(), "dns.google".into()));
}

#[test]
fn rejected() {
    for bad in ["1.1.1.1", "dns://8.8.8.8", "doh.tiar.app?bogus=1",
                "tls://8.8.8.8", "", "doh.tiar.app:0", "doh.tiar.app:99999",
                "https://doh.tiar.app/x#frag", "udp://8.8.8.8"] {
        assert!(parse_dns_url(bad).is_err(), "{bad:?} harus ditolak");
    }
    // pesan IP harus menyebut contoh ?sni=
    let e = parse_dns_url("1.1.1.1").unwrap_err();
    assert!(e.contains("sni"), "{e}");
}

#[test]
fn precedence_and_labels() {
    // port menang atas label
    assert_eq!(ok("doh.host:853").0, Proto::Dot);
    assert_eq!(ok("doh3.host").0, Proto::Doh3);
    assert_eq!(ok("doh://doh.tiar.app").0, Proto::Doh);
    assert_eq!(ok("doq://doh.tiar.app").0, Proto::Doq);
    assert_eq!(ok("h3://doh.tiar.app").0, Proto::Doh3);
    // path DoQ -> warning, bukan error
    let o = parse_dns_url("quic://doh.tiar.app/dns-query").unwrap();
    assert_eq!(o.cfg.protocol, Proto::Doq);
    assert!(!o.warnings.is_empty());
}

#[test]
fn canonical_roundtrip() {
    for input in ["quic://doh.tiar.app", "doh.tiar.app", "dot.tiar.app",
                  "https://doh.tiar.app/dns-query", "doh.tiar.app:8443/custom",
                  "tls://8.8.8.8?sni=dns.google"] {
        let c1 = dns_url_for(&parse_dns_url(input).unwrap().cfg);
        let c2 = dns_url_for(&parse_dns_url(&c1).unwrap().cfg);
        assert_eq!(c1, c2, "round-trip {input:?} -> {c1:?}");
    }
    assert_eq!(dns_url_for(&parse_dns_url("quic://doh.tiar.app").unwrap().cfg), "quic://doh.tiar.app:784");
    assert_eq!(dns_url_for(&parse_dns_url("tls://8.8.8.8?sni=dns.google").unwrap().cfg), "tls://8.8.8.8:853?sni=dns.google");
    assert_eq!(dns_url_for(&parse_dns_url("doh.tiar.app").unwrap().cfg), "https://doh.tiar.app:443/dns-query");
}

#[test]
fn same_upstream_identity() {
    let a = parse_dns_url("doh.tiar.app").unwrap().cfg;
    let b = parse_dns_url("https://doh.tiar.app:443/dns-query").unwrap().cfg;
    assert!(same_upstream(&a, &b));
    let c = parse_dns_url("doh.tiar.app:8443/custom").unwrap().cfg;
    assert!(!same_upstream(&a, &c));
}
```

- [ ] **Step 2: Jalankan, konfirmasi gagal** — `cargo test -p mydns-core --test dns_url_check` → compile error (fungsi belum ada).

- [ ] **Step 3: Implementasi** di `upstream/mod.rs`. Algoritma persis spec:
  1. trim; kosong → Err.
  2. `#` di mana pun → Err ("fragment tidak didukung").
  3. Pisah `?query`: hanya key `sni` boleh ada (sekali); key lain → Err sebutkan namanya. Query kosong sesudah `?` → Err.
  4. Skema eksplisit bila mengandung `://`: https/doh→Doh, tls/dot→Dot,
     quic/doq→Doq, h3/doh3→Doh3; dns/udp/sdns/lainnya → Err
     "format tidak didukung: <skema>".
  5. Tanpa skema: pisah path pertama `/` (path hanya untuk Doh),
     lalu host:port. Port eksplisit valid → 853 Dot / 784 Doq /
     443 Doh / port lain Err contoh `tls://host:53`. Tanpa port:
     label pertama doh→Doh, dot→Dot, doq/quic→Doq, h3/doh3→Doh3;
     path ada → Doh; tidak ada → Err ambigu + contoh per bentuk.
     IPv6 tanpa skema ditolak (harus pakai skema `[::1]`).
  6. Host IPv6 dalam kurung siku valid di semua bentuk; serialisasi
     mengurungnya lagi.
  7. Path: Doh/Doh3 → path URL atau `/dns-query`; Dot/Doq → tidak
     dipakai, path non-kosong → warning "path ... diabaikan untuk X".
     `cfg.path` selalu terisi `/dns-query` default (sejalan TOML)
     agar `https_uri` tidak pernah kosong.
  8. SNI: sni query menang; hostname → host; IP literal tanpa
     sni query → Err contoh `doh://<ip>?sni=<nama>`.
  9. Host kosong/label kosong diawali `.` → Err. Port 0/>65535 → Err
     (parse gagal → Err di semua jalur).
  `dns_url_for`: skema kanonis + host (IPv6 dikurung) + `:port`
  selalu + path hanya Doh/Doh3 + `?sni=` hanya bila sni≠host.
  `same_upstream`: banding 5 field (protocol, host, port, path, sni).
  Konstruksi cfg: `addr` baru None, `root_store` kosong (pool mengisi),
  pola sama dengan `PendingUpstream::build`.

- [ ] **Step 4: Jalankan GREEN** — `cargo test -p mydns-core --test dns_url_check` PASS; lalu `cargo test -p mydns-core` tetap hijau.
- [ ] **Step 5: Commit** — `feat(core): free-form DNS parser + canonical serialization + file list helpers` (helpers file list di Task 2; commit Task 1 hanya parser).

### Task 2: File list mydns-dns.txt (core config.rs)

**Files:**
- Modify: `crates/mydns-core/src/config.rs`
- Test: tambah ke `crates/mydns-core/tests/dns_url_check.rs`

- [ ] **Step 1: Test gagal** — tempdir manual (std::env::temp_dir +
  nama unik pakai pid): tulis 2 URL + komentar + baris kosong →
  `load_dns_list` = 2 cfg benar; baris ke-2 rusak → Err sebut baris 2;
  file absen → Ok kosong; `write_dns_list` lalu baca ulang = sama;
  `dns_list_path("a/b/config.toml")` = `a/b/mydns-dns.txt`;
  `dns_list_path("config.toml")` = `mydns-dns.txt`.
- [ ] **Step 2: Jalankan gagal.**
- [ ] **Step 3: Implementasi** —
  `load_dns_list`: absen → Ok(vec![]); baca lines, skip kosong dan
  diawali `#` (setelah trim), parse tiap baris via `parse_dns_url`,
  error → `CfgError::Parse(line_no, ...)`. Warnings dari parse
  file diabaikan (path DoQ di file tidak fatal; Round-trip kanonis
  tidak pernah menghasilkan warning).
  `write_dns_list`: tulis `dns_url_for` tiap cfg + `\n` ke
  `<path>.tmp` (PathBuf + extension "tmp" via push_str pada
  OsString), lalu rename ke path. Gagal → `CfgError::Io`.
  `dns_list_path`: parent dir + file_name diganti `mydns-dns.txt`
  (parent None → path relatif polos).
- [ ] **Step 4: GREEN + full core test.**
- [ ] **Step 5: Commit** — `feat(core): mydns-dns.txt load/write (comments ignored, atomic rename)`.

### Task 3: Baris tabel murni (tui.rs)

**Files:**
- Modify: `crates/mydns-windows/src/tui.rs`
- Test: unit test inline existing `mod tests` (pola lama)

- [ ] **Step 1: Test gagal** untuk `upstream_rows` + `format_upstream_row`:
  - stopped: stats kosong → ok/fail 0, state "—".
  - running+cooldown: row cocok indeks; state ◐.
  - unresolved → ✗.
  - width sempit (< 60): SNI hilang, tidak ada kata terpotong di
    tengah (assert tidak mengandung sni bila width kecil).
  - running tapi baris melebihi stats (edit sejak start): baris
    ekstra ok/fail 0 state "—".
- [ ] **Step 2: Jalankan gagal.**
- [ ] **Step 3: Implementasi**:

```rust
pub struct UpstreamRow {
    pub idx: usize, pub proto: String, pub host: String, pub port: u16,
    pub sni: String, pub ok: u64, pub fail: u64, pub attempts: u64,
    pub state: char, // ● sehat, ◐ cooldown, ✗ unresolved, — tanpa stats
}
pub fn upstream_rows(entries: &[UpstreamCfg], stats: &[EntryStats], running: bool) -> Vec<UpstreamRow>
pub fn format_upstream_row(r: &UpstreamRow, width: usize, selected: bool) -> String
```

  Join by index hanya saat `running && idx < stats.len()`.
  State: unresolved→'✗', cooldown→'◐', attempts>0→'●', else '—'.
  Format: `1  DOH   doh.tiar.app     443  sni…  ok=12 fail=0  ●`
  pola lama ok=/fail= dipertahankan agar ter-scan; seleksi
  ditandai `>` di kolom 0. Kolom SNI hanya bila sni≠host dan
  width≥60; Rate (`ok%`) hanya bila attempts>0 dan width≥72.

- [ ] **Step 4: GREEN** — `cargo test -p mydns-windows tui`.
- [ ] **Step 5: Commit** — `feat(windows): structured upstream rows joined by pool index`.

### Task 4: Rombak TUI (tema, layout, Add panel, status STARTING)

**Files:**
- Modify: `crates/mydns-windows/src/tui.rs` (`UiState`, `Cmd`, `draw`, `run`)
- relying on Task 3 rows. Tanpa net-new pure logic selain render → test cukup: compile + existing tests + manual verification dicatat di ledger.

- [ ] **Step 1: UiState/Cmd baru:**

```rust
pub enum Cmd { Start, Stop, Quit, Add(UpstreamCfg), Remove(usize) }
pub struct UiState {
    pub running: bool, pub starting: bool, pub iface: Option<u32>,
    pub stats: Vec<EntryStats>, pub rows: Vec<UpstreamCfg>,
    pub pending_restart: bool, pub final_restore_error: Option<String>,
}
```

- [ ] **Step 2: draw() ulang** — header berbingkai:
  `MyDns | ● RUNNING (hijau) / ■ STOPPED / ◐ STARTING (kuning) |
  bind | iface N | ↑ok ↓fail` (total counters bila running).
  Panel Upstreams judul "Upstreams" + suffix ` (berlaku saat
  restart)` bila pending_restart. Baris via `format_upstream_row`
  dengan seleksi lokal. Panel Add DNS hanya render saat mode
  input aktif (state lokal di run loop: `input: Option<String>`,
  `selected: usize`).
  Panel Log: baris mengandung "failed"/"FAILED"/"error" → Style
  merah; sisanya default; timestamp ditambahkan di push_log
  sink... (timestamp di main sink, bukan di sini — lihat Task 5).
  Wrap via Paragraph `Wrap { trim: false }`.
  Footer dua mode: normal `[S] start/stop [A] add DNS [Del] remove
  [↑↓] select [Q] quit`; input `[Enter] simpan [Esc] batal`.
  Palet: hijau RUNNING, kuning STARTING/cooldown, merah error,
  cyan seleksi/input aktif, abu metadata — hanya `Style`/`Color`
  ANSI dasar ratatui.

- [ ] **Step 3: event loop mode input** — normal: S→Start/Stop
  (cek running||starting), A→masuk mode input (input kosong),
  Del→Cmd::Remove(selected) bila rows tak kosong, ↑/↓ (KeyCode::Up/Down)
  pindah selected (clamp), Q/Ctrl-C Quit.
  Mode input: Char→push, Backspace→pop, Enter→parse; sukses dan
  bukan duplikat (cek `same_upstream` vs ui.rows) → Cmd::Add(cfg),
  keluar mode; gagal/duplikat → tetap di mode, pesan error di
  panel (state lokal `input_err: String`). Esc→keluar tanpa kirim.
  Pratinjau live: parse input saat ini tiap frame (murni, murah);
  tampilkan `✓ DOH · 443 · /dns-query · SNI …` + warnings, atau
  `✗ <error>`. Saat running, tambah suffix `tersimpan — berlaku
  saat Start berikutnya` pada hasil sukses.
  Cursor: `f.set_cursor_position` di akhir input + hint `Enter ↵`.
  selected di-clamp ulang tiap frame terhadap ui.rows.len().

- [ ] **Step 4: GREEN** — `cargo test -p mydns-windows` + clippy.
- [ ] **Step 5: Commit** — `feat(windows): TUI overhaul — theme, table, Add DNS input mode, STARTING status`.

### Task 5: Integrasi main.rs (loader, seeding, Add/Remove, starting)

**Files:**
- Modify: `crates/mydns-windows/src/main.rs`
- Test: manual + `cargo test --workspace`; path naming sudah diuji Task 2.

- [ ] **Step 1: Sink timestamp** — closure sink di main:
  `push_log(&ring2, format!("{} {line}", now_hms()))` dengan helper
  lokal `fn now_hms() -> String` pakai `std::time::SystemTime`
  → detik sejak epoch → konversi manual hh:mm:ss UTC+offset lokal
  tidak akurat; terima UTC, atau potong: gunakan format dari
  `SystemTime` durasi lalu `{:02}:{:02}:{:02}` dari
  secs%86400 (UTC). Cukup helper 6 baris, tanpa crate waktu baru.
  (Log shell lama tanpa timestamp tetap apa adanya.)

- [ ] **Step 2: Daftar efektif awal** — setelah preload bind:
  muat cfg TOML sekali untuk rows awal: bila
  `load_dns_list(dns_path)` Ok non-kosong → rows = itu; bila Err →
  log merah "mydns-dns.txt baris N: …" dan rows = TOML (Start akan
  gagal fail-loud nanti; UI tetap terbuka). Bila kosong/absen →
  rows = cfg.upstreams TOML. Set `ui.rows`. Bila TOML error →
  rows kosong (perilaku lama: header error saja).

- [ ] **Step 3: Start memakai daftar efektif** — di
  `start_sequence`: setelah `config::load`, muat file list:
  Ok non-kosong → `cfg.upstreams = list` (parse error file →
  `Err(format!("mydns-dns.txt: {e}"))` SEBELUM iface detect,
  supaya gagal = STOPPED + log merah, tidak menyentuh DNS);
  Ok kosong → pakai TOML. Sukses start → `pending_restart=false`,
  `stats` terisi seperti lama. Sebelum mulai: `ui.starting=true`;
  di semua jalur keluar (Ok/Err): `ui.starting=false`.

- [ ] **Step 4: Cmd::Add/Remove di core thread** —
  Add(cfg): bila `same_upstream` vs rows → log "sudah ada" (UI
  sudah mencegah; jaring pengaman). rows.push(cfg.clone-ish);
  `write_dns_list(dns_path, &rows)`; gagal tulis → log error DAN
  rows dipulihkan (pop) agar UI tidak berbohong; sukses →
  `pending_restart = running`; log `tersimpan: <kanonis>`.
  Remove(idx): bounds-check; simpan cfg terhapus; rows.remove;
  tulis file (bersih = kosong ditulis, Start berikut fallback
  TOML); gagal → insert kembali di idx + log; sukses →
  pending_restart=running; log `dihapus: <kanonis>`.
  `UpstreamCfg` tidak Clone (Arc di dalamnya bisa clone manual):
  tambah `fn clone_cfg(c:&UpstreamCfg)->UpstreamCfg` lokal yang
  menyalin 5 field + Arc baru — atau terima `Vec<UpstreamCfg>`
  dimiliki core thread dan TUI hanya terima rows... TIDAK: TUI
  butuh rows untuk render. Pakai helper clone lokal di main.rs
  (10 baris), root_store Arc clone, addr Arc BARU (hasil resolve
  lama tidak dibawa — benar untuk daftar start-berikutnya).

- [ ] **Step 5: GREEN** — `cargo test --workspace`, clippy `-D warnings`.
- [ ] **Step 6: Commit** — `feat(windows): wire effective DNS list, seeding on first edit, Add/Remove commands`.

### Task 6: Verifikasi + README

- [ ] **Step 1:** `cargo test --workspace` hijau; `cargo clippy --workspace --all-targets -- -D warnings` bersih.
- [ ] **Step 2: Manual non-admin** (jalankan binary di terminal
  asli via `cargo run -p mydns-windows -- <cfg contoh>` bila TTY
  tersedia di sesi; bila tidak, catat di ledger sebagai
  [[Skipped]] dengan alasan): TUI STOPPED; A → ketik
  `quic://doh.tiar.app` → pratinjau `✓ DOQ · 784`; Enter →
  `mydns-dns.txt` satu baris `quic://doh.tiar.app:784`; seed check:
  config contoh dengan 2 upstream TOML → setelah Add pertama file
  berisi 3 baris; S → error permission merah di Log, tetap
  STOPPED; Q keluar bersih terminal pulih.
- [ ] **Step 3: README** — seksi pendek: Add/Delete DNS di TUI,
  format bebas yang diterima, file `mydns-dns.txt`, config.toml
  tidak pernah ditulis ulang. Pola seksi yang ada.
- [ ] **Step 4: Commit** — `docs: README — free-form DNS input via TUI, mydns-dns.txt`.

## Self-check (writing-plans)

1. Spec coverage: parser ✓ T1; file + seeding ✓ T2+T5; tabel+join ✓
   T3; tema/layout/Add/STARTING ✓ T4; integrasi ✓ T5; verif ✓ T6.
   Reorder skip ✓ (tidak ada tugas). TOML-default tak berubah ✓
   (tidak menyentuh PendingUpstream::build). [[upstreams]] wajib ✓.
2. Langkah ambigu: alfabet algoritma parser di T1 Step 3 cukup
   spesifik (urutan deteksi); clone_cfg di T5 Step 4 diselesaikan
   eksplisit. Timestamp UTC diterima.
3. Tipe konsisten: ParseOutcome/dns_url_for/same_upstream sama di
   T1/T2/T4/T5. Cmd::Add(UpstreamCfg) sama T4/T5.
4. Review Focus: #1 T1 test tls://8.8.8.8 rejected ✓; #2 T5 Step3
   gagal sebelum detect iface ✓ (perlu test? jalur file-ior di
   main tidak teruji otomatis — dicatat manual T6); #3 T2 test
   write 2 cfg lalu tambah 1 manual di T6 manual check (seed
   logic di main; fungsi murenya load/write di T2); #4 T3 join by
   index + test label-sama tidak tertukar (tambah assert: stats
   beda per index, rows beda host) ✓ T3; #5 T1 roundtrip ✓.
5. Ukuran plan ~seukuran spec — dapat diterima.
