# Refactor Konsistensi 2026-12-07 — Desain Singkat

> **SUPERSEDED (2026-12-09):** This spec is historical. Current behavior:
> PQC-only strict TLS/QUIC (aws-lc-rs, X25519MLKEM768 + SECP256R1MLKEM768,
> no classical fallback), blind wire relay (no cache/rewriting), Windows
> DNS-only mode plus optional MASQUE/Wintun VPN mode, Android DNS-only TUN.
> Authoritative sources: current source code, commits 8ada816/f75c5d3, and
> AGENTS.md. Do not implement from this document.


> **Tujuan:** membuat codebase konsisten, mudah dibaca AI agent berikutnya, mengikuti best practice dan optimal, tanpa dead code — **tanpa mengubah perilaku runtime**.

## Konteks (terverifikasi dari kode)

- `cargo clippy --workspace --all-targets -- -D warnings` bersih; `cargo test --workspace` hijau; `clippy -W dead_code` bersih.
- Dead code yang ditemukan & dihapus: `crates/mydns-core/src/pem.rs:pkcs8_key` (hanya dipakai `tests/common/mod.rs`), `Pool::negotiated_groups` + `examples/smoke_public.rs`, `DoqUpstream::connection_closed_reason`, `tui::{upstream_lines, format_upstream_row}`, `nativeEffectiveUpstreams`/`nativeSaveDnsList`, cabang dead di `normalize_host`, unused imports/XML resources Android, serta dead helper `stats()` di `render.rs`.
- `Pool::stats_summary` terpakai di `keepalive.rs` dan dipertahankan.
- Dua monolit: `crates/mydns-windows/src/tui.rs` (1.702 baris; test unit mulai baris 1330) dan `android/.../MainActivity.kt` (1.769 baris, satu `Activity` raksasa).
- `README.md` basi: mengklaim "silent fallback to classical groups" dan "Android TUN never read traffic-wise", padahal kode sudah PQC-only strict (`pq.rs`, commit `8ada816`) dan TUN Android fungsional (commit `fdf85df`). `AGENTS.md` sudah benar.
- UI publik yang dipakai `main.rs`: `tui::{Cmd, SharedUi, LogRing, new_log_ring, push_log, run}` — seam ini tidak boleh berubah.

## Pendekatan yang Dipilih — A: Split mengikuti seam yang sudah ada

Pindahkan kode secara verbatim per kelompok fungsi yang kohesif; tidak ada logika baru, tidak ada signature publik baru.

### 1. `crates/mydns-windows/src/tui.rs` → modul

Folder `crates/mydns-windows/src/tui/` dengan file:

| File | Isi (pindah verbatim) |
|---|---|
| `mod.rs` | `Cmd`, `UiState`, `SharedUi`, `LogRing`/`new_log_ring`/`push_log`, `TermGuard`, `run`, deklarasi submodul + re-export |
| `input.rs` | `InputMode` + impl, `window_selection`, `input_window`, clipboard (dua varian cfg Windows/non-Windows) |
| `theme.rs` | konstanta warna + fungsi style (`base/panel/input/muted/...`) |
| `rows.rs` | `UpstreamRow`, `upstream_rows`, `proto_label`, `TableCols`/`table_cols`, `format_upstream_header`, `format_upstream_row*`, `upstream_lines`, `short_pq_label`, `truncate_cell` |
| `render.rs` | `header_lines`, `preview_line`, `log_line_style`, `footer_text`, `draw`, `ViewState` |

Test unit di bagian bawah `tui.rs` (baris 1330–akhir) ikut pindah ke file sesuai kelompoknya (mis. test `InputMode` → `input.rs`), tetap di dalam `#[cfg(test)]`. Import di `main.rs` tidak berubah (re-export dari `mod.rs`).

### 2. `MainActivity.kt` → file per tanggung jawab (package sama)

`MainActivity` tetap satu `Activity` (manifest tidak berubah), tetapi method dikelompokkan:

| File | Isi |
|---|---|
| `MainActivity.kt` | lifecycle (`onCreate/onResume/onPause/onDestroy/onActivityResult`), builder section, polling, `onToggle` |
| `UiHelpers.kt` | helper gambar/view & `createModalDialog`: `color`, `dp`, `tintedIcon`, `roundedBox`, `alphaBox`, `rippleBox`, `modalWidthPx`, `applyDarkSystemBars`, `statChip`, `rowIconBtn` |
| `AddUpstreamDialog.kt` | `showAddUpstreamDialog` |
| `RemoveUpstreamDialog.kt` | `showRemoveUpstreamDialog` |
| `LogsDialog.kt` | `showLogsDialog`, `renderLogsIntoModal`, `latestErrorSignature` |

Catatan: Kotlin file-level functions / internal helpers dalam package yang sama; tidak ada perubahan `AndroidManifest.xml`, tidak ada AndroidX/Compose.

### 3. `crates/mydns-core/src/pem.rs`

Hapus `pkcs8_key` dan test-nya. Perbaiki `tests/common/mod.rs` yang memakainya (pakai jalur lain yang sudah ada atau helper lokal di test).

### 4. `README.md` (+ cek dokumen lain)

- Paragraf awal: ganti klaim fallback klasik dengan PQC-only strict seperti `AGENTS.md`.
- QUIC: selaraskan dengan `quic.rs` + `AGENTS.md` (DoQ/DoH3 melaporkan grup ternegosiasi lewat fitur `__rustls-post-quantum-test`).
- Platform notes Android: TUN DNS-only hidup (`fd00::2` interface, `fd00::3` DNS, core di `[::1]:15353`); sebut perbedaan single-upstream (`mydns-profiles.txt` + `mydns-dns.txt`) vs failover Windows.
- Cek `AGENTS.md`, `DESIGN.md`, `colors.xml`, `config.example.toml`, `android/README-ANDROID.md` untuk klaim/path usang (`tui.rs` → `tui/`). Dokumen historis sebelum 2026-12-07 di `docs/superpowers/` **tidak** diubah.

## Non-tujuan

- Tidak mengubah perilaku: urutan failover, format config, keybinding TUI, layout Android, teks UI.
- Tidak menambah dependency, tidak ada abstraksi baru (ViewModel, state class, repository).
- Tidak menyentuh invariants di `AGENTS.md` (PQC-only, blind relay, config-ordered failover, `crate::log!`, larangan cache).

## Verifikasi

- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace`
- Gradle: compile Android (`gradlew assembleDebug` di `android/`) bila lingkungan memungkinkan; **laporkan sebagai unverified** bila tidak jalan.
- Runtime elevated Windows (swap DNS + bind :53) dan device Android **tidak** diverifikasi — dilaporkan jujur.
- Perubahan ditinggalkan **uncommitted** untuk review pengguna, kecuali diminta commit per langkah.

## Alternatif yang ditolak

- **B Konservatif** (hanya README + dead code): monolit tetap — ditolak karena pengguna memilih cakupan penuh.
- **C Restrukturisasi total** (state class baru/ViewModel): diff terbesar, risiko ubah perilaku — ditolak.
