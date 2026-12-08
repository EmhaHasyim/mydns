# Refactor Konsistensi — Rencana Implementasi

> **Untuk AI agent pelaksana:** kerjakan tugas per tugas secara berurutan. Langkah memakai checkbox `- [ ]` untuk pelacakan. Setiap tugas berakhir dengan verifikasi yang bisa dijalankan.

**Tujuan:** pecah dua monolit mengikuti seam yang ada, hapus satu-satunya dead code terbukti, selaraskan README/dokumen — tanpa mengubah perilaku runtime.

**Arsitektur:** pindah kode verbatim per kelompok kohesif. `tui.rs` → folder modul `tui/`; `MainActivity.kt` → file Kotlin per tanggung jawab dalam package yang sama; signature publik tidak berubah.

**Tech stack:** Rust workspace (tokio, ratatui, crossterm), Kotlin Android Views (tanpa AndroidX/Compose), Gradle.

**Spec:** `docs/superpowers/specs/2026-12-07-refactor-consistency-design.md`

## Global constraints

- Tanpa mengubah perilaku: urutan failover, format `config.toml`/`mydns-dns.txt`, keybinding, layout, teks UI — identik sebelum/sesudah.
- Tanpa dependency baru. Tanpa abstraksi baru.
- Invariants `AGENTS.md` tidak berubah: PQC-only (`pq.rs`), blind wire relay (`dns_wire`), `crate::log!` di core. `mydns-core` bebas serde/toml/json/base64/hickory/rustls-pemfile.
- Import publik `tui::{Cmd, SharedUi, LogRing, new_log_ring, push_log, run}` dari `crates/mydns-windows/src/main.rs` tetap valid (via re-export).
- Perubahan ditinggalkan uncommitted untuk review.

## Review focus

- Test `InputMode` pindah file tanpa kehilangan satu pun kasus (cursor edit, delete word, select-all, window scroll).
- `draw()` tidak berubah output untuk layout lebar/sempit (test `draw_renders_..._without_panic` + snapshot baris di test yang ada).
- `pkcs8_key` dihapus beserta testnya; `tests/common/mod.rs` tetap kompilasi untuk semua test yang memakai helper TLS.
- README tidak lagi mengklaim fallback klasik atau TUN mati; klaim baru cocok dengan `pq.rs` dan `MyDnsService.kt`.

---

### Tugas 1: Hapus dead code `pem::pkcs8_key`

**File:**
- Ubah: `crates/mydns-core/src/pem.rs` (hapus fungsi + test-nya)
- Ubah: `crates/mydns-core/tests/common/mod.rs` (pengguna satu-satunya)

- [x] **Langkah 1:** Di `pem.rs`, hapus fungsi `pkcs8_key` (baris ~22–31) dan test yang khusus mengujinya.
- [x] **Langkah 2:** Di `tests/common/mod.rs:27`, ganti `pem::pkcs8_key(&key_pem).expect(...)` dengan pemuatan key dari fixture yang sudah ada di file itu / jalur rustls yang sama seperti `load_test_cert_key` saat ini — tanpa menambah dependency.
- [x] **Langkah 3:** Jalankan `cargo test --workspace` dan `cargo clippy --workspace --all-targets -- -D warnings`. Harus hijau.

### Tugas 2: Selaraskan README dan dokumen

**File:**
- Ubah: `README.md`
- Cek & ubah bila terbukti salah: `AGENTS.md`, `DESIGN.md`, `colors.xml`, `config.example.toml`, `android/README-ANDROID.md`

- [x] **Langkah 1:** Paragraf awal README: "silent fallback to classical groups" → PQC-only strict (hanya X25519MLKEM768 & SECP256R1MLKEM768; upstream klasik-only gagal handshake), selaras `crates/mydns-core/src/pq.rs` dan `AGENTS.md`.
- [x] **Langkah 2:** Platform notes Android: TUN deskriptor kini dibaca — DNS-only (`fd00::2` interface, DNS `fd00::3`, core `[::1]:15353`, forward UDP/TCP ke `ANDROID_BIND`); sebut Android single selected upstream vs failover Windows.
- [x] **Langkah 3:** QUIC: selaraskan catatan negotiated group (`quic.rs` + `__rustls-post-quantum-test`).
- [x] **Langkah 4:** Grep dokumen lain untuk klaim/path usang (`tui.rs`, `mydns-windows config.toml`, `x86_64` NDK build) dan perbaiki yang terbukti salah dari kode. Spec historis lama tidak diubah.

### Tugas 3: Pecah `tui.rs` menjadi modul

**File:**
- Hapus: `crates/mydns-windows/src/tui.rs`
- Buat: `crates/mydns-windows/src/tui/mod.rs`, `input.rs`, `theme.rs`, `rows.rs`, `render.rs`
- Tidak berubah: `crates/mydns-windows/src/main.rs` (import lewat re-export)

Isi per file (verbatim dari `tui.rs` saat ini):

- `mod.rs`: `Cmd`, `UiState`, `SharedUi`, `LogRing`, `new_log_ring`, `push_log`, `TermGuard`, `run`, deklarasi `pub mod input/theme/rows/render` sesuai kebutuhan + re-export item yang dipakai `main.rs` dan antar-modul.
- `input.rs`: `InputMode` + seluruh `impl` (insert/backspace/delete_word_back/select_all/dll.), `input_window`, `window_selection`, kedua varian `clipboard_text` (cfg Windows & non-Windows).
- `theme.rs`: konstanta `BG/PANEL/PANEL_BORDER/INPUT_BG/TEXT/MUTED/ACCENT/WARN/ERROR` dan fungsi style `base/panel/input/muted/muted_panel/muted_input`.
- `rows.rs`: `UpstreamRow`, `upstream_rows`, `proto_label`, `TableCols`, `table_cols`, `format_upstream_header`, `format_upstream_row_with_sni`, `format_upstream_row`, `upstream_lines`, `short_pq_label`, `truncate_cell`.
- `render.rs`: `ViewState`, `header_lines`, `preview_line`, `log_line_style`, `footer_text`, `draw`.

- [x] **Langkah 1:** Baca `tui.rs` penuh; buat kelima file dengan isi verbatim sesuai pemetaan di atas dan `use` antar-modul seminimal mungkin supaya kompilasi.
- [x] **Langkah 2:** Pindahkan test unit (mulai `#[cfg(test)] mod tests`, ~baris 1330) ke file pemiliknya (`InputMode` → `input.rs`, rows → `rows.rs`, draw/log style → `render.rs`).
- [x] **Langkah 3:** Jalankan `cargo clippy --workspace --all-targets -- -D warnings` dan `cargo test --workspace`.
- [x] **Langkah 4:** Hapus helper legacy tak terpakai dan deduplikasi mutasi/lock Windows shell.

### Tugas 4: Pecah `MainActivity.kt` & perbaikan lanjutan Android

**File:**
- Ubah: `android/app/src/main/java/com/mydns/MainActivity.kt`, `MyDnsService.kt`
- Buat: `android/app/src/main/java/com/mydns/UiHelpers.kt`, `AddUpstreamDialog.kt`, `RemoveUpstreamDialog.kt`, `LogsDialog.kt`

- [x] **Langkah 1:** Baca `MainActivity.kt` penuh dan tandai batas dialog serta helper view.
- [x] **Langkah 2:** Pindahkan helper view dan shared `createModalDialog` ke `UiHelpers.kt`.
- [x] **Langkah 3:** Pindahkan modal ke file masing-masing (`AddUpstreamDialog.kt`, `RemoveUpstreamDialog.kt`, `LogsDialog.kt`).
- [x] **Langkah 4:** Rapikan `MainActivity.kt` (builder sections, unused imports) dan perbaiki guard API 34 / UDP idle timeout / TCP handshake di `MyDnsService.kt`.
- [x] **Langkah 5:** Verifikasi `.\gradlew.bat assembleDebug` & `lintDebug` serta rebuild `.so` `arm64-v8a` + `x86_64`.

### Tugas 5: Verifikasi akhir

- [x] **Langkah 1:** `cargo clippy --workspace --all-targets -- -D warnings` — bersih.
- [x] **Langkah 2:** `cargo test --workspace` — semua lolos.
- [x] **Langkah 3:** `git status --short` dan `git diff --stat` — bersih tanpa `_orig.rs` atau `.tmp_build.log`.
- [x] **Langkah 4:** Laporkan jujur yang unverified: runtime Windows elevated (swap DNS/bind :53) dan device/emulator Android.

## Self-check

- Spec: semua klaim spec dipetakan (README→Tugas 2, `pem`→Tugas 1, monolit→Tugas 3–4, verifikasi→Tugas 5).
- Perilaku: tidak ada tugas yang mengubah logika; hanya pindah kode + hapus dead code + teks dokumen.
- Konsistensi nama: kelompok fungsi sama dengan outline yang terverifikasi (`InputMode`, `upstream_rows`, `draw`, `showAddUpstreamDialog`, ...)
