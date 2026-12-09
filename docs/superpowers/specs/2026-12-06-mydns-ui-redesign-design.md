# Desain Redesign UI MyDns + Input DNS Bebas

> **SUPERSEDED (2026-12-09):** This spec is historical. Current behavior:
> PQC-only strict TLS/QUIC (aws-lc-rs, X25519MLKEM768 + SECP256R1MLKEM768,
> no classical fallback), blind wire relay (no cache/rewriting), Windows
> DNS-only mode plus optional MASQUE/Wintun VPN mode, Android DNS-only TUN.
> Authoritative sources: current source code, commits 8ada816/f75c5d3, and
> AGENTS.md. Do not implement from this document.


Tanggal: 2026-12-06. Status: **diputus user 2026-12-06** (4 keputusan
builder-check: TOML dibiarkan apa adanya / path DoT-DoQ
terima+abaikan / reorder skip / syarat [[upstreams]] tetap wajib) —
dokumen ini menunggu persetujuan final user sebelum planning.
Sumber arah: user memilih
"TUI + file DNS (Recommended)" dan "Windows dulu (Recommended)".

Keputusan builder-check (diputus penulis dokumen, bukan user):

- **Serialisasi kanonis** = `scheme://host[:port][/path][?sni=...]`
  dengan host *asli* (bukan sni), port selalu ditulis eksplisit,
  `?sni=` hanya bila sni ≠ host, path hanya untuk DoH/DoH3.
  Bentuk lama `https://sni:port/path` **dibuang** — ia mengubah
  IP literal menjadi hostname saat file di-parse ulang.
- **Deteksi tanpa skema**: port eksplisit selalu menang atas label
  awalan; label `doh3` diterima = DoH3; skema `doh://` dan `doq://`
  eksplisit diterima (tabel skema diperbaiki).
- **Path pada DoT/DoQ**: diterima, diabaikan, disebut sebagai
  warning di pratinjau. Konsekuensinya parser mengembalikan struct
  hasil `{ cfg, warnings }`, bukan `Result` telanjang — bentuk ini
  dikunci sekarang karena dipakai fase Android.
- **Join stats ke baris**: berdasarkan urutan indeks dalam pool
  berjalan, bukan string label.

## Intent dan alasan

User menilai UI saat ini buruk dari empat sisi: **warna, tampilan,
struktur, teks** — "banyak yang kurang bagus dan asal asalan".
Redesign ini menjawab itu secara struktural (bukan sekadar cat ulang):

1. TUI Windows dirombak total: tema warna, hierarki, tabel, status.
2. Fitur baru yang user minta: pengguna mengetik alamat DNS sendiri
   dalam format bebas, terdeteksi otomatis, dan tersimpan.
3. Daftar DNS menjadi data yang bisa dilihat/diedit di UI, bukan
   hanya TOML manual.

## Tujuan, non-tujuan, anti-tujuan

**Tujuan**

- TUI dengan hierarki visual jelas: status RUNNING/STOPPED/STARTING
  terbaca sekilas; error menonjol; tabel upstream ter-scan cepat.
- Input DNS satu baris dalam banyak format (tabel di bawah), dengan
  pratinjau hasil deteksi *sebelum* disimpan.
- Daftar DNS tersimpan di `mydns-dns.txt` (satu URL per baris)
  sebelahan dengan `config.toml` di argumen CLI saat ini; `config.toml`
  pengguna **tidak pernah ditulis ulang** oleh fitur ini.
- Parser hidup di core (`mydns-core`) sebagai fungsi murni supaya
  fase Android memakai arti yang persis sama.

**Non-tujuan**

- Editor config TOML penuh (bind, keepalive tetap dari `config.toml`).
- GUI desktop; tray icon; autostart.
- UI Android di fase ini (fase 2, format tersisa sama).
- Protokol baru di luar yang sudah ada di core.

**Anti-tujuan** (kalau redesign menghasilkan ini, dianggap gagal)

- Menulis balik/memformat-ulang `config.toml` pengguna.
- Menebak protokol secara diam-diam untuk input ambigu (IP polos,
  hostname tanpa petunjuk) — harus ditolak dengan penjelasan.
- Mengklaim format yang tidak benar-benar jalan (mis. plaintext
  `dns://` yang tidak punya jalur di core).

## Fakta terverifikasi dari kode saat ini

- Core mendukung 4 protokol: `Dot`, `Doh`, `Doq`, `Doh3`
  (`crates/mydns-core/src/upstream/mod.rs:66`). Port default TOML
  saat ini selalu 443 (`crates/mydns-core/src/config.rs:186`) —
  jadi DoT tanpa port eksplisit di config lama berarti 443, bukan
  853. Port default *parser baru* berbeda (per protokol); lihat
  "Pertanyaan terbuka".
- `UpstreamCfg { protocol, host, port, path, sni, addr, root_store }`
  (`upstream/mod.rs:75`). `path` hanya dipakai DoH/DoH3
  (`https_uri`); DoQ tidak memakai path. `sni` wajib dan dipakai
  sebagai ServerName TLS untuk semua protokol.
- Parser TOML buatan tangan tanpa serde/toml
  (`crates/mydns-core/src/config.rs:1-8`): menolak key tak dikenal,
  error berbaris. Tidak ada kode yang menulis TOML.
- TOML lama mewajibkan `sni` untuk IP literal
  (`config.rs:178`). Untuk IP literal dalam format bebas,
  pesan error harus menyebut kebutuhan SNI secara eksplisit —
  parser tidak bisa mengarang ServerName dari IP (sertifikat tidak
  akan cocok). Bentuk yang diterima: `doh://1.1.1.1?sni=cloudflare-dns.com`
  atau `1.1.1.1:443?sni=...`.
- TUI saat ini: `draw()` di `crates/mydns-windows/src/tui.rs:82`
  hanya `Paragraph` polos tanpa `Style`; input hanya `S`/`Q`/Ctrl-C.
  `upstream_lines()` murni dan teruji — pola fungsi-murni-diuji
  diteruskan ke redesign.
- Perilaku pengaman start/stop tidak berubah: TUI membuka STOPPED,
  urutan `record → set DNS → start core`, rollback pada gagal start,
  restore selalu pada stop (`crates/mydns-windows/src/main.rs`,
  `plan.rs`). DNS swap hanya saat RUNNING; menambah/menghapus DNS
  saat RUNNING mengubah *daftar untuk start berikutnya* — tidak
  me-restart core diam-diam (lihat "Semantik penyimpanan").

## Parser DNS bebas (di core)

Satu fungsi murni, mis. `mydns_core::upstream::parse_dns_url(&str)
-> Result<ParseOutcome, String>` dengan
`ParseOutcome { cfg: UpstreamCfg, warnings: Vec<String> }`,
tanpa jaringan, tanpa dependensi
baru (parsing manual, sejalan gaya `config.rs` yang tidak memakai
serde). Input di-trim; kosong ditolak.

### Urutan deteksi

1. **Skema eksplisit** — selalu menang, tidak pernah digantikan tebakan:
   | Skema | Protokol | Port default | Path default |
   |---|---|---|---|
   | `https://`, `doh://` | DoH | 443 | path dari URL, atau `/dns-query` |
   | `tls://`, `dot://` | DoT | 853 | — |
   | `quic://`, `doq://` | DoQ | 784 | — |
   | `h3://`, `doh3://` | DoH3 | 443 | path dari URL, atau `/dns-query` |
   | `dns://`, `udp://`, `sdns://`, lainnya | — | — | ditolak: "format tidak didukung" |
   Nama DNS yang mengandung path untuk DoQ/DoT (mis.
   `quic://doh.tiar.app/dns-query`): path diterima, diabaikan, dan
   masuk `warnings` sehingga pratinjau menulis "path diabaikan
   untuk DoQ". Keputusan builder-check; dapat dikoreksi user
   (Pertanyaan terbuka #2).
2. **Tanpa skema** — bentuk `host[:port][/path]`. Presedensi:
   **port eksplisit selalu menang atas label awalan** (builder-check):
   - `host:port` telanjang: port menentukan label pun kalah —
     853 → DoT, 784 → DoQ, 443 → DoH; port lain ditolak
     ("port 53 tidak bisa ditebak — tulis skemanya, mis. `tls://host:53`").
     Contoh: `doh.host:853` → DoT :853 (pratinjau menyebut koreksi ini).
   - Awalan nama (label pertama, case-insensitive, hanya bila tidak
     ada port eksplisit): `doh` → DoH, `dot` → DoT, `doq`/`quic` → DoQ,
     `h3`/`doh3` → DoH3. Contoh user: `doh.tiar.app` → DoH :443;
     `dot.tiar.app` → DoT :853.
   - Path `/sesuatu` tanpa skema → DoH (satu-satunya protokol dengan
     path), port 443, kecuali port eksplisit yang sudah menang di atas.
   - IP literal / hostname tanpa petunjuk apa pun → **ditolak** dengan
     pesan yang menunjukkan contoh bentuk yang benar. Tidak ditebak.
3. **Port eksplisit selalu menang** atas default protokol.
   Port 0 atau >65535 ditolak.
4. **SNI**: hostname → SNI = host. IP literal → wajib query
   `?sni=<nama>`; tanpa itu ditolak dengan contoh persisnya.
   `?sni=` pada hostname diterima (override), bukan error.
5. **Query parameter** selain `sni` yang tidak dikenal → ditolak
   (sejalan kebijakan config.rs: typo harus gagal keras, bukan
   diam-diam diabaikan). Fragment `#...` → ditolak.
6. **Normalisasi tampilan** (builder-check — bentuk lama
   `https://sni:port/path` dibuang karena saat di-parse ulang SNI
   menjadi host dan IP literal berubah arti): URL kanonis untuk
   ditampilkan/disimpan adalah serialisasi dari field terurai
   dengan **host asli**: `scheme://host:port/path?sni=...` — port
   selalu ditulis eksplisit (termasuk default), `?sni=` hanya bila
   sni ≠ host, path hanya untuk DoH/DoH3 (untuk DoT/DoQ tidak ada
   path dalam bentuk kanonis). Skema kanonis: `https://` (DoH),
   `tls://` (DoT), `quic://` (DoQ), `h3://` (DoH3).
   Format bebas user tidak disimpan mentah; yang disimpan adalah
   bentuk kanonisnya, sehingga apa yang dibaca file selalu persis
   apa yang dijalankan core — dan round-trip
   parse→serialisasi→parse stabil (unit test).

Duplikat: string yang terurai ke (protocol, host, port, path, sni)
yang sama dengan entri yang sudah ada → ditolak di UI dengan
pesan "sudah ada", bukan disimpan ganda.

### Contoh yang harus jalan (jadi unit test)

| Input | Hasil |
|---|---|
| `quic://doh.tiar.app` | DoQ, doh.tiar.app, 784, sni doh.tiar.app |
| `doh.tiar.app` | DoH, doh.tiar.app, 443, /dns-query |
| `dot.tiar.app` | DoT, dot.tiar.app, 853 |
| `https://doh.tiar.app/dns-query` | DoH, 443, /dns-query |
| `doh.tiar.app:8443/custom` | DoH, 8443, /custom |
| `tls://8.8.8.8?sni=dns.google` | DoT, 8.8.8.8, 853, sni dns.google |
| `1.1.1.1` | ditolak (ambigu, beri contoh) |
| `dns://8.8.8.8` | ditolak (tidak didukung) |
| `doh.tiar.app?bogus=1` | ditolak (parameter tak dikenal) |

## File daftar DNS: `mydns-dns.txt` [keputusan saya]

- Lokasi: direktori yang sama dengan file config dari argumen CLI
  (`mydns.exe some/path/config.toml` → `some/path/mydns-dns.txt`).
  Bila argumen adalah nama file polos, direktori kerja saat ini.
- Format: UTF-8, satu URL kanonis per baris. Baris kosong diabaikan
  saat baca. Komentar `#` diabaikan saat baca dan **tidak**
  ditulis balik (file ini milik program, bukan catatan user — itu
  beda dengan `config.toml` yang tidak pernah kita sentuh).
- Kapan dibaca: setiap Start memuat ulang, seperti config. Bila
  file ada dan tidak kosong → daftar upstream = isi file ini.
  Bila tidak ada/kosong → daftar upstream = `[[upstreams]]` dari
  `config.toml` (perilaku lama tetap jalan untuk pengguna yang
  belum pernah memakai fitur baru).
- **Daftar efektif & seeding** (builder-check #2 — tanpa ini Add
  pertama akan membuang upstream TOML lain secara diam-diam):
  daftar yang ditampilkan UI dan yang dipakai sebagai basis edit
  *selalu* adalah daftar efektif (file bila ada, else TOML yang
  diserialisasi kanonis). Add/Hapus **pertama** saat file belum ada
  menuliskan *seluruh daftar efektif + perubahan* ke file
  (seeding) — tidak pernah hanya entri barunya. File yang sudah
  ada tidak pernah di-seed ulang.
- Kapan ditulis: hanya pada aksi eksplisit Tambah/Hapus di UI
  (atomic-ish: tulis ke `.tmp` lalu rename, supaya putus listrik/
  crash di tengah tulis tidak meninggalkan file setengah).
- Baris yang gagal di-parse saat baca: **Start gagal dengan pesan
  barisnya** (fail-loud, sejalan config.rs), bukan diam-diam dibuang.
  File tidak pernah "diperbaiki" diam-diam oleh program.
- Urutan baris = urutan percobaan upstream di pool (pool mencoba
  sesuai urutan config). UI menampilkan urutan yang sama.
- **Baris tabel & stats** (builder-check #2): baris tabel *selalu*
  daftar efektif saat ini. Stats OK/Fail/state hanya terisi saat
  RUNNING dan dipasangkan ke baris **berdasarkan indeks urutan
  dalam pool yang sedang jalan**, bukan string label
  (`EntryStats.label` hanya berisi protokol+host:port, tanpa
  sni/path — join via label tidak cukup). Bila daftar file sudah
  diedit sejak Start terakhir, baris baru tampil dengan stats
  kosong dan footer menandai "berlaku saat restart"; tidak ada
  counter yang menempel ke upstream yang salah.

### Semantik penyimpanan

- Tambah/Hapus di UI menulis file **seketika** (tidak ada tombol
  Save terpisah; tidak ada state "belum tersimpan" yang bisa hilang).
- Perubahan daftar saat core RUNNING: berlaku pada Start berikutnya.
  UI menandainya ("berlaku saat restart") dan **tidak** me-restart
  core diam-diam. Menghapus semua baris → file kosong ditulis;
  Start berikutnya jatuh kembali ke `[[upstreams]]` dari TOML
  (disebutkan di pratinjau/status, bukan diam-diam).
- Bila `mydns-dns.txt` ada tetapi `config.toml` tidak punya
  `[[upstreams]]` sama sekali: config loader lama menolak
  (`config.rs:138` "no [[upstreams]] configured"). Fase ini:
  requirement itu **tetap berlaku** (file DNS bukan pengganti
  config). Melonggarkan itu = perubahan loader, di luar scope
  kecuali user meminta.

## Redesign TUI Windows

### Tema warna dan hierarki [keputusan saya]

Palet terbatas yang bekerja di terminal terang dan gelap (hanya
warna ANSI dasar ratatui, tanpa truecolor yang bisa hilang di
terminal lama): netral (default), hijau = sehat/RUNNING, kuning =
peringatan/COOLDOWN/STARTING, merah = error/gagal, cyan = sorotan
pilihan/input aktif, abu terang = metadata. Status ditulis sebagai
teks eksplisit (● RUNNING / ■ STOPPED / ◐ STARTING) — warna
menambah, tidak menggantikan, arti.

### Layout

```
 MyDns  ● RUNNING   127.0.0.1:53   iface 18   ↑ 1.2k ↓ 1.1k
┌ Upstreams ──────────────────────────────────────────────────┐
│ #  Proto Host             Port  SNI              OK Fail │  │
│ 1  DOH   doh.tiar.app     443   doh.tiar.app     12   0  ●  │
│ 2  DOT   dot.tiar.app     853   dot.tiar.app      3   1  ◐  │
└────────────────────────────────────────────────────────────┘
┌ Add DNS ─────────────────────────────────────────────────────┐
│ >                                                          │
│ ✓ DOH · 443 · /dns-query · SNI doh.tiar.app        Enter ↵ │
└────────────────────────────────────────────────────────────┘
┌ Log ─────────────────────────────────────────────────────────┐
│ 15:02:11 mydns: upstream Dot … failed: …                    │
└────────────────────────────────────────────────────────────┘
 [S] start/stop  [A] add  [Del] remove  [↑↓] select  [Q] quit
```

- Header: nama, status berbingkai warna, bind, iface, ringkasan
  query dari total counters (bila core jalan). **STARTING** —
  status baru saat urutan start berjalan (load config → set DNS →
  start core); kegagalan start → STOPPED + baris error merah yang
  tetap terlihat di panel Log (log ditandai level: baris yang
  mengandung `failed`/`FAILED` ditampilkan merah — sejalan dengan
  teks log core yang ada).
- Tabel upstream: kolom `#`, protokol, host, port, SNI (disembunyikan
  bila sama dengan host), OK, Fail, indikator state (● sehat,
  ◐ cooldown, ✗ unresolved) dan kolom Rate hanya bila attempts > 0
  pada baris itu. Baris terpilih disorot; `↑↓` memindah pilihan;
  **layar kecil**: kolom SNI/Rate dibuang lebih dulu, tabel tidak
  pernah terpotong di tengah kata.
- Panel Add DNS: muncul/aktif dengan `[A]`; saat aktif, input teks
  dengan kursor; pratinjau *live* di baris kedua — hasil parse
  (`✓ DOH · 443 · /dns-query · SNI …`) atau errornya
  (`✗ sni wajib untuk IP literal — contoh: doh://1.1.1.1?sni=…`)
  sebelum Enter. `Enter` menyimpan ke file, `Esc` batal tanpa
  menulis apa pun. Input yang sama seperti entri yang ada → pesan
  "sudah ada".
- Panel Log: tetap ring buffer 200 baris; timestamp di depan baris
  baru dari sink mulai fase ini (baris lama dari core tidak punya
  timestamp — diterima apa adanya); baris panjang di-wrap.
  Scroll log: [`PgUp/PgDn`] masa depan — fase ini tidak
  (non-tujuan). ponytail: ekor tetap selalu terlihat.
- Footer selalu menampilkan kunci yang relevan dengan mode saat ini
  (mode normal vs mode input).
- **Resize terminal**: ratatui menggambar ulang pada event resize —
  layout dihitung dari `f.area()` setiap frame (bukan cache ukuran),
  jadi tidak ada state tambahan.
- Mode input saat core RUNNING: Add DNS tetap bisa dibuka; footer
  dan pratinjau menyebut "tersimpan — berlaku saat Start berikutnya".

### Fungsi murni yang diuji (pola lama diteruskan)

- `parse_dns_url` (core) — tabel contoh di atas jadi unit test.
- Penyusun baris tabel (`upstream_lines` lama diganti pemetaan
  terstruktur; fungsi murni `format_upstream_row(...)` + test:
  running+cooldown, stopped/kosong, terminal sempit).
- Serialisasi daftar ke teks file (round-trip: teks → parse →
  teks sama) sebagai unit test kecil.

### Tidak berubah

- Urutan pengaman start/stop (`plan.rs`, rollback, restore selalu).
- `config.toml` tetap satu-satunya sumber bind + keepalive, dan
  fallback upstream bila `mydns-dns.txt` absen/kosong.
- Exit code: restore gagal tetap exit nonzero setelah quit.

## Non-goal tambahan fase ini

- Pindah/tukar urutan upstream di UI (urutan = urutan file; edit file
  manual tetap cara mengubahnya). **Diputus user 2026-12-06: skip.**
- Tes koneksi langsung saat mengetik ("Test" button): pratinjau
  hanya *parse*, bukan dial jaringan. Dial sungguhan tetap lewat
  Start. (Mengetik tidak boleh membuat jaringan tanpa Start.)
- Layar kedua/halaman bantuan; tema bisa diganti user.

## Verifikasi yang direncanakan

- `cargo test --workspace` hijau, termasuk test baru parser
  (tabel contoh di atas persis), round-trip file DNS, dan baris
  tabel.
- `cargo clippy --workspace --all-targets -- -D warnings` bersih.
- Manual non-admin: TUI terbuka STOPPED; `A` ketik
  `quic://doh.tiar.app` → pratinjau `✓ DOQ · 784…`; Enter →
  `mydns-dns.txt` terisi satu baris kanonis; `S` → error permission
  tampil merah di Log, tetap STOPPED; `Q` keluar bersih, terminal
  pulih.
- Manual admin (oleh user): Start dengan daftar dari file, counter
  naik; tambah upstream kedua saat RUNNING → tersimpan, berlaku
  pada restart berikutnya, core tidak restart sendiri.

## Cara dibangun (implementation options yang dipertimbangkan)

1. **Dipilih — parser di core + file terpisah + rombak `tui.rs`**
   (file terpisah sudah dipilih user). Parser di core supaya Android
   fase 2 memakai fungsi yang sama; file teks supaya `config.toml`
   user tidak pernah ditimpa. Perubahan menyentuh:
   `crates/mydns-core/src/upstream/mod.rs` (parser + serialisasi),
   `crates/mydns-core/src/config.rs` (baca file DNS saat Start —
   titik integrasinya diputuskan saat planning: loader baru vs
   override di shell), `crates/mydns-windows/src/main.rs`
   (bangun Config dari file DNS bila ada), `tui.rs` (layout, tema,
   mode input, status STARTING).
2. Ditolak — parser hanya di shell Windows: Android fase 2 harus
   menulis ulang dengan risiko arti berbeda.
3. Ditolak — simpan ke `config.toml`: sudah ditolak user secara
   pilihan (file DNS) dan berisiko menghilangkan komentar manual.

## Keputusan user 2026-12-06 (builder-check, semua direkomendasikan)

Keempatnya menutup "Pertanyaan terbuka #1–#3" versi draft pertama
dan keputusan loader yang diangkat builder-check #2:

1. **Port default TOML lama: dibiarkan apa adanya.** Parser TOML
   tetap default 443 untuk semua protokol; default per-protokol
   (DoT 853, DoQ 784, DoH/DoH3 443) hanya berlaku untuk parser DNS
   bebas dan file `mydns-dns.txt`. Nol perubahan perilaku untuk
   pengguna config lama.
2. **Path pada DoT/DoQ: diterima, diabaikan, disebut sebagai
   warning.** Parser mengembalikan `ParseOutcome { cfg, warnings }`;
   pratinjau menampilkan warning-nya. Bentuk API ini dikunci untuk
   fase Android.
3. **Reorder di UI: skip.** Urutan = urutan baris file; mengubah
   urutan = edit file manual.
4. **Syarat `[[upstreams]]` di TOML: tetap wajib.** Loader tidak
   berubah; `mydns-dns.txt` hanya menimpa daftar bila ada. File
   DNS bukan pengganti config.
