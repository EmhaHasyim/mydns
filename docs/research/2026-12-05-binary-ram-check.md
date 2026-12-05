# MyDns v1 — Bukti ukuran §9 (binary + RAM + handshake PQ)

Tanggal: 2026-12-06. Mesin: Windows x86_64, rustc 1.100.0, build dengan
`CARGO_BUILD_JOBS=1` (paralel gagal di aws-lc-sys: C1056 timestamp race —
lihat check Task 1). Semua angka di bawah diukur, bukan target spec.

## Step 1 — Ukuran binary rilis

| Artefak | Byte | MB (desimal) | Catatan |
|---|---|---|---|
| `target/release/mydns-windows.exe` (Windows x86_64, setelah MYDNS_EXTRA_ROOT) | 5.197.312 | 5,20 | diukur 2026-12-06 |
| `target/release/mydns-windows.exe` (sebelum MYDNS_EXTRA_ROOT, Task 7) | 5.178.368 | 5,18 | selisih +18.944 byte = fitur env var |
| Android arm64 `.so` | — | — | [UNVERIFIED] (tidak ada NDK di mesin ini) |

Perintah Android (butuh NDK + target):

```bash
rustup target add aarch64-linux-android
cargo install cargo-ndk
cargo ndk -t aarch64-linux-android build --release -p mydns-android
```

## Step 2 — RAM (working set terukur, bukan klaim)

Metode: example `crates/mydns-core/examples/ram_probe.rs` menjalankan
`mydns_core::start()` (pool + local_server + keepalive) tanpa Set-Dns
(tidak butuh admin), upstream = DoT echo lokal Python (TLS 1.3, ALPN
`dot`, sertifikat fixture SAN localhost) pada 127.0.0.1:1853, bind lokal
127.0.0.1:15353. Root fixture ditambahkan lewat env baru
`MYDNS_EXTRA_ROOT` (dipilih user; pool produksi tetap webpki-roots,
file PEM ditambahkan SETELAH root publik; gagal parse = eprintln keras).

Hasil [[Observed]]:

- Query: 25/25 dijawab (UDP ke 127.0.0.1:15353 → pool → DoT lokal echo,
  ID cocok).
- Working set proses `ram_probe` sesudah 25 query:
  **7.389.184 byte ≈ 7,05 MiB** (`Get-Process ram_probe | WorkingSet64`).
- Angka idle-SEBELUM-query tidak terpisah: pid bash (MSYS) ≠ pid Windows
  sehingga snapshot pertama gagal. Yang terukur pasti adalah working set
  sesudah ≥20 query beruntun — kebutuhan spec §9 ("idle 60 dtk DAN ≥20
  query") tidak terpenuhi untuk kata "idle 60 dtk" secara harfiah;
  angka sesudah query adalah batas atas yang lebih relevan untuk RAM.
  [[Unverified]] label ini melekat pada kata "idle", bukan pada angka.

Catatan kejujuran: proses yang diukur adalah example probe dengan core
yang sama (bukan binary CLI Windows yang menyentuh Set-Dns — binary CLI
membutuhkan admin dan tidak diukur RAM-nya di sini). Selisih RAM antara
example dan CLI adalah overhead main Windows (PowerShell bridge tidak
berjalan saat idle) — kecil, tetapi tidak diukur. [[Unverified]]

## Step 3 — Handshake PQ (dicatat apa adanya)

Yang [[Passed]] terbukti (Task 1): `pq::crypto_provider()` menaruh
`X25519MLKEM768` PERTAMA di `kx_groups` aws-lc-rs 1.19.0 (test
`pq_group_is_offered_first`), dan setiap jalur TLS/QUIC memakai provider
yang sama (pool → dot/doh/doq/doh3).

Yang teramati Task 9 (server lokal, bukan publik):

- Koneksi DoT kita ke server Python: TLS 1.3, ALPN `dot`, cipher
  `TLS_AES_256_GCM_SHA384` (Python `ssl` client dengan verify fixture).
- Python `ssl` TIDAK mengekspos grup key exchange yang ternegosiasi,
  jadi klaim "grup = X25519MLKEM768" dari sisi server lokal TIDAK
  diklaim di sini. [[Unverified]]

Untuk QUIC: quinn menyembunyikan `negotiated_key_exchange_group` di
build normal (feature `__rustls-post-quantum-test` quinn-proto) —
`negotiated_group()` DoQ/DoH3 = `None` jujur (lihat catatan Task 5).

Server publik (Cloudflare `1.1.1.1`, Google `8.8.8.8`, Quad9, NextDNS):
**tidak diuji dari proses ini di sesi ini**. Apakah mereka menawarkan
`X25519MLKEM768` tetap [[Unverified]] — persis peringatan §9 spec:
downgrade ke klasik selalu mungkin dan tercatat, bukan kegagalan
diam-diam. Langkah verifikasi lanjutan (butuh internet + mesin lain):
config dengan upstream DoT `1.1.1.1:853` sni `cloudflare-dns.com`, jalankan
`mydns_core::start`, catat `negotiated_group()` dari pool (DoT/DoH bisa,
QUIC tidak).

## Step 4 — Commit

Dilewati: folder `C:/Users/xorex/Code/MyDns` bukan git repository
(`git status` → fatal). Keputusan user tetap. Bila git diinisialisasi
nanti, perintahnya:

```bash
git add docs/research/2026-12-05-binary-ram-check.md
git commit -m "docs: binary size + RAM + PQ handshake evidence (§9)"
```

## Ringkasan bukti v1

- Binary Windows rilis: 5.197.312 byte [[Observed]]
- RAM sesudah 25 query lokal: 7.389.184 byte ≈ 7,05 MiB [[Observed]]
  (idle 60 dtk terpisah: [[Unverified]] — pid mapping MSYS)
- Client menawarkan PQ duluan: [[Passed]] (Task 1)
- Server publik menerima PQ: [[Unverified]] (tidak diuji sesi ini)
- Android build: [[Unverified]] (tidak ada toolchain di mesin ini)
