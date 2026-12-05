# MyDns — Cargo check Task 1 (2026-12-05)

Bukti nyata dari scaffold `crates/mydns-core`, dijalankan di mesin ini.

## Direct dependencies — 8 persis, sesuai rencana

```
h2 v0.4.21, h3 v0.0.8, h3-quinn v0.0.10, quinn v0.11.12,
rustls v0.23.48, tokio v1.54.1, tokio-rustls v0.26.6, webpki-roots v1.0.12
```

`cargo tree -p mydns-core --depth 1` menuliskan kedelapan ini (plus
`[build-dependencies]` kosong di bawah `quinn`).

## Transitif — jujur, sedikit di atas target rencana

- Nama unik termasuk `mydns-core` sendiri: **72** → dependency unik **71**.
- Tanpa proc-macro (`-e no-proc-macro`): **66** nama.
- Target rencana di `docs/superpowers/plans/2026-12-05-mydns-v1-plan.md`:
  transitif ≤ ~60. Hasil nyata **66–71**, sedikit di atasnya. Penyebab utama:
  rantai `futures-*` (9 crate dari `h2`/`h3`), rantai `rand*` + `getrandom`
  (dari `quinn`), dan `windows-sys` tunggal yang besar dari `tokio`/`mio`.
  `cc`/`cmake` hanya build-dependency `aws-lc-sys` — tidak masuk binary runtime.

Daftar 72 nama lengkap ada di output `cargo tree --prefix none` sesi ini
(atomic-waker … zeroize). Angka dibaca apa adanya; tidak dibuat pas ≤60.

## PQ group — terbukti runtime, bukan klaim dari docs

`cargo test -p mydns-core pq::tests::pq_group_is_offered_first` → **ok**.

`crates/mydns-core/src/pq.rs` memakai `aws_lc_rs::default_provider()` lalu
memindahkan `NamedGroup::X25519MLKEM768` ke depan `provider.kx_groups`
(Vec<&'static dyn SupportedKxGroup> — API rustls 0.23.48 sebenarnya, bukan
string). Ini menyelesaikan konflik dokumentasi yang tercatat di riset:
grup hybrid bisa didahulukan dan test membuktikannya di runtime.

Yang **belum** terbukti: server DNS publik mana pun menerima grup ini.
Handshake nyata ke Cloudflare/Google/Quad9/NextDNS adalah bukti Task 9.

## Release build — sukses, dengan sea-state mesin ini

- `cargo build --release -p mydns-core` → `libmydns_core.rlib` **11 KB**
  (artefak library kosong — `pq.rs` saja; ukuran binary final diukur di Task 9
  setelah shell Windows punya binary).
- Build butuh `vcvars64.bat` (environment MSVC tidak terinisialisasi di shell
  bash → `cl.exe` gagal temukan include).
- Build paralel (`jobs` default) **gagal berulang** di `aws-lc-sys`:
  `fatal error C1056: cannot update the time date stamp field` pada file `.o`
  berbeda-beda (scrypt.o, dsa.o, ocsp_http.o), dengan `-Brepro`. Compile manual
  satu file (`dsa.c` → `dsa-test.o` 33 KB) sukses. Dengan
  `CARGO_BUILD_JOBS=1` build selesai (`PS_EXIT=0`). Ini race timestamp
  `cl.exe` paralel di mesin ini, bukan error kode kita — dicatat sebagai
  langkah build Windows: jalankan release build jobs=1 sampai ada bukti
  sebaliknya.

## Git

Folder ini **bukan** git repository (`git status` → fatal). Commit Task 1
tidak dibuat; `git init` adalah keputusan terpisah untukmu.
