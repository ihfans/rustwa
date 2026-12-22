# ADR-0008: Evaluasi `whatsapp-rust` sebagai basis Provider Web (unofficial)

- **Status:** Proposed - adopsi bersyarat; audit kode penuh wajib sebelum Fase 5
- **Tanggal:** 2026-12-22 (data dikumpulkan hari ini)
- **Pengambil keputusan:** Tim engineering RustWa; **perlu persetujuan Security Owner (belum ditunjuk)**
- **Terkait:** ADR-0004, ADR-0005

## Konteks dan Masalah

Provider B (WhatsApp Web multi-device, unofficial) membutuhkan klien protokol WhatsApp Web multi-device tanpa browser, ditulis dalam Rust, berlisensi kompatibel dengan lisensi kustom SumberDev (bukan GPL/AGPL). Kandidat utama: crate [`whatsapp-rust`](https://crates.io/crates/whatsapp-rust) (repo [oxidezap/whatsapp-rust](https://github.com/oxidezap/whatsapp-rust)). Pustaka ini akan memegang **crown jewel** "kunci sesi WhatsApp" (lihat [threat model - aset](../security/threat-model/assets.md)), sehingga risiko rantai pasok dan kualitas kodenya kritis.

## Metode evaluasi

Dijalankan 2026-12-22:

1. `cargo search whatsapp-rust` dan `cargo info whatsapp-rust` (crates.io).
2. Mengunduh source `whatsapp-rust 0.9.0` + seluruh dependensi (`cargo fetch` di proyek uji terpisah, di luar repo RustWa), lalu `grep` (lisensi, `unsafe`, trait storage, API pairing, feature flag), `cargo metadata` (lisensi transitif), `cargo tree`, dan `cargo +1.98.0 check` (fitur default).
3. GitHub REST API (metadata repo, kontributor, rilis) dan crates.io API (riwayat versi).

**Tidak** dilakukan: membaca kode secara menyeluruh, menjalankan pairing dengan akun nyata, fuzzing, `cargo-geiger`/`cargo-vet`, atau penelusuran asal-usul kode (provenance). Itu bagian dari audit Fase 5 (checklist di bawah).

## Temuan

### Terverifikasi (✅) - per 2026-12-22

| Aspek | Temuan |
| --- | --- |
| Versi | Terbaru `0.9.0` (2026-12-18). 12 versi sejak `0.1.0` (2025-10-07); masih **pre-1.0**, minor naik tiap ±1-4 bulan (0.6.0 Mei, 0.7.0 Agu, 0.8.0 30 Nov, 0.9.0 18 Des 2026) → API belum stabil. |
| Lisensi crate | **MIT** (`Cargo.toml` + file `LICENSE`, "Copyright (c) 2025 João Lucas de Oliveira Lopes"). |
| Lisensi crate saudara | `wacore`, `wacore-binary`, `wacore-noise`, `wacore-appstate`, `whatsapp-rust-sqlite-storage`, `-tokio-transport`, `-ureq-http-client`: MIT. `waproto`: "MIT AND Apache-2.0". `wacore-libsignal`: **"MIT AND BSD-3-Clause"** - berisi kode aritmetika curve25519 dengan header "Copyright (c) 2016-2021 isis agora lovecruft / Henry de Valence" (BSD-3, `src/curve/LICENSE`). |
| Lisensi transitif | `cargo metadata` (termasuk dependensi opsional) → semuanya permisif: mayoritas MIT/Apache-2.0, plus BSD-3, ISC, Zlib, Unicode-3.0, Unlicense, **MIT-0** (`borrow-or-share`), **CDLA-Permissive-2.0** (`webpki-roots`, via `ureq`), dan `r-efi` (MIT OR Apache-2.0 OR LGPL-2.1+, bisa dipilih MIT). Tidak ada GPL/AGPL wajib. `deny.toml` RustWa perlu menambah `MIT-0` dan `CDLA-Permissive-2.0` ke allowlist bila provider ini diaktifkan. |
| Aktivitas repo | Repo milik organisasi `oxidezap`, dibuat 2025-07-01, push terakhir 2026-12-22, tidak diarsipkan. ±1.270 bintang, 237 fork, 11 issue terbuka. |
| Maintainer | Sangat terpusat: `jlucaso1` ±2.139 dari ±2.474 kontribusi (~86%); kontributor manusia lain ≤26 commit masing-masing; sisanya bot (Copilot, dependabot, codspeed). **Bus factor ≈ 1.** |
| Fork yang ada | Crate `wa-rs` 0.2.0 di crates.io ("fork of whatsapp-rust with stable Rust support"). |
| Toolchain | MSRV (`rust-version`) **1.95**, edition 2024. **Lolos `cargo +1.98.0 check`** dengan fitur default (±1,5 menit). Repo upstream sendiri mem-pin toolchain `1.100.0` untuk pengembangan. |
| Ukuran | `whatsapp-rust/src` ±475 rb baris `.rs` (termasuk test); `wacore/src` ±302 rb baris; `wacore-libsignal` ±30 rb baris. Pohon dependensi normal (fitur default) ±212 crate unik. Permukaan audit **sangat besar**. |
| Build script | `wacore`, `waproto`, `wacore-libsignal`, `wacore-binary` punya `build.rs` (menjalankan kode saat build → wajib `cargo-vet`). |
| `unsafe` | `whatsapp-rust/src`: `unsafe` hanya pada allocator penghitung di modul `#[cfg(test)]` (`src/lib.rs`). `wacore-libsignal`: `#![deny(unsafe_code)]` dengan `#[allow(unsafe_code)]` lokal di aritmetika kurva (intrinsik BMI2/AVX2). Baris memuat kata `unsafe` (grep kasar, termasuk komentar): `wacore` 11, `waproto` 5, `wacore-binary` 4, `wacore-appstate` 1, `sqlite-storage` 1, `wacore-noise` 0, `tokio-transport` 0. Belum diverifikasi satu per satu. |
| Pairing | QR: callback builder `Bot::builder().on_qr_code(|code, timeout| …)`. Kode: `Client::pair_with_code(PairCodeOptions { phone_number, show_push_notification, custom_code, .. })` mengembalikan kode, `cancel_pair_code()` untuk membatalkan. Ada test bernama `pair_code_logs_never_disclose_linking_secrets`. |
| Persistensi sesi | Trait **`Backend`** (`wacore::store::traits`) = gabungan `SignalStore + AppSyncStore + ProtocolStore + MsgSecretStore + DeviceStore` (±150 metode async di `traits.rs`). Disuntikkan via `with_backend(impl Backend)` / `with_backend_arc(Arc<dyn Backend>)`. Backend bawaan: SQLite (`whatsapp-rust-sqlite-storage`, fitur default `bundled-sqlite` → mengompilasi C SQLite). → **Kita bisa menulis backend PostgreSQL terenkripsi sendiri** (ADR-0004) tanpa file SQLite. |
| Hook durability | Ada trait `InboundDurabilityHook`, `HistorySyncDurabilityHook`, `GroupNotificationDurabilityHook`, serta trait "admission" (`ConnectAdmission`, `RetryAdmission`, …) - berguna untuk at-least-once dan kontrol beban. |
| Transport & TLS | Transport/HTTP/runtime bisa diganti. Default: `tokio-websockets` + `rustls` (backend `ring`; opsi `aws-lc-rs`), HTTP `ureq`. |
| Feature berbahaya | `danger-skip-tls-verify` (mematikan verifikasi TLS) dan `tracing-pii` (log PII) ada sebagai feature. **Wajib dilarang** di build RustWa (cek `cargo tree -e features` di CI). Feature lain yang tidak dibutuhkan: `voip*` (di luar lingkup v1), `mobile-*`, `passkey`, `plugins`, `js`. |
| Disclaimer upstream | README: "unofficial client, not affiliated with WhatsApp or Meta… may violate Meta's Terms of Service and could result in account suspension." Terinspirasi whatsmeow & Baileys. |
| Fitur | README menyebut: pairing QR & kode, sesi persisten, pesan 1:1 & grup E2E, media, reaksi, receipt, history sync, grup/komunitas/newsletter/status, kontrol privasi, panggilan (fitur opsional `voip`). |

### Belum terverifikasi (⚠️)

- **Asal-usul (provenance) `wacore-libsignal`.** Header modul menyatakan "independently implemented Signal transitions" (SPDX MIT). Pustaka resmi Signal (`libsignal`) berlisensi **AGPL-3.0**; harus dipastikan tidak ada kode turunan AGPL (bandingkan struktur/komentar, riwayat git). Risiko lisensi tertinggi.
- Kebenaran klaim fitur README (belum dicoba dengan akun uji).
- Stabilitas koneksi jangka panjang, perilaku reconnect, frekuensi breaking change protokol dan seberapa cepat upstream merespons perubahan WhatsApp.
- Kualitas penanganan input tak tepercaya (parser biner/protobuf) - belum di-fuzz.
- Isi tiap blok `unsafe` di `wacore`, `waproto`, `wacore-binary`, `wacore-appstate`, `sqlite-storage`.
- Riwayat keamanan (advisory RustSec/GHSA untuk crate ini - belum dicek), kebijakan keamanan upstream, dan apakah rilis ditandatangani.
- Apakah semua metode `Backend` bisa diterapkan efisien di PostgreSQL + enkripsi per baris (jumlah metode besar; pola akses panas untuk kunci Signal).
- Konsumsi memori/CPU per sesi dan perilaku pada ratusan sesi per proses.
- Identitas & reputasi maintainer di luar data GitHub; keberadaan maintainer cadangan.

## Opsi yang Dipertimbangkan

1. **Adopsi `whatsapp-rust` di balik feature flag**, dipin & di-vendor/mirror, dengan rencana fork.
2. Fork sekarang (mis. dari `wa-rs` atau upstream) dan pelihara sendiri sejak awal.
3. Menulis protokol sendiri dari nol.
4. Bridge ke pustaka non-Rust (whatsmeow/Baileys) via proses terpisah.

## Hasil Keputusan (rekomendasi)

**Opsi 1 - adopsi bersyarat**, dengan syarat berikut:

1. **Isolasi**: hanya dipakai di `crates/rustwa-provider-web`, di balik feature Cargo `provider-web` (default *off* di build distribusi sampai audit lolos). Tipe `whatsapp-rust` tidak keluar dari crate adapter (ADR-0005).
2. **Fitur minimal**: `default-features = false`; aktifkan hanya runtime tokio + transport tokio + `rustls` (`ring` atau `aws-lc-rs`, selaraskan dengan workspace). **Jangan** pakai `sqlite-storage*`, `danger-skip-tls-verify`, `tracing-pii`, `voip*`, `mobile-*`. Daftar feature final ditetapkan saat audit.
3. **Storage sendiri**: penerapan `Backend` di atas PostgreSQL, ter-scope tenant (RLS), material kunci dienkripsi DEK tenant (ADR-0004), didekripsi hanya di worker pemegang lease, `zeroize`.
4. **Pin & mirror**: versi dipin eksak (`=0.9.x`) + `Cargo.lock`; source di-vendor (`cargo vendor`) atau mirror registry privat; upgrade = PR khusus dengan review dua orang + changelog diff + test kontrak.
5. **Rencana fork**: org GitHub SumberDev menyimpan mirror repo upstream (sinkron berkala). Pemicu fork: tidak ada rilis/commit > 90 hari saat protokol berubah, maintainer hilang, indikasi kompromi (rilis mencurigakan, perubahan kepemilikan crate), atau kebutuhan patch keamanan yang tidak diterima upstream. Kontribusi perbaikan dikirim balik ke upstream bila memungkinkan.
6. **Atribusi**: notice MIT & BSD-3 (curve25519) direproduksi di `NOTICE` saat provider ini didistribusikan.
7. **Gate**: Fase 5 tidak dimulai sebelum audit (checklist) selesai dan disetujui Security Owner; temuan Critical/High harus ditutup atau dimitigasi.

### Konsekuensi

- **Baik:** Rust native, MIT, aktif, API storage bisa diganti - cocok dengan arsitektur (persistensi terenkripsi di PostgreSQL, tanpa SQLite).
- **Buruk:** bus factor ≈ 1 dan pre-1.0 → risiko keberlanjutan & breaking change; basis kode sangat besar → biaya audit tinggi.
- **Buruk:** sifat unofficial → risiko ToS/pemblokiran nomor dan perubahan protokol kapan saja (risiko bisnis, bukan teknis semata).
- **Perlu dipantau:** rilis upstream (watch GitHub releases), advisory RustSec, aktivitas maintainer, fork `wa-rs`.

### Konfirmasi

- CI: build dengan & tanpa `provider-web`; `cargo deny check` lolos; `cargo tree -e features -p whatsapp-rust` tidak memuat feature terlarang.
- `cargo vet` mencatat audit untuk `whatsapp-rust` dan crate `wacore*`/`waproto` (punya `build.rs`).

## Checklist audit kode (Fase 5, sebelum adopsi)

**Lisensi & asal-usul**
- [ ] Verifikasi asal-usul `wacore-libsignal` - bukan turunan `libsignal` AGPL (bandingkan kode, riwayat git, catatan penulis).
- [ ] Cek header lisensi tiap file (tidak berasumsi seragam); catat semua file non-MIT.
- [ ] `cargo deny check licenses` dengan konfigurasi RustWa; putuskan allowlist `MIT-0`, `CDLA-Permissive-2.0`.
- [ ] Siapkan teks NOTICE (MIT + BSD-3 curve25519 + Apache-2.0 waproto).

**Rantai pasok**
- [ ] Bandingkan tarball crates.io dengan tag git (rilis reproducible? ada file tambahan?).
- [ ] Review semua `build.rs` (`wacore`, `waproto`, `wacore-libsignal`, `wacore-binary`) dan proc-macro (`wacore-derive`, `bon`, dll.); tidak ada akses jaringan/FS di luar `OUT_DIR`.
- [ ] `cargo vet` untuk seluruh pohon; `cargo audit`; cek advisory GHSA/RustSec terhadap crate ini.
- [ ] Ukur pohon dependensi dengan fitur minimal; hilangkan yang tidak perlu.

**Keamanan kode**
- [ ] `cargo geiger`; review setiap blok `unsafe` (termasuk intrinsik SIMD di kurva) - justifikasi & batas.
- [ ] Kriptografi: hanya primitif mapan (RustCrypto/ring/aws-lc); bandingkan constant-time untuk MAC/kunci; nonce tidak berulang; `zeroize` untuk kunci privat.
- [ ] Verifikasi TLS selalu aktif (feature `danger-skip-tls-verify` tidak bisa aktif tidak sengaja); pinning sertifikat bila ada.
- [ ] Logging: pastikan tidak ada kunci/QR/pairing code/isi pesan/nomor di log pada level apa pun tanpa `tracing-pii`.
- [ ] Parser biner (`wacore-binary`), protobuf (`waproto`), media & history sync: batas ukuran, kedalaman, dekompresi (`flate2` → zip bomb), panic pada input jahat.
- [ ] Fuzzing (`cargo-fuzz`) untuk decoder node biner, protobuf, noise handshake, media decrypt - minimal 24 jam CPU tanpa crash.
- [ ] Panic safety: panic di satu sesi tidak menjatuhkan proses (isolasi task).

**Kesesuaian arsitektur**
- [ ] Prototipe `Backend` PostgreSQL terenkripsi + RLS; ukur latensi operasi Signal paling sering.
- [ ] Integrasi lease sesi: pastikan satu sesi tidak pernah aktif di dua worker (kunci Signal korup bila ganda).
- [ ] Peta event pustaka → event standar RustWa dan status sesi, termasuk `BANNED_OR_LOGGED_OUT`.
- [ ] Pairing QR & kode dengan akun uji; timeout, pembatalan, kedaluwarsa.
- [ ] Reconnect/backoff, graceful shutdown, pemulihan setelah restart.
- [ ] Ukur memori/CPU per sesi (10, 100, 500 sesi) vs target kinerja per sesi (belum ditetapkan).
- [ ] Kill switch: koneksi berhenti bersih saat flag dimatikan.

**Keberlanjutan**
- [ ] Kontak maintainer (opsional): kebijakan keamanan, rencana 1.0, kesediaan menerima kontribusi.
- [ ] Siapkan mirror repo + prosedur fork + pemilik internal untuk adapter.

## Pro dan Kontra Opsi Lain

### Fork sejak awal

- Baik: kontrol penuh.
- Buruk: langsung menanggung pemeliharaan protokol yang berubah cepat; kehilangan perbaikan upstream. Disimpan sebagai rencana cadangan.

### Menulis protokol sendiri

- Baik: kontrol & audit penuh.
- Buruk: biaya sangat besar (Signal protocol, noise handshake, app state, media); risiko kesalahan kripto; tidak realistis untuk tim 2-3 orang.

### Bridge ke whatsmeow (Go, MPL-2.0) / Baileys (Node, MIT)

- Baik: pustaka matang dengan komunitas besar.
- Buruk: melanggar prinsip "Rust First" & satu binary; proses tambahan; permukaan serangan & operasional bertambah; kebijakan proyek menetapkan keduanya sebagai referensi fitur saja (lihat CONTRIBUTING.md).

## Informasi Lain

- Tinjau ulang ADR ini saat upstream merilis 1.0, saat terjadi perubahan maintainer, atau setiap 6 bulan.
- Sumber data: crates.io (`cargo info`, API versions), GitHub API `repos/oxidezap/whatsapp-rust` (+ `/contributors`, `/releases`), source crate yang diunduh lewat `cargo fetch`.
