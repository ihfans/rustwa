# ADR-0001: Modular monolith dengan satu binary dan mode `all | api | worker`

- **Status:** Accepted (provisional)
- **Tanggal:** 2026-12-22
- **Pengambil keputusan:** Tim engineering RUSTWA (review arsitektur Fase 0 belum dilakukan)
- **Terkait:** [Architecture overview](../architecture/overview.md); ADR-0002, ADR-0006

## Konteks dan Masalah

RUSTWA harus bisa di-self-host semudah satu binary/Docker oleh UMKM, tetapi juga dijalankan sebagai Cloud SaaS multi-region dengan beban kampanye besar. Tim inti 2-3 engineer. Bagaimana membagi sistem menjadi unit deploy tanpa menambah kompleksitas operasional yang belum dibutuhkan?

## Pendorong Keputusan

- Instalasi self-host sederhana (satu binary, satu database).
- Tim kecil: biaya operasional & kognitif microservices terlalu tinggi.
- Perlu bisa scale horizontal: API dan worker dipisah saat beban nyata menuntut.
- Batas modul jelas agar kelak bisa diekstrak menjadi layanan terpisah.
- Dashboard harus ikut terdistribusi tanpa server frontend terpisah.

## Opsi yang Dipertimbangkan

1. **Modular monolith** - workspace Cargo multi-crate, satu binary `rustwa-server` dengan mode `all | api | worker`.
2. Microservices sejak awal (gateway, session service, campaign service, dll.).
3. Monolith satu crate tanpa batas modul.

## Hasil Keputusan

Opsi 1. Satu binary `rustwa-server` (crate `apps/rustwa-server`) yang:

- `serve --mode all` (default): API HTTP + worker job + scheduler + dashboard tertanam (`rust-embed` dari `web/dist`).
- `serve --mode api`: hanya HTTP API + dashboard; enqueue job, tidak memproses.
- `serve --mode worker`: hanya worker job/scheduler + pemegang lease sesi WhatsApp; tanpa listener publik (kecuali health/metrics).

Semua instance berbagi PostgreSQL. Koordinasi lewat database: antrian job (ADR-0002) dan **lease kepemilikan sesi** (`sessions.lease_owner`, `lease_expires_at`) - satu sesi WhatsApp = satu pemilik aktif.

Logika domain berada di crate library (`crates/rustwa-*`) yang tidak bergantung pada HTTP; `rustwa-api` hanya lapisan route/middleware. Ketergantungan antar crate searah: `core` ← `domain` ← layanan (`session`, `messaging`, `contacts`, …) ← `api`/`apps`.

### Konsekuensi

- **Baik:** deploy & upgrade sederhana; satu versi skema; transaksi lintas modul mudah; test integrasi murah.
- **Baik:** jalur scale-out jelas (N × api + M × worker) tanpa mengubah kode.
- **Buruk:** satu proses `all` berbagi resource; kampanye besar bisa memengaruhi latensi API → mitigasi: prioritas & fair scheduling antrian, batas konkurensi worker, mode terpisah di Cloud.
- **Buruk:** disiplin batas modul harus dijaga manual (crate terpisah membantu; cek dependensi di review).
- **Perlu dipantau:** jumlah crate boleh digabung bila tidak berguna; catat penggabungan di ADR baru.

### Konfirmasi

- `cargo tree` / review PR: crate domain tidak bergantung pada `axum`.
- Test integrasi menjalankan mode `api` dan `worker` terpisah terhadap DB yang sama.
- Provider unofficial hanya ter-link bila feature flag aktif (ADR-0005).

## Pro dan Kontra Opsi

### Microservices

- Baik: isolasi kegagalan & scaling per layanan.
- Buruk: butuh service discovery, message broker, tracing terdistribusi, banyak artefak deploy - bertentangan dengan "Self-Hosted First" dan "Tanpa Kompleksitas Buatan".

### Monolith satu crate

- Baik: paling cepat di awal.
- Buruk: waktu kompilasi buruk, batas modul kabur, sulit mengisolasi dependensi provider unofficial di balik feature flag.

## Informasi Lain

Tinjau ulang bila: satu modul (mis. session manager untuk ribuan sesi) butuh siklus rilis/skala berbeda secara terbukti (metrik, bukan dugaan).
