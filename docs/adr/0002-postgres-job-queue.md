# ADR-0002: Antrian job durable buatan sendiri di PostgreSQL (`FOR UPDATE SKIP LOCKED`)

- **Status:** Accepted (provisional)
- **Tanggal:** 2026-12-22
- **Pengambil keputusan:** Tim engineering RustWa
- **Terkait:** ADR-0001, ADR-0006

## Konteks dan Masalah

Pesan, kampanye, webhook, impor, dan jadwal membutuhkan eksekusi asinkron yang tahan crash: persisten, retry + backoff, penundaan, leasing + visibility timeout, dead-letter, **prioritas** (OTP > pesan satuan > kampanye), dan **fair scheduling antar tenant**. Redis tidak boleh wajib di v1. Pakai crate siap pakai (`apalis`) atau bangun sendiri di atas PostgreSQL?

## Pendorong Keputusan

- Satu dependensi infrastruktur (PostgreSQL) untuk self-host.
- Enqueue harus bisa **satu transaksi** dengan perubahan domain (transactional outbox: mis. insert `messages` + enqueue job atomik).
- Kebutuhan spesifik: prioritas multi-level, fair share per tenant, tenant-aware RLS, kontrol penuh atas semantik retry/idempotency.
- Auditabilitas & observability (metrik antrian di Panel Super Admin).
- Risiko dependensi pihak ketiga yang API-nya masih berubah.

## Opsi yang Dipertimbangkan

1. **Antrian sendiri** di tabel `jobs` PostgreSQL dengan `SELECT … FOR UPDATE SKIP LOCKED`.
2. `apalis` (backend PostgreSQL).
3. Redis / broker eksternal (RabbitMQ, NATS).

## Hasil Keputusan

Opsi 1, diterapkan di crate `rustwa-jobs`.

Desain inti:

- Tabel `jobs` (lihat migrasi `migrations/20261222000001_jobs.sql`): `id` (UUIDv7), `tenant_id` (nullable untuk job platform), `queue`, `kind`, `priority` (smallint 0-9; **0 = paling penting**, mis. OTP; 9 = bulk/kampanye), `payload` (jsonb, ≤256 KiB), `status` (`pending|running|succeeded|dead|cancelled`), `attempts`, `max_attempts`, `run_at`, `lease_owner`, `lease_expires_at`, `last_error`, `dedup_key` (unik parsial selama `pending/running`), `completed_at`, `dead_at`, `created_at`, `updated_at`.
- **Dequeue**: `UPDATE jobs SET status='running', lease_owner=$w, lease_expires_at=now()+$vt, attempts=attempts+1 WHERE id IN (SELECT id FROM jobs WHERE status='pending' AND run_at<=now() AND queue = ANY($q) ORDER BY priority, run_at LIMIT $n FOR UPDATE SKIP LOCKED) RETURNING …`.
- **Visibility timeout**: reaper mengembalikan job `running` dengan `lease_expires_at < now()` ke `pending` (atau `dead` bila habis percobaan). Worker memperpanjang lease untuk job panjang (heartbeat).
- **Retry**: exponential backoff + jitter, dihitung di aplikasi (`run_at` baru). Habis `max_attempts` → `dead` (dead-letter), bisa di-replay manual (replay massal butuh persetujuan dua orang / 4-eyes).
- **Prioritas & fairness**: antrian terpisah per kelas (`transactional`, `default`, `campaign`, `webhook`, `maintenance`); worker mengambil dari kelas berprioritas lebih tinggi lebih dulu; fair share antar tenant diterapkan lewat batas konkurensi per tenant (mis. hitung `running` per tenant) atau round-robin - dimulai sederhana, diukur, lalu disempurnakan di Fase 4.
- **Wakeup**: `LISTEN/NOTIFY` untuk latensi rendah + polling interval sebagai cadangan.
- **Graceful shutdown**: berhenti mengambil job baru, tunggu job berjalan hingga batas waktu, lepaskan lease.
- **Semantik**: at-least-once. Handler wajib idempoten; pengiriman ke provider yang hasilnya tidak diketahui ditandai `UNKNOWN` untuk rekonsiliasi, tidak di-retry buta.
- Indeks: `(queue, priority, run_at) WHERE status='pending'`; `(lease_expires_at) WHERE status='running'`; `(queue, dead_at) WHERE status='dead'`; `(tenant_id, created_at)`; unik `(queue, dedup_key)` untuk job aktif.
- **Pesan WhatsApp tidak lewat `jobs`** (2026-12-24): hanya worker pemegang lease sesi yang boleh mengirim, jadi tabel `messages` sendiri menjadi antriannya. Prioritas dan percobaan ulang tetap mengikuti prinsip di atas. Lihat [overview](../architecture/overview.md).
- Job sukses lama dipurge berkala (retensi bisa diatur) agar tabel tidak membengkak.

### Konsekuensi

- **Baik:** tanpa infrastruktur tambahan; enqueue transaksional; kontrol penuh atas prioritas/fairness/RLS.
- **Buruk:** kita memelihara kode antrian sendiri (bug konkurensi, test wajib kuat: crash worker, lease kedaluwarsa, double-processing).
- **Buruk:** throughput dibatasi PostgreSQL (bloat/vacuum pada tabel panas) → pantau; partisi/tabel arsip bila perlu; Redis opsional di masa depan.
- **Perlu dipantau:** `autovacuum` untuk tabel `jobs`, panjang antrian, umur job tertua, jumlah dead-letter (metrik Prometheus).

### Konfirmasi

- Test integrasi `rustwa-jobs` terhadap `rustwa_test`: dua worker paralel tidak memproses job yang sama; lease kedaluwarsa diambil alih; backoff; dead-letter; prioritas; shutdown anggun.
- Benchmark sederhana throughput enqueue/dequeue dicatat sebelum Fase 4.

## Pro dan Kontra Opsi

### `apalis`

- Baik: fitur siap pakai (retry, middleware tower, beberapa backend).
- Buruk: prioritas multi-level & fairness per tenant tidak native; skema tabel dikontrol pustaka (sulit menerapkan RLS/kolom tenant); risiko perubahan API; dependensi tambahan pada jalur kritis.

### Redis / broker

- Baik: throughput tinggi, fitur pub/sub.
- Buruk: komponen wajib tambahan untuk self-host; tidak transaksional dengan data domain (perlu outbox tetap); permukaan serangan dan backup bertambah.

## Informasi Lain

Tinjau ulang bila throughput antrian menjadi bottleneck terukur (mis. > beberapa ribu job/detik per cluster) atau bila beban vacuum tidak tertangani.
