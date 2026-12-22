# ADR-0006: PostgreSQL satu-satunya database di v1 (mode SQLite ditunda)

- **Status:** Accepted (provisional) - bisa ditinjau
- **Tanggal:** 2026-12-22
- **Pengambil keputusan:** Tim engineering RUSTWA
- **Terkait:** ADR-0002, ADR-0003

## Konteks dan Masalah

Ada usulan membuka opsi mode SQLite untuk self-host super ringan. Namun desain inti bergantung pada fitur PostgreSQL: RLS (isolasi tenant), `FOR UPDATE SKIP LOCKED` (antrian), `LISTEN/NOTIFY`, `jsonb`, indeks parsial, `timestamptz`, role terpisah. Apakah v1 mendukung dua database?

## Pendorong Keputusan

- Keamanan: RLS adalah lapisan isolasi kedua yang wajib (ADR-0003); SQLite tidak punya RLS maupun role.
- Antrian durable multi-worker (ADR-0002) butuh row locking.
- Tim kecil: dua dialek SQL menggandakan beban test & migrasi.
- `sqlx` query ter-cek saat kompilasi bekerja per database.

## Opsi yang Dipertimbangkan

1. **PostgreSQL saja di v1.**
2. PostgreSQL + SQLite dengan abstraksi repository ganda.
3. SQLite saja untuk self-host, PostgreSQL untuk Cloud.

## Hasil Keputusan

Opsi 1. PostgreSQL 16+ wajib. Docker Compose menyediakan PostgreSQL (port tidak diekspos). Tidak ada lapisan abstraksi multi-database; kode boleh memakai fitur khas PostgreSQL.

### Konsekuensi

- **Baik:** satu dialek, RLS & antrian andal, test lebih sedikit.
- **Buruk:** self-host minimum butuh PostgreSQL (lebih berat dari SQLite) → mitigasi: Compose siap pakai, panduan instalasi satu perintah.
- **Netral:** bila mode SQLite dibutuhkan kelak, hanya untuk single-tenant tanpa RLS dan via ADR baru.

### Konfirmasi

- Migrasi `migrations/` memakai SQL PostgreSQL; CI menjalankan test terhadap PostgreSQL 16.

## Informasi Lain

Tinjau ulang bila wawancara pengguna Fase 0 menunjukkan permintaan kuat untuk instalasi tanpa PostgreSQL.
