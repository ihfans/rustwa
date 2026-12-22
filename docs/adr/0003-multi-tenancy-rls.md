# ADR-0003: Multi-tenancy shared-schema dengan scoping aplikasi + PostgreSQL Row-Level Security

- **Status:** Accepted (provisional)
- **Tanggal:** 2026-12-22
- **Pengambil keputusan:** Tim engineering RUSTWA; perlu persetujuan Security Owner (belum ditunjuk)
- **Terkait:** ADR-0006, ADR-0007

## Konteks dan Masalah

Satu instance melayani banyak tenant (dan reseller). Kebocoran lintas tenant (IDOR, query tanpa filter) adalah risiko terbesar produk multi-tenant. Bagaimana mengisolasi data tenant dengan biaya operasional wajar dan tetap aman bila satu lapisan gagal (assume breach)?

## Pendorong Keputusan

- Defense in depth: filter di aplikasi **tidak boleh** jadi satu-satunya proteksi.
- Ribuan tenant kecil (UMKM) → skema/database per tenant tidak efisien.
- Mode self-host single-tenant tetap didukung (tenant default).
- Test isolasi otomatis wajib di CI.

## Opsi yang Dipertimbangkan

1. **Shared schema + `tenant_id` + scoping repository + RLS** (`SET LOCAL app.tenant_id`).
2. Schema per tenant.
3. Database per tenant.
4. Shared schema tanpa RLS (hanya filter aplikasi).

## Hasil Keputusan

Opsi 1.

**Lapisan aplikasi**
- Konteks tenant (`TenantContext`) dibentuk **hanya** oleh middleware autentikasi tepercaya (sesi dashboard, API key, token MCP). `tenant_id` dari body/query/path **tidak pernah dipercaya**; ID resource di path diverifikasi kepemilikannya.
- Repository di `rustwa-storage` menerima `TenantContext` sebagai parameter wajib (tipe, bukan string), sehingga query tenant tanpa konteks tidak bisa ditulis tanpa sengaja.
- Setiap handler mendeklarasikan permission; otorisasi = peran × permission × kepemilikan resource.

**Lapisan database**
- Setiap tabel milik tenant memiliki `tenant_id uuid NOT NULL` (kecuali tabel dengan `tenant_id` nullable untuk record platform, dengan kebijakan khusus) dan:
  ```sql
  ALTER TABLE contacts ENABLE ROW LEVEL SECURITY;
  ALTER TABLE contacts FORCE ROW LEVEL SECURITY;
  CREATE POLICY tenant_isolation ON contacts
    USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
  ```
- Setiap transaksi yang menyentuh data tenant menjalankan `SET LOCAL app.tenant_id = '<uuid>'` (atau `set_config(..., true)`) di awal transaksi. Tanpa konteks → `current_setting` NULL → **nol baris** (fail closed).
- Operasi lintas tenant yang sah (worker antrian, Panel Super Admin agregat) memakai jalur eksplisit: fungsi `SECURITY DEFINER` sempit atau role/kebijakan khusus platform yang diaudit — bukan `BYPASSRLS` pada role aplikasi.
- Role: `rustwa_app` (DML saja, bukan owner tabel, tanpa `BYPASSRLS`), `rustwa_migrator` (DDL, hanya saat migrasi), `rustwa_readonly`, `rustwa_backup`.
- Indeks komposit diawali `tenant_id`; unique constraint menyertakan `tenant_id` (mis. `(tenant_id, phone_e164)`).
- Reseller hanya melihat metadata tenant di bawahnya; tidak membaca isi pesan tanpa izin eksplisit tenant.
- Media object storage: prefiks `tenants/<tenant_id>/…` + signed URL berumur pendek.

### Konsekuensi

- **Baik:** dua lapisan independen; bug filter aplikasi tidak otomatis membocorkan data.
- **Baik:** satu skema → migrasi & operasi sederhana.
- **Buruk:** setiap transaksi butuh `SET LOCAL`; connection pool harus memastikan setting tidak bocor antar request (pakai `SET LOCAL` di dalam transaksi, bukan `SET`).
- **Buruk:** RLS menambah overhead kecil dan bisa mengejutkan planner; pastikan indeks `tenant_id` dan uji performa.
- **Buruk:** jalur platform/worker lintas tenant harus dirancang hati-hati (risiko eskalasi).
- **Perlu dipantau:** pelanggaran RLS / upaya lintas tenant = alert kritis.

### Konfirmasi

- Test SQL: role `rustwa_app` tanpa `app.tenant_id` → 0 baris di setiap tabel tenant; dengan tenant A tidak bisa membaca/menulis baris tenant B.
- Test CI otomatis: daftar semua tabel yang punya kolom `tenant_id` harus punya RLS `ENABLE`+`FORCE` dan policy (query `pg_class.relrowsecurity`/`relforcerowsecurity`).
- Matriks otorisasi otomatis endpoint × peran × tenant lain (Fase 2).
- SAST kustom: query tanpa scope tenant.

## Pro dan Kontra Opsi

### Schema per tenant

- Baik: isolasi kuat, backup per tenant mudah.
- Buruk: ribuan skema → migrasi lambat & rapuh, katalog membengkak, pool koneksi rumit.

### Database per tenant

- Baik: isolasi terkuat; cocok untuk Enterprise dedicated.
- Buruk: biaya & operasi tinggi; tetap bisa ditawarkan sebagai deployment dedicated tanpa mengubah kode (tenant tunggal).

### Tanpa RLS

- Baik: paling sederhana.
- Buruk: satu bug query = kebocoran data; bertentangan dengan prinsip defense in depth (filter aplikasi tidak boleh jadi satu-satunya proteksi).

## Informasi Lain

Daftar tabel yang wajib RLS: lihat [`docs/architecture/data-model.md`](../architecture/data-model.md).
