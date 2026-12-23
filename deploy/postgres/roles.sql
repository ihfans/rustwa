-- =============================================================================
-- RustWa - role database terpisah (least privilege)
-- =============================================================================
--
-- Jalankan SEBAGAI SUPERUSER (atau role dengan CREATEROLE + owner database),
-- terhubung ke database RustWa target:
--
--   psql -v ON_ERROR_STOP=1 -d rustwa -f deploy/postgres/roles.sql
--
-- Password opsional lewat variabel psql (tanpa variabel = role LOGIN tanpa
-- password, cocok untuk auth peer/cert; set password belakangan dengan \password):
--
--   psql -d rustwa -v migrator_password='...' -v app_password='...' \
--        -v readonly_password='...' -v backup_password='...' -f roles.sql
--
-- Skrip ini idempoten: aman dijalankan ulang (mis. setelah migrasi untuk
-- menyelaraskan hak pada tabel yang sudah ada).
--
-- | Role             | Hak                                                         |
-- | ---------------- | ----------------------------------------------------------- |
-- | rustwa_migrator  | DDL; owner skema & tabel; HANYA dipakai saat migrasi        |
-- | rustwa_app       | DML saja (SELECT/INSERT/UPDATE/DELETE); bukan owner;        |
-- |                  | tanpa TRUNCATE/DROP/ALTER; NOBYPASSRLS (tunduk RLS)         |
-- | rustwa_readonly  | SELECT saja (laporan/replica); tunduk RLS                   |
-- | rustwa_backup    | Baca semua data untuk pg_dump (pg_read_all_data + BYPASSRLS)|
-- =============================================================================

\set ON_ERROR_STOP on

-- -----------------------------------------------------------------------------
-- 1. Role (cluster-wide) - dibuat jika belum ada, atribut selalu diselaraskan.
-- -----------------------------------------------------------------------------
DO $$
DECLARE
  r text;
BEGIN
  FOREACH r IN ARRAY ARRAY['rustwa_migrator', 'rustwa_app', 'rustwa_readonly', 'rustwa_backup'] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format('CREATE ROLE %I LOGIN', r);
    END IF;
  END LOOP;
END
$$;

-- Tidak ada role aplikasi yang superuser / bisa membuat role / DB / replikasi.
ALTER ROLE rustwa_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
ALTER ROLE rustwa_app      LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
ALTER ROLE rustwa_readonly LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
-- pg_dump pada tabel ber-RLS butuh BYPASSRLS; kredensial backup harus dijaga ketat.
ALTER ROLE rustwa_backup   LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION BYPASSRLS INHERIT;

-- Batas aman default untuk proses aplikasi (bisa di-override per sesi).
ALTER ROLE rustwa_app      SET statement_timeout = '30s';
ALTER ROLE rustwa_app      SET idle_in_transaction_session_timeout = '60s';
ALTER ROLE rustwa_readonly SET default_transaction_read_only = on;
ALTER ROLE rustwa_readonly SET statement_timeout = '5min';
ALTER ROLE rustwa_backup   SET default_transaction_read_only = on;

-- Password (opsional, dari variabel psql).
\if :{?migrator_password}
ALTER ROLE rustwa_migrator PASSWORD :'migrator_password';
\endif
\if :{?app_password}
ALTER ROLE rustwa_app PASSWORD :'app_password';
\endif
\if :{?readonly_password}
ALTER ROLE rustwa_readonly PASSWORD :'readonly_password';
\endif
\if :{?backup_password}
ALTER ROLE rustwa_backup PASSWORD :'backup_password';
\endif

-- Backup: predefined role PG14+ (SELECT semua tabel/sequence/skema).
GRANT pg_read_all_data TO rustwa_backup;

-- -----------------------------------------------------------------------------
-- 2. Database - CONNECT hanya untuk role RustWa; PUBLIC dicabut.
-- -----------------------------------------------------------------------------
DO $$
BEGIN
  EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database());
  EXECUTE format('GRANT CONNECT, TEMPORARY ON DATABASE %I TO rustwa_migrator, rustwa_app', current_database());
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO rustwa_readonly, rustwa_backup', current_database());
  -- CREATE di level database: migrator boleh membuat skema/extension trusted.
  EXECUTE format('GRANT CREATE ON DATABASE %I TO rustwa_migrator', current_database());
END
$$;

-- -----------------------------------------------------------------------------
-- 3. Skema public - dimiliki migrator; role lain hanya USAGE.
-- -----------------------------------------------------------------------------
ALTER SCHEMA public OWNER TO rustwa_migrator;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO rustwa_app, rustwa_readonly, rustwa_backup;

-- -----------------------------------------------------------------------------
-- 4. Default privileges - objek BARU yang dibuat rustwa_migrator otomatis
--    memberi DML ke app dan SELECT ke readonly. (Tanpa TRUNCATE/REFERENCES/TRIGGER.)
-- -----------------------------------------------------------------------------
ALTER DEFAULT PRIVILEGES FOR ROLE rustwa_migrator IN SCHEMA public
  REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE rustwa_migrator IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO rustwa_app;
ALTER DEFAULT PRIVILEGES FOR ROLE rustwa_migrator IN SCHEMA public
  GRANT SELECT ON TABLES TO rustwa_readonly;

ALTER DEFAULT PRIVILEGES FOR ROLE rustwa_migrator IN SCHEMA public
  REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE rustwa_migrator IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO rustwa_app;
ALTER DEFAULT PRIVILEGES FOR ROLE rustwa_migrator IN SCHEMA public
  GRANT SELECT ON SEQUENCES TO rustwa_readonly;

-- Fungsi: cabut EXECUTE default dari PUBLIC; beri eksplisit ke app.
ALTER DEFAULT PRIVILEGES FOR ROLE rustwa_migrator IN SCHEMA public
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE rustwa_migrator IN SCHEMA public
  GRANT EXECUTE ON FUNCTIONS TO rustwa_app;

ALTER DEFAULT PRIVILEGES FOR ROLE rustwa_migrator IN SCHEMA public
  GRANT USAGE ON TYPES TO rustwa_app, rustwa_readonly;

-- -----------------------------------------------------------------------------
-- 5. Objek yang SUDAH ada (saat skrip dijalankan ulang setelah migrasi).
-- -----------------------------------------------------------------------------
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM rustwa_app, rustwa_readonly;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO rustwa_app;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO rustwa_readonly;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO rustwa_app;
GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO rustwa_readonly;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO rustwa_app;

-- Tabel riwayat migrasi sqlx: aplikasi cukup membaca (cek versi skema).
DO $$
BEGIN
  IF to_regclass('public._sqlx_migrations') IS NOT NULL THEN
    REVOKE INSERT, UPDATE, DELETE ON public._sqlx_migrations FROM rustwa_app;
  END IF;
END
$$;

-- -----------------------------------------------------------------------------
-- 6. Tabel audit append-only (jejak audit tak bisa diubah): app hanya INSERT (+ SELECT untuk
--    membaca/verifikasi hash chain). WAJIB juga ditulis di migrasi yang membuat
--    tabel audit_logs, mis.:
--
--      REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM rustwa_app;
--      GRANT SELECT, INSERT ON audit_logs TO rustwa_app;
--
--    Default privileges di atas memberi UPDATE/DELETE ke tabel baru, jadi
--    REVOKE eksplisit ini harus ada untuk setiap tabel append-only.
-- -----------------------------------------------------------------------------
DO $$
DECLARE
  t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['audit_logs', 'audit_checkpoints'] LOOP
    IF to_regclass('public.' || t) IS NOT NULL THEN
      EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON public.%I FROM rustwa_app', t);
      EXECUTE format('GRANT SELECT, INSERT ON public.%I TO rustwa_app', t);
    END IF;
  END LOOP;
END
$$;

-- -----------------------------------------------------------------------------
-- 7. Tabel yang barisnya tidak pernah dihapus aplikasi: kepala hash chain audit
--    dan kunci enkripsi (kunci dimusnahkan lewat UPDATE status, bukan DELETE).
-- -----------------------------------------------------------------------------
DO $$
DECLARE
  t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['audit_chain_heads', 'encryption_keys'] LOOP
    IF to_regclass('public.' || t) IS NOT NULL THEN
      EXECUTE format('REVOKE DELETE, TRUNCATE ON public.%I FROM rustwa_app', t);
    END IF;
  END LOOP;
END
$$;
