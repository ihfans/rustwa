-- Audit log dasar. Append-only.
-- prev_hash/entry_hash disiapkan untuk hash chain tamper-evident (logika di Fase 2).
CREATE TABLE audit_logs (
    id            uuid        PRIMARY KEY,
    tenant_id     uuid        NULL, -- NULL untuk aksi platform/sistem
    actor_type    text        NOT NULL CHECK (actor_type IN ('anonymous', 'system', 'user', 'api_key', 'platform_user')),
    actor_id      text        NULL CHECK (char_length(actor_id) <= 128),
    action        text        NOT NULL CHECK (char_length(action) BETWEEN 1 AND 128),
    resource_type text        NULL CHECK (char_length(resource_type) <= 64),
    resource_id   text        NULL CHECK (char_length(resource_id) <= 128),
    reason        text        NULL CHECK (char_length(reason) <= 1000),
    ip            inet        NULL,
    user_agent    text        NULL CHECK (char_length(user_agent) <= 512),
    metadata      jsonb       NOT NULL DEFAULT '{}'::jsonb CHECK (octet_length(metadata::text) <= 16384),
    prev_hash     bytea       NULL,
    entry_hash    bytea       NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX audit_logs_tenant_created_idx ON audit_logs (tenant_id, created_at DESC);
CREATE INDEX audit_logs_created_idx ON audit_logs (created_at DESC);
CREATE INDEX audit_logs_action_idx ON audit_logs (action, created_at DESC);

-- Tolak UPDATE/DELETE/TRUNCATE pada audit log (pertahanan berlapis selain GRANT INSERT-only).
-- Purge retensi kelak dilakukan lewat migrasi/fungsi khusus yang diaudit.
CREATE FUNCTION audit_logs_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_logs is append-only (% not allowed)', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

CREATE TRIGGER audit_logs_no_update_delete
    BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION audit_logs_append_only();

CREATE TRIGGER audit_logs_no_truncate
    BEFORE TRUNCATE ON audit_logs
    FOR EACH STATEMENT EXECUTE FUNCTION audit_logs_append_only();

-- Role aplikasi hanya boleh INSERT/SELECT. Role dibuat oleh skrip
-- deploy/postgres/roles.sql; di DB dev/test tanpa role tersebut blok ini dilewati.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rustwa_app') THEN
        REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM rustwa_app;
    END IF;
END
$$;
