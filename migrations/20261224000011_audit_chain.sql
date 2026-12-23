-- Tamper-evident audit log: one hash chain per partition (one per tenant, plus the platform
-- partition for rows with tenant_id IS NULL). The hash is computed by the application; see
-- crates/rustwa-storage/src/audit_chain.rs for the canonical encoding.
--
-- Partition id = tenant_id, or the nil UUID for the platform partition.

ALTER TABLE audit_logs ADD COLUMN chain_seq bigint NULL;

-- Rows written before this migration keep NULL hashes and stay unverifiable. NOT VALID skips
-- them while enforcing the chain columns on every new row.
ALTER TABLE audit_logs ADD CONSTRAINT audit_logs_chained CHECK (
    chain_seq IS NOT NULL AND chain_seq >= 1
    AND prev_hash IS NOT NULL AND octet_length(prev_hash) = 32
    AND entry_hash IS NOT NULL AND octet_length(entry_hash) = 32
) NOT VALID;

-- A chain can never fork, and verification reads it in order.
CREATE UNIQUE INDEX audit_logs_chain_idx ON audit_logs
    ((COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid)), chain_seq)
    WHERE chain_seq IS NOT NULL;

-- Current end of each chain. Locking this row serializes appends within a partition.
CREATE TABLE audit_chain_heads (
    partition_id    uuid   PRIMARY KEY,
    last_seq        bigint NOT NULL DEFAULT 0 CHECK (last_seq >= 0),
    -- NULL while the chain is empty.
    last_hash       bytea  NULL CHECK (octet_length(last_hash) = 32),
    -- Rows that predate the chain; pinned so that rows cannot later pose as old ones.
    unchained_count bigint NOT NULL DEFAULT 0 CHECK (unchained_count >= 0),
    CONSTRAINT audit_chain_heads_empty CHECK ((last_seq = 0) = (last_hash IS NULL))
);

INSERT INTO audit_chain_heads (partition_id, unchained_count)
SELECT COALESCE(tenant_id, '00000000-0000-0000-0000-000000000000'::uuid), count(*)
FROM audit_logs GROUP BY 1;

-- No RLS here on purpose: appends happen without a tenant context (failed logins, setup), and
-- the table holds only counters and hashes. The trigger limits what the application can do.
CREATE FUNCTION audit_chain_heads_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.last_seq <> 0 OR NEW.unchained_count <> 0 THEN
            RAISE EXCEPTION 'a new audit chain must start empty'
                USING ERRCODE = 'insufficient_privilege';
        END IF;
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE'
       AND NEW.partition_id = OLD.partition_id
       AND NEW.unchained_count = OLD.unchained_count
       AND NEW.last_seq = OLD.last_seq + 1 THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'audit chain heads can only advance by one entry (% rejected)', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

CREATE TRIGGER audit_chain_heads_guard_row
    BEFORE INSERT OR UPDATE OR DELETE ON audit_chain_heads
    FOR EACH ROW EXECUTE FUNCTION audit_chain_heads_guard();
CREATE TRIGGER audit_chain_heads_guard_truncate
    BEFORE TRUNCATE ON audit_chain_heads
    FOR EACH STATEMENT EXECUTE FUNCTION audit_chain_heads_guard();

-- Authenticated statements "partition P had entry N with hash H at time T".
CREATE TABLE audit_checkpoints (
    id              uuid        PRIMARY KEY,
    partition_id    uuid        NOT NULL,
    last_seq        bigint      NOT NULL CHECK (last_seq >= 1),
    last_entry_id   uuid        NOT NULL,
    chain_hash      bytea       NOT NULL CHECK (octet_length(chain_hash) = 32),
    unchained_count bigint      NOT NULL CHECK (unchained_count >= 0),
    algorithm       text        NOT NULL CHECK (char_length(algorithm) BETWEEN 1 AND 64),
    key_id          text        NOT NULL CHECK (char_length(key_id) BETWEEN 1 AND 128),
    signature       bytea       NOT NULL CHECK (octet_length(signature) BETWEEN 32 AND 1024),
    created_at      timestamptz NOT NULL
);
CREATE INDEX audit_checkpoints_partition_idx ON audit_checkpoints (partition_id, last_seq);

CREATE FUNCTION audit_checkpoints_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_checkpoints is append-only (% not allowed)', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;
CREATE TRIGGER audit_checkpoints_no_update_delete
    BEFORE UPDATE OR DELETE ON audit_checkpoints
    FOR EACH ROW EXECUTE FUNCTION audit_checkpoints_append_only();
CREATE TRIGGER audit_checkpoints_no_truncate
    BEFORE TRUNCATE ON audit_checkpoints
    FOR EACH STATEMENT EXECUTE FUNCTION audit_checkpoints_append_only();

ALTER TABLE audit_checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_checkpoints FORCE ROW LEVEL SECURITY;
CREATE POLICY platform_access ON audit_checkpoints
    USING (NULLIF(current_setting('app.platform', true), '') = 'on')
    WITH CHECK (NULLIF(current_setting('app.platform', true), '') = 'on');

-- Anyone may append (login failures have no context), nobody may update or delete, and reading
-- needs the owning tenant or a platform context.
ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_append ON audit_logs FOR INSERT WITH CHECK (true);
CREATE POLICY tenant_read ON audit_logs FOR SELECT
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY platform_read ON audit_logs FOR SELECT
    USING (NULLIF(current_setting('app.platform', true), '') = 'on');

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rustwa_app') THEN
        REVOKE DELETE, TRUNCATE ON audit_chain_heads FROM rustwa_app;
        REVOKE UPDATE, DELETE, TRUNCATE ON audit_checkpoints FROM rustwa_app;
    END IF;
END
$$;
