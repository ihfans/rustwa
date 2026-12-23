-- Data encryption keys (DEK), stored only in wrapped form. The KEK never touches the database.
-- See docs/adr/0004-key-hierarchy-envelope-encryption.md.
CREATE TABLE encryption_keys (
    id            uuid        PRIMARY KEY,
    scope         text        NOT NULL CHECK (scope IN ('platform', 'tenant')),
    -- RESTRICT: a tenant cannot vanish while its keys (or the proof of their destruction) exist.
    tenant_id     uuid        NULL REFERENCES tenants (id) ON DELETE RESTRICT,
    purpose       text        NOT NULL CHECK (purpose ~ '^[a-z0-9_.-]{1,64}$'),
    version       integer     NOT NULL CHECK (version >= 1),
    algorithm     text        NOT NULL CHECK (char_length(algorithm) BETWEEN 1 AND 64),
    kms_provider  text        NOT NULL CHECK (char_length(kms_provider) BETWEEN 1 AND 64),
    -- Non-secret fingerprint of the KEK that wraps this row.
    kms_key_ref   text        NOT NULL CHECK (char_length(kms_key_ref) BETWEEN 1 AND 512),
    wrapped_dek   bytea       NULL CHECK (octet_length(wrapped_dek) BETWEEN 32 AND 4096),
    status        text        NOT NULL DEFAULT 'active'
                              CHECK (status IN ('active', 'retiring', 'destroyed')),
    created_at    timestamptz NOT NULL DEFAULT now(),
    rewrapped_at  timestamptz NULL,
    retired_at    timestamptz NULL,
    destroyed_at  timestamptz NULL,
    CONSTRAINT encryption_keys_scope_owner CHECK ((scope = 'tenant') = (tenant_id IS NOT NULL)),
    CONSTRAINT encryption_keys_destroyed_has_no_key CHECK (
        (status = 'destroyed') = (wrapped_dek IS NULL)
        AND (status = 'destroyed') = (destroyed_at IS NOT NULL)
    )
);

CREATE UNIQUE INDEX encryption_keys_version_idx
    ON encryption_keys (tenant_id, purpose, version) NULLS NOT DISTINCT;
-- At most one active key per owner and purpose.
CREATE UNIQUE INDEX encryption_keys_active_idx
    ON encryption_keys (tenant_id, purpose) NULLS NOT DISTINCT WHERE status = 'active';

ALTER TABLE encryption_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE encryption_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON encryption_keys
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY platform_access ON encryption_keys
    USING (NULLIF(current_setting('app.platform', true), '') = 'on')
    WITH CHECK (NULLIF(current_setting('app.platform', true), '') = 'on');

-- Destroying a key is final, and the identity bound into the wrapped DEK never changes.
CREATE FUNCTION encryption_keys_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.status = 'destroyed' THEN
        RAISE EXCEPTION 'encryption key % is destroyed', OLD.id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF (NEW.id, NEW.scope, NEW.tenant_id, NEW.purpose, NEW.version, NEW.algorithm)
       IS DISTINCT FROM (OLD.id, OLD.scope, OLD.tenant_id, OLD.purpose, OLD.version, OLD.algorithm)
    THEN
        RAISE EXCEPTION 'identity of encryption key % cannot change', OLD.id
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER encryption_keys_guard_update
    BEFORE UPDATE ON encryption_keys
    FOR EACH ROW EXECUTE FUNCTION encryption_keys_guard();

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rustwa_app') THEN
        REVOKE DELETE, TRUNCATE ON encryption_keys FROM rustwa_app;
    END IF;
END
$$;
