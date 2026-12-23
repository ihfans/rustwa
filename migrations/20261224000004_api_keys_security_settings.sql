-- API keys (hash only) and per-tenant security settings.

CREATE TABLE api_keys (
    id            uuid PRIMARY KEY,
    tenant_id     uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name          text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
    key_hash      bytea NOT NULL UNIQUE CHECK (octet_length(key_hash) = 32),
    -- Visible part, e.g. rwk_live_1a2b3c4d. Not enough to reconstruct the key.
    key_prefix    text NOT NULL CHECK (char_length(key_prefix) <= 32),
    permissions   text[] NOT NULL CHECK (cardinality(permissions) BETWEEN 1 AND 64),
    -- Empty = any address (the tenant allowlist still applies).
    allowed_ips   cidr[] NOT NULL DEFAULT '{}' CHECK (cardinality(allowed_ips) <= 64),
    created_by    uuid REFERENCES users (id) ON DELETE SET NULL,
    expires_at    timestamptz,
    last_used_at  timestamptz,
    revoked_at    timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX api_keys_tenant_idx ON api_keys (tenant_id, revoked_at);
CREATE INDEX api_keys_creator_idx ON api_keys (tenant_id, created_by);

CREATE TABLE security_settings (
    tenant_id             uuid PRIMARY KEY REFERENCES tenants (id) ON DELETE CASCADE,
    -- Applies to dashboard and API key access. Empty = no restriction.
    ip_allowlist          cidr[] NOT NULL DEFAULT '{}' CHECK (cardinality(ip_allowlist) <= 256),
    -- Null = only the global session lifetime applies.
    idle_timeout_minutes  integer CHECK (idle_timeout_minutes BETWEEN 5 AND 10080),
    updated_at            timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE api_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON api_keys
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
-- Authentication lookup: whoever presents the key can find exactly that key.
CREATE POLICY key_lookup ON api_keys FOR SELECT
    USING (key_hash = decode(NULLIF(current_setting('app.api_key_hash', true), ''), 'hex'));
CREATE POLICY platform_access ON api_keys
    USING (NULLIF(current_setting('app.platform', true), '') = 'on')
    WITH CHECK (NULLIF(current_setting('app.platform', true), '') = 'on');

-- Keys outlive the membership of the person who created them. The tenant can still see who that
-- was, as long as it has such a key.
CREATE POLICY api_key_creator_read ON users FOR SELECT
    USING (EXISTS (
        SELECT 1 FROM api_keys k
        WHERE k.created_by = users.id
          AND k.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
    ));

ALTER TABLE security_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON security_settings
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY platform_access ON security_settings
    USING (NULLIF(current_setting('app.platform', true), '') = 'on')
    WITH CHECK (NULLIF(current_setting('app.platform', true), '') = 'on');
