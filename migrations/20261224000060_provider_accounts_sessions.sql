-- Provider accounts and WhatsApp sessions. Logins to the dashboard are in user_sessions.
--
-- Secrets are encrypted with the data key of the tenant. The ciphertext carries its format
-- version, algorithm, and key ID; the key ID is repeated in a column, so that rows can be found by
-- key when it is rotated. Its version is in encryption_keys.
-- See docs/adr/0004-key-hierarchy-envelope-encryption.md.

-- Target for composite foreign keys: a row can only name a key of its own tenant.
ALTER TABLE encryption_keys ADD CONSTRAINT encryption_keys_tenant_key UNIQUE (tenant_id, id);

CREATE TABLE provider_accounts (
    id                     uuid PRIMARY KEY,
    tenant_id              uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    provider_type          text NOT NULL
                           CHECK (provider_type IN ('cloud_official', 'web_unofficial', 'sandbox')),
    -- ID of the account at the provider, e.g. a WhatsApp Business Account ID.
    external_account_id    text CHECK (char_length(external_account_id) BETWEEN 1 AND 255),
    encrypted_credentials  bytea CHECK (octet_length(encrypted_credentials) <= 65536),
    credentials_key_id     uuid,
    status                 text NOT NULL DEFAULT 'active'
                           CHECK (status IN ('active', 'credentials_invalid', 'disabled')),
    -- Settings and labels. Never secrets.
    metadata               jsonb NOT NULL DEFAULT '{}'::jsonb
                           CHECK (jsonb_typeof(metadata) = 'object'
                                  AND octet_length(metadata::text) <= 8192),
    created_at             timestamptz NOT NULL DEFAULT now(),
    updated_at             timestamptz NOT NULL DEFAULT now(),
    deleted_at             timestamptz,
    CHECK ((encrypted_credentials IS NULL) = (credentials_key_id IS NULL)),
    -- Deleting an account destroys its credentials at once.
    CHECK (deleted_at IS NULL OR encrypted_credentials IS NULL),
    FOREIGN KEY (tenant_id, credentials_key_id) REFERENCES encryption_keys (tenant_id, id),
    UNIQUE (tenant_id, id, provider_type)
);
CREATE INDEX provider_accounts_list_idx ON provider_accounts (tenant_id, provider_type, id)
    WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX provider_accounts_external_key
    ON provider_accounts (tenant_id, provider_type, external_account_id)
    WHERE deleted_at IS NULL AND external_account_id IS NOT NULL;
CREATE INDEX provider_accounts_key_idx ON provider_accounts (tenant_id, credentials_key_id)
    WHERE credentials_key_id IS NOT NULL;

CREATE TABLE sessions (
    id                           uuid PRIMARY KEY,
    tenant_id                    uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    provider_account_id          uuid NOT NULL,
    provider_type                text NOT NULL,
    name                         text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
    -- E.164, known after pairing.
    phone_number                 text CHECK (phone_number ~ '^\+[1-9][0-9]{6,14}$'),
    status                       text NOT NULL DEFAULT 'CREATED' CHECK (status IN (
                                     'CREATED', 'INITIALIZING', 'WAITING_FOR_PAIRING', 'CONNECTING',
                                     'CONNECTED', 'DISCONNECTED', 'RECONNECTING',
                                     'AUTHENTICATION_REQUIRED', 'DEGRADED', 'FAILED',
                                     'BANNED_OR_LOGGED_OUT', 'STOPPING', 'STOPPED')),
    -- What the provider needs to resume the session, e.g. device keys.
    encrypted_session_reference  bytea CHECK (octet_length(encrypted_session_reference) <= 1048576),
    session_reference_key_id     uuid,
    -- At most one worker holds the connection. The epoch grows with every new owner, so that a
    -- worker that lost its lease can be told apart from the current one.
    lease_owner                  text CHECK (char_length(lease_owner) BETWEEN 1 AND 255),
    lease_expires_at             timestamptz,
    lease_epoch                  bigint NOT NULL DEFAULT 0 CHECK (lease_epoch >= 0),
    last_connected_at            timestamptz,
    last_disconnected_at         timestamptz,
    created_at                   timestamptz NOT NULL DEFAULT now(),
    updated_at                   timestamptz NOT NULL DEFAULT now(),
    deleted_at                   timestamptz,
    CHECK ((encrypted_session_reference IS NULL) = (session_reference_key_id IS NULL)),
    CHECK ((lease_owner IS NULL) = (lease_expires_at IS NULL)),
    CHECK (deleted_at IS NULL OR (encrypted_session_reference IS NULL AND lease_owner IS NULL)),
    -- The account must belong to the same tenant and use the same provider.
    FOREIGN KEY (tenant_id, provider_account_id, provider_type)
        REFERENCES provider_accounts (tenant_id, id, provider_type),
    FOREIGN KEY (tenant_id, session_reference_key_id) REFERENCES encryption_keys (tenant_id, id),
    -- Target for composite foreign keys of later tables.
    UNIQUE (tenant_id, id)
);
CREATE INDEX sessions_account_idx ON sessions (tenant_id, provider_account_id);
CREATE INDEX sessions_status_idx ON sessions (tenant_id, status) WHERE deleted_at IS NULL;
CREATE INDEX sessions_key_idx ON sessions (tenant_id, session_reference_key_id)
    WHERE session_reference_key_id IS NOT NULL;

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['provider_accounts', 'sessions']
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON %I
                 USING (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid)
                 WITH CHECK (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid)',
            t);
        EXECUTE format(
            'CREATE POLICY platform_access ON %I
                 USING (NULLIF(current_setting(''app.platform'', true), '''') = ''on'')
                 WITH CHECK (NULLIF(current_setting(''app.platform'', true), '''') = ''on'')',
            t);
    END LOOP;
END
$$;
