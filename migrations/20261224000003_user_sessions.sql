-- Dashboard login sessions. Only SHA-256 hashes of the opaque 256-bit tokens are stored.

CREATE TABLE user_sessions (
    id                   uuid PRIMARY KEY,
    user_id              uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    -- Active tenant of the session; membership is re-checked on every request.
    tenant_id            uuid REFERENCES tenants (id) ON DELETE SET NULL,
    access_hash          bytea NOT NULL UNIQUE CHECK (octet_length(access_hash) = 32),
    access_expires_at    timestamptz NOT NULL,
    refresh_hash         bytea NOT NULL UNIQUE CHECK (octet_length(refresh_hash) = 32),
    csrf_hash            bytea NOT NULL CHECK (octet_length(csrf_hash) = 32),
    -- Sliding refresh expiry, never later than absolute_expires_at.
    expires_at           timestamptz NOT NULL,
    absolute_expires_at  timestamptz NOT NULL,
    step_up_expires_at   timestamptz,
    device               text NOT NULL DEFAULT 'Unknown' CHECK (char_length(device) <= 120),
    ip                   inet,
    created_at           timestamptz NOT NULL DEFAULT now(),
    last_seen_at         timestamptz NOT NULL DEFAULT now(),
    revoked_at           timestamptz,
    revoked_reason       text CHECK (revoked_reason IN
                             ('logout', 'user_revoked', 'password_changed', 'refresh_reuse')),
    CHECK ((revoked_at IS NULL) = (revoked_reason IS NULL)),
    CHECK (expires_at <= absolute_expires_at)
);
CREATE INDEX user_sessions_user_idx ON user_sessions (user_id, revoked_at);
CREATE INDEX user_sessions_tenant_idx ON user_sessions (tenant_id) WHERE tenant_id IS NOT NULL;

-- Refresh tokens that were already exchanged. Seeing one again means the token leaked, with one
-- exception: while the successor is still current, a retry within a few seconds is accepted,
-- because the response carrying the successor may have been lost.
CREATE TABLE user_session_rotated_tokens (
    token_hash      bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
    session_id      uuid NOT NULL REFERENCES user_sessions (id) ON DELETE CASCADE,
    successor_hash  bytea NOT NULL CHECK (octet_length(successor_hash) = 32),
    rotated_at      timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX user_session_rotated_tokens_session_idx ON user_session_rotated_tokens (session_id);

-- A session belongs to a person, not to a tenant: tenant context alone never exposes it.
ALTER TABLE user_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_sessions FORCE ROW LEVEL SECURITY;
CREATE POLICY own_sessions ON user_sessions
    USING (user_id = NULLIF(current_setting('app.user_id', true), '')::uuid)
    WITH CHECK (user_id = NULLIF(current_setting('app.user_id', true), '')::uuid);
CREATE POLICY platform_access ON user_sessions
    USING (NULLIF(current_setting('app.platform', true), '') = 'on')
    WITH CHECK (NULLIF(current_setting('app.platform', true), '') = 'on');

ALTER TABLE user_session_rotated_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_session_rotated_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY platform_access ON user_session_rotated_tokens
    USING (NULLIF(current_setting('app.platform', true), '') = 'on')
    WITH CHECK (NULLIF(current_setting('app.platform', true), '') = 'on');
