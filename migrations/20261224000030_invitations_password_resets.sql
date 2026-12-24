-- Invitations to a tenant and password reset links. Both store only the SHA-256 hash of the
-- 256-bit token in the link. With email the token is created when the message is sent, so the
-- hash is null until then.

CREATE TABLE tenant_invitations (
    id           uuid PRIMARY KEY,
    tenant_id    uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    -- Trimmed and lowercased, like users.email.
    email        text NOT NULL CHECK (char_length(email) BETWEEN 3 AND 254 AND email = lower(email)),
    role         text NOT NULL CHECK (role IN
                     ('owner', 'admin', 'developer', 'marketer', 'agent', 'approver', 'viewer')),
    -- The invitation counts only while this person may still grant the role.
    invited_by   uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    -- Language of the email.
    locale       text NOT NULL CHECK (char_length(locale) <= 16),
    token_hash   bytea UNIQUE CHECK (octet_length(token_hash) = 32),
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    accepted_at  timestamptz,
    revoked_at   timestamptz,
    CHECK (accepted_at IS NULL OR revoked_at IS NULL)
);
CREATE UNIQUE INDEX tenant_invitations_open_key ON tenant_invitations (tenant_id, email)
    WHERE accepted_at IS NULL AND revoked_at IS NULL;
CREATE INDEX tenant_invitations_tenant_idx ON tenant_invitations (tenant_id, id);
CREATE INDEX tenant_invitations_inviter_idx ON tenant_invitations (invited_by);

ALTER TABLE tenant_invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_invitations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tenant_invitations
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY platform_access ON tenant_invitations
    USING (NULLIF(current_setting('app.platform', true), '') = 'on')
    WITH CHECK (NULLIF(current_setting('app.platform', true), '') = 'on');

CREATE TABLE password_resets (
    id          uuid PRIMARY KEY,
    -- Null when nobody has the requested address. Such requests take the same path, so that the
    -- response time does not reveal which accounts exist.
    user_id     uuid REFERENCES users (id) ON DELETE CASCADE,
    token_hash  bytea UNIQUE CHECK (octet_length(token_hash) = 32),
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL
);
CREATE INDEX password_resets_user_idx ON password_resets (user_id);
CREATE INDEX password_resets_expires_idx ON password_resets (expires_at);

ALTER TABLE password_resets ENABLE ROW LEVEL SECURITY;
ALTER TABLE password_resets FORCE ROW LEVEL SECURITY;
CREATE POLICY own_rows ON password_resets
    USING (user_id = NULLIF(current_setting('app.user_id', true), '')::uuid)
    WITH CHECK (user_id = NULLIF(current_setting('app.user_id', true), '')::uuid);
CREATE POLICY platform_access ON password_resets
    USING (NULLIF(current_setting('app.platform', true), '') = 'on')
    WITH CHECK (NULLIF(current_setting('app.platform', true), '') = 'on');

ALTER TABLE user_sessions DROP CONSTRAINT user_sessions_revoked_reason_check;
ALTER TABLE user_sessions ADD CONSTRAINT user_sessions_revoked_reason_check
    CHECK (revoked_reason IN ('logout', 'user_revoked', 'password_changed', 'refresh_reuse',
                              'mfa_changed', 'operator_reset', 'password_reset'));

ALTER TABLE login_throttles DROP CONSTRAINT login_throttles_scope_check;
ALTER TABLE login_throttles ADD CONSTRAINT login_throttles_scope_check
    CHECK (scope IN ('login_client', 'login_account', 'login_ip', 'step_up', 'setup_ip', 'mfa',
                     'reset_ip', 'reset_account', 'invite'));
