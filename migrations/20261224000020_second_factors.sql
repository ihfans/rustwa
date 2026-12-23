-- Second factors: passkeys, authenticator app (TOTP), recovery codes, and pending ceremonies.

CREATE TABLE passkeys (
    id             uuid PRIMARY KEY,
    user_id        uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    credential_id  bytea NOT NULL UNIQUE CHECK (octet_length(credential_id) BETWEEN 1 AND 1023),
    -- Public key, signature counter, and flags. Contains no secret.
    credential     jsonb NOT NULL,
    name           text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 60),
    created_at     timestamptz NOT NULL DEFAULT now(),
    last_used_at   timestamptz
);
CREATE INDEX passkeys_user_idx ON passkeys (user_id);

CREATE TABLE user_totp (
    user_id           uuid PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    -- Encrypted with the platform data key.
    secret_encrypted  bytea NOT NULL,
    -- Null until the first code was entered; not a second factor before that.
    confirmed_at      timestamptz,
    -- Time step of the last accepted code. A code works once.
    last_used_step    bigint,
    created_at        timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE user_recovery_codes (
    user_id     uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    -- SHA-256; the codes carry 80 random bits.
    code_hash   bytea NOT NULL CHECK (octet_length(code_hash) = 32),
    used_at     timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, code_hash)
);

-- Sign-ins waiting for the second factor, and passkey ceremonies of signed-in people.
CREATE TABLE auth_challenges (
    id          uuid PRIMARY KEY,
    user_id     uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    session_id  uuid REFERENCES user_sessions (id) ON DELETE CASCADE,
    purpose     text NOT NULL CHECK (purpose IN ('login', 'step_up', 'passkey_registration')),
    token_hash  bytea UNIQUE CHECK (octet_length(token_hash) = 32),
    -- Server side of the passkey ceremony.
    state       jsonb,
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    CHECK ((purpose = 'login') = (token_hash IS NOT NULL)),
    CHECK ((purpose = 'login') = (session_id IS NULL)),
    UNIQUE (session_id, purpose)
);
CREATE INDEX auth_challenges_user_idx ON auth_challenges (user_id);

-- How the second factor was proven in this session. Null = password only.
ALTER TABLE user_sessions
    ADD COLUMN mfa_method text CHECK (mfa_method IN ('passkey', 'totp', 'recovery_code'));
ALTER TABLE user_sessions DROP CONSTRAINT user_sessions_revoked_reason_check;
ALTER TABLE user_sessions ADD CONSTRAINT user_sessions_revoked_reason_check
    CHECK (revoked_reason IN ('logout', 'user_revoked', 'password_changed', 'refresh_reuse',
                              'mfa_changed', 'operator_reset'));

ALTER TABLE login_throttles DROP CONSTRAINT login_throttles_scope_check;
ALTER TABLE login_throttles ADD CONSTRAINT login_throttles_scope_check
    CHECK (scope IN ('login_client', 'login_account', 'login_ip', 'step_up', 'setup_ip', 'mfa'));

ALTER TABLE security_settings
    ADD COLUMN require_2fa boolean NOT NULL DEFAULT false,
    -- Null = only the global session lifetime applies.
    ADD COLUMN max_session_hours integer CHECK (max_session_hours BETWEEN 1 AND 720);

-- All of these belong to a person: tenant context alone never exposes them.
DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['passkeys', 'user_totp', 'user_recovery_codes', 'auth_challenges']
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY own_rows ON %I
                 USING (user_id = NULLIF(current_setting(''app.user_id'', true), '''')::uuid)
                 WITH CHECK (user_id = NULLIF(current_setting(''app.user_id'', true), '''')::uuid)',
            t);
        EXECUTE format(
            'CREATE POLICY platform_access ON %I
                 USING (NULLIF(current_setting(''app.platform'', true), '''') = ''on'')
                 WITH CHECK (NULLIF(current_setting(''app.platform'', true), '''') = ''on'')',
            t);
    END LOOP;
END
$$;
