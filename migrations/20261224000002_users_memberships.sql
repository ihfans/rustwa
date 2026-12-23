-- Users (global identities), tenant memberships, and platform memberships.

CREATE TABLE users (
    id                   uuid PRIMARY KEY,
    -- Always stored trimmed and lowercased by the application.
    email                text NOT NULL CHECK (char_length(email) BETWEEN 3 AND 254 AND email = lower(email)),
    name                 text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
    -- Argon2id PHC string.
    password_hash        text NOT NULL CHECK (password_hash LIKE '$argon2id$%'),
    password_changed_at  timestamptz NOT NULL DEFAULT now(),
    status               text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    locale               text NOT NULL DEFAULT 'en' CHECK (char_length(locale) <= 16),
    timezone             text NOT NULL DEFAULT 'UTC' CHECK (char_length(timezone) <= 64),
    last_login_at        timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX users_email_key ON users (email);

CREATE TABLE tenant_memberships (
    id          uuid PRIMARY KEY,
    tenant_id   uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id     uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role        text NOT NULL CHECK (role IN
                    ('owner', 'admin', 'developer', 'marketer', 'agent', 'approver', 'viewer')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, user_id)
);
CREATE INDEX tenant_memberships_user_idx ON tenant_memberships (user_id);

CREATE TABLE platform_memberships (
    id          uuid PRIMARY KEY,
    user_id     uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    role        text NOT NULL CHECK (role IN
                    ('platform_owner', 'platform_admin', 'platform_support',
                     'platform_billing', 'platform_viewer')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (user_id, role)
);

ALTER TABLE tenant_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_memberships FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tenant_memberships
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY own_memberships_read ON tenant_memberships FOR SELECT
    USING (user_id = NULLIF(current_setting('app.user_id', true), '')::uuid);
CREATE POLICY platform_access ON tenant_memberships
    USING (NULLIF(current_setting('app.platform', true), '') = 'on')
    WITH CHECK (NULLIF(current_setting('app.platform', true), '') = 'on');

CREATE POLICY member_read ON tenants FOR SELECT
    USING (EXISTS (
        SELECT 1 FROM tenant_memberships m
        WHERE m.tenant_id = tenants.id
          AND m.user_id = NULLIF(current_setting('app.user_id', true), '')::uuid
    ));

-- Users have no tenant_id: a tenant sees only the people who are its members, and a user can
-- read and update only their own row.
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;
CREATE POLICY self_read ON users FOR SELECT
    USING (id = NULLIF(current_setting('app.user_id', true), '')::uuid);
CREATE POLICY self_update ON users FOR UPDATE
    USING (id = NULLIF(current_setting('app.user_id', true), '')::uuid)
    WITH CHECK (id = NULLIF(current_setting('app.user_id', true), '')::uuid);
CREATE POLICY co_member_read ON users FOR SELECT
    USING (EXISTS (
        SELECT 1 FROM tenant_memberships m
        WHERE m.user_id = users.id
          AND m.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
    ));
CREATE POLICY platform_access ON users
    USING (NULLIF(current_setting('app.platform', true), '') = 'on')
    WITH CHECK (NULLIF(current_setting('app.platform', true), '') = 'on');

ALTER TABLE platform_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE platform_memberships FORCE ROW LEVEL SECURITY;
CREATE POLICY own_memberships_read ON platform_memberships FOR SELECT
    USING (user_id = NULLIF(current_setting('app.user_id', true), '')::uuid);
CREATE POLICY platform_access ON platform_memberships
    USING (NULLIF(current_setting('app.platform', true), '') = 'on')
    WITH CHECK (NULLIF(current_setting('app.platform', true), '') = 'on');
