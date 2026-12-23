-- Plans, resellers, and tenants (root of tenant ownership).
--
-- RLS settings are always transaction-local (`set_config(..., true)`). `current_setting(x, true)`
-- may return '' on a pooled connection after an earlier SET LOCAL, hence NULLIF(..., '').

CREATE TABLE plans (
    id          uuid PRIMARY KEY,
    code        text NOT NULL UNIQUE CHECK (code ~ '^[a-z0-9][a-z0-9_-]{0,62}$'),
    name        text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
    -- Quota name -> non-negative integer. Missing or null = unlimited.
    quotas      jsonb NOT NULL DEFAULT '{}'::jsonb
                CHECK (jsonb_typeof(quotas) = 'object' AND octet_length(quotas::text) <= 8192),
    is_default  boolean NOT NULL DEFAULT false,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX plans_single_default ON plans (is_default) WHERE is_default;

-- Seeded before RLS is enabled: the migrator role is subject to FORCE RLS as well.
INSERT INTO plans (id, code, name, quotas, is_default)
VALUES ('019b0000-0000-7000-8000-000000000001', 'self-hosted', 'Self-hosted',
        '{"max_users": null, "max_api_keys": null}', true);

CREATE TABLE resellers (
    id          uuid PRIMARY KEY,
    name        text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
    status      text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE tenants (
    id                uuid PRIMARY KEY,
    reseller_id       uuid REFERENCES resellers (id) ON DELETE RESTRICT,
    plan_id           uuid NOT NULL REFERENCES plans (id) ON DELETE RESTRICT,
    name              text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
    slug              text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    status            text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    country           text CHECK (country ~ '^[A-Z]{2}$'),
    default_timezone  text NOT NULL DEFAULT 'UTC' CHECK (char_length(default_timezone) <= 64),
    default_locale    text NOT NULL DEFAULT 'en' CHECK (char_length(default_locale) <= 16),
    -- Same shape as plans.quotas; a key present here wins over the plan (null = unlimited).
    quota_overrides   jsonb NOT NULL DEFAULT '{}'::jsonb
                      CHECK (jsonb_typeof(quota_overrides) = 'object'
                             AND octet_length(quota_overrides::text) <= 8192),
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX tenants_reseller_idx ON tenants (reseller_id) WHERE reseller_id IS NOT NULL;
CREATE INDEX tenants_plan_idx ON tenants (plan_id);

ALTER TABLE plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE plans FORCE ROW LEVEL SECURITY;
CREATE POLICY plans_read ON plans FOR SELECT USING (true);
CREATE POLICY platform_access ON plans
    USING (NULLIF(current_setting('app.platform', true), '') = 'on')
    WITH CHECK (NULLIF(current_setting('app.platform', true), '') = 'on');

ALTER TABLE resellers ENABLE ROW LEVEL SECURITY;
ALTER TABLE resellers FORCE ROW LEVEL SECURITY;
CREATE POLICY platform_access ON resellers
    USING (NULLIF(current_setting('app.platform', true), '') = 'on')
    WITH CHECK (NULLIF(current_setting('app.platform', true), '') = 'on');

-- A tenant can read itself but never write itself: status, plan, and quota overrides are
-- platform decisions.
ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_self_read ON tenants FOR SELECT
    USING (id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY platform_access ON tenants
    USING (NULLIF(current_setting('app.platform', true), '') = 'on')
    WITH CHECK (NULLIF(current_setting('app.platform', true), '') = 'on');
