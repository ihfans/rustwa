-- Webhook endpoints of a tenant and the deliveries of events to them.

-- When the deliveries of an event were created, NULL = not yet. Retention keeps those events.
-- Everything written before this migration counts as done.
ALTER TABLE events ADD COLUMN dispatched_at timestamptz DEFAULT now();
ALTER TABLE events ALTER COLUMN dispatched_at DROP DEFAULT;
CREATE INDEX events_undispatched_idx ON events (seq) WHERE dispatched_at IS NULL;
-- Target for composite foreign keys.
ALTER TABLE events ADD CONSTRAINT events_tenant_key UNIQUE (tenant_id, id);

CREATE TABLE webhooks (
    id                         uuid PRIMARY KEY,
    tenant_id                  uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    url                        text NOT NULL CHECK (octet_length(url) BETWEEN 1 AND 2048),
    description                text CHECK (char_length(description) BETWEEN 1 AND 200),
    -- Names of event types, or just '*' for all of them.
    events                     text[] NOT NULL
                               CHECK (cardinality(events) BETWEEN 1 AND 100
                                      AND array_position(events, NULL) IS NULL),
    enabled                    boolean NOT NULL DEFAULT true,
    disabled_reason            text CHECK (disabled_reason IN ('user', 'failing')),
    -- First failed attempt since the last success, and how many there were.
    failing_since              timestamptz,
    failure_count              integer NOT NULL DEFAULT 0 CHECK (failure_count >= 0),
    -- Signing secrets, encrypted with the data key of the tenant. See
    -- docs/adr/0004-key-hierarchy-envelope-encryption.md.
    encrypted_secret           bytea NOT NULL CHECK (octet_length(encrypted_secret) <= 1024),
    secret_key_id              uuid NOT NULL,
    -- Last characters of the secret, to tell secrets apart.
    secret_hint                text NOT NULL CHECK (char_length(secret_hint) = 4),
    -- Secret before the last rotation. Signs too until it expires.
    encrypted_previous_secret  bytea CHECK (octet_length(encrypted_previous_secret) <= 1024),
    previous_secret_key_id     uuid,
    previous_secret_expires_at timestamptz,
    -- Deleted for its tenant. The dispatcher removes the deliveries bit by bit, then the row.
    deleted_at                 timestamptz,
    created_at                 timestamptz NOT NULL DEFAULT now(),
    updated_at                 timestamptz NOT NULL DEFAULT now(),
    CHECK (enabled = (disabled_reason IS NULL)),
    CHECK (deleted_at IS NULL OR NOT enabled),
    CHECK ((failing_since IS NULL) = (failure_count = 0)),
    CHECK ((encrypted_previous_secret IS NULL) = (previous_secret_key_id IS NULL)
           AND (encrypted_previous_secret IS NULL) = (previous_secret_expires_at IS NULL)),
    FOREIGN KEY (tenant_id, secret_key_id) REFERENCES encryption_keys (tenant_id, id),
    FOREIGN KEY (tenant_id, previous_secret_key_id) REFERENCES encryption_keys (tenant_id, id),
    -- Target for composite foreign keys, and the order of the list.
    UNIQUE (tenant_id, id)
);
CREATE INDEX webhooks_deleted_idx ON webhooks (id) WHERE deleted_at IS NOT NULL;
CREATE INDEX webhooks_secret_key_idx ON webhooks (tenant_id, secret_key_id);
CREATE INDEX webhooks_previous_secret_key_idx ON webhooks (tenant_id, previous_secret_key_id)
    WHERE previous_secret_key_id IS NOT NULL;

CREATE TABLE webhook_deliveries (
    id               uuid PRIMARY KEY,
    tenant_id        uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    webhook_id       uuid NOT NULL,
    -- NULL for a test, which is not about an event. The contents are read from the event with
    -- each attempt and never copied here.
    event_id         uuid,
    status           text NOT NULL DEFAULT 'PENDING'
                     CHECK (status IN ('PENDING', 'DELIVERED', 'FAILED')),
    -- Attempts that were started.
    attempt_count    integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    -- Tests and retries by a person: the next failure is final.
    single_attempt   boolean NOT NULL DEFAULT false,
    -- Result of the last attempt. The error is a stable code, never free text.
    response_code    integer CHECK (response_code BETWEEN 100 AND 999),
    latency_ms       integer CHECK (latency_ms >= 0),
    error            text CHECK (char_length(error) <= 64),
    -- While an attempt runs: when it is given up because its worker is gone.
    next_attempt_at  timestamptz,
    -- The running attempt. Another value means that this attempt no longer counts.
    lease_id         uuid,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    CHECK ((status = 'PENDING') = (next_attempt_at IS NOT NULL)),
    CHECK (status = 'PENDING' OR lease_id IS NULL),
    FOREIGN KEY (tenant_id, webhook_id) REFERENCES webhooks (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, event_id) REFERENCES events (tenant_id, id) ON DELETE CASCADE
);
-- An event reaches a webhook once, no matter how often it is dispatched.
CREATE UNIQUE INDEX webhook_deliveries_event_key
    ON webhook_deliveries (tenant_id, webhook_id, event_id) WHERE event_id IS NOT NULL;
CREATE INDEX webhook_deliveries_list_idx ON webhook_deliveries (tenant_id, webhook_id, id DESC);
-- For the retention of events.
CREATE INDEX webhook_deliveries_event_idx ON webhook_deliveries (tenant_id, event_id)
    WHERE event_id IS NOT NULL;
-- Work for the dispatcher.
CREATE INDEX webhook_deliveries_pending_idx
    ON webhook_deliveries (tenant_id, webhook_id, next_attempt_at) WHERE status = 'PENDING';
CREATE INDEX webhook_deliveries_due_idx ON webhook_deliveries (next_attempt_at)
    WHERE status = 'PENDING';
CREATE INDEX webhook_deliveries_running_idx ON webhook_deliveries (tenant_id, webhook_id)
    WHERE lease_id IS NOT NULL;

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['webhooks', 'webhook_deliveries']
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
