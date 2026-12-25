-- Alerts for the people of a tenant: an inbox in the dashboard, and channels that carry the same
-- alerts to an email address or a Telegram chat.

CREATE TABLE notification_channels (
    id                uuid PRIMARY KEY,
    tenant_id         uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name              text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
    channel_type      text NOT NULL CHECK (channel_type IN ('email', 'telegram')),
    enabled           boolean NOT NULL DEFAULT true,
    events            text[] NOT NULL
                      CHECK (cardinality(events) BETWEEN 1 AND 20
                             AND array_position(events, NULL) IS NULL),
    -- Email only. Stored like the addresses of users, so that it works without a master key.
    address           text CHECK (char_length(address) BETWEEN 3 AND 254),
    -- Telegram only: bot token and chat, encrypted with the data key of the tenant. See
    -- docs/adr/0004-key-hierarchy-envelope-encryption.md.
    encrypted_config  bytea CHECK (octet_length(encrypted_config) <= 2048),
    config_key_id     uuid,
    -- Where it goes, masked for display.
    destination       text NOT NULL CHECK (char_length(destination) BETWEEN 1 AND 300),
    -- Result of the last attempts. The error is a stable code, never free text.
    last_error        text CHECK (char_length(last_error) <= 64),
    last_success_at   timestamptz,
    last_failure_at   timestamptz,
    last_test_at      timestamptz,
    -- Whose language and time zone the messages use. The tenant's when that person is gone.
    created_by        uuid REFERENCES users (id) ON DELETE SET NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    -- Changed by people only, not by deliveries.
    updated_at        timestamptz NOT NULL DEFAULT now(),
    CHECK ((channel_type = 'email') = (address IS NOT NULL)),
    CHECK ((channel_type = 'telegram') = (encrypted_config IS NOT NULL)),
    CHECK ((encrypted_config IS NULL) = (config_key_id IS NULL)),
    FOREIGN KEY (tenant_id, config_key_id) REFERENCES encryption_keys (tenant_id, id),
    UNIQUE (tenant_id, id)
);
CREATE INDEX notification_channels_key_idx ON notification_channels (tenant_id, config_key_id)
    WHERE config_key_id IS NOT NULL;
CREATE INDEX notification_channels_creator_idx ON notification_channels (created_by)
    WHERE created_by IS NOT NULL;

-- The inbox. Deliveries to channels are jobs that hold only IDs.
--
-- The session and the webhook are not foreign keys: checking one would wait for the row lock of
-- the worker that is busy with the session, and an entry outlives what it is about.
CREATE TABLE notifications (
    id           uuid PRIMARY KEY,
    tenant_id    uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    event_type   text NOT NULL CHECK (event_type IN (
                     'session.disconnected', 'session.action_required', 'session.recovered',
                     'webhook.disabled')),
    session_id   uuid,
    webhook_id   uuid,
    -- Name of the session or host of the webhook at that time.
    subject      text NOT NULL CHECK (char_length(subject) BETWEEN 1 AND 255),
    -- Stable code, never free text.
    reason       text CHECK (char_length(reason) <= 64),
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX notifications_list_idx ON notifications (tenant_id, id DESC);
-- For the retention, across tenants.
CREATE INDEX notifications_retention_idx ON notifications (created_at);

-- How far each person has read the inbox.
CREATE TABLE notification_reads (
    tenant_id   uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id     uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    read_up_to  uuid NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, user_id)
);
CREATE INDEX notification_reads_user_idx ON notification_reads (user_id);

-- Sessions with an open incident, or one that may be starting. No row = nothing to watch.
-- Written by the session monitor only. No foreign key to the session, for the reason above.
CREATE TABLE session_incidents (
    session_id  uuid PRIMARY KEY,
    tenant_id   uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    -- Moved forward by the time the session was connected in between.
    down_since  timestamptz NOT NULL,
    -- Connected again since then. The incident ends when that lasts.
    up_since    timestamptz,
    -- The most severe alert that was given.
    alerted     text CHECK (alerted IN ('session.disconnected', 'session.action_required'))
);
CREATE INDEX session_incidents_tenant_idx ON session_incidents (tenant_id);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['notification_channels', 'notifications', 'notification_reads',
                             'session_incidents']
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
