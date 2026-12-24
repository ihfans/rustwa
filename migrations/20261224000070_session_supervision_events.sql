-- What the API asks of a session, what the session worker reports back, and the event log.

ALTER TABLE sessions
    -- Written by the API, followed by the worker that holds the lease.
    ADD COLUMN desired_state      text NOT NULL DEFAULT 'stopped'
                                  CHECK (desired_state IN ('running', 'stopped')),
    -- Grows with every command, so that a worker notices a restart and an outdated result
    -- cannot overrule a newer command.
    ADD COLUMN generation         bigint NOT NULL DEFAULT 0 CHECK (generation >= 0),
    -- Unlink the phone while stopping.
    ADD COLUMN logout_requested   boolean NOT NULL DEFAULT false,
    ADD COLUMN pairing_method     text NOT NULL DEFAULT 'qr'
                                  CHECK (pairing_method IN ('qr', 'code')),
    -- Phone that types the pairing code. Removed once the pairing ends.
    ADD COLUMN pairing_phone      text CHECK (pairing_phone ~ '^\+[1-9][0-9]{6,14}$'),
    -- Current QR contents or pairing code on its way from the worker to the API. Encrypted, valid
    -- for seconds, and removed as soon as the session leaves WAITING_FOR_PAIRING.
    ADD COLUMN pairing_kind       text CHECK (pairing_kind IN ('qr', 'code')),
    ADD COLUMN encrypted_pairing  bytea CHECK (octet_length(encrypted_pairing) <= 16384),
    ADD COLUMN pairing_key_id     uuid,
    ADD COLUMN pairing_expires_at timestamptz,
    -- Why the last connection ended. Stable codes, never free text.
    ADD COLUMN last_error_code    text CHECK (char_length(last_error_code) <= 64),
    ADD COLUMN last_error_reason  text CHECK (char_length(last_error_reason) <= 64),
    ADD COLUMN retry_count        integer NOT NULL DEFAULT 0 CHECK (retry_count >= 0),
    ADD COLUMN next_retry_at      timestamptz,
    ADD CHECK ((encrypted_pairing IS NULL) = (pairing_key_id IS NULL)),
    ADD CHECK (pairing_method = 'qr' OR pairing_phone IS NOT NULL),
    ADD CHECK (deleted_at IS NULL
               OR (encrypted_pairing IS NULL AND pairing_phone IS NULL AND desired_state = 'stopped')),
    ADD FOREIGN KEY (tenant_id, pairing_key_id) REFERENCES encryption_keys (tenant_id, id);

-- Work for the session workers, across tenants: sessions to open, and leases left behind.
CREATE INDEX sessions_claim_idx ON sessions (next_retry_at NULLS FIRST, id)
    WHERE deleted_at IS NULL AND (desired_state = 'running' OR lease_owner IS NOT NULL);
CREATE INDEX sessions_pairing_key_idx ON sessions (tenant_id, pairing_key_id)
    WHERE pairing_key_id IS NOT NULL;

-- Facts for consumers such as streams and webhooks. Written in the transaction that makes them
-- true. The payload never contains secrets.
CREATE TABLE events (
    id             uuid PRIMARY KEY,
    -- Order of insertion. Events of one session are inserted under its row lock, so their
    -- order is exact; between sessions a lower number may become visible later.
    seq            bigint GENERATED ALWAYS AS IDENTITY,
    tenant_id      uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    session_id     uuid,
    event_type     text NOT NULL CHECK (event_type ~ '^[a-z_]+(\.[a-z_]+)+$'
                                        AND char_length(event_type) <= 64),
    event_version  integer NOT NULL DEFAULT 1 CHECK (event_version > 0),
    payload        jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(payload) = 'object'),
    occurred_at    timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, session_id) REFERENCES sessions (tenant_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX events_tenant_seq_key ON events (tenant_id, seq);
CREATE INDEX events_session_idx ON events (tenant_id, session_id, seq)
    WHERE session_id IS NOT NULL;

ALTER TABLE events ENABLE ROW LEVEL SECURITY;
ALTER TABLE events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON events
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY platform_access ON events
    USING (NULLIF(current_setting('app.platform', true), '') = 'on')
    WITH CHECK (NULLIF(current_setting('app.platform', true), '') = 'on');
