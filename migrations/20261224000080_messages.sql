-- Conversations, messages, and the attempts to send them.
--
-- The messages table is also the queue: the worker that holds the lease of a session takes its
-- QUEUED messages. Every change happens under the row lock of the session.

CREATE TABLE conversations (
    id                uuid PRIMARY KEY,
    tenant_id         uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    session_id        uuid NOT NULL,
    kind              text NOT NULL CHECK (kind IN ('person', 'group')),
    -- E.164 number of a person, or the ID of a group at the provider.
    address           text NOT NULL CHECK (octet_length(address) BETWEEN 1 AND 1024),
    -- Name the person chose. Untrusted text.
    display_name      text CHECK (char_length(display_name) <= 256),
    -- IDs grow with time, so this orders conversations by activity.
    last_message_id   uuid NOT NULL,
    last_message_at   timestamptz NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    CHECK (kind = 'group' OR address ~ '^\+[1-9][0-9]{6,14}$'),
    FOREIGN KEY (tenant_id, session_id) REFERENCES sessions (tenant_id, id) ON DELETE CASCADE,
    UNIQUE (tenant_id, session_id, kind, address),
    -- Targets for composite foreign keys.
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, session_id, id)
);
CREATE INDEX conversations_activity_idx ON conversations (tenant_id, last_message_id DESC);

CREATE TABLE messages (
    id                   uuid PRIMARY KEY,
    tenant_id            uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    session_id           uuid NOT NULL,
    conversation_id      uuid NOT NULL,
    direction            text NOT NULL CHECK (direction IN ('outbound', 'inbound')),
    message_type         text NOT NULL CHECK (char_length(message_type) BETWEEN 1 AND 32),
    -- Contents. For inbound messages untrusted.
    payload              jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object'
                             AND octet_length(payload::text) <= 1048576),
    -- Who wrote an inbound message.
    sender               text CHECK (sender ~ '^\+[1-9][0-9]{6,14}$'),
    sender_name          text CHECK (char_length(sender_name) <= 256),
    reply_to_message_id  uuid,
    -- ID assigned by the provider.
    external_message_id  text CHECK (octet_length(external_message_id) BETWEEN 1 AND 1024),
    status               text NOT NULL CHECK (status IN (
                             'QUEUED', 'PROCESSING', 'ACCEPTED', 'SENT', 'DELIVERED', 'READ',
                             'FAILED', 'UNKNOWN', 'RECEIVED')),
    -- Stable codes, never free text.
    error_code           text CHECK (char_length(error_code) <= 64),
    error_reason         text CHECK (char_length(error_reason) <= 64),
    -- 0 = most important, 9 = bulk.
    priority             smallint NOT NULL DEFAULT 5 CHECK (priority BETWEEN 0 AND 9),
    -- All attempts; numbers the rows of message_attempts.
    attempt_count        integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    -- Automatic retries since the message was queued by a person.
    retry_count          integer NOT NULL DEFAULT 0 CHECK (retry_count >= 0),
    next_attempt_at      timestamptz,
    -- A message still queued by then is not sent any more.
    ttl_seconds          integer CHECK (ttl_seconds > 0),
    expires_at           timestamptz,
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now(),
    sent_at              timestamptz,
    delivered_at         timestamptz,
    read_at              timestamptz,
    CHECK ((direction = 'inbound') = (status = 'RECEIVED')),
    CHECK (direction = 'outbound' OR (sender IS NOT NULL AND external_message_id IS NOT NULL)),
    CHECK (direction = 'inbound' OR (ttl_seconds IS NOT NULL AND expires_at IS NOT NULL)),
    CHECK (status <> 'QUEUED' OR next_attempt_at IS NOT NULL),
    FOREIGN KEY (tenant_id, session_id, conversation_id)
        REFERENCES conversations (tenant_id, session_id, id) ON DELETE CASCADE,
    UNIQUE (tenant_id, id)
);
-- A provider may deliver a message again. The sender chooses the ID, so it only counts within
-- their own messages: nobody can suppress the message of somebody else.
CREATE UNIQUE INDEX messages_inbound_key
    ON messages (tenant_id, conversation_id, sender, external_message_id)
    WHERE direction = 'inbound';
CREATE INDEX messages_external_idx ON messages (tenant_id, session_id, external_message_id)
    WHERE external_message_id IS NOT NULL;
CREATE INDEX messages_list_idx ON messages (tenant_id, id DESC);
CREATE INDEX messages_session_idx ON messages (tenant_id, session_id, id DESC);
CREATE INDEX messages_conversation_idx ON messages (tenant_id, conversation_id, id DESC);
CREATE INDEX messages_queue_idx ON messages (tenant_id, session_id, priority, id)
    WHERE status = 'QUEUED';
CREATE INDEX messages_processing_idx ON messages (tenant_id, session_id, conversation_id)
    WHERE status = 'PROCESSING';
-- Across tenants, for the worker that expires messages.
CREATE INDEX messages_expiry_idx ON messages (expires_at) WHERE status = 'QUEUED';

CREATE TABLE message_attempts (
    id              uuid PRIMARY KEY,
    tenant_id       uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    message_id      uuid NOT NULL,
    attempt_number  integer NOT NULL CHECK (attempt_number > 0),
    status          text NOT NULL CHECK (status IN ('PROCESSING', 'ACCEPTED', 'NOT_SENT', 'UNKNOWN')),
    error_code      text CHECK (char_length(error_code) <= 64),
    error_reason    text CHECK (char_length(error_reason) <= 64),
    -- Numeric error code of the remote service.
    provider_code   bigint,
    started_at      timestamptz NOT NULL DEFAULT now(),
    finished_at     timestamptz,
    CHECK ((status = 'PROCESSING') = (finished_at IS NULL)),
    FOREIGN KEY (tenant_id, message_id) REFERENCES messages (tenant_id, id) ON DELETE CASCADE,
    UNIQUE (tenant_id, message_id, attempt_number)
);

-- Answers to requests with an Idempotency-Key, so that repeating one does not send twice.
CREATE TABLE idempotency_keys (
    id            uuid PRIMARY KEY,
    tenant_id     uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    key           text NOT NULL CHECK (char_length(key) BETWEEN 1 AND 255),
    -- SHA-256 of what was asked. The same key with another request is a mistake of the client.
    request_hash  bytea NOT NULL CHECK (octet_length(request_hash) = 32),
    -- Its size is limited by the size of the request.
    response      jsonb,
    created_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    UNIQUE (tenant_id, key)
);
CREATE INDEX idempotency_keys_expiry_idx ON idempotency_keys (expires_at);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['conversations', 'messages', 'message_attempts', 'idempotency_keys']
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
