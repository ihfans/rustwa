-- Event streams read the log while it is being written, and old events are removed.

-- Streams consider all numbers up to a point settled once every transaction that may have taken
-- one of them has ended. They recognise those transactions by their ID, so a transaction needs an
-- ID before it takes a number: this runs before the identity column is evaluated.
CREATE FUNCTION events_assign_xid() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_current_xact_id();
    RETURN NULL;
END
$$;
CREATE TRIGGER events_assign_xid BEFORE INSERT ON events
    FOR EACH STATEMENT EXECUTE FUNCTION events_assign_xid();

-- Wakes consumers on commit. The channel is `rustwa_events::NOTIFY_CHANNEL`.
CREATE FUNCTION events_notify() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('rustwa_events', NEW.tenant_id::text);
    RETURN NULL;
END
$$;
CREATE TRIGGER events_notify AFTER INSERT ON events
    FOR EACH ROW EXECUTE FUNCTION events_notify();

-- For the retention, across tenants.
CREATE INDEX events_retention_idx ON events (occurred_at);

-- Highest number that retention removed, so that a consumer coming back with an older position
-- learns that it missed something.
CREATE TABLE event_retention_marks (
    tenant_id   uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    -- The session, or the tenant for events that are not about a session.
    scope_id    uuid NOT NULL,
    purged_seq  bigint NOT NULL,
    PRIMARY KEY (tenant_id, scope_id)
);

ALTER TABLE event_retention_marks ENABLE ROW LEVEL SECURITY;
ALTER TABLE event_retention_marks FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON event_retention_marks
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY platform_access ON event_retention_marks
    USING (NULLIF(current_setting('app.platform', true), '') = 'on')
    WITH CHECK (NULLIF(current_setting('app.platform', true), '') = 'on');
