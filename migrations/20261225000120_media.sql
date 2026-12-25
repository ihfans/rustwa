-- Media files. The bytes are in the object storage, under a key made of the two IDs.

CREATE TABLE media_files (
    id           uuid PRIMARY KEY,
    -- Without a cascade: deleting the row first would leave the object behind for good.
    tenant_id    uuid NOT NULL REFERENCES tenants (id),
    origin       text NOT NULL CHECK (origin IN ('upload', 'inbound')),
    kind         text NOT NULL CHECK (kind IN ('image', 'video', 'audio', 'document', 'sticker')),
    -- Determined from the contents.
    mime_type    text NOT NULL CHECK (char_length(mime_type) BETWEEN 3 AND 128),
    size_bytes   bigint NOT NULL CHECK (size_bytes > 0),
    width        integer CHECK (width > 0),
    height       integer CHECK (height > 0),
    -- Untrusted text, cleaned.
    file_name    text CHECK (char_length(file_name) BETWEEN 1 AND 256),
    sha256       bytea NOT NULL CHECK (octet_length(sha256) = 32),
    -- PENDING: the space is reserved, the object is being written.
    -- DELETING: gone for everybody, the object is still to be removed.
    status       text NOT NULL DEFAULT 'PENDING'
                 CHECK (status IN ('PENDING', 'READY', 'DELETING', 'DELETED')),
    -- When housekeeping found that a message uses the file. Others are removed.
    kept_at      timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id)
);
-- For the storage quota.
CREATE INDEX media_files_usage_idx ON media_files (tenant_id) INCLUDE (size_bytes)
    WHERE status <> 'DELETED';
-- For housekeeping, across tenants.
CREATE INDEX media_files_review_idx ON media_files (created_at)
    WHERE status = 'PENDING' OR (status = 'READY' AND kept_at IS NULL);
CREATE INDEX media_files_deleting_idx ON media_files (updated_at) WHERE status = 'DELETING';

ALTER TABLE messages
    ADD COLUMN media_id uuid,
    ADD FOREIGN KEY (tenant_id, media_id) REFERENCES media_files (tenant_id, id);
CREATE INDEX messages_media_idx ON messages (tenant_id, media_id) WHERE media_id IS NOT NULL;

ALTER TABLE media_files ENABLE ROW LEVEL SECURITY;
ALTER TABLE media_files FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON media_files
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY platform_access ON media_files
    USING (NULLIF(current_setting('app.platform', true), '') = 'on')
    WITH CHECK (NULLIF(current_setting('app.platform', true), '') = 'on');
