-- Antrian job durable berbasis PostgreSQL.
-- Status: pending -> running -> succeeded | (pending lagi untuk retry) | dead (dead-letter) | cancelled.
-- ID (UUIDv7) dibuat di aplikasi.
CREATE TABLE jobs (
    id               uuid        PRIMARY KEY,
    tenant_id        uuid        NULL,
    queue            text        NOT NULL CHECK (queue ~ '^[a-z0-9_.-]{1,64}$'),
    kind             text        NOT NULL CHECK (char_length(kind) BETWEEN 1 AND 128),
    -- 0 = paling tinggi (OTP/transaksional) ... 9 = paling rendah (kampanye/bulk).
    priority         smallint    NOT NULL DEFAULT 4 CHECK (priority BETWEEN 0 AND 9),
    payload          jsonb       NOT NULL DEFAULT '{}'::jsonb CHECK (octet_length(payload::text) <= 262144),
    status           text        NOT NULL DEFAULT 'pending'
                                 CHECK (status IN ('pending', 'running', 'succeeded', 'dead', 'cancelled')),
    attempts         integer     NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts     integer     NOT NULL DEFAULT 5 CHECK (max_attempts BETWEEN 1 AND 100),
    run_at           timestamptz NOT NULL DEFAULT now(),
    lease_owner      text        NULL,
    lease_expires_at timestamptz NULL,
    last_error       text        NULL CHECK (char_length(last_error) <= 4000),
    dedup_key        text        NULL CHECK (char_length(dedup_key) <= 200),
    completed_at     timestamptz NULL,
    dead_at          timestamptz NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT jobs_running_has_lease CHECK (
        status <> 'running' OR (lease_owner IS NOT NULL AND lease_expires_at IS NOT NULL)
    )
);

-- Klaim job siap jalan: urut prioritas lalu waktu.
CREATE INDEX jobs_ready_idx ON jobs (queue, priority, run_at) WHERE status = 'pending';
-- Reaper lease kedaluwarsa (visibility timeout).
CREATE INDEX jobs_running_lease_idx ON jobs (lease_expires_at) WHERE status = 'running';
-- Dead-letter per antrian.
CREATE INDEX jobs_dead_idx ON jobs (queue, dead_at) WHERE status = 'dead';
-- Purge job selesai.
CREATE INDEX jobs_succeeded_idx ON jobs (completed_at) WHERE status = 'succeeded';
-- Query per tenant (indeks komposit diawali tenant_id).
CREATE INDEX jobs_tenant_idx ON jobs (tenant_id, created_at) WHERE tenant_id IS NOT NULL;
-- Enqueue idempoten: satu job aktif per (queue, dedup_key).
CREATE UNIQUE INDEX jobs_dedup_active_idx ON jobs (queue, dedup_key)
    WHERE dedup_key IS NOT NULL AND status IN ('pending', 'running');
