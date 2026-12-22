-- Status setup instance: instance baru terkunci sampai setup diselesaikan
-- memakai token setup sekali pakai (dicetak di log, kedaluwarsa 1 jam).
-- Hanya hash token (SHA-256) yang disimpan. Tabel singleton (id selalu 1).
CREATE TABLE instance_setup (
    id                       smallint    PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    status                   text        NOT NULL DEFAULT 'pending'
                                         CHECK (status IN ('pending', 'token_verified', 'completed')),
    token_hash               bytea       NULL CHECK (octet_length(token_hash) = 32),
    token_issued_at          timestamptz NULL,
    token_expires_at         timestamptz NULL,
    token_used_at            timestamptz NULL,
    -- Sesi setup singkat yang diterbitkan setelah token diverifikasi; dipakai untuk membuat
    -- admin pertama (Fase 2).
    setup_session_hash       bytea       NULL CHECK (octet_length(setup_session_hash) = 32),
    setup_session_expires_at timestamptz NULL,
    failed_attempts          integer     NOT NULL DEFAULT 0,
    completed_at             timestamptz NULL,
    created_at               timestamptz NOT NULL DEFAULT now(),
    updated_at               timestamptz NOT NULL DEFAULT now()
);

INSERT INTO instance_setup (id) VALUES (1);
