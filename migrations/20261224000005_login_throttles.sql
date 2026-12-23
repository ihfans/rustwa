-- Progressive throttling of credential checks, shared by all instances.
-- Keys are SHA-256 hashes of the account or network address, so the table holds no PII in clear.

CREATE TABLE login_throttles (
    scope            text NOT NULL CHECK (scope IN
                         ('login_client', 'login_account', 'login_ip', 'step_up', 'setup_ip')),
    key_hash         bytea NOT NULL CHECK (octet_length(key_hash) = 32),
    failures         integer NOT NULL DEFAULT 0 CHECK (failures >= 0),
    last_attempt_at  timestamptz NOT NULL DEFAULT now(),
    -- Start of the counting window, for scopes that count per window.
    window_started_at timestamptz NOT NULL DEFAULT now(),
    locked_until     timestamptz,
    PRIMARY KEY (scope, key_hash)
);
CREATE INDEX login_throttles_last_attempt_idx ON login_throttles (last_attempt_at);
