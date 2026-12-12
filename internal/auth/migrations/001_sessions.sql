CREATE TABLE sessions (
    -- SHA-256 of the cookie value: a leaked database dump can't be replayed as cookies.
    id_hash    text        PRIMARY KEY,
    sub        text        NOT NULL,
    data       jsonb       NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);

CREATE INDEX sessions_sub_idx     ON sessions (sub);
CREATE INDEX sessions_expires_idx ON sessions (expires_at);
