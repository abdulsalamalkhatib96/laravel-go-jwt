-- Apply with a migration ledger, in a transaction.
CREATE TABLE jwt_sessions (
    id text PRIMARY KEY,
    subject text NOT NULL,
    profile_id text NOT NULL CHECK (length(profile_id) = 64),
    issued_at timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    version bigint NOT NULL DEFAULT 1 CHECK (version > 0),
    CHECK (absolute_expires_at > issued_at)
);
CREATE INDEX jwt_sessions_subject_idx ON jwt_sessions(profile_id, subject);
CREATE INDEX jwt_sessions_expiry_idx ON jwt_sessions(absolute_expires_at, id);

CREATE TABLE jwt_refresh_tokens (
    id text PRIMARY KEY,
    session_id text NOT NULL REFERENCES jwt_sessions(id) ON DELETE CASCADE,
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    replaced_by text,
    revoked_at timestamptz,
    CHECK (expires_at > created_at),
    CHECK ((consumed_at IS NULL) = (replaced_by IS NULL)),
    UNIQUE (session_id, id),
    FOREIGN KEY (session_id, replaced_by) REFERENCES jwt_refresh_tokens(session_id, id) DEFERRABLE INITIALLY DEFERRED
);
CREATE INDEX jwt_refresh_session_idx ON jwt_refresh_tokens(session_id);
CREATE INDEX jwt_refresh_expiry_idx ON jwt_refresh_tokens(expires_at);
CREATE UNIQUE INDEX jwt_refresh_active_idx ON jwt_refresh_tokens(session_id) WHERE consumed_at IS NULL;
