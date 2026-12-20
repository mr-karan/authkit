CREATE TABLE oidc_attempts (
    attempt_key BLOB PRIMARY KEY NOT NULL CHECK (length(attempt_key) = 32),
    fingerprint BLOB NOT NULL CHECK (length(fingerprint) = 32),
    callback_url TEXT NOT NULL,
    nonce TEXT NOT NULL,
    verifier TEXT NOT NULL,
    next_path TEXT NOT NULL,
    expires_ns BIGINT NOT NULL
);
CREATE INDEX oidc_attempts_expiry ON oidc_attempts (expires_ns);
