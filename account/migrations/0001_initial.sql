-- Step 1 (v0.2.0) for SQLite 3.35+ and PostgreSQL: the initial account tables.
CREATE TABLE authkit_users (
    id TEXT PRIMARY KEY NOT NULL,
    username TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL,
    disabled INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0,1)),
    revision BIGINT NOT NULL DEFAULT 1,
    password_hash TEXT,
    issuer TEXT,
    subject TEXT,
    link_digest TEXT UNIQUE,
    link_kind TEXT CHECK (link_kind IN ('invite','reset')),
    link_until BIGINT,
    reset_after BIGINT NOT NULL DEFAULT 0,
    UNIQUE (issuer, subject),
    CHECK ((issuer IS NULL AND subject IS NULL) OR
           (issuer IS NOT NULL AND subject IS NOT NULL AND password_hash IS NULL AND link_digest IS NULL)),
    CHECK ((link_digest IS NULL AND link_kind IS NULL AND link_until IS NULL) OR
           (link_digest IS NOT NULL AND link_kind IS NOT NULL AND link_until IS NOT NULL))
);

CREATE TABLE authkit_sessions (
    digest TEXT PRIMARY KEY NOT NULL,
    user_id TEXT NOT NULL REFERENCES authkit_users(id) ON DELETE CASCADE,
    revision BIGINT NOT NULL,
    expires BIGINT NOT NULL
);
CREATE INDEX authkit_sessions_expiry ON authkit_sessions (expires);
CREATE INDEX authkit_sessions_user ON authkit_sessions (user_id);
