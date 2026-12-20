-- Step 2 (v0.3.0) for SQLite 3.35+ and PostgreSQL. Email becomes optional for
-- OIDC accounts, and OIDC accounts gain a groups snapshot. The users table is
-- rebuilt because SQLite cannot drop NOT NULL in place. Every session ends,
-- so everyone signs in again. Accounts, passwords and links are kept.
DROP TABLE authkit_sessions;

CREATE TABLE authkit_users_next (
    id TEXT PRIMARY KEY NOT NULL,
    username TEXT NOT NULL UNIQUE,
    email TEXT UNIQUE,
    role TEXT NOT NULL,
    disabled INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0,1)),
    revision BIGINT NOT NULL DEFAULT 1,
    password_hash TEXT,
    issuer TEXT,
    subject TEXT,
    oidc_groups TEXT,
    link_digest TEXT UNIQUE,
    link_kind TEXT CHECK (link_kind IN ('invite','reset')),
    link_until BIGINT,
    reset_after BIGINT NOT NULL DEFAULT 0,
    UNIQUE (issuer, subject),
    CHECK (issuer IS NOT NULL OR email IS NOT NULL),
    CHECK ((issuer IS NULL AND subject IS NULL AND oidc_groups IS NULL) OR
           (issuer IS NOT NULL AND subject IS NOT NULL AND password_hash IS NULL AND link_digest IS NULL)),
    CHECK ((link_digest IS NULL AND link_kind IS NULL AND link_until IS NULL) OR
           (link_digest IS NOT NULL AND link_kind IS NOT NULL AND link_until IS NOT NULL))
);

INSERT INTO authkit_users_next (id,username,email,role,disabled,revision,password_hash,
    issuer,subject,link_digest,link_kind,link_until,reset_after)
SELECT id,username,email,role,disabled,revision,password_hash,
    issuer,subject,link_digest,link_kind,link_until,reset_after FROM authkit_users;

DROP TABLE authkit_users;
ALTER TABLE authkit_users_next RENAME TO authkit_users;

CREATE TABLE authkit_sessions (
    digest TEXT PRIMARY KEY NOT NULL,
    user_id TEXT NOT NULL REFERENCES authkit_users(id) ON DELETE CASCADE,
    revision BIGINT NOT NULL,
    expires BIGINT NOT NULL
);
CREATE INDEX authkit_sessions_expiry ON authkit_sessions (expires);
CREATE INDEX authkit_sessions_user ON authkit_sessions (user_id);
