-- Step 2 (v0.3.0) for SQLite 3.35+. Email becomes optional for OIDC accounts,
-- and OIDC accounts gain a groups snapshot. SQLite cannot drop NOT NULL in
-- place, so this step rebuilds authkit_users with SQLite's documented
-- procedure (https://www.sqlite.org/lang_altertable.html#otheralter).
-- Accounts, passwords, links and sessions are kept, and so are application
-- rows that reference authkit_users(id).
--
-- On a fresh install authkit_users is empty, so the rebuild cannot touch an
-- application row, and the step runs like any other, even with foreign keys
-- on. When authkit_users already has rows, apply it like this:
--
--   1. On one connection, outside any transaction, run PRAGMA foreign_keys=OFF.
--      With foreign keys on, dropping the old table would cascade into
--      application tables. This step refuses to run in that case.
--   2. Drop application views and triggers that name authkit_users.
--   3. BEGIN, apply this step, and run PRAGMA foreign_key_check. It must
--      return no rows. Then COMMIT.
--   4. Recreate those views and triggers, then PRAGMA foreign_keys=ON.
CREATE TEMP TABLE IF NOT EXISTS authkit_migration_guard (
    foreign_keys INTEGER
        CONSTRAINT "turn PRAGMA foreign_keys off before this step" CHECK (foreign_keys = 0)
);
INSERT INTO authkit_migration_guard SELECT foreign_keys FROM pragma_foreign_keys
    WHERE EXISTS (SELECT 1 FROM authkit_users);
DROP TABLE authkit_migration_guard;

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
    CHECK ((issuer IS NULL AND subject IS NULL) OR
           (issuer IS NOT NULL AND subject IS NOT NULL AND password_hash IS NULL AND link_digest IS NULL)),
    CHECK ((link_digest IS NULL AND link_kind IS NULL AND link_until IS NULL) OR
           (link_digest IS NOT NULL AND link_kind IS NOT NULL AND link_until IS NOT NULL)),
    CHECK (issuer IS NOT NULL OR email IS NOT NULL),
    CHECK (issuer IS NOT NULL OR oidc_groups IS NULL)
);

INSERT INTO authkit_users_next (id,username,email,role,disabled,revision,password_hash,
    issuer,subject,link_digest,link_kind,link_until,reset_after)
SELECT id,username,email,role,disabled,revision,password_hash,
    issuer,subject,link_digest,link_kind,link_until,reset_after FROM authkit_users;

DROP TABLE authkit_users;
ALTER TABLE authkit_users_next RENAME TO authkit_users;
