-- Step 2 (v0.3.0) for SQLite 3.35+. Email becomes optional for OIDC accounts,
-- and OIDC accounts gain a groups snapshot. SQLite cannot drop NOT NULL in
-- place, so this step rebuilds authkit_users with SQLite's documented
-- procedure (https://www.sqlite.org/lang_altertable.html#otheralter).
-- Accounts, passwords, links and sessions are kept, and so are application
-- rows that reference authkit_users(id).
--
-- The rebuild keeps only the columns it knows, so the step refuses to run,
-- before it changes anything, when it was already applied or when
-- authkit_users has columns that the application added. It also refuses
-- application triggers and indexes on authkit_users, which would go with the
-- old table. Views, and triggers on other tables, that name authkit_users
-- make the step fail. Drop all of them before the step and recreate them
-- after it.
--
-- Run this step inside one transaction, with any drops and recreates around
-- it. Outside a transaction, a failure part way would leave a half-built
-- table.
--
-- On a fresh install authkit_users is empty, so the rebuild cannot touch an
-- application row, and the step runs like any other, even with foreign keys
-- on. When authkit_users already has rows, apply it like this:
--
--   1. On one connection, outside any transaction, run PRAGMA foreign_keys=OFF.
--      With foreign keys on, dropping the old table would cascade into
--      application tables. This step refuses to run in that case.
--   2. BEGIN. In that one transaction, drop application views, triggers and
--      indexes that name authkit_users, apply this step, and run PRAGMA
--      foreign_key_check, which must return no rows. Then recreate those
--      objects, record the step and COMMIT.
--   3. Run PRAGMA foreign_keys=ON.
DROP TABLE IF EXISTS temp.authkit_migration_guard;
CREATE TEMP TABLE authkit_migration_guard (
    applied INTEGER
        CONSTRAINT "step 2 already applied" CHECK (applied = 0),
    unknown_columns INTEGER
        CONSTRAINT "authkit_users has columns this step would drop" CHECK (unknown_columns = 0),
    table_objects INTEGER
        CONSTRAINT "drop triggers and indexes on authkit_users before this step" CHECK (table_objects = 0),
    foreign_keys INTEGER
        CONSTRAINT "turn PRAGMA foreign_keys off before this step" CHECK (foreign_keys = 0)
);
INSERT INTO authkit_migration_guard (applied)
    SELECT COUNT(*) FROM pragma_table_xinfo('authkit_users') WHERE name = 'oidc_groups';
INSERT INTO authkit_migration_guard (unknown_columns)
    SELECT COUNT(*) FROM pragma_table_xinfo('authkit_users') WHERE name NOT IN ('id','username',
        'email','role','disabled','revision','password_hash','issuer','subject','link_digest',
        'link_kind','link_until','reset_after','oidc_groups');
INSERT INTO authkit_migration_guard (table_objects)
    SELECT COUNT(*) FROM (SELECT type, tbl_name, sql FROM sqlite_schema
        UNION ALL SELECT type, tbl_name, sql FROM sqlite_temp_schema)
    WHERE type IN ('trigger','index') AND tbl_name = 'authkit_users' COLLATE NOCASE
        AND sql IS NOT NULL;
INSERT INTO authkit_migration_guard (foreign_keys) SELECT foreign_keys FROM pragma_foreign_keys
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
