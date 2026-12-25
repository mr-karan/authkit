-- Step 3. Apply once after step 2 in a transaction, including on populated
-- databases. Adds empty tables without rebuilding users or changing sessions.
CREATE TABLE authkit_passkeys (
    id TEXT PRIMARY KEY NOT NULL,
    user_id TEXT NOT NULL REFERENCES authkit_users(id) ON DELETE CASCADE,
    rp_id TEXT NOT NULL,
    name TEXT NOT NULL,
    credential TEXT NOT NULL
);
CREATE INDEX authkit_passkeys_user ON authkit_passkeys (user_id, rp_id);

CREATE TABLE authkit_ceremonies (
    digest TEXT PRIMARY KEY NOT NULL,
    user_id TEXT REFERENCES authkit_users(id) ON DELETE CASCADE,
    state TEXT NOT NULL,
    expires BIGINT NOT NULL
);
CREATE INDEX authkit_ceremonies_user ON authkit_ceremonies (user_id);
CREATE INDEX authkit_ceremonies_expiry ON authkit_ceremonies (expires);

-- SQLite connections can have foreign_keys off.
CREATE TRIGGER authkit_passkeys_cleanup AFTER DELETE ON authkit_users
BEGIN
    DELETE FROM authkit_passkeys WHERE user_id = OLD.id;
    DELETE FROM authkit_ceremonies WHERE user_id = OLD.id;
END;
