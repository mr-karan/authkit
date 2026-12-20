-- Step 2 (v0.3.0) for PostgreSQL. Email becomes optional for OIDC accounts,
-- and OIDC accounts gain a groups snapshot. The table is altered in place,
-- so accounts, sessions, application foreign keys and views are kept.
-- Run this step inside one transaction.
ALTER TABLE authkit_users ALTER COLUMN email DROP NOT NULL;
ALTER TABLE authkit_users ADD COLUMN oidc_groups TEXT;
ALTER TABLE authkit_users ADD CONSTRAINT authkit_users_email_required
    CHECK (issuer IS NOT NULL OR email IS NOT NULL);
ALTER TABLE authkit_users ADD CONSTRAINT authkit_users_groups_oidc
    CHECK (issuer IS NOT NULL OR oidc_groups IS NULL);
