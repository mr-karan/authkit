// Package postgres implements authkit account, session, and attempt
// stores backed by PostgreSQL. Callers own the *sql.DB, driver, connection
// pool, and migration execution.
package postgres

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"slices"

	"github.com/mr-karan/authkit/internal/sqlstore"
)

//go:embed migrations
var migrations embed.FS

var (
	accountMigrations = sqlstore.LoadMigrations(migrations, "postgres", "account")
	attemptMigrations = sqlstore.LoadMigrations(migrations, "postgres", "attempt")
)

// AccountMigrations returns a copy of the ordered account schema steps.
// Apply each step once in its own transaction and record how many steps ran.
// Later releases only append steps.
func AccountMigrations() []string { return slices.Clone(accountMigrations) }

// AttemptMigrations returns a copy of the ordered pending login schema steps.
func AttemptMigrations() []string { return slices.Clone(attemptMigrations) }

// AccountsReady checks for all account tables through step 3 and step 2's
// oidc_groups column. Temporary tables do not satisfy the check.
func AccountsReady(ctx context.Context, db *sql.DB) (bool, error) {
	if db == nil {
		return false, errors.New("postgres: nil database")
	}
	var ready bool
	err := db.QueryRowContext(ctx, `SELECT EXISTS (
			SELECT 1
			FROM pg_class c
			JOIN pg_attribute a ON a.attrelid = c.oid
			WHERE c.oid = to_regclass('authkit_users')
			  AND c.relkind IN ('r', 'p')
			  AND c.relpersistence <> 't'
			  AND a.attname = 'oidc_groups'
			  AND NOT a.attisdropped
		) AND 3 = (
			SELECT COUNT(*)
			FROM pg_class c
			WHERE c.oid IN (to_regclass('authkit_sessions'),to_regclass('authkit_passkeys'),to_regclass('authkit_ceremonies'))
			  AND c.relkind IN ('r', 'p')
			  AND c.relpersistence <> 't'
		)`).Scan(&ready)
	if err != nil {
		return false, err
	}
	return ready, nil
}
