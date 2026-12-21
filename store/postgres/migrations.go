// Package postgres implements authkit account, session, link, and attempt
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

// AccountsReady reports whether the current AccountMigrations (steps 1 and 2)
// have been applied to db so authkit_users (with step 2's oidc_groups column)
// and authkit_sessions resolve via search_path to persistent regular or
// partitioned tables.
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
		) AND EXISTS (
			SELECT 1
			FROM pg_class c
			WHERE c.oid = to_regclass('authkit_sessions')
			  AND c.relkind IN ('r', 'p')
			  AND c.relpersistence <> 't'
		)`).Scan(&ready)
	if err != nil {
		return false, err
	}
	return ready, nil
}
