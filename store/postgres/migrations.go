// Package postgres implements authkit account, session, link, and attempt
// stores backed by PostgreSQL. Callers own the *sql.DB, driver, connection
// pool, and migration execution.
package postgres

import (
	"context"
	"database/sql"
	"embed"
	"errors"

	"github.com/mr-karan/authkit/internal/sqlstore"
)

//go:embed migrations
var migrations embed.FS

// AccountMigrations lists the PostgreSQL account schema steps in order. Apply
// each step once, in its own transaction, and record how many steps ran.
// Later releases only append steps.
var AccountMigrations []string

// AttemptMigrations lists the PostgreSQL pending-OIDC-attempt schema steps in
// order.
var AttemptMigrations []string

func init() {
	AccountMigrations = sqlstore.LoadMigrations(migrations, "postgres", "account")
	AttemptMigrations = sqlstore.LoadMigrations(migrations, "postgres", "attempt")
}

// AccountsReady reports whether the current AccountMigrations (steps 1 and 2)
// have been applied to db in the active non-temporary search_path
// (authkit_users, authkit_sessions, and step 2's oidc_groups column exist as
// regular or partitioned tables).
func AccountsReady(ctx context.Context, db *sql.DB) (bool, error) {
	if db == nil {
		return false, errors.New("postgres: nil database")
	}
	var ready bool
	err := db.QueryRowContext(ctx, `SELECT EXISTS (
			SELECT 1
			FROM pg_class c
			JOIN pg_namespace n ON n.oid = c.relnamespace
			JOIN pg_attribute a ON a.attrelid = c.oid
			WHERE c.relname = 'authkit_users'
			  AND c.relkind IN ('r', 'p')
			  AND n.nspname = ANY (current_schemas(false))
			  AND a.attname = 'oidc_groups'
			  AND NOT a.attisdropped
		) AND EXISTS (
			SELECT 1
			FROM pg_class c
			JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE c.relname = 'authkit_sessions'
			  AND c.relkind IN ('r', 'p')
			  AND n.nspname = ANY (current_schemas(false))
		)`).Scan(&ready)
	if err != nil {
		return false, err
	}
	return ready, nil
}
