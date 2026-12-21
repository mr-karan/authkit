// Package sqlite implements authkit account, session, link, and attempt stores
// backed by SQLite 3.35 or later. Callers own the *sql.DB, driver, connection
// pool, and migration execution.
package sqlite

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
	accountMigrations = sqlstore.LoadMigrations(migrations, "sqlite", "account")
	attemptMigrations = sqlstore.LoadMigrations(migrations, "sqlite", "attempt")
)

// AccountMigrations returns a copy of the ordered account schema steps.
// Apply each step once in its own transaction and record how many steps ran.
// Later releases only append steps. SQLite step 2 rebuilds authkit_users.
// Read its header comments and docs/cookbook/operations.md#apply-migrations
// before applying it to a populated table.
func AccountMigrations() []string { return slices.Clone(accountMigrations) }

// AttemptMigrations returns a copy of the ordered pending login schema steps.
func AttemptMigrations() []string { return slices.Clone(attemptMigrations) }

// AccountsReady reports whether the current AccountMigrations (steps 1 and 2)
// have been applied to db's main schema (authkit_users, authkit_sessions, and
// step 2's oidc_groups column exist).
func AccountsReady(ctx context.Context, db *sql.DB) (bool, error) {
	if db == nil {
		return false, errors.New("sqlite: nil database")
	}
	var tables int
	if err := db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('authkit_users','authkit_sessions')`).Scan(&tables); err != nil {
		return false, err
	}
	if tables != 2 {
		return false, nil
	}
	var col int
	if err := db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM pragma_table_info('authkit_users', 'main') WHERE name='oidc_groups'`).Scan(&col); err != nil {
		return false, err
	}
	return col == 1, nil
}
