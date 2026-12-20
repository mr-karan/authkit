// Package postgres implements authkit account, session, link, and attempt
// stores backed by PostgreSQL. Callers own the *sql.DB, driver, connection
// pool, and migration execution.
package postgres

import (
	"embed"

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
