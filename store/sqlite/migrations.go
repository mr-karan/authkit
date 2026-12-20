// Package sqlite implements authkit account, session, link, and attempt stores
// backed by SQLite 3.35 or later. Callers own the *sql.DB, driver, connection
// pool, and migration execution.
package sqlite

import (
	"embed"

	"github.com/mr-karan/authkit/internal/sqlstore"
)

//go:embed migrations
var migrations embed.FS

// AccountMigrations lists the SQLite account schema steps in order. Apply each
// step once, in its own transaction, and record how many steps ran. Later
// releases only append steps. SQLite step 2 rebuilds authkit_users; see its
// header comments and the operations guide before applying to an existing
// populated table.
var AccountMigrations []string

// AttemptMigrations lists the SQLite pending-OIDC-attempt schema steps in order.
var AttemptMigrations []string

func init() {
	AccountMigrations = sqlstore.LoadMigrations(migrations, "sqlite", "account")
	AttemptMigrations = sqlstore.LoadMigrations(migrations, "sqlite", "attempt")
}
