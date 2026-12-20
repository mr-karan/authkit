// Package postgres implements authkit account, session, link, and attempt
// stores backed by PostgreSQL. Callers own the *sql.DB, driver, connection
// pool, and migration execution.
package postgres

import (
	"embed"
	"io/fs"
)

//go:embed migrations
var migrations embed.FS

// AccountMigrations lists the PostgreSQL account schema steps in order. Apply
// each step once, in its own transaction, and record how many steps ran.
// Later releases only append steps.
var AccountMigrations = load("account")

// AttemptMigrations lists the PostgreSQL pending-OIDC-attempt schema steps in
// order.
var AttemptMigrations = load("attempt")

func load(dir string) []string {
	names, err := fs.Glob(migrations, "migrations/"+dir+"/*.sql")
	if err != nil || len(names) == 0 {
		panic("postgres: missing migrations for " + dir)
	}
	steps := make([]string, len(names))
	for i, name := range names {
		b, err := migrations.ReadFile(name)
		if err != nil {
			panic(err)
		}
		steps[i] = string(b)
	}
	return steps
}
