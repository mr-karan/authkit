// Package sqlstore contains SQL account, session, link, and attempt logic
// shared by store/sqlite and store/postgres.
package sqlstore

import (
	"io/fs"
)

// LoadMigrations reads ordered *.sql steps from migrations/<dir> in fsys.
func LoadMigrations(fsys fs.FS, pkg, dir string) []string {
	names, err := fs.Glob(fsys, "migrations/"+dir+"/*.sql")
	if err != nil || len(names) == 0 {
		panic(pkg + ": missing migrations for " + dir)
	}
	steps := make([]string, len(names))
	for i, name := range names {
		b, err := fs.ReadFile(fsys, name)
		if err != nil {
			panic(err)
		}
		steps[i] = string(b)
	}
	return steps
}
