package account

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"
)

// steps returns the migrations for one engine.
func steps(postgres bool) []string {
	if postgres {
		return PostgresMigrations
	}
	return SQLiteMigrations
}

// Released steps never change. Step 1 is the v0.2.0 account/schema.sql.
func TestReleasedSteps(t *testing.T) {
	const v020 = "acc7ab50c3ee1a59b4324fb63aa8e73ed5a9fba900502ea4eb199763d929d2c8"
	for _, list := range [][]string{SQLiteMigrations, PostgresMigrations} {
		if len(list) != 2 {
			t.Fatalf("%d steps, want 2", len(list))
		}
		if sum := sha256.Sum256([]byte(list[0])); hex.EncodeToString(sum[:]) != v020 {
			t.Fatal("step 1 differs from the released schema")
		}
	}
}

func TestMigrations(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) { upgrade(t, open(t, false), false) })
	t.Run("postgres", func(t *testing.T) { upgrade(t, open(t, true), true) })
}

// apply runs a step as the operations guide describes, with any statements
// around it in the same transaction. SQLite turns foreign keys off outside
// the transaction and checks them before commit.
func apply(t *testing.T, db *sql.DB, postgres bool, queries ...string) error {
	t.Helper()
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	check(t, err)
	defer conn.Close()
	if !postgres {
		_, err := conn.ExecContext(ctx, "PRAGMA foreign_keys=OFF")
		check(t, err)
		defer conn.ExecContext(ctx, "PRAGMA foreign_keys=ON")
	}
	tx, err := conn.BeginTx(ctx, nil)
	check(t, err)
	defer tx.Rollback()
	for _, q := range queries {
		if _, err := tx.Exec(q); err != nil {
			return err
		}
	}
	if !postgres {
		var broken int
		check(t, tx.QueryRow("SELECT COUNT(*) FROM pragma_foreign_key_check").Scan(&broken))
		if broken != 0 {
			t.Fatalf("%d broken foreign keys", broken)
		}
	}
	return tx.Commit()
}

// upgrade applies the first step, writes rows in that shape, then applies
// the remaining steps one at a time, as an application's runner would.
func upgrade(t *testing.T, db *sql.DB, postgres bool) {
	list := steps(postgres)
	exec := func(q string, args ...any) {
		t.Helper()
		_, err := db.Exec(q, args...)
		check(t, err)
	}
	exec(list[0])
	exec(`INSERT INTO authkit_users (id,username,email,role,password_hash) VALUES ('u1','alice','alice@example.org','admin','hash')`)
	exec(`INSERT INTO authkit_users (id,username,email,role,issuer,subject) VALUES ('u2','sam','sam@example.org','member','https://idp.example','s-2')`)
	exec(`INSERT INTO authkit_sessions (digest,user_id,revision,expires) VALUES ('d1','u1',1,4102444800)`)
	for _, step := range list[1:] {
		check(t, apply(t, db, postgres, step))
	}

	var users, sessions int
	check(t, db.QueryRow(`SELECT COUNT(*) FROM authkit_users`).Scan(&users))
	check(t, db.QueryRow(`SELECT COUNT(*) FROM authkit_sessions`).Scan(&sessions))
	if users != 2 || sessions != 1 {
		t.Fatalf("got %d users and %d sessions, want 2 and 1", users, sessions)
	}
	var email, hash, subject string
	check(t, db.QueryRow(`SELECT email,password_hash FROM authkit_users WHERE username='alice'`).Scan(&email, &hash))
	check(t, db.QueryRow(`SELECT subject FROM authkit_users WHERE username='sam'`).Scan(&subject))
	if email != "alice@example.org" || hash != "hash" || subject != "s-2" {
		t.Fatal("upgrade changed account data")
	}
	exec(`INSERT INTO authkit_sessions (digest,user_id,revision,expires) VALUES ('d2','u1',1,4102444800)`)
	exec(`UPDATE authkit_users SET oidc_groups='["ops"]' WHERE id='u2'`)

	// OIDC accounts may lack an email. Local accounts may not, and hold no
	// groups. A present email stays unique across both kinds.
	exec(`INSERT INTO authkit_users (id,username,role,issuer,subject) VALUES ('u3','x1','member','https://idp.example','s-3')`)
	exec(`INSERT INTO authkit_users (id,username,role,issuer,subject) VALUES ('u4','x2','member','https://idp.example','s-4')`)
	for _, bad := range []string{
		`INSERT INTO authkit_users (id,username,role) VALUES ('u5','nomail','member')`,
		`INSERT INTO authkit_users (id,username,email,role,issuer,subject) VALUES ('u6','x3','alice@example.org','member','https://idp.example','s-6')`,
		`UPDATE authkit_users SET oidc_groups='["ops"]' WHERE id='u1'`,
	} {
		if _, err := db.Exec(bad); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

// appTable gives the account tables a dependent application table, as an
// app that stores user IDs in its own records has.
func appTable(t *testing.T, db *sql.DB, action string) {
	t.Helper()
	for _, q := range []string{
		SQLiteMigrations[0],
		`CREATE TABLE reports (id INTEGER PRIMARY KEY, owner TEXT REFERENCES authkit_users(id) ` + action + `)`,
		`INSERT INTO authkit_users (id,username,email,role,password_hash) VALUES ('u1','alice','a@example.org','admin','h')`,
		`INSERT INTO authkit_sessions (digest,user_id,revision,expires) VALUES ('d1','u1',1,4102444800)`,
		`INSERT INTO reports (id,owner) VALUES (1,'u1')`,
	} {
		_, err := db.Exec(q)
		check(t, err)
	}
}

func owner(t *testing.T, db *sql.DB) (int, sql.NullString) {
	t.Helper()
	var n int
	var o sql.NullString
	check(t, db.QueryRow(`SELECT COUNT(*) FROM reports`).Scan(&n))
	if n > 0 {
		check(t, db.QueryRow(`SELECT owner FROM reports WHERE id=1`).Scan(&o))
	}
	return n, o
}

// With foreign keys on, step 2 refuses before changing anything. With the
// documented procedure, application rows and their references survive.
func TestSQLiteMigrationKeepsAppRows(t *testing.T) {
	for _, action := range []string{"ON DELETE CASCADE", "ON DELETE SET NULL", ""} {
		t.Run(action, func(t *testing.T) {
			db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "app.db")+"?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)")
			check(t, err)
			defer db.Close()
			appTable(t, db, action)

			tx, err := db.Begin()
			check(t, err)
			_, err = tx.Exec(SQLiteMigrations[1])
			tx.Rollback()
			if err == nil || !strings.Contains(err.Error(), "foreign_keys") {
				t.Fatalf("step ran with foreign keys on: %v", err)
			}
			if _, err := db.Exec(SQLiteMigrations[1]); err == nil {
				t.Fatal("step ran outside a transaction with foreign keys on")
			}
			if n, o := owner(t, db); n != 1 || o.String != "u1" {
				t.Fatalf("refused step changed app rows: %d %v", n, o)
			}

			check(t, apply(t, db, false, SQLiteMigrations[1]))
			if n, o := owner(t, db); n != 1 || o.String != "u1" {
				t.Fatalf("step changed app rows: %d %v", n, o)
			}
			var sessions int
			check(t, db.QueryRow(`SELECT COUNT(*) FROM authkit_sessions`).Scan(&sessions))
			if sessions != 1 {
				t.Fatal("step dropped sessions")
			}

			// The application's foreign key now points at the rebuilt table.
			_, err = db.Exec(`DELETE FROM authkit_sessions; DELETE FROM authkit_users WHERE id='u1'`)
			n, o := owner(t, db)
			switch action {
			case "ON DELETE CASCADE":
				if err != nil || n != 0 {
					t.Fatalf("cascade: %v, %d rows", err, n)
				}
			case "ON DELETE SET NULL":
				if err != nil || o.Valid {
					t.Fatalf("set null: %v, %v", err, o)
				}
			default:
				if err == nil {
					t.Fatal("deleted a referenced user")
				}
			}
		})
	}
}

// SQLite cannot rename a table under a view, or a trigger on another table,
// that names it. The step fails without changes. Dropping and recreating the
// object around the step, in the same transaction, works.
func TestSQLiteMigrationWithView(t *testing.T) {
	for _, o := range []struct{ create, drop string }{
		{`CREATE VIEW admins AS SELECT id FROM authkit_users WHERE role='admin'`, `DROP VIEW admins`},
		{`CREATE TRIGGER touch AFTER INSERT ON reports BEGIN
			UPDATE authkit_users SET revision = revision + 1 WHERE id = new.owner; END`, `DROP TRIGGER touch`},
	} {
		db := sqliteDB(t, false)
		appTable(t, db, "")
		_, err := db.Exec(o.create)
		check(t, err)
		if err := apply(t, db, false, SQLiteMigrations[1]); err == nil || !strings.Contains(err.Error(), "authkit_users") {
			t.Fatalf("step ran under a dependent object: %v", err)
		}
		if n, ref := owner(t, db); n != 1 || ref.String != "u1" {
			t.Fatal("failed step changed data")
		}
		check(t, apply(t, db, false, o.drop, SQLiteMigrations[1], o.create))
		_, err = db.Exec(`INSERT INTO reports (id,owner) VALUES (2,'u1')`)
		check(t, err)
		var objects, revision int
		check(t, db.QueryRow(`SELECT COUNT(*) FROM sqlite_schema WHERE name IN ('admins','touch')`).Scan(&objects))
		check(t, db.QueryRow(`SELECT revision FROM authkit_users WHERE id='u1'`).Scan(&revision))
		if objects != 1 || (strings.Contains(o.create, "TRIGGER") && revision != 2) {
			t.Fatalf("object lost: %d objects, revision %d", objects, revision)
		}
	}
}

// PostgreSQL alters the table in place, so application foreign keys and
// constraint names stay as they were.
func TestPostgresMigrationKeepsAppRows(t *testing.T) {
	db := open(t, true)
	for _, q := range []string{
		PostgresMigrations[0],
		`CREATE TABLE reports (id INTEGER PRIMARY KEY, owner TEXT REFERENCES authkit_users(id) ON DELETE CASCADE)`,
		`CREATE VIEW admins AS SELECT id FROM authkit_users WHERE role='admin'`,
		`INSERT INTO authkit_users (id,username,email,role,password_hash) VALUES ('u1','alice','a@example.org','admin','h')`,
		`INSERT INTO reports (id,owner) VALUES (1,'u1')`,
	} {
		_, err := db.Exec(q)
		check(t, err)
	}
	check(t, apply(t, db, true, PostgresMigrations[1]))
	if n, o := owner(t, db); n != 1 || o.String != "u1" {
		t.Fatalf("step changed app rows: %d %v", n, o)
	}
	var odd int
	check(t, db.QueryRow(`SELECT COUNT(*) FROM pg_constraint WHERE conrelid='authkit_users'::regclass
        AND conname LIKE '%next%'`).Scan(&odd))
	if odd != 0 {
		t.Fatal("unexpected constraint names")
	}
	_, err := db.Exec(`DELETE FROM authkit_users WHERE id='u1'`)
	check(t, err)
	if n, _ := owner(t, db); n != 0 {
		t.Fatal("application foreign key lost")
	}
}

// A fresh install has no accounts, so the rebuild cannot touch application
// rows. Both steps apply in one go with foreign keys on.
func TestSQLiteFreshInstallWithForeignKeys(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "app.db")+"?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)")
	check(t, err)
	defer db.Close()
	for _, q := range []string{
		SQLiteMigrations[0],
		`CREATE TABLE reports (id INTEGER PRIMARY KEY, owner TEXT REFERENCES authkit_users(id) ON DELETE CASCADE)`,
		`INSERT INTO reports (id,owner) VALUES (1,NULL),(2,NULL)`,
	} {
		_, err := db.Exec(q)
		check(t, err)
	}
	tx, err := db.Begin()
	check(t, err)
	_, err = tx.Exec(SQLiteMigrations[1])
	check(t, err)
	check(t, tx.Commit())

	var broken, reports int
	check(t, db.QueryRow(`SELECT COUNT(*) FROM pragma_foreign_key_check`).Scan(&broken))
	check(t, db.QueryRow(`SELECT COUNT(*) FROM reports`).Scan(&reports))
	if broken != 0 || reports != 2 {
		t.Fatalf("%d broken foreign keys, %d reports", broken, reports)
	}
	// The application's foreign key still acts on the rebuilt table.
	for _, q := range []string{
		`INSERT INTO authkit_users (id,username,email,role,password_hash) VALUES ('u1','alice','a@example.org','admin','h')`,
		`INSERT INTO reports (id,owner) VALUES (3,'u1')`,
		`DELETE FROM authkit_users WHERE id='u1'`,
	} {
		_, err := db.Exec(q)
		check(t, err)
	}
	check(t, db.QueryRow(`SELECT COUNT(*) FROM reports`).Scan(&reports))
	if reports != 2 {
		t.Fatalf("cascade left %d reports, want 2", reports)
	}
	if _, err := db.Exec(`INSERT INTO reports (id,owner) VALUES (4,'ghost')`); err == nil {
		t.Fatal("foreign key not enforced after the rebuild")
	}
}

// sqliteDB opens a database file, with foreign keys on when fk is set.
func sqliteDB(t *testing.T, fk bool) *sql.DB {
	t.Helper()
	dsn := filepath.Join(t.TempDir(), "app.db") + "?_pragma=busy_timeout(5000)"
	if fk {
		dsn += "&_pragma=foreign_keys(1)"
	}
	db, err := sql.Open("sqlite", dsn)
	check(t, err)
	t.Cleanup(func() { db.Close() })
	return db
}

// refuses applies step 2 in one transaction and wants an error naming the cause.
func refuses(t *testing.T, db *sql.DB, cause string) {
	t.Helper()
	tx, err := db.Begin()
	check(t, err)
	defer tx.Rollback()
	if _, err := tx.Exec(SQLiteMigrations[1]); err == nil || !strings.Contains(err.Error(), cause) {
		t.Fatalf("got %v, want %q", err, cause)
	}
}

// Step 2 refuses a second run, which would clear every groups snapshot, and
// refuses to rebuild a table with columns it does not know, which it would
// drop. Either way nothing changes.
func TestSQLiteStepTwoRefusesUnknownShapes(t *testing.T) {
	t.Run("rerun", func(t *testing.T) {
		for _, fk := range []bool{false, true} {
			db := sqliteDB(t, fk)
			appTable(t, db, "ON DELETE CASCADE")
			check(t, apply(t, db, false, SQLiteMigrations[1]))
			_, err := db.Exec(`INSERT INTO authkit_users (id,username,role,issuer,subject,oidc_groups)
				VALUES ('u2','sam','member','https://idp.example','s-2','["ops"]')`)
			check(t, err)
			if fk {
				refuses(t, db, "step 2 already applied")
			} else if err := apply(t, db, false, SQLiteMigrations[1]); err == nil || !strings.Contains(err.Error(), "step 2 already applied") {
				t.Fatalf("rerun: %v", err)
			}
			var groups sql.NullString
			check(t, db.QueryRow(`SELECT oidc_groups FROM authkit_users WHERE id='u2'`).Scan(&groups))
			if groups.String != `["ops"]` {
				t.Fatalf("rerun changed groups to %v", groups)
			}
		}
	})
	t.Run("app column", func(t *testing.T) {
		for _, column := range []string{"nickname TEXT", "label TEXT GENERATED ALWAYS AS (username || '!') VIRTUAL"} {
			for _, populated := range []bool{false, true} {
				db := sqliteDB(t, false)
				_, err := db.Exec(SQLiteMigrations[0])
				check(t, err)
				_, err = db.Exec(`ALTER TABLE authkit_users ADD COLUMN ` + column)
				check(t, err)
				if populated {
					_, err = db.Exec(`INSERT INTO authkit_users (id,username,email,role,password_hash) VALUES ('u1','alice','a@example.org','admin','h')`)
					check(t, err)
				}
				const cause = "authkit_users has columns this step would drop"
				if err := apply(t, db, false, SQLiteMigrations[1]); err == nil || !strings.Contains(err.Error(), cause) {
					t.Fatalf("%s: got %v, want %q", column, err, cause)
				}
				var kept int
				check(t, db.QueryRow(`SELECT COUNT(*) FROM pragma_table_xinfo('authkit_users') WHERE name IN ('nickname','label')`).Scan(&kept))
				if kept != 1 {
					t.Fatalf("%s: refused step dropped the column", column)
				}
			}
		}
	})
}

// Triggers and indexes on authkit_users would go with the old table, so step
// 2 refuses them, on a fresh install and with the documented procedure.
// Dropped before the step and recreated after, in the same transaction, they
// survive.
func TestSQLiteStepTwoRefusesTableObjects(t *testing.T) {
	const cause = "drop triggers and indexes on authkit_users before this step"
	for _, o := range []struct{ name, create, drop string }{
		{"stamp", `CREATE TRIGGER stamp AFTER UPDATE OF role ON authkit_users BEGIN
			UPDATE reports SET owner = new.id WHERE owner = old.id; END`, `DROP TRIGGER stamp`},
		{"users_role", `CREATE INDEX users_role ON authkit_users (role)`, `DROP INDEX users_role`},
	} {
		present := func(db *sql.DB) bool {
			var n int
			check(t, db.QueryRow(`SELECT COUNT(*) FROM sqlite_schema WHERE name=$1`, o.name).Scan(&n))
			return n == 1
		}
		t.Run("fresh "+o.name, func(t *testing.T) {
			db := sqliteDB(t, true)
			for _, q := range []string{SQLiteMigrations[0],
				`CREATE TABLE reports (id INTEGER PRIMARY KEY, owner TEXT REFERENCES authkit_users(id) ON DELETE CASCADE)`,
				o.create} {
				_, err := db.Exec(q)
				check(t, err)
			}
			refuses(t, db, cause)
			if !present(db) {
				t.Fatal("refused step dropped the object")
			}
			tx, err := db.Begin()
			check(t, err)
			defer tx.Rollback()
			for _, q := range []string{o.drop, SQLiteMigrations[1], o.create} {
				_, err := tx.Exec(q)
				check(t, err)
			}
			check(t, tx.Commit())
			if !present(db) {
				t.Fatal("object lost")
			}
		})
		t.Run("populated "+o.name, func(t *testing.T) {
			db := sqliteDB(t, false)
			appTable(t, db, "ON DELETE CASCADE")
			_, err := db.Exec(o.create)
			check(t, err)
			if err := apply(t, db, false, SQLiteMigrations[1]); err == nil || !strings.Contains(err.Error(), cause) {
				t.Fatalf("got %v, want %q", err, cause)
			}
			if n, owner := owner(t, db); n != 1 || owner.String != "u1" || !present(db) {
				t.Fatal("refused step changed the database")
			}
			check(t, apply(t, db, false, o.drop, SQLiteMigrations[1], o.create))
			if !present(db) {
				t.Fatal("object lost")
			}
		})
	}
}
