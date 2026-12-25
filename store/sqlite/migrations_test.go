package sqlite_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mr-karan/authkit/store/sqlite"
	_ "modernc.org/sqlite"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestMigrationCopies(t *testing.T) {
	for _, steps := range []func() []string{sqlite.AccountMigrations, sqlite.AttemptMigrations} {
		first := steps()
		first[0] = ""
		if steps()[0] == "" {
			t.Fatal("changing a returned migration affected a later call")
		}
	}
}

// Released steps never change. The first two match authkit v0.3.0 byte for byte.
func TestReleasedMigrations(t *testing.T) {
	accounts, attempts := sqlite.AccountMigrations(), sqlite.AttemptMigrations()
	wantAccount := []string{
		"acc7ab50c3ee1a59b4324fb63aa8e73ed5a9fba900502ea4eb199763d929d2c8",
		"2e73448ea9ceb2556e3b527080efc2a78d2b23dc53f73f604241b68aa8ca00b8",
		"aa16ddea751e86ba26eb3c2c396df8f21544f41aab1325917c46488b93158c88",
	}
	if len(accounts) != len(wantAccount) {
		t.Fatalf("%d account steps, want %d", len(accounts), len(wantAccount))
	}
	for i, want := range wantAccount {
		sum := sha256.Sum256([]byte(accounts[i]))
		if got := hex.EncodeToString(sum[:]); got != want {
			t.Fatalf("account step %d sha256 = %s, want %s", i+1, got, want)
		}
	}
	const wantAttempt = "7cda08ed7496e7838449cb5a32ad209b248e1b85c028cef7e83e765aa936ef77"
	if len(attempts) != 1 {
		t.Fatalf("%d attempt steps, want 1", len(attempts))
	}
	sum := sha256.Sum256([]byte(attempts[0]))
	if got := hex.EncodeToString(sum[:]); got != wantAttempt {
		t.Fatalf("attempt step 1 sha256 = %s, want %s", got, wantAttempt)
	}
}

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

func apply(t *testing.T, db *sql.DB, queries ...string) error {
	t.Helper()
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	check(t, err)
	defer conn.Close()
	_, err = conn.ExecContext(ctx, "PRAGMA foreign_keys=OFF")
	check(t, err)
	defer conn.ExecContext(ctx, "PRAGMA foreign_keys=ON")
	tx, err := conn.BeginTx(ctx, nil)
	check(t, err)
	defer tx.Rollback()
	for _, q := range queries {
		if _, err := tx.Exec(q); err != nil {
			return err
		}
	}
	var broken int
	check(t, tx.QueryRow("SELECT COUNT(*) FROM pragma_foreign_key_check").Scan(&broken))
	if broken != 0 {
		t.Fatalf("%d broken foreign keys", broken)
	}
	return tx.Commit()
}

func TestMigrations(t *testing.T) {
	db := sqliteDB(t, false)
	exec := func(q string) {
		t.Helper()
		_, err := db.Exec(q)
		check(t, err)
	}
	exec(sqlite.AccountMigrations()[0])
	exec(`INSERT INTO authkit_users (id,username,email,role,password_hash) VALUES ('u1','alice','alice@example.org','admin','hash')`)
	exec(`INSERT INTO authkit_users (id,username,email,role,issuer,subject) VALUES ('u2','sam','sam@example.org','member','https://idp.example','s-2')`)
	exec(`INSERT INTO authkit_sessions (digest,user_id,revision,expires) VALUES ('d1','u1',1,4102444800)`)
	for _, step := range sqlite.AccountMigrations()[1:] {
		check(t, apply(t, db, step))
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

func appTable(t *testing.T, db *sql.DB, action string) {
	t.Helper()
	for _, q := range []string{
		sqlite.AccountMigrations()[0],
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

func TestSQLiteMigrationKeepsAppRows(t *testing.T) {
	for _, action := range []string{"ON DELETE CASCADE", "ON DELETE SET NULL", ""} {
		t.Run(action, func(t *testing.T) {
			db := sqliteDB(t, true)
			appTable(t, db, action)

			tx, err := db.Begin()
			check(t, err)
			_, err = tx.Exec(sqlite.AccountMigrations()[1])
			tx.Rollback()
			if err == nil || !strings.Contains(err.Error(), "foreign_keys") {
				t.Fatalf("step ran with foreign keys on: %v", err)
			}
			if _, err := db.Exec(sqlite.AccountMigrations()[1]); err == nil {
				t.Fatal("step ran outside a transaction with foreign keys on")
			}
			if n, o := owner(t, db); n != 1 || o.String != "u1" {
				t.Fatalf("refused step changed app rows: %d %v", n, o)
			}

			check(t, apply(t, db, sqlite.AccountMigrations()[1]))
			if n, o := owner(t, db); n != 1 || o.String != "u1" {
				t.Fatalf("step changed app rows: %d %v", n, o)
			}
			var sessions int
			check(t, db.QueryRow(`SELECT COUNT(*) FROM authkit_sessions`).Scan(&sessions))
			if sessions != 1 {
				t.Fatal("step dropped sessions")
			}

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
		if err := apply(t, db, sqlite.AccountMigrations()[1]); err == nil || !strings.Contains(err.Error(), "authkit_users") {
			t.Fatalf("step ran under a dependent object: %v", err)
		}
		if n, ref := owner(t, db); n != 1 || ref.String != "u1" {
			t.Fatal("failed step changed data")
		}
		check(t, apply(t, db, o.drop, sqlite.AccountMigrations()[1], o.create))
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

func TestSQLiteFreshInstallWithForeignKeys(t *testing.T) {
	db := sqliteDB(t, true)
	for _, q := range []string{
		sqlite.AccountMigrations()[0],
		`CREATE TABLE reports (id INTEGER PRIMARY KEY, owner TEXT REFERENCES authkit_users(id) ON DELETE CASCADE)`,
		`INSERT INTO reports (id,owner) VALUES (1,NULL),(2,NULL)`,
	} {
		_, err := db.Exec(q)
		check(t, err)
	}
	tx, err := db.Begin()
	check(t, err)
	_, err = tx.Exec(sqlite.AccountMigrations()[1])
	check(t, err)
	check(t, tx.Commit())

	var broken, reports int
	check(t, db.QueryRow(`SELECT COUNT(*) FROM pragma_foreign_key_check`).Scan(&broken))
	check(t, db.QueryRow(`SELECT COUNT(*) FROM reports`).Scan(&reports))
	if broken != 0 || reports != 2 {
		t.Fatalf("%d broken foreign keys, %d reports", broken, reports)
	}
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

func refuses(t *testing.T, db *sql.DB, cause string) {
	t.Helper()
	tx, err := db.Begin()
	check(t, err)
	defer tx.Rollback()
	if _, err := tx.Exec(sqlite.AccountMigrations()[1]); err == nil || !strings.Contains(err.Error(), cause) {
		t.Fatalf("got %v, want %q", err, cause)
	}
}

func TestSQLiteStepTwoRefusesUnknownShapes(t *testing.T) {
	t.Run("rerun", func(t *testing.T) {
		for _, fk := range []bool{false, true} {
			db := sqliteDB(t, fk)
			appTable(t, db, "ON DELETE CASCADE")
			check(t, apply(t, db, sqlite.AccountMigrations()[1]))
			_, err := db.Exec(`INSERT INTO authkit_users (id,username,role,issuer,subject,oidc_groups)
				VALUES ('u2','sam','member','https://idp.example','s-2','["ops"]')`)
			check(t, err)
			if fk {
				refuses(t, db, "step 2 already applied")
			} else if err := apply(t, db, sqlite.AccountMigrations()[1]); err == nil || !strings.Contains(err.Error(), "step 2 already applied") {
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
				_, err := db.Exec(sqlite.AccountMigrations()[0])
				check(t, err)
				_, err = db.Exec(`ALTER TABLE authkit_users ADD COLUMN ` + column)
				check(t, err)
				if populated {
					_, err = db.Exec(`INSERT INTO authkit_users (id,username,email,role,password_hash) VALUES ('u1','alice','a@example.org','admin','h')`)
					check(t, err)
				}
				const cause = "authkit_users has columns this step would drop"
				if err := apply(t, db, sqlite.AccountMigrations()[1]); err == nil || !strings.Contains(err.Error(), cause) {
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
			for _, q := range []string{sqlite.AccountMigrations()[0],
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
			for _, q := range []string{o.drop, sqlite.AccountMigrations()[1], o.create} {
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
			if err := apply(t, db, sqlite.AccountMigrations()[1]); err == nil || !strings.Contains(err.Error(), cause) {
				t.Fatalf("got %v, want %q", err, cause)
			}
			if n, owner := owner(t, db); n != 1 || owner.String != "u1" || !present(db) {
				t.Fatal("refused step changed the database")
			}
			check(t, apply(t, db, o.drop, sqlite.AccountMigrations()[1], o.create))
			if !present(db) {
				t.Fatal("object lost")
			}
		})
	}
}

func TestAccountsReady(t *testing.T) {
	if len(sqlite.AccountMigrations()) != 3 {
		t.Fatalf("AccountMigrations has %d steps; update AccountsReady", len(sqlite.AccountMigrations()))
	}
	ctx := t.Context()
	if _, err := sqlite.AccountsReady(ctx, nil); err == nil {
		t.Fatal("accepted nil db")
	}
	db := sqliteDB(t, false)
	db.SetMaxOpenConns(1)
	ready, err := sqlite.AccountsReady(ctx, db)
	check(t, err)
	if ready {
		t.Fatal("empty db reported ready")
	}
	_, err = db.Exec(`CREATE TEMP TABLE authkit_users (id TEXT, oidc_groups TEXT); CREATE TEMP TABLE authkit_sessions (digest TEXT)`)
	check(t, err)
	ready, err = sqlite.AccountsReady(ctx, db)
	check(t, err)
	if ready {
		t.Fatal("temp tables reported ready")
	}
	_, err = db.Exec(`DROP TABLE temp.authkit_users; DROP TABLE temp.authkit_sessions`)
	check(t, err)
	_, err = db.Exec(sqlite.AccountMigrations()[0])
	check(t, err)
	_, err = db.Exec(`CREATE TEMP TABLE authkit_users (id TEXT, oidc_groups TEXT)`)
	check(t, err)
	ready, err = sqlite.AccountsReady(ctx, db)
	check(t, err)
	if ready {
		t.Fatal("step 1 with temp oidc_groups reported ready")
	}
	_, err = db.Exec(`DROP TABLE temp.authkit_users`)
	check(t, err)
	_, err = db.Exec(sqlite.AccountMigrations()[1])
	check(t, err)
	ready, err = sqlite.AccountsReady(ctx, db)
	check(t, err)
	if ready {
		t.Fatal("step 2 reported ready")
	}
	_, err = db.Exec(sqlite.AccountMigrations()[2])
	check(t, err)
	ready, err = sqlite.AccountsReady(ctx, db)
	check(t, err)
	if !ready {
		t.Fatal("migrated db reported not ready")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := sqlite.AccountsReady(cancelled, db); err == nil {
		t.Fatal("ignored cancelled context")
	}
}
