package postgres_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/mr-karan/authkit/store/postgres"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestMigrationCopies(t *testing.T) {
	for _, steps := range []func() []string{postgres.AccountMigrations, postgres.AttemptMigrations} {
		first := steps()
		first[0] = ""
		if steps()[0] == "" {
			t.Fatal("changing a returned migration affected a later call")
		}
	}
}

// Released steps never change. The first two match authkit v0.3.0 byte for byte.
func TestReleasedMigrations(t *testing.T) {
	accounts, attempts := postgres.AccountMigrations(), postgres.AttemptMigrations()
	wantAccount := []string{
		"acc7ab50c3ee1a59b4324fb63aa8e73ed5a9fba900502ea4eb199763d929d2c8",
		"9cf4ce9607779bb862bcdf13fbc469c42f3f1ef9b7a90200eb4fb81dba571036",
		"324e44c80b47210b764b5a7aeab744af9c98fa39608c141c873bb851b4e8f38e",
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
	const wantAttempt = "438e1e1019ededd33e6d8c79a25fe910d5511b97622fb73cf92d58bdf1574499"
	if len(attempts) != 1 {
		t.Fatalf("%d attempt steps, want 1", len(attempts))
	}
	sum := sha256.Sum256([]byte(attempts[0]))
	if got := hex.EncodeToString(sum[:]); got != wantAttempt {
		t.Fatalf("attempt step 1 sha256 = %s, want %s", got, wantAttempt)
	}
}

func openIsolatedSchema(t *testing.T) (*sql.DB, string) {
	t.Helper()
	dsn := os.Getenv("AUTHKIT_TEST_POSTGRES")
	if dsn == "" {
		t.Skip("set AUTHKIT_TEST_POSTGRES to a disposable database")
	}
	cfg, err := pgx.ParseConfig(dsn)
	check(t, err)
	root := stdlib.OpenDB(*cfg)
	schema := fmt.Sprintf("authkit_%x", rand.Text())
	_, err = root.Exec("CREATE SCHEMA " + schema)
	check(t, err)
	t.Cleanup(func() {
		defer root.Close()
		_, err := root.Exec("DROP SCHEMA " + schema + " CASCADE")
		check(t, err)
	})
	isolated := cfg.Copy()
	isolated.RuntimeParams["search_path"] = schema
	db := stdlib.OpenDB(*isolated)
	t.Cleanup(func() { db.Close() })
	return db, schema
}

func TestMigrations(t *testing.T) {
	db, _ := openIsolatedSchema(t)
	exec := func(q string) {
		t.Helper()
		_, err := db.Exec(q)
		check(t, err)
	}
	exec(postgres.AccountMigrations()[0])
	exec(`INSERT INTO authkit_users (id,username,email,role,password_hash) VALUES ('u1','alice','alice@example.org','admin','hash')`)
	exec(`INSERT INTO authkit_users (id,username,email,role,issuer,subject) VALUES ('u2','sam','sam@example.org','member','https://idp.example','s-2')`)
	exec(`INSERT INTO authkit_sessions (digest,user_id,revision,expires) VALUES ('d1','u1',1,4102444800)`)
	for _, step := range postgres.AccountMigrations()[1:] {
		tx, err := db.BeginTx(context.Background(), nil)
		check(t, err)
		_, err = tx.Exec(step)
		check(t, err)
		check(t, tx.Commit())
	}
	var users, sessions int
	check(t, db.QueryRow(`SELECT COUNT(*) FROM authkit_users`).Scan(&users))
	check(t, db.QueryRow(`SELECT COUNT(*) FROM authkit_sessions`).Scan(&sessions))
	if users != 2 || sessions != 1 {
		t.Fatalf("got %d users and %d sessions, want 2 and 1", users, sessions)
	}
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

func TestPostgresMigrationKeepsAppRows(t *testing.T) {
	db, _ := openIsolatedSchema(t)
	for _, q := range []string{
		postgres.AccountMigrations()[0],
		`CREATE TABLE reports (id INTEGER PRIMARY KEY, owner TEXT REFERENCES authkit_users(id) ON DELETE CASCADE)`,
		`CREATE VIEW admins AS SELECT id FROM authkit_users WHERE role='admin'`,
		`INSERT INTO authkit_users (id,username,email,role,password_hash) VALUES ('u1','alice','a@example.org','admin','h')`,
		`INSERT INTO reports (id,owner) VALUES (1,'u1')`,
	} {
		_, err := db.Exec(q)
		check(t, err)
	}
	tx, err := db.BeginTx(context.Background(), nil)
	check(t, err)
	_, err = tx.Exec(postgres.AccountMigrations()[1])
	check(t, err)
	check(t, tx.Commit())

	var n int
	var o sql.NullString
	check(t, db.QueryRow(`SELECT COUNT(*) FROM reports`).Scan(&n))
	check(t, db.QueryRow(`SELECT owner FROM reports WHERE id=1`).Scan(&o))
	if n != 1 || o.String != "u1" {
		t.Fatalf("step changed app rows: %d %v", n, o)
	}
	var odd int
	check(t, db.QueryRow(`SELECT COUNT(*) FROM pg_constraint WHERE conrelid='authkit_users'::regclass AND conname LIKE '%next%'`).Scan(&odd))
	if odd != 0 {
		t.Fatal("unexpected constraint names")
	}
	_, err = db.Exec(`DELETE FROM authkit_users WHERE id='u1'`)
	check(t, err)
	check(t, db.QueryRow(`SELECT COUNT(*) FROM reports`).Scan(&n))
	if n != 0 {
		t.Fatal("application foreign key lost")
	}
}

func TestAccountsReady(t *testing.T) {
	if len(postgres.AccountMigrations()) != 3 {
		t.Fatalf("AccountMigrations has %d steps; update AccountsReady", len(postgres.AccountMigrations()))
	}
	ctx := t.Context()
	if _, err := postgres.AccountsReady(ctx, nil); err == nil {
		t.Fatal("accepted nil db")
	}
	db, _ := openIsolatedSchema(t)
	db.SetMaxOpenConns(1)
	ready, err := postgres.AccountsReady(ctx, db)
	check(t, err)
	if ready {
		t.Fatal("empty schema reported ready")
	}
	_, err = db.Exec(`CREATE TEMP TABLE authkit_users (id TEXT, oidc_groups TEXT); CREATE TEMP TABLE authkit_sessions (digest TEXT)`)
	check(t, err)
	ready, err = postgres.AccountsReady(ctx, db)
	check(t, err)
	if ready {
		t.Fatal("temp tables reported ready")
	}
	_, err = db.Exec(`DROP TABLE pg_temp.authkit_users, pg_temp.authkit_sessions`)
	check(t, err)
	_, err = db.Exec(`CREATE VIEW authkit_users AS SELECT ''::text AS id, ''::text AS oidc_groups; CREATE VIEW authkit_sessions AS SELECT ''::text AS digest`)
	check(t, err)
	ready, err = postgres.AccountsReady(ctx, db)
	check(t, err)
	if ready {
		t.Fatal("views reported ready")
	}
	_, err = db.Exec(`DROP VIEW authkit_users, authkit_sessions`)
	check(t, err)
	_, err = db.Exec(postgres.AccountMigrations()[0])
	check(t, err)
	ready, err = postgres.AccountsReady(ctx, db)
	check(t, err)
	if ready {
		t.Fatal("step 1 only reported ready")
	}
	_, err = db.Exec(postgres.AccountMigrations()[1])
	check(t, err)
	ready, err = postgres.AccountsReady(ctx, db)
	check(t, err)
	if ready {
		t.Fatal("step 2 reported ready")
	}
	_, err = db.Exec(postgres.AccountMigrations()[2])
	check(t, err)
	ready, err = postgres.AccountsReady(ctx, db)
	check(t, err)
	if !ready {
		t.Fatal("migrated schema reported not ready")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := postgres.AccountsReady(cancelled, db); err == nil {
		t.Fatal("ignored cancelled context")
	}

	t.Run("search_path resolution", func(t *testing.T) {
		migratedDB, migrated := openIsolatedSchema(t)
		migratedDB.SetMaxOpenConns(1)
		for _, step := range postgres.AccountMigrations() {
			_, err := migratedDB.Exec(step)
			check(t, err)
		}
		step1DB, step1 := openIsolatedSchema(t)
		_, err := step1DB.Exec(postgres.AccountMigrations()[0])
		check(t, err)
		viewDB, views := openIsolatedSchema(t)
		_, err = viewDB.Exec(`CREATE VIEW authkit_users AS SELECT ''::text AS id, ''::text AS oidc_groups; CREATE VIEW authkit_sessions AS SELECT ''::text AS digest`)
		check(t, err)
		emptyDB, empty := openIsolatedSchema(t)
		emptyDB.SetMaxOpenConns(1)

		checkPath := func(t *testing.T, conn *sql.DB, path string, want bool) {
			t.Helper()
			_, err := conn.Exec("SET search_path TO " + path)
			check(t, err)
			got, err := postgres.AccountsReady(ctx, conn)
			check(t, err)
			if got != want {
				t.Fatalf("search_path=%s: ready=%v, want %v", path, got, want)
			}
		}

		t.Run("step 1 before migrated", func(t *testing.T) {
			checkPath(t, emptyDB, step1+", "+migrated, false)
		})
		t.Run("views before migrated", func(t *testing.T) {
			checkPath(t, emptyDB, views+", "+migrated, false)
		})
		t.Run("explicit pg_temp with temp tables only", func(t *testing.T) {
			_, err := emptyDB.Exec(`CREATE TEMP TABLE authkit_users (id TEXT, oidc_groups TEXT); CREATE TEMP TABLE authkit_sessions (digest TEXT)`)
			check(t, err)
			t.Cleanup(func() {
				_, err := emptyDB.Exec(`DROP TABLE IF EXISTS pg_temp.authkit_users, pg_temp.authkit_sessions`)
				check(t, err)
			})
			checkPath(t, emptyDB, "pg_temp, "+empty, false)
		})
		t.Run("empty before migrated", func(t *testing.T) {
			checkPath(t, emptyDB, empty+", "+migrated, true)
		})
		t.Run("temp table shadowing migrated", func(t *testing.T) {
			_, err := migratedDB.Exec(`CREATE TEMP TABLE authkit_users (id TEXT, oidc_groups TEXT)`)
			check(t, err)
			checkPath(t, migratedDB, migrated, false)
			_, err = migratedDB.Exec(`DROP TABLE pg_temp.authkit_users`)
			check(t, err)
			checkPath(t, migratedDB, migrated, true)
		})
	})
}
