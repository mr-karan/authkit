package account

import (
	"database/sql"
	"testing"
)

func TestMigrations(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) { upgrade(t, open(t, false)) })
	t.Run("postgres", func(t *testing.T) { upgrade(t, open(t, true)) })
}

// upgrade applies the first step, writes rows in that shape, then applies
// the remaining steps one at a time, as an application's runner would.
func upgrade(t *testing.T, db *sql.DB) {
	if len(Migrations) < 2 {
		t.Fatal("expected an initial step and at least one upgrade")
	}
	exec := func(q string, args ...any) {
		t.Helper()
		_, err := db.Exec(q, args...)
		check(t, err)
	}
	exec(Migrations[0])
	exec(`INSERT INTO authkit_users (id,username,email,role,password_hash) VALUES ('u1','alice','alice@example.org','admin','hash')`)
	exec(`INSERT INTO authkit_users (id,username,email,role,issuer,subject) VALUES ('u2','sam','sam@example.org','member','https://idp.example','s-2')`)
	exec(`INSERT INTO authkit_sessions (digest,user_id,revision,expires) VALUES ('d1','u1',1,4102444800)`)
	for _, step := range Migrations[1:] {
		exec(step)
	}

	var users, sessions int
	check(t, db.QueryRow(`SELECT COUNT(*) FROM authkit_users`).Scan(&users))
	check(t, db.QueryRow(`SELECT COUNT(*) FROM authkit_sessions`).Scan(&sessions))
	if users != 2 || sessions != 0 {
		t.Fatalf("got %d users and %d sessions, want 2 and 0", users, sessions)
	}
	var email, hash, subject string
	check(t, db.QueryRow(`SELECT email,password_hash FROM authkit_users WHERE username='alice'`).Scan(&email, &hash))
	check(t, db.QueryRow(`SELECT subject FROM authkit_users WHERE username='sam'`).Scan(&subject))
	if email != "alice@example.org" || hash != "hash" || subject != "s-2" {
		t.Fatal("upgrade changed account data")
	}
	exec(`INSERT INTO authkit_sessions (digest,user_id,revision,expires) VALUES ('d2','u1',1,4102444800)`)
	exec(`UPDATE authkit_users SET oidc_groups='["ops"]' WHERE id='u2'`)

	// OIDC accounts may lack an email. Local accounts may not. A present
	// email stays unique across both kinds.
	exec(`INSERT INTO authkit_users (id,username,role,issuer,subject) VALUES ('u3','x1','member','https://idp.example','s-3')`)
	exec(`INSERT INTO authkit_users (id,username,role,issuer,subject) VALUES ('u4','x2','member','https://idp.example','s-4')`)
	for _, bad := range []string{
		`INSERT INTO authkit_users (id,username,role) VALUES ('u5','nomail','member')`,
		`INSERT INTO authkit_users (id,username,email,role,issuer,subject) VALUES ('u6','x3','alice@example.org','member','https://idp.example','s-6')`,
	} {
		if _, err := db.Exec(bad); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}
