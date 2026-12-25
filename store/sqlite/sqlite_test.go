package sqlite_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mr-karan/authkit/account"
	"github.com/mr-karan/authkit/accounthttp"
	"github.com/mr-karan/authkit/login"
	"github.com/mr-karan/authkit/store/sqlite"
	"github.com/mr-karan/authkit/store/storetest"
	_ "modernc.org/sqlite"
)

func migratedAccountDB(t *testing.T) *sql.DB {
	t.Helper()
	db := sqliteDB(t, false)
	for _, step := range sqlite.AccountMigrations() {
		_, err := db.Exec(step)
		check(t, err)
	}
	return db
}

func TestPurgeWithoutPasskeyTables(t *testing.T) {
	db := sqliteDB(t, false)
	for _, step := range sqlite.AccountMigrations()[:2] {
		check(t, apply(t, db, step))
	}
	st, err := sqlite.NewAccounts(sqlite.AccountsConfig{DB: db})
	check(t, err)
	cfg := account.Config{Store: st, Origin: "https://app.example", CookieName: "app"}
	svc, err := account.New(cfg)
	check(t, err)
	check(t, svc.Purge(t.Context()))

	cfg.Passkeys = &account.PasskeyConfig{DisplayName: "Example"}
	svc, err = account.New(cfg)
	check(t, err)
	if err := svc.Purge(t.Context()); !errors.Is(err, account.ErrUnavailable) {
		t.Fatalf("enabled passkeys with missing tables: %v", err)
	}
}

func TestPasskeysConformance(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passkeys.db") + "?_pragma=busy_timeout(5000)"
	open := func() *sql.DB {
		db, err := sql.Open("sqlite", path)
		check(t, err)
		db.SetMaxOpenConns(1)
		t.Cleanup(func() { db.Close() })
		return db
	}
	db, db2 := open(), open()
	for _, step := range sqlite.AccountMigrations() {
		_, err := db.Exec(step)
		check(t, err)
	}
	a, err := sqlite.NewAccounts(sqlite.AccountsConfig{DB: db})
	check(t, err)
	b, err := sqlite.NewAccounts(sqlite.AccountsConfig{DB: db2})
	check(t, err)
	storetest.TestPasskeys(t, a, b)
}

func TestAccountsConformance(t *testing.T) {
	storetest.TestAccounts(t, func(t *testing.T) account.Store {
		st, err := sqlite.NewAccounts(sqlite.AccountsConfig{DB: migratedAccountDB(t)})
		check(t, err)
		return st
	})
}

func TestSessionsConformance(t *testing.T) {
	storetest.TestSessions(t, func(t *testing.T) account.SessionStore {
		st, err := sqlite.NewAccounts(sqlite.AccountsConfig{DB: migratedAccountDB(t)})
		check(t, err)
		return st
	})
}

func TestAttemptsConformance(t *testing.T) {
	storetest.TestAttempts(t, func(t *testing.T, capacity int) (login.AttemptStore, login.AttemptStore) {
		path := filepath.Join(t.TempDir(), "attempts.db") + "?_pragma=busy_timeout(5000)"
		open := func() *sql.DB {
			db, err := sql.Open("sqlite", path)
			check(t, err)
			t.Cleanup(func() { db.Close() })
			return db
		}
		db := open()
		for _, step := range sqlite.AttemptMigrations() {
			_, err := db.Exec(step)
			check(t, err)
		}
		a, err := sqlite.NewAttempts(sqlite.AttemptsConfig{DB: db, Capacity: capacity})
		check(t, err)
		b, err := sqlite.NewAttempts(sqlite.AttemptsConfig{DB: open(), Capacity: capacity})
		check(t, err)
		return a, b
	})
}

func TestInvalidStores(t *testing.T) {
	if _, err := sqlite.NewAccounts(sqlite.AccountsConfig{}); err == nil {
		t.Fatal("accepted nil db")
	}
	if _, err := sqlite.NewAttempts(sqlite.AttemptsConfig{Capacity: 1}); err == nil {
		t.Fatal("accepted nil db")
	}
	if _, err := sqlite.NewAttempts(sqlite.AttemptsConfig{DB: sqliteDB(t, false)}); err == nil {
		t.Fatal("accepted zero capacity")
	}
}

func TestReadDB(t *testing.T) {
	const origin = "https://app.example"
	path := filepath.Join(t.TempDir(), "users.db")
	writer, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	check(t, err)
	t.Cleanup(func() { writer.Close() })
	writer.SetMaxOpenConns(1)
	for _, step := range sqlite.AccountMigrations() {
		_, err := writer.Exec(step)
		check(t, err)
	}
	reader, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=query_only(1)")
	check(t, err)
	t.Cleanup(func() { reader.Close() })

	st, err := sqlite.NewAccounts(sqlite.AccountsConfig{DB: writer, ReadDB: reader})
	check(t, err)
	s, err := account.New(account.Config{
		Store: st, Origin: origin, CookieName: "test", Passwords: true,
		Roles: map[string][]string{"member": {"view"}},
	})
	check(t, err)
	web, err := accounthttp.New(accounthttp.Config{Accounts: s})
	check(t, err)
	t.Cleanup(func() { check(t, web.Close()) })
	pw := rand.Text()
	_, err = s.CreateLocal(t.Context(), "alice", "alice@example.org", "member", pw)
	check(t, err)

	r := httptest.NewRequest("POST", origin+"/auth/login", strings.NewReader(url.Values{"username": {"alice"}, "password": {pw}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", origin)
	w := httptest.NewRecorder()
	web.Routes().ServeHTTP(w, r)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("login got %d", w.Code)
	}
	ck := w.Result().Cookies()[0]
	get := func(ctx context.Context) *http.Request {
		req := httptest.NewRequest("GET", origin+"/", nil).WithContext(ctx)
		req.AddCookie(ck)
		return req
	}

	busy, err := writer.Conn(t.Context())
	check(t, err)
	defer busy.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if _, err := s.Authenticate(get(ctx)); err != nil {
		t.Fatalf("Authenticate queued behind the writer: %v", err)
	}
	if _, err := s.LookupID(ctx, "alice"); err != nil {
		t.Fatalf("LookupID queued behind the writer: %v", err)
	}
	if _, err := s.List(ctx); err != nil {
		t.Fatalf("List queued behind the writer: %v", err)
	}

	primarySt, err := sqlite.NewAccounts(sqlite.AccountsConfig{DB: writer})
	check(t, err)
	primary, err := account.New(account.Config{
		Store: primarySt, Origin: origin, CookieName: "test", Passwords: true,
		Roles: map[string][]string{"member": {"view"}},
	})
	check(t, err)
	short, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := primary.Authenticate(get(short)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want context deadline exceeded from a busy writer", err)
	}
}

type memInbox chan account.Message

func (i memInbox) Send(ctx context.Context, m account.Message) error {
	select {
	case i <- m:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestServiceLifecycleAndAdmitOIDC(t *testing.T) {
	const origin = "https://app.example"
	ctx := t.Context()
	box := make(memInbox, 8)
	st, err := sqlite.NewAccounts(sqlite.AccountsConfig{DB: migratedAccountDB(t)})
	check(t, err)
	s, err := account.New(account.Config{
		Store: st, Origin: origin, CookieName: "test", Passwords: true, Mailer: box,
		Roles: map[string][]string{"member": {"view"}, "admin": {"view", "edit"}},
	})
	check(t, err)

	check(t, s.Invite(ctx, "alice", "alice@example.org", "admin"))
	msg := <-box
	_, raw, _ := strings.Cut(strings.Fields(msg.Body)[len(strings.Fields(msg.Body))-1], "#")
	if len(raw) != 43 {
		for _, f := range strings.Fields(msg.Body) {
			if strings.HasPrefix(f, origin+"/auth/invite#") {
				_, raw, _ = strings.Cut(f, "#")
			}
		}
	}
	pw := rand.Text()
	check(t, s.AcceptInvite(ctx, raw, pw))

	admit := s.AdmitOIDC(func(_ context.Context, id login.Identity) (account.Admission, error) {
		return account.Admission{Username: "sam", Role: "member", Groups: []string{"ops", "dev"}, Create: true}, nil
	})
	w := httptest.NewRecorder()
	check(t, admit(w, httptest.NewRequest("GET", origin+"/", nil), login.Identity{Issuer: "https://idp.example", Subject: "s-1"}))
	req := httptest.NewRequest("GET", origin+"/", nil)
	req.AddCookie(w.Result().Cookies()[0])
	u, err := s.Authenticate(req)
	check(t, err)
	if u.Username != "sam" || !slices.Equal(u.Groups, []string{"dev", "ops"}) {
		t.Fatalf("admitted user: %+v", u)
	}
}

func TestUnknownRoleKeepsPreviousSession(t *testing.T) {
	const origin = "https://app.example"
	ctx := t.Context()
	st, err := sqlite.NewAccounts(sqlite.AccountsConfig{DB: migratedAccountDB(t)})
	check(t, err)
	s, err := account.New(account.Config{
		Store: st, Origin: origin, CookieName: "test", Passwords: true,
		Roles: map[string][]string{"member": {"view"}},
	})
	check(t, err)
	web, err := accounthttp.New(accounthttp.Config{Accounts: s})
	check(t, err)
	t.Cleanup(func() { check(t, web.Close()) })

	alicePW, bobPW := rand.Text(), rand.Text()
	_, err = s.CreateLocal(ctx, "alice", "alice@example.org", "member", alicePW)
	check(t, err)
	bobID, err := s.CreateLocal(ctx, "bob", "bob@example.org", "member", bobPW)
	check(t, err)
	check(t, st.Tx(ctx, func(tx account.AccountTx) error {
		bob, err := tx.Get(ctx, account.Lookup{ID: bobID})
		if err != nil {
			return err
		}
		bob.Role = "retired"
		return tx.Update(ctx, bob)
	}))

	login := func(user, pw string, ck *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", origin+"/auth/login", strings.NewReader(url.Values{"username": {user}, "password": {pw}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", origin)
		if ck != nil {
			r.AddCookie(ck)
		}
		w := httptest.NewRecorder()
		web.Routes().ServeHTTP(w, r)
		return w
	}
	w := login("alice", alicePW, nil)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("alice login got %d", w.Code)
	}
	ck := w.Result().Cookies()[0]
	if rec := login("bob", bobPW, ck); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown role login got %d, want 401", rec.Code)
	}
	req := httptest.NewRequest("GET", origin+"/", nil)
	req.AddCookie(ck)
	u, err := s.Authenticate(req)
	if err != nil || u.Username != "alice" {
		t.Fatalf("previous valid session lost: user=%+v err=%v", u, err)
	}
}

func TestDeleteForeignKeyKeepsSessions(t *testing.T) {
	const origin = "https://app.example"
	ctx := t.Context()
	db := migratedAccountDB(t)
	_, err := db.Exec(`PRAGMA foreign_keys = ON;
		CREATE TABLE app_items (id INTEGER PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES authkit_users(id));`)
	check(t, err)
	st, err := sqlite.NewAccounts(sqlite.AccountsConfig{DB: db})
	check(t, err)
	s, err := account.New(account.Config{
		Store: st, Origin: origin, CookieName: "test", Passwords: true,
		Roles: map[string][]string{"member": {"view"}},
	})
	check(t, err)
	web, err := accounthttp.New(accounthttp.Config{Accounts: s})
	check(t, err)
	t.Cleanup(func() { check(t, web.Close()) })

	pw := rand.Text()
	id, err := s.CreateLocal(ctx, "alice", "alice@example.org", "member", pw)
	check(t, err)
	_, err = db.Exec(`INSERT INTO app_items (id, owner_id) VALUES (1, ?)`, id)
	check(t, err)

	r := httptest.NewRequest("POST", origin+"/auth/login", strings.NewReader(url.Values{"username": {"alice"}, "password": {pw}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", origin)
	w := httptest.NewRecorder()
	web.Routes().ServeHTTP(w, r)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("login got %d", w.Code)
	}
	ck := w.Result().Cookies()[0]

	if err := s.Delete(ctx, id); !errors.Is(err, account.ErrUnavailable) {
		t.Fatalf("Delete with referencing FK got %v, want ErrUnavailable", err)
	}
	req := httptest.NewRequest("GET", origin+"/", nil)
	req.AddCookie(ck)
	if _, err := s.Authenticate(req); err != nil {
		t.Fatalf("failed Delete destroyed active sessions: %v", err)
	}
}

func TestBeginImmediateCancelRecovery(t *testing.T) {
	for _, tc := range []struct {
		name   string
		memory bool
	}{
		{name: "file", memory: false},
		{name: "memory", memory: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dsn := ":memory:?_pragma=busy_timeout(5000)"
			if !tc.memory {
				dsn = filepath.Join(t.TempDir(), "cancel.db") + "?_pragma=busy_timeout(5000)"
			}
			db, err := sql.Open("sqlite", dsn)
			check(t, err)
			t.Cleanup(func() { db.Close() })
			db.SetMaxOpenConns(1)
			for _, step := range sqlite.AccountMigrations() {
				_, err := db.Exec(step)
				check(t, err)
			}
			st, err := sqlite.NewAccounts(sqlite.AccountsConfig{DB: db})
			check(t, err)
			ctx := t.Context()
			seed := account.StoredUser{
				ID: "u-seed", Username: "seed", Email: "seed@example.org",
				Role: "member", Revision: 1, PasswordHash: "h",
			}
			check(t, st.Tx(ctx, func(tx account.AccountTx) error {
				return tx.Create(ctx, seed)
			}))

			for i := range 200 {
				short, cancel := context.WithTimeout(ctx, time.Duration(1+(i%60))*time.Microsecond)
				_ = st.Tx(short, func(tx account.AccountTx) error {
					_, err := tx.Get(short, account.Lookup{ID: seed.ID})
					return err
				})
				cancel()

				var got account.StoredUser
				if err := st.Tx(ctx, func(tx account.AccountTx) error {
					var err error
					got, err = tx.Get(ctx, account.Lookup{ID: seed.ID})
					return err
				}); err != nil {
					t.Fatalf("iteration %d: follow-up Tx failed: %v", i, err)
				}
				if got.ID != seed.ID {
					t.Fatalf("iteration %d: got user %q, want %q", i, got.ID, seed.ID)
				}
			}
		})
	}
}
