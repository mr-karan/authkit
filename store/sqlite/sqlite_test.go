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
	"github.com/mr-karan/authkit/login"
	"github.com/mr-karan/authkit/store/sqlite"
	"github.com/mr-karan/authkit/store/storetest"
	_ "modernc.org/sqlite"
)

func migratedAccountDB(t *testing.T) *sql.DB {
	t.Helper()
	db := sqliteDB(t, false)
	for _, step := range sqlite.AccountMigrations {
		_, err := db.Exec(step)
		check(t, err)
	}
	return db
}

func TestAccountsConformance(t *testing.T) {
	storetest.TestAccounts(t, func(t *testing.T) (account.Store, account.SessionStore, account.LinkStore) {
		st, err := sqlite.NewAccounts(migratedAccountDB(t))
		check(t, err)
		return st, st, st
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
		for _, step := range sqlite.AttemptMigrations {
			_, err := db.Exec(step)
			check(t, err)
		}
		a, err := sqlite.NewAttempts(db, capacity)
		check(t, err)
		b, err := sqlite.NewAttempts(open(), capacity)
		check(t, err)
		return a, b
	})
}

func TestInvalidStores(t *testing.T) {
	if _, err := sqlite.NewAccounts(nil); err == nil {
		t.Fatal("accepted nil db")
	}
	if _, err := sqlite.NewAttempts(nil, 1); err == nil {
		t.Fatal("accepted nil db")
	}
	if _, err := sqlite.NewAttempts(sqliteDB(t, false), 0); err == nil {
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
	for _, step := range sqlite.AccountMigrations {
		_, err := writer.Exec(step)
		check(t, err)
	}
	reader, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=query_only(1)")
	check(t, err)
	t.Cleanup(func() { reader.Close() })

	st, err := sqlite.NewAccounts(writer, sqlite.WithReadDB(reader))
	check(t, err)
	s, err := account.New(account.Config{
		Store: st, Origin: origin, CookieName: "test", Passwords: true,
		Roles: map[string][]string{"member": {"view"}},
	})
	check(t, err)
	t.Cleanup(s.Close)
	pw := rand.Text()
	_, err = s.CreateLocal(t.Context(), "alice", "alice@example.org", "member", pw)
	check(t, err)

	r := httptest.NewRequest("POST", origin+"/auth/login", strings.NewReader(url.Values{"username": {"alice"}, "password": {pw}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", origin)
	w := httptest.NewRecorder()
	s.Routes().ServeHTTP(w, r)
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

	primarySt, err := sqlite.NewAccounts(writer)
	check(t, err)
	primary, err := account.New(account.Config{
		Store: primarySt, Origin: origin, CookieName: "test", Passwords: true,
		Roles: map[string][]string{"member": {"view"}},
	})
	check(t, err)
	t.Cleanup(primary.Close)
	short, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := primary.Authenticate(get(short)); !errors.Is(err, account.ErrUnavailable) {
		t.Fatalf("got %v, want ErrUnavailable from a busy writer", err)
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
	st, err := sqlite.NewAccounts(migratedAccountDB(t))
	check(t, err)
	s, err := account.New(account.Config{
		Store: st, Origin: origin, CookieName: "test", Passwords: true, Mailer: box,
		Roles: map[string][]string{"member": {"view"}, "admin": {"view", "edit"}},
	})
	check(t, err)
	t.Cleanup(s.Close)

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
