package postgres_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/mr-karan/authkit/account"
	"github.com/mr-karan/authkit/login"
	"github.com/mr-karan/authkit/store/postgres"
	"github.com/mr-karan/authkit/store/storetest"
)

func TestAccountsConformance(t *testing.T) {
	storetest.TestAccounts(t, func(t *testing.T) (account.Store, account.SessionStore, account.LinkStore) {
		db, _ := openIsolatedSchema(t)
		for _, step := range postgres.AccountMigrations {
			_, err := db.Exec(step)
			check(t, err)
		}
		st, err := postgres.NewAccounts(db)
		check(t, err)
		return st, st, st
	})
}

func TestAttemptsConformance(t *testing.T) {
	dsn := os.Getenv("AUTHKIT_TEST_POSTGRES")
	if dsn == "" {
		t.Skip("set AUTHKIT_TEST_POSTGRES to a disposable database")
	}
	storetest.TestAttempts(t, func(t *testing.T, capacity int) (login.AttemptStore, login.AttemptStore) {
		db, schema := openIsolatedSchema(t)
		db.SetMaxOpenConns(1)
		for _, step := range postgres.AttemptMigrations {
			_, err := db.Exec(step)
			check(t, err)
		}
		cfg, err := pgx.ParseConfig(dsn)
		check(t, err)
		cfg.RuntimeParams["search_path"] = schema
		db2 := stdlib.OpenDB(*cfg)
		db2.SetMaxOpenConns(1)
		t.Cleanup(func() { db2.Close() })
		a, err := postgres.NewAttempts(db, capacity)
		check(t, err)
		b, err := postgres.NewAttempts(db2, capacity)
		check(t, err)
		return a, b
	})
}

func TestInvalidStores(t *testing.T) {
	if _, err := postgres.NewAccounts(nil); err == nil {
		t.Fatal("accepted nil db")
	}
	if _, err := postgres.NewAttempts(nil, 1); err == nil {
		t.Fatal("accepted nil db")
	}
	db := new(sql.DB)
	if _, err := postgres.NewAttempts(db, 0); err == nil {
		t.Fatal("accepted zero capacity")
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
	db, _ := openIsolatedSchema(t)
	for _, step := range postgres.AccountMigrations {
		_, err := db.Exec(step)
		check(t, err)
	}
	st, err := postgres.NewAccounts(db)
	check(t, err)
	box := make(memInbox, 8)
	s, err := account.New(account.Config{
		Store: st, Origin: origin, CookieName: "test", Passwords: true, Mailer: box,
		Roles: map[string][]string{"member": {"view"}, "admin": {"view", "edit"}},
	})
	check(t, err)
	t.Cleanup(s.Close)

	ctx := t.Context()
	check(t, s.Invite(ctx, "alice", "alice@example.org", "admin"))
	msg := <-box
	var raw string
	for _, f := range strings.Fields(msg.Body) {
		if strings.HasPrefix(f, origin+"/auth/invite#") {
			_, raw, _ = strings.Cut(f, "#")
		}
	}
	check(t, s.AcceptInvite(ctx, raw, rand.Text()))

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
