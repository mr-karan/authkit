package account_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/mr-karan/authkit/account"
	"github.com/mr-karan/authkit/login"
	"github.com/mr-karan/authkit/store/memory"
)

func TestEnrollmentSessionAge(t *testing.T) {
	now := time.Now()
	cfg := account.Config{Origin: "https://app.example", CookieName: "app", Store: memory.NewAccounts(),
		Now: func() time.Time { return now }}
	newService := func() *account.Service {
		t.Helper()
		s, err := account.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	legacy := newService()
	id := login.Identity{Issuer: "https://issuer.example", Subject: "member"}
	if err := legacy.ProvisionOIDC(t.Context(), "member", "", "", id.ExternalID()); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", cfg.Origin, nil)
	signIn := func(s *account.Service) {
		t.Helper()
		w := httptest.NewRecorder()
		if err := s.SignInOIDC(w, r, id); err != nil {
			t.Fatal(err)
		}
		r = httptest.NewRequest("POST", cfg.Origin, nil)
		r.AddCookie(w.Result().Cookies()[0])
	}
	signIn(legacy)
	cfg.Passkeys = &account.PasskeyConfig{DisplayName: "Example", AllowOIDC: true, MaxEnrollmentSessionAge: -1}
	if _, err := account.New(cfg); err == nil {
		t.Fatal("accepted negative enrollment age")
	}
	cfg.Passkeys.MaxEnrollmentSessionAge = time.Minute
	s := newService()
	requireSignIn := func(s *account.Service) {
		t.Helper()
		w := httptest.NewRecorder()
		opts, err := s.BeginPasskeyRegistration(w, r)
		if !errors.Is(err, account.ErrFreshSignInRequired) || !errors.Is(err, account.ErrDenied) || opts != nil || len(w.Result().Cookies()) != 0 {
			t.Fatalf("expected fresh sign-in refusal, got %v", err)
		}
	}
	requireSignIn(s)
	signIn(s)
	now = now.Add(time.Minute)
	if _, err := s.BeginPasskeyRegistration(httptest.NewRecorder(), r); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Nanosecond)
	requireSignIn(s)
	cfg.SessionLifetime = 9 * time.Hour
	requireSignIn(newService())
}

func TestAdminPasskeys(t *testing.T) {
	ctx := t.Context()
	store := memory.NewAccounts()
	var events []account.Event
	cfg := account.Config{Origin: "https://app.example", CookieName: "app", Store: store,
		Passkeys: &account.PasskeyConfig{DisplayName: "Example"},
		OnEvent:  func(_ context.Context, e account.Event) { events = append(events, e) }}
	s, err := account.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Tx(ctx, func(tx account.AccountTx) error {
		for _, id := range []string{"one", "two"} {
			if err := tx.Create(ctx, account.StoredUser{ID: id, Username: id, Email: id + "@example.org", Disabled: true, PasswordHash: "synthetic"}); err != nil {
				return err
			}
		}
		for _, k := range []account.StoredPasskey{
			{ID: "a", Name: "A", UserID: "one", RPID: "app.example"},
			{ID: "b", Name: "B", UserID: "one", RPID: "app.example"},
			{ID: "c", Name: "C", UserID: "one", RPID: "app.example"},
			{ID: "d", UserID: "one", RPID: "other.example"},
			{ID: "e", UserID: "two", RPID: "app.example"},
		} {
			if err := tx.(account.PasskeyTx).CreatePasskey(ctx, k); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	list := func(want ...account.Passkey) {
		t.Helper()
		got, err := s.AdminListPasskeys(ctx, "one")
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("list = %v, %v, want %v", got, err, want)
		}
	}
	for _, id := range []string{"", "d", "e"} {
		if err := s.AdminDeletePasskey(ctx, "one", id); !errors.Is(err, account.ErrDenied) {
			t.Fatalf("invalid deletion %q: %v", id, err)
		}
	}
	list(account.Passkey{ID: "a", Name: "A"}, account.Passkey{ID: "b", Name: "B"}, account.Passkey{ID: "c", Name: "C"})
	if err := s.AdminDeletePasskey(ctx, "one", "b"); err != nil {
		t.Fatal(err)
	}
	list(account.Passkey{ID: "a", Name: "A"}, account.Passkey{ID: "c", Name: "C"})
	for range 2 {
		if err := s.AdminDeleteAllPasskeys(ctx, "one"); err != nil {
			t.Fatal(err)
		}
		list()
	}
	for _, id := range []string{"d", "e"} {
		if _, err := store.GetPasskey(ctx, id); err != nil {
			t.Fatalf("unrelated key %q: %v", id, err)
		}
	}
	if len(events) != 2 {
		t.Fatalf("got %d events, want 2", len(events))
	}
	for _, e := range events {
		if e.Kind != account.EventPasskeyDeleted || e.UserID != "one" || e.Reason != account.ReasonAdmin {
			t.Fatal("missing admin deletion event")
		}
	}
}
