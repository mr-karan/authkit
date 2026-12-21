package memory

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/mr-karan/authkit/account"
)

func requireOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func createUsers(t *testing.T, users ...account.StoredUser) *Accounts {
	t.Helper()
	a := NewAccounts()
	requireOK(t, a.Tx(t.Context(), func(tx account.AccountTx) error {
		for _, u := range users {
			if err := tx.Create(t.Context(), u); err != nil {
				return err
			}
		}
		return nil
	}))
	return a
}

func checkLookup(t *testing.T, a *Accounts, wantID string, keys ...account.Lookup) {
	t.Helper()
	for _, key := range keys {
		u, err := a.Get(t.Context(), key)
		if wantID == "" {
			if !errors.Is(err, account.ErrNotFound) {
				t.Errorf("lookup %+v: want not found, got %v", key, err)
			}
		} else if err != nil || u.ID != wantID {
			t.Errorf("lookup %+v: got ID %q, %v, want %q", key, u.ID, err, wantID)
		}
	}
}

func TestLookupAndIndexChanges(t *testing.T) {
	ctx := t.Context()
	local := account.StoredUser{ID: "1", Username: "alice", Email: "a@example.test",
		Link: account.PendingLink{Digest: "first", Kind: account.LinkInvite, Expires: time.Unix(100, 0)}}
	oidc := account.StoredUser{ID: "2", Username: "bob", Issuer: "issuer", Subject: "subject"}
	a := createUsers(t, local, oidc)
	oldKeys := []account.Lookup{{Username: local.Username}, {Email: local.Email}, {LinkDigest: local.Link.Digest}}
	oldOIDC := account.Lookup{Issuer: oidc.Issuer, Subject: oidc.Subject}
	checkLookup(t, a, "1", account.Lookup{ID: "1"})
	checkLookup(t, a, "1", oldKeys...)
	checkLookup(t, a, "2", oldOIDC)
	for _, key := range []account.Lookup{
		{}, {Issuer: "issuer"}, {Subject: "subject"}, {ID: "1", Subject: "subject"},
		{ID: "1", Username: "alice"}, {Email: local.Email, LinkDigest: "first"},
		{Issuer: "issuer", Subject: "subject", Username: "bob"},
	} {
		if _, err := a.Get(ctx, key); err == nil || errors.Is(err, account.ErrNotFound) {
			t.Errorf("invalid lookup %+v returned %v", key, err)
		}
	}

	local.Username, local.Email, local.Link.Digest = "new", "new@example.test", "second"
	oidc.Issuer, oidc.Subject = "new-issuer", "new-subject"
	requireOK(t, a.Tx(ctx, func(tx account.AccountTx) error {
		requireOK(t, tx.Update(ctx, local))
		return tx.Update(ctx, oidc)
	}))
	checkLookup(t, a, "", oldKeys...)
	checkLookup(t, a, "", oldOIDC)
	newKeys := []account.Lookup{{Username: local.Username}, {Email: local.Email}, {LinkDigest: "second"}}
	newOIDC := account.Lookup{Issuer: oidc.Issuer, Subject: oidc.Subject}
	checkLookup(t, a, "1", newKeys...)
	checkLookup(t, a, "2", newOIDC)

	other := account.StoredUser{ID: "3", Username: "other", Email: "other@example.test"}
	requireOK(t, a.Tx(ctx, func(tx account.AccountTx) error {
		requireOK(t, tx.Create(ctx, other))
		for _, u := range []account.StoredUser{
			{ID: "3", Username: local.Username, Email: "free@example.test"},
			{ID: "3", Username: "free", Email: local.Email},
			{ID: "3", Username: "free", Email: "free@example.test", Link: local.Link},
			{ID: "3", Username: "free", Issuer: oidc.Issuer, Subject: oidc.Subject},
		} {
			if err := tx.Update(ctx, u); !errors.Is(err, account.ErrConflict) {
				t.Errorf("update conflict: %v", err)
			}
			u.ID = "4"
			if err := tx.Create(ctx, u); !errors.Is(err, account.ErrConflict) {
				t.Errorf("create conflict: %v", err)
			}
		}
		if err := tx.Create(ctx, other); !errors.Is(err, account.ErrConflict) {
			t.Errorf("duplicate ID: %v", err)
		}
		return nil
	}))
	checkLookup(t, a, "1", newKeys...)
	checkLookup(t, a, "2", newOIDC)
	checkLookup(t, a, "3", account.Lookup{Username: "other"})
	requireOK(t, a.Tx(ctx, func(tx account.AccountTx) error {
		requireOK(t, tx.Delete(ctx, "1"))
		requireOK(t, tx.Delete(ctx, "2"))
		if err := tx.Delete(ctx, "1"); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("delete missing: %v", err)
		}
		if err := tx.Update(ctx, local); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("update missing: %v", err)
		}
		local.ID, oidc.ID = "5", "6"
		requireOK(t, tx.Create(ctx, local))
		return tx.Create(ctx, oidc)
	}))
	checkLookup(t, a, "5", newKeys...)
	checkLookup(t, a, "6", newOIDC)
}

func TestInvalidAccounts(t *testing.T) {
	ctx := t.Context()
	base := account.StoredUser{ID: "1", Username: "alice", Email: "a@example.test"}
	a := createUsers(t, base)
	link := account.PendingLink{Kind: account.LinkReset, Digest: "reset", Expires: time.Unix(100, 0)}
	requireOK(t, a.Tx(ctx, func(tx account.AccountTx) error {
		if err := tx.Create(ctx, account.StoredUser{Username: "missing", Email: "b@example.test"}); err == nil {
			t.Error("created empty ID")
		}
		for _, u := range []account.StoredUser{
			{Email: base.Email}, {Username: "b"}, {Username: "b", Issuer: "i"}, {Username: "b", Subject: "s"},
			{Username: "b", Email: "b@example.test", Groups: []string{"g"}},
			{Username: "b", Issuer: "i", Subject: "s", PasswordHash: "hash"},
			{Username: "b", Issuer: "i", Subject: "s", Link: link},
			{Username: "b", Email: "b@example.test", Link: account.PendingLink{Kind: link.Kind}},
			{Username: "b", Email: "b@example.test", Link: account.PendingLink{Expires: link.Expires}},
			{Username: "b", Email: "b@example.test", Link: account.PendingLink{Digest: "d", Kind: link.Kind}},
			{Username: "b", Email: "b@example.test", Link: account.PendingLink{Digest: "d", Kind: "other", Expires: link.Expires}},
		} {
			u.ID = "2"
			if err := tx.Create(ctx, u); err == nil || errors.Is(err, account.ErrConflict) {
				t.Errorf("create invalid account %+v: %v", u, err)
			}
			u.ID = base.ID
			if err := tx.Update(ctx, u); err == nil {
				t.Errorf("updated invalid account %+v", u)
			}
		}
		return nil
	}))
	checkLookup(t, a, "1", account.Lookup{Username: "alice"})
}

func TestAccountSnapshots(t *testing.T) {
	ctx := t.Context()
	oidc := account.StoredUser{ID: "1", Username: "bob", Issuer: "i", Subject: "s", Groups: []string{"read"}, Revision: 7}
	a := createUsers(t, oidc, account.StoredUser{ID: "2", Username: "alice", Email: "a@example.test", Groups: []string{}})
	oidc.Groups[0] = "changed"
	users, err := a.List(ctx)
	requireOK(t, err)
	if len(users) != 2 || users[0].Username != "alice" || users[1].Username != "bob" {
		t.Fatalf("unexpected user order: %+v", users)
	}
	if users[0].Groups != nil || users[0].Revision != 1 || users[0].Role != "" ||
		users[1].Revision != 7 || users[1].Groups[0] != "read" {
		t.Fatalf("unexpected snapshots: %+v", users)
	}
	users[1].Groups[0] = "changed"
	by := account.Lookup{ID: "1"}
	u, err := a.Get(ctx, by)
	requireOK(t, err)
	if u.Groups[0] != "read" {
		t.Fatal("List shared groups")
	}
	u.Groups[0] = "write"
	requireOK(t, a.Tx(ctx, func(tx account.AccountTx) error {
		got, err := tx.Get(ctx, by)
		requireOK(t, err)
		if got.Groups[0] != "read" {
			t.Fatal("Get shared groups")
		}
		return tx.Update(ctx, u)
	}))
	u.Groups[0] = "changed"
	got, err := a.Get(ctx, by)
	requireOK(t, err)
	if got.Groups[0] != "write" {
		t.Fatal("Update shared groups")
	}
}

func TestTxRollback(t *testing.T) {
	for _, mode := range []string{"error", "panic"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			now := time.Unix(100, 0)
			u := account.StoredUser{ID: "1", Username: "alice", Email: "a@example.test", Revision: 1,
				Link: account.PendingLink{Digest: "old", Kind: account.LinkReset, Expires: now}}
			a := createUsers(t, u)
			sessions := []account.Session{
				{Digest: "one", UserID: "1", Revision: 1, Expires: now.Add(time.Hour)},
				{Digest: "two", UserID: "1", Revision: 1, Expires: now.Add(time.Hour)},
				{Digest: "orphan", UserID: "2", Revision: 1, Expires: now.Add(time.Hour)},
			}
			for _, s := range sessions {
				requireOK(t, a.CreateSession(ctx, s))
			}
			stop := errors.New("abort")
			var retained account.AccountTx
			write := func(tx account.AccountTx) error {
				retained = tx
				st := tx.(account.SessionTx)
				requireOK(t, tx.PurgeLinks(ctx, now))
				changed, err := tx.Get(ctx, account.Lookup{ID: u.ID})
				requireOK(t, err)
				if changed.Link != (account.PendingLink{}) {
					t.Fatal("link survived purge")
				}
				changed.Username = "renamed"
				requireOK(t, tx.Update(ctx, changed))
				requireOK(t, tx.Delete(ctx, u.ID))
				changed.ID, changed.Link = "3", u.Link
				requireOK(t, tx.Create(ctx, changed))
				uid, err := st.DeleteSession(ctx, "one")
				requireOK(t, err)
				if uid != "1" {
					t.Errorf("deleted session owner %q", uid)
				}
				requireOK(t, st.DeleteUserSessions(ctx, "1"))
				requireOK(t, st.PurgeStaleSessions(ctx, now))
				for _, d := range []string{"one", "two", "orphan", "new"} {
					requireOK(t, st.CreateSession(ctx, account.Session{Digest: d, UserID: "3", Expires: now.Add(time.Hour)}))
				}
				if mode == "panic" {
					panic(stop)
				}
				return stop
			}
			if mode == "panic" {
				func() {
					defer func() {
						if got := recover(); got != stop {
							t.Fatalf("panic = %v", got)
						}
					}()
					_ = a.Tx(ctx, write)
				}()
			} else if err := a.Tx(ctx, write); err != stop {
				t.Fatalf("Tx returned %v", err)
			}
			if _, err := retained.Get(ctx, account.Lookup{ID: u.ID}); err == nil {
				t.Fatal("retained transaction usable")
			}
			got, err := a.Get(ctx, account.Lookup{LinkDigest: "old"})
			requireOK(t, err)
			if !reflect.DeepEqual(got, u) {
				t.Fatalf("rollback returned %+v", got)
			}
			checkLookup(t, a, "1", account.Lookup{Username: "alice"}, account.Lookup{Email: u.Email})
			checkLookup(t, a, "", account.Lookup{ID: "3"}, account.Lookup{Username: "renamed"})
			if _, err := a.GetSession(ctx, "new", now); !errors.Is(err, account.ErrNotFound) {
				t.Errorf("new session survived rollback: %v", err)
			}
			requireOK(t, a.DeleteUserSessions(ctx, "3"))
			for _, s := range sessions {
				got, err := a.GetSession(ctx, s.Digest, now)
				requireOK(t, err)
				if got != s {
					t.Fatalf("rollback session %+v", got)
				}
			}
			requireOK(t, a.DeleteUserSessions(ctx, "1"))
			for _, d := range []string{"one", "two"} {
				if _, err := a.GetSession(ctx, d, now); !errors.Is(err, account.ErrNotFound) {
					t.Errorf("session %q survived deletion: %v", d, err)
				}
			}
		})
	}
}

func TestTxLifetime(t *testing.T) {
	ctx := t.Context()
	a := NewAccounts()
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := a.Tx(cancelled, nil); err != context.Canceled {
		t.Errorf("cancelled Tx: %v", err)
	}
	if err := a.Tx(ctx, nil); err == nil {
		t.Fatal("nil callback accepted")
	}
	var retained account.AccountTx
	requireOK(t, a.Tx(ctx, func(tx account.AccountTx) error { retained = tx; return nil }))
	if err := retained.Create(ctx, account.StoredUser{ID: "1", Username: "a", Email: "a@example.test"}); err == nil {
		t.Fatal("retained transaction wrote account")
	}
	if err := retained.(account.SessionTx).DeleteUserSessions(ctx, "1"); err == nil {
		t.Fatal("retained session transaction usable")
	}
}

func TestPurgeAndAuthenticate(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(100, 0)
	later := now.Add(time.Nanosecond)
	a := createUsers(t,
		account.StoredUser{ID: "1", Username: "alice", Email: "a@example.test", Link: account.PendingLink{Digest: "due", Kind: account.LinkInvite, Expires: now}},
		account.StoredUser{ID: "2", Username: "bob", Email: "b@example.test", Disabled: true, Link: account.PendingLink{Digest: "live", Kind: account.LinkReset, Expires: later}},
	)
	requireOK(t, a.Tx(ctx, func(tx account.AccountTx) error { return tx.PurgeLinks(ctx, now) }))
	checkLookup(t, a, "", account.Lookup{LinkDigest: "due"})
	checkLookup(t, a, "2", account.Lookup{LinkDigest: "live"})

	for _, s := range []account.Session{
		{Digest: "valid", UserID: "1", Revision: 1, Expires: later},
		{Digest: "disabled", UserID: "2", Revision: 1, Expires: later},
		{Digest: "expired", UserID: "1", Revision: 1, Expires: now},
		{Digest: "stale", UserID: "1", Revision: 2, Expires: later},
		{Digest: "missing", UserID: "3", Revision: 1, Expires: later},
	} {
		requireOK(t, a.CreateSession(ctx, s))
	}
	u, err := a.AuthenticateSession(ctx, "valid", now)
	requireOK(t, err)
	if u.ID != "1" {
		t.Fatalf("authenticated %q", u.ID)
	}
	for _, d := range []string{"disabled", "expired", "stale", "missing", "unknown"} {
		if _, err := a.AuthenticateSession(ctx, d, now); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("authenticate %q: %v", d, err)
		}
	}
	requireOK(t, a.PurgeSessions(ctx, now))
	if _, err := a.GetSession(ctx, "expired", now.Add(-time.Second)); !errors.Is(err, account.ErrNotFound) {
		t.Errorf("expired session survived purge: %v", err)
	}
	for _, d := range []string{"valid", "disabled", "stale", "missing"} {
		_, err := a.GetSession(ctx, d, now)
		requireOK(t, err)
	}
	requireOK(t, a.CreateSession(ctx, account.Session{Digest: "expired", UserID: "1", Revision: 1, Expires: now}))
	requireOK(t, a.Tx(ctx, func(tx account.AccountTx) error { return tx.(account.SessionTx).PurgeStaleSessions(ctx, now) }))
	for _, d := range []string{"expired", "stale", "missing"} {
		if _, err := a.GetSession(ctx, d, now.Add(-time.Second)); !errors.Is(err, account.ErrNotFound) {
			t.Errorf("session %q survived stale purge: %v", d, err)
		}
	}
	for _, d := range []string{"valid", "disabled"} {
		_, err := a.GetSession(ctx, d, now)
		requireOK(t, err)
	}
}

func TestConcurrentTx(t *testing.T) {
	ctx := t.Context()
	a := createUsers(t, account.StoredUser{ID: "1", Username: "alice", Email: "a@example.test"})
	by := account.Lookup{ID: "1"}
	const n = 100
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			err := a.Tx(ctx, func(tx account.AccountTx) error {
				u, err := tx.Get(ctx, by)
				if err != nil {
					return err
				}
				u.Revision++
				return tx.Update(ctx, u)
			})
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	u, err := a.Get(ctx, by)
	requireOK(t, err)
	if u.Revision != n+1 {
		t.Fatalf("revision %d, want %d", u.Revision, n+1)
	}
}
