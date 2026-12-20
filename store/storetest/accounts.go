// Package storetest provides conformance test suites for authkit storage
// implementations.
package storetest

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/mr-karan/authkit/account"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// TestAccounts verifies the account.Store, account.SessionStore,
// account.LinkStore, and optional fast-path contracts. Pass a factory that
// returns an isolated, empty set of stores for each subtest.
func TestAccounts(t *testing.T, open func(t *testing.T) (account.Store, account.SessionStore, account.LinkStore)) {
	t.Run("users", func(t *testing.T) {
		ctx := t.Context()
		st, _, _ := open(t)

		alice := account.StoredUser{
			ID: "u-alice", Username: "alice", Email: "alice@example.org",
			Role: "admin", Revision: 1, PasswordHash: "hash-1",
		}
		check(t, st.Create(ctx, alice))

		// Uniqueness conflicts on username and email.
		if err := st.Create(ctx, account.StoredUser{ID: "u-dup1", Username: "alice", Email: "x@example.org", Role: "member", Revision: 1, PasswordHash: "h"}); !errors.Is(err, account.ErrConflict) {
			t.Fatalf("duplicate username: %v", err)
		}
		if err := st.Create(ctx, account.StoredUser{ID: "u-dup2", Username: "other", Email: "alice@example.org", Role: "member", Revision: 1, PasswordHash: "h"}); !errors.Is(err, account.ErrConflict) {
			t.Fatalf("duplicate email: %v", err)
		}

		// OIDC accounts with empty email do not conflict with each other.
		sam := account.StoredUser{
			ID: "u-sam", Username: "sam", Role: "member", Revision: 1,
			Issuer: "https://idp.example", Subject: "s-1", Groups: []string{"ops", "dev"},
		}
		pat := account.StoredUser{
			ID: "u-pat", Username: "pat", Role: "member", Revision: 1,
			Issuer: "https://idp.example", Subject: "s-2",
		}
		check(t, st.Create(ctx, sam))
		check(t, st.Create(ctx, pat))
		if err := st.Create(ctx, account.StoredUser{ID: "u-dup3", Username: "dup", Role: "member", Revision: 1, Issuer: "https://idp.example", Subject: "s-1"}); !errors.Is(err, account.ErrConflict) {
			t.Fatalf("duplicate oidc identity: %v", err)
		}

		got, err := st.GetByUsername(ctx, "alice")
		check(t, err)
		if got.ID != alice.ID || got.PasswordHash != "hash-1" || got.Groups != nil {
			t.Fatalf("GetByUsername: %+v", got)
		}
		if _, err := st.GetByID(ctx, "missing"); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("missing GetByID: %v", err)
		}
		if _, err := st.GetByOIDC(ctx, "https://idp.example", "s-9"); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("missing GetByOIDC: %v", err)
		}

		// List is ordered by username.
		list, err := st.List(ctx)
		check(t, err)
		if len(list) != 3 || list[0].Username != "alice" || list[1].Username != "pat" || list[2].Username != "sam" {
			t.Fatalf("List order: %+v", list)
		}
		if list[1].Groups != nil || !slices.Equal(list[2].Groups, []string{"ops", "dev"}) {
			t.Fatalf("List groups: %+v %+v", list[1].Groups, list[2].Groups)
		}

		// UpdateOIDC enforces email uniqueness and clears groups when empty.
		if _, err := st.UpdateOIDC(ctx, sam.ID, account.OIDCUpdate{SetEmail: true, Email: "alice@example.org", Role: "member"}); !errors.Is(err, account.ErrConflict) {
			t.Fatalf("UpdateOIDC email clash: %v", err)
		}
		if _, err := st.UpdateOIDC(ctx, alice.ID, account.OIDCUpdate{SetEmail: true, Email: "alice@example.org", Role: "admin"}); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("UpdateOIDC on local user: %v", err)
		}
		rev, err := st.UpdateOIDC(ctx, sam.ID, account.OIDCUpdate{SetEmail: true, Email: "sam@example.org", Role: "admin"})
		check(t, err)
		gotSam, err := st.GetByOIDC(ctx, sam.Issuer, sam.Subject)
		check(t, err)
		if rev != 1 || gotSam.Email != "sam@example.org" || gotSam.Role != "admin" || gotSam.Groups != nil {
			t.Fatalf("after UpdateOIDC: rev=%d user=%+v", rev, gotSam)
		}

		// SetRole, BumpRevision, SetDisabled (enable requires currently disabled).
		name, err := st.SetRole(ctx, alice.ID, "member")
		check(t, err)
		if name != "alice" {
			t.Fatalf("SetRole username %q", name)
		}
		if _, err := st.SetDisabled(ctx, alice.ID, false); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("enable active user: %v", err)
		}
		name, err = st.SetDisabled(ctx, alice.ID, true)
		check(t, err)
		if name != "alice" {
			t.Fatalf("Disable username %q", name)
		}
		if _, err := st.UpdateOIDC(ctx, sam.ID, account.OIDCUpdate{SetEmail: true, Email: "sam2@example.org", Role: "member", Groups: []string{"g"}}); err != nil {
			t.Fatal(err)
		}
		_, err = st.SetDisabled(ctx, sam.ID, true)
		check(t, err)
		if _, err := st.UpdateOIDC(ctx, sam.ID, account.OIDCUpdate{SetEmail: true, Email: "sam3@example.org", Role: "member"}); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("UpdateOIDC disabled user: %v", err)
		}
		got, err = st.GetByID(ctx, alice.ID)
		check(t, err)
		if !got.Disabled || got.Revision != 2 {
			t.Fatalf("after Disable: %+v", got)
		}
		_, err = st.SetDisabled(ctx, alice.ID, false)
		check(t, err)
		_, err = st.BumpRevision(ctx, alice.ID)
		check(t, err)

		// SetPassword respects issuer == "" and expectRevision.
		if _, _, err := st.SetPassword(ctx, sam.ID, "hash-x", 0); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("SetPassword on OIDC user: %v", err)
		}
		if _, _, err := st.SetPassword(ctx, alice.ID, "hash-2", 99); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("SetPassword stale revision: %v", err)
		}
		uName, uEmail, err := st.SetPassword(ctx, alice.ID, "hash-2", 3)
		check(t, err)
		if uName != "alice" || uEmail != "alice@example.org" {
			t.Fatalf("SetPassword returned %q %q", uName, uEmail)
		}
		uName, uEmail, err = st.SetPassword(ctx, alice.ID, "hash-3", 0)
		check(t, err)
		if uName != "alice" || uEmail != "alice@example.org" {
			t.Fatalf("admin SetPassword returned %q %q", uName, uEmail)
		}

		// Delete frees username and email.
		delName, err := st.Delete(ctx, alice.ID)
		check(t, err)
		if delName != "alice" {
			t.Fatalf("Delete username %q", delName)
		}
		if _, err := st.Delete(ctx, alice.ID); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("second Delete: %v", err)
		}
		check(t, st.Create(ctx, alice))
	})

	t.Run("sessions", func(t *testing.T) {
		ctx := t.Context()
		st, ss, _ := open(t)
		now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

		check(t, st.Create(ctx, account.StoredUser{
			ID: "u1", Username: "alice", Email: "alice@example.org", Role: "admin", Revision: 1, PasswordHash: "h",
		}))
		s1 := account.Session{Digest: "d1", UserID: "u1", Revision: 1, Expires: now.Add(time.Hour)}
		check(t, ss.CreateSession(ctx, s1))
		got, err := ss.GetSession(ctx, "d1", now)
		check(t, err)
		if got.UserID != "u1" || got.Revision != 1 {
			t.Fatalf("GetSession: %+v", got)
		}
		if _, err := ss.GetSession(ctx, "d1", now.Add(time.Hour)); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("expired GetSession: %v", err)
		}

		if atomic, ok := st.(account.AtomicSessionStore); ok {
			s2 := account.Session{Digest: "d2", UserID: "u1", Revision: 1, Expires: now.Add(time.Hour)}
			u, err := atomic.StartSession(ctx, s2, "d1")
			check(t, err)
			if u.Username != "alice" {
				t.Fatalf("StartSession user: %+v", u)
			}
			if _, err := ss.GetSession(ctx, "d1", now); !errors.Is(err, account.ErrNotFound) {
				t.Fatalf("replaced session survived: %v", err)
			}
			if _, err := atomic.StartSession(ctx, account.Session{Digest: "d3", UserID: "u1", Revision: 99, Expires: now.Add(time.Hour)}, ""); !errors.Is(err, account.ErrNotFound) {
				t.Fatalf("StartSession stale revision: %v", err)
			}
			au, err := atomic.AuthenticateSession(ctx, "d2", now)
			check(t, err)
			if au.ID != "u1" {
				t.Fatalf("AuthenticateSession: %+v", au)
			}
			if _, err := atomic.AuthenticateSession(ctx, "d2", now.Add(time.Hour)); !errors.Is(err, account.ErrNotFound) {
				t.Fatalf("expired AuthenticateSession: %v", err)
			}
			_, err = st.BumpRevision(ctx, "u1")
			check(t, err)
			if _, err := atomic.AuthenticateSession(ctx, "d2", now); !errors.Is(err, account.ErrNotFound) {
				t.Fatalf("revoked AuthenticateSession: %v", err)
			}
		}

		check(t, ss.CreateSession(ctx, account.Session{Digest: "d-del", UserID: "u1", Revision: 1, Expires: now.Add(time.Hour)}))
		uid, err := ss.DeleteSession(ctx, "d-del")
		check(t, err)
		if uid != "u1" {
			t.Fatalf("DeleteSession uid %q", uid)
		}
		if _, err := ss.DeleteSession(ctx, "d-del"); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("second DeleteSession: %v", err)
		}
		check(t, ss.CreateSession(ctx, account.Session{Digest: "d-exp", UserID: "u1", Revision: 1, Expires: now}))
		check(t, ss.PurgeSessions(ctx, now))
		if _, err := ss.GetSession(ctx, "d-exp", now.Add(-time.Second)); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("purged session still present: %v", err)
		}
		check(t, ss.CreateSession(ctx, account.Session{Digest: "d-u1", UserID: "u1", Revision: 1, Expires: now.Add(time.Hour)}))
		check(t, ss.DeleteUserSessions(ctx, "u1"))
		if _, err := ss.GetSession(ctx, "d-u1", now); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("DeleteUserSessions left session: %v", err)
		}
	})

	t.Run("links", func(t *testing.T) {
		ctx := t.Context()
		st, _, ls := open(t)
		now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

		// UpsertInvite creates pending user, rotates matching invite, rejects mismatch.
		u := account.StoredUser{ID: "u-inv", Username: "bob", Email: "bob@example.org", Role: "member", Revision: 1}
		id, err := ls.UpsertInvite(ctx, u, "inv-1", now.Add(time.Hour))
		check(t, err)
		if id != "u-inv" {
			t.Fatalf("UpsertInvite id %q", id)
		}
		if _, err := st.SetRole(ctx, id, "admin"); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("SetRole on pending user: %v", err)
		}
		id2, err := ls.UpsertInvite(ctx, account.StoredUser{ID: "u-other", Username: "bob", Email: "bob@example.org", Role: "member", Revision: 1}, "inv-2", now.Add(2*time.Hour))
		check(t, err)
		if id2 != id {
			t.Fatalf("rotated invite changed id: %q vs %q", id2, id)
		}
		if _, err := ls.FindLink(ctx, "inv-1", account.LinkInvite, now); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("old invite still valid: %v", err)
		}
		if _, err := ls.UpsertInvite(ctx, account.StoredUser{ID: "u-bad", Username: "bob", Email: "bob@example.org", Role: "admin", Revision: 1}, "inv-3", now.Add(time.Hour)); !errors.Is(err, account.ErrConflict) {
			t.Fatalf("UpsertInvite mismatched role: %v", err)
		}

		// ClearLink removes exact digest only.
		check(t, ls.ClearLink(ctx, "inv-nonexistent"))
		gotID, err := ls.FindLink(ctx, "inv-2", account.LinkInvite, now)
		check(t, err)
		if gotID != id {
			t.Fatalf("FindLink id %q", gotID)
		}
		if _, err := ls.FindLink(ctx, "inv-2", account.LinkReset, now); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("wrong link kind accepted: %v", err)
		}
		if _, err := ls.FindLink(ctx, "inv-2", account.LinkInvite, now.Add(2*time.Hour)); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("expired link accepted: %v", err)
		}

		// Concurrent RedeemLink: exactly one winner.
		errs := make(chan error, 4)
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				_, _, err := ls.RedeemLink(ctx, id, "inv-2", account.LinkInvite, "pw-1", now)
				errs <- err
			})
		}
		wg.Wait()
		close(errs)
		wins, denied := 0, 0
		for err := range errs {
			switch {
			case err == nil:
				wins++
			case errors.Is(err, account.ErrNotFound):
				denied++
			default:
				t.Fatalf("unexpected RedeemLink error: %v", err)
			}
		}
		if wins != 1 || denied != 3 {
			t.Fatalf("concurrent RedeemLink: wins=%d denied=%d", wins, denied)
		}

		// IssueReset obeys cooldown and excludes pending/OIDC accounts.
		uName, err := ls.IssueReset(ctx, "bob@example.org", "rst-1", now.Add(30*time.Minute), now.Add(5*time.Minute), now)
		check(t, err)
		if uName != "bob" {
			t.Fatalf("IssueReset username %q", uName)
		}
		if _, err := ls.IssueReset(ctx, "bob@example.org", "rst-2", now.Add(30*time.Minute), now.Add(5*time.Minute), now.Add(4*time.Minute)); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("cooldown ignored: %v", err)
		}
		check(t, ls.PurgeLinks(ctx, now.Add(30*time.Minute)))
		if _, err := ls.FindLink(ctx, "rst-1", account.LinkReset, now); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("purged link still present: %v", err)
		}

		// Cancellation respected.
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := st.GetByID(cancelled, id); err == nil {
			t.Fatal("GetByID ignored cancellation")
		}
	})
}
