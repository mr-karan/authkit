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

// TestSessions verifies the standalone account.SessionStore contract,
// including expiry-only PurgeSessions without requiring a user table.
func TestSessions(t *testing.T, open func(t *testing.T) account.SessionStore) {
	ctx := t.Context()
	ss := open(t)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	s1 := account.Session{Digest: "s1", UserID: "u-absent", Revision: 1, Expires: now.Add(time.Hour)}
	check(t, ss.CreateSession(ctx, s1))
	if err := ss.CreateSession(ctx, s1); !errors.Is(err, account.ErrConflict) {
		t.Fatalf("duplicate CreateSession: %v", err)
	}
	got, err := ss.GetSession(ctx, "s1", now)
	check(t, err)
	if got.UserID != "u-absent" || got.Revision != 1 {
		t.Fatalf("GetSession: %+v", got)
	}
	if _, err := ss.GetSession(ctx, "s1", now.Add(time.Hour)); !errors.Is(err, account.ErrNotFound) {
		t.Fatalf("expired GetSession: %v", err)
	}

	// PurgeSessions is expiry-only: live sessions stay even if no user exists.
	check(t, ss.CreateSession(ctx, account.Session{Digest: "s-exp", UserID: "u-absent", Revision: 1, Expires: now}))
	check(t, ss.PurgeSessions(ctx, now))
	if _, err := ss.GetSession(ctx, "s-exp", now.Add(-time.Second)); !errors.Is(err, account.ErrNotFound) {
		t.Fatalf("expired session survived PurgeSessions: %v", err)
	}
	if _, err := ss.GetSession(ctx, "s1", now); err != nil {
		t.Fatalf("live session removed by PurgeSessions: %v", err)
	}

	uid, err := ss.DeleteSession(ctx, "s1")
	check(t, err)
	if uid != "u-absent" {
		t.Fatalf("DeleteSession uid %q", uid)
	}
	if _, err := ss.DeleteSession(ctx, "s1"); !errors.Is(err, account.ErrNotFound) {
		t.Fatalf("second DeleteSession: %v", err)
	}

	check(t, ss.CreateSession(ctx, account.Session{Digest: "s-u1", UserID: "u1", Revision: 1, Expires: now.Add(time.Hour)}))
	check(t, ss.DeleteUserSessions(ctx, "u1"))
	if _, err := ss.GetSession(ctx, "s-u1", now); !errors.Is(err, account.ErrNotFound) {
		t.Fatalf("DeleteUserSessions left session: %v", err)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := ss.GetSession(cancelled, "s1", now); err == nil {
		t.Fatal("GetSession ignored cancellation")
	}
}

// TestAccounts verifies the account.Store contract and, when implemented by
// the returned store, account.SessionStore, account.AtomicSessionStore, and
// account.LinkStore. Pass a factory returning an isolated, empty store per subtest.
func TestAccounts(t *testing.T, open func(t *testing.T) account.Store) {
	t.Run("users", func(t *testing.T) {
		ctx := t.Context()
		st := open(t)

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

		// UpdateOIDC enforces email uniqueness, preserves role when empty,
		// preserves email when SetEmail is false, and clears groups when empty.
		if _, err := st.UpdateOIDC(ctx, sam.ID, account.OIDCUpdate{SetEmail: true, Email: "alice@example.org", Role: "member"}); !errors.Is(err, account.ErrConflict) {
			t.Fatalf("UpdateOIDC email clash: %v", err)
		}
		if _, err := st.UpdateOIDC(ctx, alice.ID, account.OIDCUpdate{SetEmail: true, Email: "alice@example.org", Role: "admin"}); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("UpdateOIDC on local user: %v", err)
		}
		rev, err := st.UpdateOIDC(ctx, sam.ID, account.OIDCUpdate{SetEmail: true, Email: "sam@example.org", Role: "admin", Groups: []string{"g1"}})
		check(t, err)
		gotSam, err := st.GetByOIDC(ctx, sam.Issuer, sam.Subject)
		check(t, err)
		if rev != 1 || gotSam.Email != "sam@example.org" || gotSam.Role != "admin" || !slices.Equal(gotSam.Groups, []string{"g1"}) {
			t.Fatalf("after UpdateOIDC: rev=%d user=%+v", rev, gotSam)
		}
		// Empty Role and SetEmail: false keep email and role while clearing groups.
		_, err = st.UpdateOIDC(ctx, sam.ID, account.OIDCUpdate{})
		check(t, err)
		gotSam, err = st.GetByID(ctx, sam.ID)
		check(t, err)
		if gotSam.Email != "sam@example.org" || gotSam.Role != "admin" || gotSam.Groups != nil {
			t.Fatalf("UpdateOIDC empty patch clobbered fields: %+v", gotSam)
		}
		// SetEmail: true with empty Role updates email and groups without touching role.
		_, err = st.UpdateOIDC(ctx, sam.ID, account.OIDCUpdate{SetEmail: true, Email: "sam2@example.org", Groups: []string{"g2"}})
		check(t, err)
		gotSam, err = st.GetByID(ctx, sam.ID)
		check(t, err)
		if gotSam.Email != "sam2@example.org" || gotSam.Role != "admin" || !slices.Equal(gotSam.Groups, []string{"g2"}) {
			t.Fatalf("UpdateOIDC SetEmail with empty Role: %+v", gotSam)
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
		got, err = st.GetByID(ctx, alice.ID)
		check(t, err)
		if got.Revision != 4 {
			t.Fatalf("SetPassword(expectRevision) revision = %d, want 4", got.Revision)
		}
		uName, uEmail, err = st.SetPassword(ctx, alice.ID, "hash-3", 0)
		check(t, err)
		if uName != "alice" || uEmail != "alice@example.org" {
			t.Fatalf("admin SetPassword returned %q %q", uName, uEmail)
		}
		got, err = st.GetByID(ctx, alice.ID)
		check(t, err)
		if got.Revision != 5 {
			t.Fatalf("SetPassword(0) revision = %d, want 5", got.Revision)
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

		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := st.GetByID(cancelled, alice.ID); err == nil {
			t.Fatal("GetByID ignored cancellation")
		}
	})

	t.Run("sessions", func(t *testing.T) {
		ctx := t.Context()
		st := open(t)
		ss, ok := st.(account.SessionStore)
		if !ok {
			t.Skip("store does not implement SessionStore")
		}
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

		// Expiry-only PurgeSessions keeps unexpired sessions even after BumpRevision.
		check(t, ss.CreateSession(ctx, account.Session{Digest: "d-exp", UserID: "u1", Revision: 1, Expires: now}))
		_, err = st.BumpRevision(ctx, "u1")
		check(t, err)
		check(t, ss.PurgeSessions(ctx, now))
		if _, err := ss.GetSession(ctx, "d-exp", now.Add(-time.Second)); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("expired session survived PurgeSessions: %v", err)
		}
		if _, err := ss.GetSession(ctx, "d1", now); err != nil {
			t.Fatalf("PurgeSessions removed unexpired stale-revision session: %v", err)
		}

		if atomic, ok := st.(account.AtomicSessionStore); ok {
			// PurgeStaleSessions removes stale-revision session d1 while keeping live d-live.
			check(t, ss.CreateSession(ctx, account.Session{Digest: "d-live", UserID: "u1", Revision: 2, Expires: now.Add(time.Hour)}))
			check(t, atomic.PurgeStaleSessions(ctx, now))
			if _, err := ss.GetSession(ctx, "d1", now); !errors.Is(err, account.ErrNotFound) {
				t.Fatalf("PurgeStaleSessions left stale-revision session: %v", err)
			}
			if _, err := ss.GetSession(ctx, "d-live", now); err != nil {
				t.Fatalf("PurgeStaleSessions removed live session: %v", err)
			}

			s2 := account.Session{Digest: "d2", UserID: "u1", Revision: 2, Expires: now.Add(time.Hour)}
			u, err := atomic.StartSession(ctx, s2, "d-live", nil)
			check(t, err)
			if u.Username != "alice" {
				t.Fatalf("StartSession user: %+v", u)
			}
			if _, err := ss.GetSession(ctx, "d-live", now); !errors.Is(err, account.ErrNotFound) {
				t.Fatalf("replaced session survived: %v", err)
			}
			if _, err := atomic.StartSession(ctx, account.Session{Digest: "d3", UserID: "u1", Revision: 99, Expires: now.Add(time.Hour)}, "", nil); !errors.Is(err, account.ErrNotFound) {
				t.Fatalf("StartSession stale revision: %v", err)
			}
			// Rejected role must roll back and leave replaceDigest intact.
			if _, err := atomic.StartSession(ctx, account.Session{Digest: "d-denied", UserID: "u1", Revision: 2, Expires: now.Add(time.Hour)}, "d2", func(string) bool { return false }); !errors.Is(err, account.ErrDenied) {
				t.Fatalf("StartSession denied role: %v", err)
			}
			if _, err := ss.GetSession(ctx, "d-denied", now); !errors.Is(err, account.ErrNotFound) {
				t.Fatalf("denied StartSession created session: %v", err)
			}
			if _, err := ss.GetSession(ctx, "d2", now); err != nil {
				t.Fatalf("denied StartSession removed replaceDigest: %v", err)
			}
			au, err := atomic.AuthenticateSession(ctx, "d2", now)
			check(t, err)
			if au.ID != "u1" {
				t.Fatalf("AuthenticateSession: %+v", au)
			}
			if _, err := atomic.AuthenticateSession(ctx, "d2", now.Add(time.Hour)); !errors.Is(err, account.ErrNotFound) {
				t.Fatalf("expired AuthenticateSession: %v", err)
			}

			// Disabled user cannot start or authenticate a session.
			_, err = st.SetDisabled(ctx, "u1", true)
			check(t, err)
			if _, err := atomic.AuthenticateSession(ctx, "d2", now); !errors.Is(err, account.ErrNotFound) {
				t.Fatalf("disabled AuthenticateSession: %v", err)
			}
			if _, err := atomic.StartSession(ctx, account.Session{Digest: "d4", UserID: "u1", Revision: 3, Expires: now.Add(time.Hour)}, "", nil); !errors.Is(err, account.ErrNotFound) {
				t.Fatalf("disabled StartSession: %v", err)
			}
			_, err = st.SetDisabled(ctx, "u1", false)
			check(t, err)
			if _, err := atomic.AuthenticateSession(ctx, "d2", now); !errors.Is(err, account.ErrNotFound) {
				t.Fatalf("revoked AuthenticateSession after re-enable: %v", err)
			}
		}

		check(t, ss.CreateSession(ctx, account.Session{Digest: "d-del", UserID: "u1", Revision: 3, Expires: now.Add(time.Hour)}))
		uid, err := ss.DeleteSession(ctx, "d-del")
		check(t, err)
		if uid != "u1" {
			t.Fatalf("DeleteSession uid %q", uid)
		}
		if _, err := ss.DeleteSession(ctx, "d-del"); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("second DeleteSession: %v", err)
		}
		check(t, ss.CreateSession(ctx, account.Session{Digest: "d-u1", UserID: "u1", Revision: 3, Expires: now.Add(time.Hour)}))
		check(t, ss.DeleteUserSessions(ctx, "u1"))
		if _, err := ss.GetSession(ctx, "d-u1", now); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("DeleteUserSessions left session: %v", err)
		}
		if _, ok := st.(account.AtomicSessionStore); ok {
			check(t, ss.CreateSession(ctx, account.Session{Digest: "d-on-del", UserID: "u1", Revision: 3, Expires: now.Add(time.Hour)}))
			_, err = st.Delete(ctx, "u1")
			check(t, err)
			if _, err := ss.GetSession(ctx, "d-on-del", now); !errors.Is(err, account.ErrNotFound) {
				t.Fatalf("Store.Delete on AtomicSessionStore left session: %v", err)
			}
		}
	})

	t.Run("links", func(t *testing.T) {
		ctx := t.Context()
		st := open(t)
		ls, ok := st.(account.LinkStore)
		if !ok {
			t.Skip("store does not implement LinkStore")
		}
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
		if _, err := ls.IssueReset(ctx, "bob@example.org", "rst-pending", now.Add(time.Hour), now.Add(time.Minute), now); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("IssueReset on pending account: %v", err)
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

		// RedeemLink refuses wrong user, wrong digest, expired link, and wrong kind.
		if _, _, err := ls.RedeemLink(ctx, "wrong-id", "inv-2", account.LinkInvite, "pw", now); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("RedeemLink wrong user: %v", err)
		}
		if _, _, err := ls.RedeemLink(ctx, id, "wrong-digest", account.LinkInvite, "pw", now); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("RedeemLink wrong digest: %v", err)
		}
		if _, _, err := ls.RedeemLink(ctx, id, "inv-2", account.LinkInvite, "pw", now.Add(2*time.Hour)); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("RedeemLink expired: %v", err)
		}
		if _, _, err := ls.RedeemLink(ctx, id, "inv-2", account.LinkReset, "pw", now); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("RedeemLink reset on pending: %v", err)
		}

		// Concurrent RedeemLink: exactly one winner, and link is cleared.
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
		if _, err := ls.FindLink(ctx, "inv-2", account.LinkInvite, now); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("redeemed link still findable: %v", err)
		}
		uAfterInvite, err := st.GetByID(ctx, id)
		check(t, err)
		if uAfterInvite.Revision != 2 {
			t.Fatalf("RedeemLink(invite) revision = %d, want 2", uAfterInvite.Revision)
		}

		// IssueReset obeys cooldown and excludes OIDC accounts.
		check(t, st.Create(ctx, account.StoredUser{
			ID: "u-oidc", Username: "sam", Email: "sam@example.org", Role: "member", Revision: 1,
			Issuer: "https://idp.example", Subject: "s-1",
		}))
		if _, err := ls.IssueReset(ctx, "sam@example.org", "rst-oidc", now.Add(time.Hour), now.Add(time.Minute), now); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("IssueReset on OIDC account: %v", err)
		}
		uName, err := ls.IssueReset(ctx, "bob@example.org", "rst-1", now.Add(30*time.Minute), now.Add(5*time.Minute), now)
		check(t, err)
		if uName != "bob" {
			t.Fatalf("IssueReset username %q", uName)
		}
		if _, err := ls.IssueReset(ctx, "bob@example.org", "rst-2", now.Add(30*time.Minute), now.Add(5*time.Minute), now.Add(4*time.Minute)); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("cooldown ignored: %v", err)
		}
		if _, _, err := ls.RedeemLink(ctx, id, "rst-1", account.LinkInvite, "pw-bad", now); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("RedeemLink invite on active account: %v", err)
		}

		// SetPassword (both expectRevision modes) clears a pending link.
		uBob, err := st.GetByID(ctx, id)
		check(t, err)
		_, _, err = st.SetPassword(ctx, id, "pw-2", uBob.Revision)
		check(t, err)
		if _, err := ls.FindLink(ctx, "rst-1", account.LinkReset, now); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("SetPassword(expectRevision) left pending link: %v", err)
		}
		_, err = ls.IssueReset(ctx, "bob@example.org", "rst-3", now.Add(30*time.Minute), now.Add(10*time.Minute), now.Add(5*time.Minute))
		check(t, err)
		_, _, err = st.SetPassword(ctx, id, "pw-3", 0)
		check(t, err)
		if _, err := ls.FindLink(ctx, "rst-3", account.LinkReset, now.Add(5*time.Minute)); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("SetPassword(0) left pending link: %v", err)
		}

		// SetDisabled(true) clears a pending link, and FindLink / RedeemLink refuse disabled accounts
		// both while disabled and after re-enabling.
		_, err = ls.IssueReset(ctx, "bob@example.org", "rst-4", now.Add(30*time.Minute), now.Add(15*time.Minute), now.Add(10*time.Minute))
		check(t, err)
		_, err = st.SetDisabled(ctx, id, true)
		check(t, err)
		if _, err := ls.FindLink(ctx, "rst-4", account.LinkReset, now.Add(10*time.Minute)); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("SetDisabled(true) left pending link: %v", err)
		}
		if _, _, err := ls.RedeemLink(ctx, id, "rst-4", account.LinkReset, "pw-4", now.Add(10*time.Minute)); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("RedeemLink on disabled account: %v", err)
		}
		_, err = st.SetDisabled(ctx, id, false)
		check(t, err)
		if _, err := ls.FindLink(ctx, "rst-4", account.LinkReset, now.Add(10*time.Minute)); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("pending link survived disable + re-enable (FindLink): %v", err)
		}
		if _, _, err := ls.RedeemLink(ctx, id, "rst-4", account.LinkReset, "pw-4", now.Add(10*time.Minute)); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("pending link survived disable + re-enable (RedeemLink): %v", err)
		}

		// PurgeLinks clears expired digests, and RedeemLink(reset) increments revision.
		_, err = ls.IssueReset(ctx, "bob@example.org", "rst-5", now.Add(45*time.Minute), now.Add(20*time.Minute), now.Add(15*time.Minute))
		check(t, err)
		check(t, ls.PurgeLinks(ctx, now.Add(45*time.Minute)))
		if _, err := ls.FindLink(ctx, "rst-5", account.LinkReset, now.Add(15*time.Minute)); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("purged link still present: %v", err)
		}
		uBeforeReset, err := st.GetByID(ctx, id)
		check(t, err)
		_, err = ls.IssueReset(ctx, "bob@example.org", "rst-6", now.Add(60*time.Minute), now.Add(25*time.Minute), now.Add(20*time.Minute))
		check(t, err)
		_, _, err = ls.RedeemLink(ctx, id, "rst-6", account.LinkReset, "pw-6", now.Add(20*time.Minute))
		check(t, err)
		uAfterReset, err := st.GetByID(ctx, id)
		check(t, err)
		if uAfterReset.Revision != uBeforeReset.Revision+1 {
			t.Fatalf("RedeemLink(reset) revision = %d, want %d", uAfterReset.Revision, uBeforeReset.Revision+1)
		}
	})
}
