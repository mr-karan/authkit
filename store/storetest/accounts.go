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

func assertInvalidLookup(t *testing.T, err error, desc string) {
	t.Helper()
	if err == nil || errors.Is(err, account.ErrNotFound) {
		t.Fatalf("%s: got %v, want non-ErrNotFound error", desc, err)
	}
}

func assertUserEqual(t *testing.T, got, want account.StoredUser) {
	t.Helper()
	sameLinkTime := (got.Link.Expires.IsZero() && want.Link.Expires.IsZero()) ||
		got.Link.Expires.Equal(want.Link.Expires)
	sameResetAfter := (got.ResetAfter.IsZero() && want.ResetAfter.IsZero()) ||
		got.ResetAfter.Equal(want.ResetAfter)
	sameGroups := slices.Equal(got.Groups, want.Groups) &&
		(len(got.Groups) != 0 || (got.Groups == nil) == (want.Groups == nil))
	if got.ID != want.ID ||
		got.Username != want.Username ||
		got.Email != want.Email ||
		got.Role != want.Role ||
		got.Disabled != want.Disabled ||
		got.Revision != want.Revision ||
		got.PasswordHash != want.PasswordHash ||
		got.Issuer != want.Issuer ||
		got.Subject != want.Subject ||
		got.Link.Digest != want.Link.Digest ||
		got.Link.Kind != want.Link.Kind ||
		!sameLinkTime ||
		!sameResetAfter ||
		!sameGroups {
		t.Fatalf("StoredUser mismatch:\n got %+v\nwant %+v", got, want)
	}
}

func assertSessionEqual(t *testing.T, got, want account.Session) {
	t.Helper()
	if got.Digest != want.Digest ||
		got.UserID != want.UserID ||
		got.Revision != want.Revision ||
		!got.Expires.Equal(want.Expires) {
		t.Fatalf("Session mismatch:\n got %+v\nwant %+v", got, want)
	}
}

func createUser(t *testing.T, ctx context.Context, st account.Store, u account.StoredUser) {
	t.Helper()
	check(t, st.Tx(ctx, func(tx account.AccountTx) error {
		return tx.Create(ctx, u)
	}))
}

func updateUser(t *testing.T, ctx context.Context, st account.Store, u account.StoredUser) {
	t.Helper()
	check(t, st.Tx(ctx, func(tx account.AccountTx) error {
		return tx.Update(ctx, u)
	}))
}

func deleteUser(t *testing.T, ctx context.Context, st account.Store, id string) {
	t.Helper()
	check(t, st.Tx(ctx, func(tx account.AccountTx) error {
		return tx.Delete(ctx, id)
	}))
}

// TestSessions verifies the standalone account.SessionStore contract,
// including expiry-only PurgeSessions without requiring a user table.
func TestSessions(t *testing.T, open func(t *testing.T) account.SessionStore) {
	ctx := t.Context()
	ss := open(t)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC).Truncate(time.Second)

	if _, err := ss.GetSession(ctx, "missing", now); !errors.Is(err, account.ErrNotFound) {
		t.Fatalf("missing GetSession: %v", err)
	}

	s1 := account.Session{Digest: "s1", UserID: "u-absent", Revision: 2, Expires: now.Add(time.Hour)}
	check(t, ss.CreateSession(ctx, s1))
	if err := ss.CreateSession(ctx, s1); !errors.Is(err, account.ErrConflict) {
		t.Fatalf("duplicate CreateSession: %v", err)
	}
	got, err := ss.GetSession(ctx, "s1", now)
	check(t, err)
	assertSessionEqual(t, got, s1)
	if _, err := ss.GetSession(ctx, "s1", s1.Expires); !errors.Is(err, account.ErrNotFound) {
		t.Fatalf("expired GetSession at boundary: %v", err)
	}
	if _, err := ss.GetSession(ctx, "s1", s1.Expires.Add(time.Second)); !errors.Is(err, account.ErrNotFound) {
		t.Fatalf("expired GetSession past boundary: %v", err)
	}

	// PurgeSessions is expiry-only: live sessions stay even if no user exists.
	sPast := account.Session{Digest: "s-past", UserID: "u-absent", Revision: 1, Expires: now.Add(-time.Second)}
	sBoundary := account.Session{Digest: "s-eq", UserID: "u-absent", Revision: 1, Expires: now}
	check(t, ss.CreateSession(ctx, sPast))
	check(t, ss.CreateSession(ctx, sBoundary))
	check(t, ss.PurgeSessions(ctx, now))
	for _, digest := range []string{"s-past", "s-eq"} {
		if _, err := ss.GetSession(ctx, digest, now.Add(-time.Minute)); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("expired session %s survived PurgeSessions: %v", digest, err)
		}
	}
	got, err = ss.GetSession(ctx, "s1", now)
	check(t, err)
	assertSessionEqual(t, got, s1)

	uid, err := ss.DeleteSession(ctx, "s1")
	check(t, err)
	if uid != "u-absent" {
		t.Fatalf("DeleteSession uid %q, want u-absent", uid)
	}
	if _, err := ss.DeleteSession(ctx, "s1"); !errors.Is(err, account.ErrNotFound) {
		t.Fatalf("second DeleteSession: %v", err)
	}

	check(t, ss.CreateSession(ctx, account.Session{Digest: "s-u1a", UserID: "u1", Revision: 1, Expires: now.Add(time.Hour)}))
	check(t, ss.CreateSession(ctx, account.Session{Digest: "s-u1b", UserID: "u1", Revision: 1, Expires: now.Add(time.Hour)}))
	sU2 := account.Session{Digest: "s-u2", UserID: "u2", Revision: 1, Expires: now.Add(time.Hour)}
	check(t, ss.CreateSession(ctx, sU2))
	check(t, ss.DeleteUserSessions(ctx, "u1"))
	for _, digest := range []string{"s-u1a", "s-u1b"} {
		if _, err := ss.GetSession(ctx, digest, now); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("DeleteUserSessions left session %s: %v", digest, err)
		}
	}
	got, err = ss.GetSession(ctx, "s-u2", now)
	check(t, err)
	assertSessionEqual(t, got, sU2)

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := ss.GetSession(cancelled, "s-u2", now); err == nil {
		t.Fatal("GetSession ignored cancellation")
	}
	if err := ss.CreateSession(cancelled, account.Session{Digest: "s-cancel", UserID: "u2", Revision: 1, Expires: now.Add(time.Hour)}); err == nil {
		t.Fatal("CreateSession ignored cancellation")
	}
}

// TestAccounts verifies the account.Store and account.AccountTx contract and,
// when implemented, account.SessionStore, account.SessionTx, and
// account.SessionAuthenticator. Pass a factory returning an isolated, empty
// store per subtest.
func TestAccounts(t *testing.T, open func(t *testing.T) account.Store) {
	t.Run("crud_and_lookup", func(t *testing.T) {
		ctx := t.Context()
		st := open(t)
		now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC).Truncate(time.Second)

		alice := account.StoredUser{
			ID:           "u-alice",
			Username:     "alice",
			Email:        "alice@example.org",
			Role:         "admin",
			Revision:     1,
			PasswordHash: "hash-1",
			Link: account.PendingLink{
				Digest:  "lnk-alice",
				Kind:    account.LinkReset,
				Expires: now.Add(30 * time.Minute),
			},
			ResetAfter: now.Add(5 * time.Minute),
		}
		bob := account.StoredUser{
			ID:       "u-bob",
			Username: "bob",
			Email:    "bob@example.org",
			Revision: 1,
			Link: account.PendingLink{
				Digest:  "lnk-bob",
				Kind:    account.LinkInvite,
				Expires: now,
			},
		}
		samGroups := []string{"ops", "dev"}
		sam := account.StoredUser{
			ID:       "u-sam",
			Username: "sam",
			Revision: 1,
			Issuer:   "https://idp.example",
			Subject:  "s-1",
			Groups:   samGroups,
		}
		pat := account.StoredUser{
			ID:       "u-pat",
			Username: "pat",
			Role:     "member",
			Revision: 1,
			Issuer:   "https://idp.example",
			Subject:  "s-2",
		}

		createUser(t, ctx, st, alice)
		createUser(t, ctx, st, bob)
		createUser(t, ctx, st, sam)
		createUser(t, ctx, st, pat)

		// Mutating input Groups slice must not affect stored user.
		samGroups[0] = "corrupted"
		sam.Groups = []string{"ops", "dev"}

		// All 5 Lookup keys on both Store.Get and AccountTx.Get.
		lookups := []struct {
			name string
			by   account.Lookup
			want account.StoredUser
		}{
			{"ID", account.Lookup{ID: alice.ID}, alice},
			{"Username", account.Lookup{Username: alice.Username}, alice},
			{"Email", account.Lookup{Email: alice.Email}, alice},
			{"OIDC", account.Lookup{Issuer: sam.Issuer, Subject: sam.Subject}, sam},
			{"LinkDigest-reset", account.Lookup{LinkDigest: alice.Link.Digest}, alice},
			{"LinkDigest-invite", account.Lookup{LinkDigest: bob.Link.Digest}, bob},
		}
		for _, tc := range lookups {
			got, err := st.Get(ctx, tc.by)
			check(t, err)
			assertUserEqual(t, got, tc.want)
			check(t, st.Tx(ctx, func(tx account.AccountTx) error {
				gotTx, err := tx.Get(ctx, tc.by)
				check(t, err)
				assertUserEqual(t, gotTx, tc.want)
				return nil
			}))
		}

		// Missing lookups return ErrNotFound for every key.
		missing := []account.Lookup{
			{ID: "missing"},
			{Username: "missing"},
			{Email: "missing@example.org"},
			{Issuer: "https://idp.example", Subject: "s-missing"},
			{LinkDigest: "lnk-missing"},
		}
		for _, by := range missing {
			if _, err := st.Get(ctx, by); !errors.Is(err, account.ErrNotFound) {
				t.Fatalf("Store.Get(%+v) = %v, want ErrNotFound", by, err)
			}
			check(t, st.Tx(ctx, func(tx account.AccountTx) error {
				if _, err := tx.Get(ctx, by); !errors.Is(err, account.ErrNotFound) {
					t.Fatalf("AccountTx.Get(%+v) = %v, want ErrNotFound", by, err)
				}
				return nil
			}))
		}

		// Empty, half-OIDC, and ambiguous multi-field lookups must fail with a non-ErrNotFound error.
		invalid := []account.Lookup{
			{},
			{Issuer: "https://idp.example"},
			{Subject: "s-1"},
			{ID: alice.ID, Username: alice.Username},
			{Username: alice.Username, Email: alice.Email},
			{ID: sam.ID, Issuer: sam.Issuer, Subject: sam.Subject},
			{Email: alice.Email, LinkDigest: alice.Link.Digest},
			{Issuer: sam.Issuer, Username: sam.Username},
		}
		for _, by := range invalid {
			_, err := st.Get(ctx, by)
			assertInvalidLookup(t, err, "Store.Get invalid lookup")
			check(t, st.Tx(ctx, func(tx account.AccountTx) error {
				_, err := tx.Get(ctx, by)
				assertInvalidLookup(t, err, "AccountTx.Get invalid lookup")
				return nil
			}))
		}

		// List orders by username and returns independent snapshots.
		list, err := st.List(ctx)
		check(t, err)
		wantList := []account.StoredUser{alice, bob, pat, sam}
		if len(list) != len(wantList) {
			t.Fatalf("List len = %d, want %d", len(list), len(wantList))
		}
		for i, want := range wantList {
			assertUserEqual(t, list[i], want)
		}

		// Defensive cloning of returned Groups across List, Store.Get, and AccountTx.Get.
		list[3].Groups[0] = "mutated-from-list"
		gotSam, err := st.Get(ctx, account.Lookup{ID: sam.ID})
		check(t, err)
		assertUserEqual(t, gotSam, sam)
		gotSam.Groups[0] = "mutated-from-get"
		check(t, st.Tx(ctx, func(tx account.AccountTx) error {
			gotTx, err := tx.Get(ctx, account.Lookup{ID: sam.ID})
			check(t, err)
			assertUserEqual(t, gotTx, sam)
			gotTx.Groups[0] = "mutated-from-tx"
			return nil
		}))
		gotSam, err = st.Get(ctx, account.Lookup{ID: sam.ID})
		check(t, err)
		assertUserEqual(t, gotSam, sam)

		// Uniqueness conflicts on Create (each in its own Tx so SQL errors roll back cleanly).
		createConflicts := []struct {
			name string
			user account.StoredUser
		}{
			{"id", account.StoredUser{ID: alice.ID, Username: "dup-id", Email: "dup-id@example.org", Revision: 1, PasswordHash: "h"}},
			{"username", account.StoredUser{ID: "u-dup1", Username: alice.Username, Email: "dup1@example.org", Revision: 1, PasswordHash: "h"}},
			{"email", account.StoredUser{ID: "u-dup2", Username: "dup2", Email: alice.Email, Revision: 1, PasswordHash: "h"}},
			{"oidc", account.StoredUser{ID: "u-dup3", Username: "dup3", Revision: 1, Issuer: sam.Issuer, Subject: sam.Subject}},
			{"link", account.StoredUser{ID: "u-dup4", Username: "dup4", Email: "dup4@example.org", Revision: 1, Link: account.PendingLink{Digest: alice.Link.Digest, Kind: account.LinkInvite, Expires: now.Add(time.Hour)}}},
		}
		for _, tc := range createConflicts {
			err := st.Tx(ctx, func(tx account.AccountTx) error {
				return tx.Create(ctx, tc.user)
			})
			if !errors.Is(err, account.ErrConflict) {
				t.Fatalf("Create duplicate %s: got %v, want ErrConflict", tc.name, err)
			}
		}

		// Uniqueness conflicts on Update.
		updateConflicts := []struct {
			name string
			user account.StoredUser
		}{
			{"username", func() account.StoredUser { u := bob; u.Username = alice.Username; return u }()},
			{"email", func() account.StoredUser { u := bob; u.Email = alice.Email; return u }()},
			{"link", func() account.StoredUser { u := bob; u.Link.Digest = alice.Link.Digest; return u }()},
			{"oidc", func() account.StoredUser { u := pat; u.Issuer, u.Subject = sam.Issuer, sam.Subject; return u }()},
		}
		for _, tc := range updateConflicts {
			err := st.Tx(ctx, func(tx account.AccountTx) error {
				return tx.Update(ctx, tc.user)
			})
			if !errors.Is(err, account.ErrConflict) {
				t.Fatalf("Update duplicate %s: got %v, want ErrConflict", tc.name, err)
			}
		}

		// Missing row on Update and Delete returns ErrNotFound.
		if err := st.Tx(ctx, func(tx account.AccountTx) error {
			return tx.Update(ctx, account.StoredUser{ID: "missing", Username: "missing", Email: "missing@example.org", Revision: 1})
		}); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("Update missing: got %v, want ErrNotFound", err)
		}
		if err := st.Tx(ctx, func(tx account.AccountTx) error {
			return tx.Delete(ctx, "missing")
		}); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("Delete missing: got %v, want ErrNotFound", err)
		}

		// Update round-trip including empty Role, Disabled, cleared Link and ResetAfter.
		alice.Role = ""
		alice.Disabled = true
		alice.Revision = 2
		alice.PasswordHash = "hash-2"
		alice.Link = account.PendingLink{}
		alice.ResetAfter = time.Time{}
		updateUser(t, ctx, st, alice)
		gotAlice, err := st.Get(ctx, account.Lookup{ID: alice.ID})
		check(t, err)
		assertUserEqual(t, gotAlice, alice)
		if _, err := st.Get(ctx, account.Lookup{LinkDigest: "lnk-alice"}); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("cleared link still resolvable: %v", err)
		}

		// Update OIDC user's Email, Role, Groups (with defensive clone) and back to nil Groups.
		updatedGroups := []string{"sre"}
		sam.Email = "sam@example.org"
		sam.Role = "admin"
		sam.Groups = updatedGroups
		updateUser(t, ctx, st, sam)
		updatedGroups[0] = "corrupted"
		sam.Groups = []string{"sre"}
		gotSam, err = st.Get(ctx, account.Lookup{ID: sam.ID})
		check(t, err)
		assertUserEqual(t, gotSam, sam)

		sam.Groups = nil
		sam.Role = ""
		updateUser(t, ctx, st, sam)
		gotSam, err = st.Get(ctx, account.Lookup{ID: sam.ID})
		check(t, err)
		assertUserEqual(t, gotSam, sam)

		// PurgeLinks clears links expiring <= now and keeps links expiring > now.
		pastUser := account.StoredUser{
			ID: "u-past", Username: "past", Email: "past@example.org", Revision: 1,
			Link: account.PendingLink{Digest: "lnk-past", Kind: account.LinkInvite, Expires: now.Add(-time.Second)},
		}
		createUser(t, ctx, st, pastUser)
		alice.Link = account.PendingLink{Digest: "lnk-future", Kind: account.LinkReset, Expires: now.Add(time.Second)}
		updateUser(t, ctx, st, alice)

		check(t, st.Tx(ctx, func(tx account.AccountTx) error {
			return tx.PurgeLinks(ctx, now)
		}))
		for _, digest := range []string{"lnk-past", "lnk-bob"} {
			if _, err := st.Get(ctx, account.Lookup{LinkDigest: digest}); !errors.Is(err, account.ErrNotFound) {
				t.Fatalf("expired link %s survived PurgeLinks: %v", digest, err)
			}
		}
		pastUser.Link = account.PendingLink{}
		bob.Link = account.PendingLink{}
		gotPast, err := st.Get(ctx, account.Lookup{ID: pastUser.ID})
		check(t, err)
		assertUserEqual(t, gotPast, pastUser)
		gotBob, err := st.Get(ctx, account.Lookup{ID: bob.ID})
		check(t, err)
		assertUserEqual(t, gotBob, bob)
		gotFuture, err := st.Get(ctx, account.Lookup{LinkDigest: "lnk-future"})
		check(t, err)
		assertUserEqual(t, gotFuture, alice)

		// Delete frees username, email, link digest, and OIDC identity for reuse.
		deleteUser(t, ctx, st, alice.ID)
		deleteUser(t, ctx, st, sam.ID)
		if err := st.Tx(ctx, func(tx account.AccountTx) error {
			return tx.Delete(ctx, alice.ID)
		}); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("second Delete: got %v, want ErrNotFound", err)
		}
		createUser(t, ctx, st, alice)
		createUser(t, ctx, st, sam)

		// Cancelled contexts are rejected.
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := st.Get(cancelled, account.Lookup{ID: alice.ID}); err == nil {
			t.Fatal("Store.Get ignored cancellation")
		}
		if _, err := st.List(cancelled); err == nil {
			t.Fatal("Store.List ignored cancellation")
		}
		if err := st.Tx(cancelled, func(account.AccountTx) error { return nil }); err == nil {
			t.Fatal("Store.Tx ignored cancellation")
		}
	})

	t.Run("tx_atomicity_and_lifecycle", func(t *testing.T) {
		ctx := t.Context()
		st := open(t)
		now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC).Truncate(time.Second)

		keep := account.StoredUser{
			ID:           "u-keep",
			Username:     "keep",
			Email:        "keep@example.org",
			Role:         "member",
			Revision:     2,
			PasswordHash: "hash-keep",
			Link: account.PendingLink{
				Digest:  "exp-lnk",
				Kind:    account.LinkReset,
				Expires: now.Add(-time.Minute),
			},
			ResetAfter: now.Add(time.Minute),
		}
		del := account.StoredUser{
			ID:           "u-del",
			Username:     "del",
			Email:        "del@example.org",
			Role:         "member",
			Revision:     1,
			PasswordHash: "hash-del",
		}
		createUser(t, ctx, st, keep)
		createUser(t, ctx, st, del)

		ss, hasSessions := st.(account.SessionStore)
		sKeep := account.Session{Digest: "s-keep", UserID: keep.ID, Revision: 2, Expires: now.Add(time.Hour)}
		sStale := account.Session{Digest: "s-stale", UserID: keep.ID, Revision: 1, Expires: now.Add(time.Hour)}
		sDel := account.Session{Digest: "s-del", UserID: del.ID, Revision: 1, Expires: now.Add(time.Hour)}
		if hasSessions {
			check(t, ss.CreateSession(ctx, sKeep))
			check(t, ss.CreateSession(ctx, sStale))
			check(t, ss.CreateSession(ctx, sDel))
		}

		errBoom := errors.New("tx rollback sentinel")
		mutate := func(tx account.AccountTx) (sawSessionTx bool, err error) {
			if err := tx.Create(ctx, account.StoredUser{
				ID: "u-new", Username: "newuser", Email: "new@example.org", Revision: 1, PasswordHash: "h",
			}); err != nil {
				return false, err
			}
			mod := keep
			mod.Role = "admin"
			mod.Revision = 99
			if err := tx.Update(ctx, mod); err != nil {
				return false, err
			}
			if err := tx.PurgeLinks(ctx, now); err != nil {
				return false, err
			}
			if stx, ok := tx.(account.SessionTx); ok {
				sawSessionTx = true
				if err := stx.CreateSession(ctx, account.Session{
					Digest: "s-new", UserID: keep.ID, Revision: 99, Expires: now.Add(time.Hour),
				}); err != nil {
					return true, err
				}
				if _, err := stx.DeleteSession(ctx, sKeep.Digest); err != nil {
					return true, err
				}
				if err := stx.PurgeStaleSessions(ctx, now); err != nil {
					return true, err
				}
				if err := stx.DeleteUserSessions(ctx, del.ID); err != nil {
					return true, err
				}
			}
			if err := tx.Delete(ctx, del.ID); err != nil {
				return sawSessionTx, err
			}
			return sawSessionTx, nil
		}

		verifyIntact := func(label string, sawSessionTx bool) {
			t.Helper()
			if _, err := st.Get(ctx, account.Lookup{ID: "u-new"}); !errors.Is(err, account.ErrNotFound) {
				t.Fatalf("%s: created user survived rollback: %v", label, err)
			}
			gotKeep, err := st.Get(ctx, account.Lookup{ID: keep.ID})
			check(t, err)
			assertUserEqual(t, gotKeep, keep)
			gotByLink, err := st.Get(ctx, account.Lookup{LinkDigest: keep.Link.Digest})
			check(t, err)
			assertUserEqual(t, gotByLink, keep)
			gotDel, err := st.Get(ctx, account.Lookup{ID: del.ID})
			check(t, err)
			assertUserEqual(t, gotDel, del)
			if hasSessions && sawSessionTx {
				if _, err := ss.GetSession(ctx, "s-new", now); !errors.Is(err, account.ErrNotFound) {
					t.Fatalf("%s: created session survived rollback: %v", label, err)
				}
				for _, want := range []account.Session{sKeep, sStale, sDel} {
					gotSess, err := ss.GetSession(ctx, want.Digest, now)
					check(t, err)
					assertSessionEqual(t, gotSess, want)
				}
			}
		}

		// Rollback on returned error.
		var sawSessionTx bool
		err := st.Tx(ctx, func(tx account.AccountTx) error {
			var merr error
			sawSessionTx, merr = mutate(tx)
			if merr != nil {
				return merr
			}
			return errBoom
		})
		if !errors.Is(err, errBoom) {
			t.Fatalf("Tx error = %v, want %v", err, errBoom)
		}
		verifyIntact("error rollback", sawSessionTx)

		// Rollback on panic.
		var panicked any
		var panicTxErr error
		func() {
			defer func() { panicked = recover() }()
			panicTxErr = st.Tx(ctx, func(tx account.AccountTx) error {
				var merr error
				sawSessionTx, merr = mutate(tx)
				if merr != nil {
					return merr
				}
				panic("tx boom")
			})
		}()
		check(t, panicTxErr)
		if panicked != "tx boom" {
			t.Fatalf("panic value = %v, want %q", panicked, "tx boom")
		}
		verifyIntact("panic rollback", sawSessionTx)

		// Subsequent Tx still works after panic rollback.
		check(t, st.Tx(ctx, func(tx account.AccountTx) error {
			_, err := tx.Get(ctx, account.Lookup{ID: keep.ID})
			return err
		}))

		// Retained AccountTx (and SessionTx) must fail after Tx returns (both commit and rollback).
		for _, tc := range []struct {
			name string
			ret  error
		}{
			{"after_commit", nil},
			{"after_rollback", errBoom},
		} {
			var retained account.AccountTx
			err := st.Tx(ctx, func(tx account.AccountTx) error {
				retained = tx
				return tc.ret
			})
			if !errors.Is(err, tc.ret) {
				t.Fatalf("%s: Tx error = %v, want %v", tc.name, err, tc.ret)
			}
			if _, err := retained.Get(ctx, account.Lookup{ID: keep.ID}); err == nil {
				t.Fatalf("%s: retained AccountTx.Get succeeded", tc.name)
			}
			if err := retained.Create(ctx, account.StoredUser{
				ID: "u-leaked", Username: "leaked", Email: "leaked@example.org", Revision: 1, PasswordHash: "h",
			}); err == nil {
				t.Fatalf("%s: retained AccountTx.Create succeeded", tc.name)
			}
			if err := retained.Update(ctx, keep); err == nil {
				t.Fatalf("%s: retained AccountTx.Update succeeded", tc.name)
			}
			if err := retained.Delete(ctx, keep.ID); err == nil {
				t.Fatalf("%s: retained AccountTx.Delete succeeded", tc.name)
			}
			if err := retained.PurgeLinks(ctx, now); err == nil {
				t.Fatalf("%s: retained AccountTx.PurgeLinks succeeded", tc.name)
			}
			if stx, ok := retained.(account.SessionTx); ok {
				if err := stx.CreateSession(ctx, account.Session{
					Digest: "s-leaked", UserID: keep.ID, Revision: 2, Expires: now.Add(time.Hour),
				}); err == nil {
					t.Fatalf("%s: retained SessionTx.CreateSession succeeded", tc.name)
				}
				if _, err := stx.DeleteSession(ctx, sKeep.Digest); err == nil {
					t.Fatalf("%s: retained SessionTx.DeleteSession succeeded", tc.name)
				}
				if err := stx.DeleteUserSessions(ctx, keep.ID); err == nil {
					t.Fatalf("%s: retained SessionTx.DeleteUserSessions succeeded", tc.name)
				}
				if err := stx.PurgeStaleSessions(ctx, now); err == nil {
					t.Fatalf("%s: retained SessionTx.PurgeStaleSessions succeeded", tc.name)
				}
			}
			verifyIntact(tc.name+" retained", sawSessionTx)
		}
	})

	t.Run("tx_concurrency", func(t *testing.T) {
		ctx := t.Context()
		st := open(t)
		now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC).Truncate(time.Second)

		createUser(t, ctx, st, account.StoredUser{
			ID: "u-conc", Username: "conc", Email: "conc@example.org", Revision: 1, PasswordHash: "h",
		})

		// Concurrent read-modify-write inside Tx must lose zero increments.
		const workers = 16
		start := make(chan struct{})
		errs := make(chan error, workers)
		var wg sync.WaitGroup
		for range workers {
			wg.Go(func() {
				<-start
				errs <- st.Tx(ctx, func(tx account.AccountTx) error {
					u, err := tx.Get(ctx, account.Lookup{ID: "u-conc"})
					if err != nil {
						return err
					}
					u.Revision++
					return tx.Update(ctx, u)
				})
			})
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			check(t, err)
		}
		got, err := st.Get(ctx, account.Lookup{ID: "u-conc"})
		check(t, err)
		if got.Revision != 1+workers {
			t.Fatalf("concurrent Revision = %d, want %d", got.Revision, 1+workers)
		}

		// Concurrent link redemption inside Tx must have exactly one winner.
		got.Link = account.PendingLink{Digest: "race-lnk", Kind: account.LinkReset, Expires: now.Add(time.Hour)}
		updateUser(t, ctx, st, got)

		const racers = 8
		startRace := make(chan struct{})
		raceErrs := make(chan error, racers)
		for range racers {
			wg.Go(func() {
				<-startRace
				raceErrs <- st.Tx(ctx, func(tx account.AccountTx) error {
					u, err := tx.Get(ctx, account.Lookup{LinkDigest: "race-lnk"})
					if err != nil {
						return err
					}
					u.Link = account.PendingLink{}
					u.Revision++
					return tx.Update(ctx, u)
				})
			})
		}
		close(startRace)
		wg.Wait()
		close(raceErrs)

		wins, notFound := 0, 0
		for err := range raceErrs {
			switch {
			case err == nil:
				wins++
			case errors.Is(err, account.ErrNotFound):
				notFound++
			default:
				t.Fatalf("unexpected concurrent link error: %v", err)
			}
		}
		if wins != 1 || notFound != racers-1 {
			t.Fatalf("concurrent link redeem: wins=%d notFound=%d", wins, notFound)
		}
		got, err = st.Get(ctx, account.Lookup{ID: "u-conc"})
		check(t, err)
		if got.Link != (account.PendingLink{}) || got.Revision != 1+workers+1 {
			t.Fatalf("after concurrent redeem: %+v", got)
		}
	})

	t.Run("sessions", func(t *testing.T) {
		ctx := t.Context()
		st := open(t)
		ss, ok := st.(account.SessionStore)
		if !ok {
			t.Skip("store does not implement SessionStore")
		}
		now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC).Truncate(time.Second)

		u1 := account.StoredUser{
			ID: "u1", Username: "alice", Email: "alice@example.org", Role: "admin", Revision: 1, PasswordHash: "h",
		}
		u2 := account.StoredUser{
			ID: "u2", Username: "sam", Role: "", Revision: 1, Issuer: "https://idp.example", Subject: "s-1", Groups: []string{"ops"},
		}
		createUser(t, ctx, st, u1)
		createUser(t, ctx, st, u2)

		s1 := account.Session{Digest: "d1", UserID: u1.ID, Revision: 1, Expires: now.Add(time.Hour)}
		check(t, ss.CreateSession(ctx, s1))
		if err := ss.CreateSession(ctx, s1); !errors.Is(err, account.ErrConflict) {
			t.Fatalf("duplicate CreateSession: %v", err)
		}
		got, err := ss.GetSession(ctx, "d1", now)
		check(t, err)
		assertSessionEqual(t, got, s1)
		if _, err := ss.GetSession(ctx, "d1", s1.Expires); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("expired GetSession: %v", err)
		}
		if _, err := ss.GetSession(ctx, "missing", now); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("missing GetSession: %v", err)
		}

		// Expiry-only PurgeSessions keeps unexpired sessions even with a stale revision.
		check(t, ss.CreateSession(ctx, account.Session{Digest: "d-exp", UserID: u1.ID, Revision: 1, Expires: now}))
		u1.Revision = 2
		updateUser(t, ctx, st, u1)
		check(t, ss.PurgeSessions(ctx, now))
		if _, err := ss.GetSession(ctx, "d-exp", now.Add(-time.Second)); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("expired session survived PurgeSessions: %v", err)
		}
		if _, err := ss.GetSession(ctx, "d1", now); err != nil {
			t.Fatalf("PurgeSessions removed unexpired stale-revision session: %v", err)
		}

		// DeleteSession and DeleteUserSessions on SessionStore.
		sU2 := account.Session{Digest: "d-u2", UserID: u2.ID, Revision: 1, Expires: now.Add(time.Hour)}
		check(t, ss.CreateSession(ctx, sU2))
		check(t, ss.CreateSession(ctx, account.Session{Digest: "d-del", UserID: u1.ID, Revision: 2, Expires: now.Add(time.Hour)}))
		uid, err := ss.DeleteSession(ctx, "d-del")
		check(t, err)
		if uid != u1.ID {
			t.Fatalf("DeleteSession uid %q, want %q", uid, u1.ID)
		}
		if _, err := ss.DeleteSession(ctx, "d-del"); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("second DeleteSession: %v", err)
		}
		check(t, ss.CreateSession(ctx, account.Session{Digest: "d-live", UserID: u1.ID, Revision: 2, Expires: now.Add(time.Hour)}))
		check(t, ss.DeleteUserSessions(ctx, u2.ID))
		if _, err := ss.GetSession(ctx, "d-u2", now); !errors.Is(err, account.ErrNotFound) {
			t.Fatalf("DeleteUserSessions left u2 session: %v", err)
		}
		if _, err := ss.GetSession(ctx, "d-live", now); err != nil {
			t.Fatalf("DeleteUserSessions removed u1 session: %v", err)
		}

		// SessionTx operations when supported.
		var hasSessionTx bool
		check(t, st.Tx(ctx, func(tx account.AccountTx) error {
			stx, ok := tx.(account.SessionTx)
			if !ok {
				return nil
			}
			hasSessionTx = true
			if err := stx.CreateSession(ctx, sU2); err != nil {
				return err
			}
			sTmp := account.Session{Digest: "d-tx-tmp", UserID: u1.ID, Revision: 2, Expires: now.Add(time.Hour)}
			if err := stx.CreateSession(ctx, sTmp); err != nil {
				return err
			}
			gotUID, err := stx.DeleteSession(ctx, sTmp.Digest)
			if err != nil {
				return err
			}
			if gotUID != u1.ID {
				t.Fatalf("SessionTx.DeleteSession uid %q, want %q", gotUID, u1.ID)
			}
			if _, err := stx.DeleteSession(ctx, sTmp.Digest); !errors.Is(err, account.ErrNotFound) {
				t.Fatalf("second SessionTx.DeleteSession: %v", err)
			}
			return nil
		}))

		if hasSessionTx {
			// Duplicate CreateSession inside SessionTx returns ErrConflict.
			if err := st.Tx(ctx, func(tx account.AccountTx) error {
				return tx.(account.SessionTx).CreateSession(ctx, sU2)
			}); !errors.Is(err, account.ErrConflict) {
				t.Fatalf("duplicate SessionTx.CreateSession: %v", err)
			}

			// PurgeStaleSessions removes expired, missing-user, and stale-revision sessions,
			// while keeping live matching-revision sessions.
			u3 := account.StoredUser{ID: "u3", Username: "temp", Email: "temp@example.org", Revision: 1, PasswordHash: "h"}
			createUser(t, ctx, st, u3)
			check(t, ss.CreateSession(ctx, account.Session{Digest: "d-orphan", UserID: u3.ID, Revision: 1, Expires: now.Add(time.Hour)}))
			check(t, ss.CreateSession(ctx, account.Session{Digest: "d-exp2", UserID: u1.ID, Revision: 2, Expires: now}))
			deleteUser(t, ctx, st, u3.ID)

			check(t, st.Tx(ctx, func(tx account.AccountTx) error {
				return tx.(account.SessionTx).PurgeStaleSessions(ctx, now)
			}))
			for _, digest := range []string{"d1", "d-orphan", "d-exp2"} {
				if _, err := ss.GetSession(ctx, digest, now.Add(-time.Minute)); !errors.Is(err, account.ErrNotFound) {
					t.Fatalf("PurgeStaleSessions left %s: %v", digest, err)
				}
			}
			for _, digest := range []string{"d-live", "d-u2"} {
				if _, err := ss.GetSession(ctx, digest, now); err != nil {
					t.Fatalf("PurgeStaleSessions removed live session %s: %v", digest, err)
				}
			}

			// SessionTx.DeleteUserSessions removes only the target user's sessions.
			check(t, st.Tx(ctx, func(tx account.AccountTx) error {
				return tx.(account.SessionTx).DeleteUserSessions(ctx, u2.ID)
			}))
			if _, err := ss.GetSession(ctx, "d-u2", now); !errors.Is(err, account.ErrNotFound) {
				t.Fatalf("SessionTx.DeleteUserSessions left d-u2: %v", err)
			}
			if _, err := ss.GetSession(ctx, "d-live", now); err != nil {
				t.Fatalf("SessionTx.DeleteUserSessions removed d-live: %v", err)
			}
		}

		// SessionAuthenticator when supported.
		if auth, ok := st.(account.SessionAuthenticator); ok {
			gotU1, err := auth.AuthenticateSession(ctx, "d-live", now)
			check(t, err)
			assertUserEqual(t, gotU1, u1)

			if _, err := ss.GetSession(ctx, "d-u2", now); errors.Is(err, account.ErrNotFound) {
				check(t, ss.CreateSession(ctx, sU2))
			}
			gotU2, err := auth.AuthenticateSession(ctx, "d-u2", now)
			check(t, err)
			assertUserEqual(t, gotU2, u2)
			gotU2.Groups[0] = "mutated-from-auth"
			gotU2Again, err := auth.AuthenticateSession(ctx, "d-u2", now)
			check(t, err)
			assertUserEqual(t, gotU2Again, u2)

			if _, err := auth.AuthenticateSession(ctx, "missing", now); !errors.Is(err, account.ErrNotFound) {
				t.Fatalf("missing AuthenticateSession: %v", err)
			}
			if _, err := auth.AuthenticateSession(ctx, "d-live", now.Add(time.Hour)); !errors.Is(err, account.ErrNotFound) {
				t.Fatalf("expired AuthenticateSession: %v", err)
			}

			// Disabled user must be refused even with matching revision.
			u1.Disabled = true
			updateUser(t, ctx, st, u1)
			if _, err := auth.AuthenticateSession(ctx, "d-live", now); !errors.Is(err, account.ErrNotFound) {
				t.Fatalf("disabled AuthenticateSession: %v", err)
			}

			// Re-enabled user with bumped revision refuses stale session, accepts fresh session.
			u1.Disabled = false
			u1.Revision = 3
			updateUser(t, ctx, st, u1)
			if _, err := auth.AuthenticateSession(ctx, "d-live", now); !errors.Is(err, account.ErrNotFound) {
				t.Fatalf("stale-revision AuthenticateSession: %v", err)
			}
			check(t, ss.CreateSession(ctx, account.Session{Digest: "d-rev3", UserID: u1.ID, Revision: 3, Expires: now.Add(time.Hour)}))
			gotRev3, err := auth.AuthenticateSession(ctx, "d-rev3", now)
			check(t, err)
			assertUserEqual(t, gotRev3, u1)
		}
	})

	t.Run("default_revision", func(t *testing.T) {
		ctx := t.Context()
		st := open(t)
		now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC).Truncate(time.Second)
		u := account.StoredUser{ID: "u-defrev", Username: "defrev", Email: "defrev@example.org", PasswordHash: "h"}
		createUser(t, ctx, st, u)

		got, err := st.Get(ctx, account.Lookup{ID: u.ID})
		check(t, err)
		if got.Revision != 1 {
			t.Fatalf("Create with zero Revision persisted %d, want 1", got.Revision)
		}

		ss, hasSS := st.(account.SessionStore)
		auth, hasAuth := st.(account.SessionAuthenticator)
		if hasSS && hasAuth {
			check(t, ss.CreateSession(ctx, account.Session{Digest: "d-defrev", UserID: u.ID, Revision: 1, Expires: now.Add(time.Hour)}))
			gotAuth, err := auth.AuthenticateSession(ctx, "d-defrev", now)
			check(t, err)
			if gotAuth.ID != u.ID || gotAuth.Revision != 1 {
				t.Fatalf("AuthenticateSession after default revision = %+v, want ID=%s Revision=1", gotAuth, u.ID)
			}
		}
	})
}
