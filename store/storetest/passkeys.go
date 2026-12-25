package storetest

import (
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/mr-karan/authkit/account"
)

// TestPasskeys exercises two handles to the same isolated store. SQL stores
// should use independent connections to verify atomic challenge consumption.
func TestPasskeys(t *testing.T, a, b account.PasskeyStore) {
	ctx := t.Context()
	for _, id := range []string{"one", "two"} {
		createUser(t, ctx, a, account.StoredUser{ID: id, Username: id, Email: id + "@example.org", PasswordHash: "synthetic"})
	}
	run := func(st account.PasskeyStore, fn func(account.PasskeyTx) error) error {
		return st.Tx(ctx, func(tx account.AccountTx) error { return fn(tx.(account.PasskeyTx)) })
	}
	k := account.StoredPasskey{ID: "abc", UserID: "one", RPID: "app.example", Name: "tablet", Credential: `{"authenticator":{"signCount":1}}`}
	check(t, run(a, func(tx account.PasskeyTx) error { return tx.CreatePasskey(ctx, k) }))
	duplicate := k
	duplicate.UserID = "two"
	if err := run(b, func(tx account.PasskeyTx) error { return tx.CreatePasskey(ctx, duplicate) }); !errors.Is(err, account.ErrConflict) {
		t.Fatalf("duplicate: %v", err)
	}
	if err := run(b, func(tx account.PasskeyTx) error { return tx.UpdatePasskey(ctx, duplicate) }); !errors.Is(err, account.ErrNotFound) {
		t.Fatalf("cross-owner update: %v", err)
	}
	if err := run(b, func(tx account.PasskeyTx) error { return tx.DeletePasskey(ctx, "two", k.RPID, k.ID) }); !errors.Is(err, account.ErrNotFound) {
		t.Fatalf("cross-owner delete: %v", err)
	}
	k.Name = "laptop"
	k.Credential = `{"authenticator":{"signCount":2}}`
	check(t, run(b, func(tx account.PasskeyTx) error { return tx.UpdatePasskey(ctx, k) }))
	check(t, run(a, func(tx account.PasskeyTx) error {
		keys, err := tx.ListPasskeys(ctx, "one", k.RPID)
		if err != nil {
			return err
		}
		if len(keys) != 1 || keys[0] != k {
			return errors.New("update lost")
		}
		return tx.DeletePasskey(ctx, "one", k.RPID, k.ID)
	}))
	if _, err := b.GetPasskey(ctx, k.ID); !errors.Is(err, account.ErrNotFound) {
		t.Fatalf("deleted key: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	c := account.Ceremony{Digest: "synthetic", State: "login", Expires: now.Add(time.Minute)}
	create := func(c account.Ceremony) error {
		return run(a, func(tx account.PasskeyTx) error { return tx.CreateCeremony(ctx, c) })
	}
	check(t, create(c))
	if err := create(c); !errors.Is(err, account.ErrConflict) {
		t.Fatalf("duplicate ceremony: %v", err)
	}
	take := func(st account.PasskeyStore, at time.Time) error {
		return run(st, func(tx account.PasskeyTx) error {
			got, err := tx.TakeCeremony(ctx, c.Digest, at)
			if err == nil && got != c {
				return errors.New("wrong state")
			}
			return err
		})
	}
	if err := take(a, c.Expires); !errors.Is(err, account.ErrNotFound) {
		t.Fatalf("expired: %v", err)
	}
	check(t, run(a, func(tx account.PasskeyTx) error { return tx.PurgeCeremonies(ctx, c.Expires) }))
	check(t, create(c))
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for i := range cap(results) {
		st := []account.PasskeyStore{a, b}[i%2]
		wg.Go(func() { results <- take(st, now) })
	}
	wg.Wait()
	close(results)
	successes := 0
	for err := range results {
		if err == nil {
			successes++
		} else if !errors.Is(err, account.ErrNotFound) {
			t.Fatal(err)
		}
	}
	if successes != 1 {
		t.Fatalf("successful takes = %d", successes)
	}
	c.UserID = "one"
	check(t, create(c))
	check(t, run(a, func(tx account.PasskeyTx) error { return tx.CreatePasskey(ctx, k) }))
	rollback := errors.New("rollback")
	if err := run(b, func(tx account.PasskeyTx) error {
		if err := tx.Delete(ctx, "one"); err != nil {
			return err
		}
		return rollback
	}); !errors.Is(err, rollback) {
		t.Fatal(err)
	}
	if got, err := a.GetPasskey(ctx, k.ID); err != nil || got != k {
		t.Fatal("rollback lost key")
	}
	check(t, take(a, now))
	check(t, create(c))
	deleteUser(t, ctx, b, "one")
	if _, err := a.GetPasskey(ctx, k.ID); !errors.Is(err, account.ErrNotFound) {
		t.Fatalf("orphaned key: %v", err)
	}
	if err := take(a, now); !errors.Is(err, account.ErrNotFound) {
		t.Fatalf("orphaned ceremony: %v", err)
	}

	// Fill all but one slot, then race independent connections for it.
	c.UserID = ""
	check(t, run(a, func(tx account.PasskeyTx) error {
		for i := range account.MaxPendingCeremonies - 1 {
			c.Digest = strconv.Itoa(i)
			if err := tx.CreateCeremony(ctx, c); err != nil {
				return err
			}
		}
		return nil
	}))
	start := make(chan struct{})
	results = make(chan error, 8)
	for i := range cap(results) {
		st := []account.PasskeyStore{a, b}[i%2]
		wg.Go(func() {
			pending := c
			pending.Digest = "last-" + strconv.Itoa(i)
			<-start
			results <- run(st, func(tx account.PasskeyTx) error {
				return tx.CreateCeremony(ctx, pending)
			})
		})
	}
	close(start)
	wg.Wait()
	close(results)
	successes = 0
	for err := range results {
		if err == nil {
			successes++
		} else if !errors.Is(err, account.ErrUnavailable) {
			t.Fatal(err)
		}
	}
	if successes != 1 {
		t.Fatalf("successful creates with one slot left = %d", successes)
	}
	c.Digest = "next"
	if err := create(c); !errors.Is(err, account.ErrUnavailable) {
		t.Fatalf("full store: %v", err)
	}
	check(t, run(b, func(tx account.PasskeyTx) error {
		if err := tx.PurgeCeremonies(ctx, c.Expires); err != nil {
			return err
		}
		c.Expires = c.Expires.Add(time.Minute)
		return tx.CreateCeremony(ctx, c)
	}))
}
