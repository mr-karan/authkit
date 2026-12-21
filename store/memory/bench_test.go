package memory

import (
	"fmt"
	"testing"
	"time"

	"github.com/mr-karan/authkit/account"
)

func benchmarkAccounts(b *testing.B) (*Accounts, time.Time) {
	b.Helper()
	a := NewAccounts()
	ctx := b.Context()
	now := time.Unix(100, 0)
	err := a.Tx(ctx, func(tx account.AccountTx) error {
		st := tx.(account.SessionTx)
		for i := range 1000 {
			name := fmt.Sprintf("user-%04d", i)
			u := account.StoredUser{ID: fmt.Sprintf("id-%04d", i), Username: name, Email: name + "@example.test"}
			if err := tx.Create(ctx, u); err != nil {
				return err
			}
			s := account.Session{Digest: fmt.Sprintf("sess-%04d", i), UserID: u.ID, Revision: 1, Expires: now.Add(time.Hour)}
			if err := st.CreateSession(ctx, s); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		b.Fatal(err)
	}
	return a, now
}

func BenchmarkAccountsGetByUsername1000(b *testing.B) {
	a, _ := benchmarkAccounts(b)
	ctx := b.Context()
	for b.Loop() {
		u, err := a.Get(ctx, account.Lookup{Username: "user-0999"})
		if err != nil || u.ID != "id-0999" {
			b.Fatalf("unexpected lookup: %q, %v", u.ID, err)
		}
	}
}

func BenchmarkAccountsAuthenticateSession1000(b *testing.B) {
	a, now := benchmarkAccounts(b)
	ctx := b.Context()
	for b.Loop() {
		u, err := a.AuthenticateSession(ctx, "sess-0999", now)
		if err != nil || u.ID != "id-0999" {
			b.Fatalf("unexpected authentication: %q, %v", u.ID, err)
		}
	}
}

func BenchmarkAccountsTxUpdate(b *testing.B) {
	a, _ := benchmarkAccounts(b)
	ctx := b.Context()
	by := account.Lookup{Username: "user-0999"}
	for b.Loop() {
		err := a.Tx(ctx, func(tx account.AccountTx) error {
			u, err := tx.Get(ctx, by)
			if err != nil {
				return err
			}
			u.Revision++
			return tx.Update(ctx, u)
		})
		if err != nil {
			b.Fatal(err)
		}
	}
	u, err := a.Get(ctx, by)
	if err != nil || u.Revision != int64(b.N)+1 {
		b.Fatalf("final revision %d after %d updates: %v", u.Revision, b.N, err)
	}
}
