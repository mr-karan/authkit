package memory_test

import (
	"testing"

	"github.com/mr-karan/authkit/account"
	"github.com/mr-karan/authkit/login"
	"github.com/mr-karan/authkit/store/memory"
	"github.com/mr-karan/authkit/store/storetest"
)

func TestPasskeysConformance(t *testing.T) {
	st := memory.NewAccounts()
	storetest.TestPasskeys(t, st, st)
}

func TestAccountsConformance(t *testing.T) {
	storetest.TestAccounts(t, func(t *testing.T) account.Store {
		return memory.NewAccounts()
	})
}

func TestSessionsConformance(t *testing.T) {
	storetest.TestSessions(t, func(t *testing.T) account.SessionStore {
		return memory.NewSessions()
	})
}

func TestAttemptsConformance(t *testing.T) {
	storetest.TestAttempts(t, func(t *testing.T, capacity int) (login.AttemptStore, login.AttemptStore) {
		m, err := memory.NewAttempts(capacity)
		if err != nil {
			t.Fatal(err)
		}
		return m, m
	})
}

func TestInvalidAttempts(t *testing.T) {
	if _, err := memory.NewAttempts(0); err == nil {
		t.Fatal("accepted zero capacity")
	}
}
