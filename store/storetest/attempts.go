package storetest

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mr-karan/authkit/login"
)

type purger interface {
	Purge(ctx context.Context, now time.Time) (int64, error)
}

// TestAttempts verifies collision, single-use concurrent Take, concurrent
// capacity limits, expiry boundaries, cancellation, and optional Purge across
// two store handles sharing one backend (or the same handle for memory).
func TestAttempts(t *testing.T, open func(t *testing.T, capacity int) (a, b login.AttemptStore)) {
	a, b := open(t, 4)
	ctx := t.Context()
	now := time.Date(2026, 1, 1, 1, 1, 1, 1, time.UTC)
	v := login.Attempt{
		Fingerprint: [32]byte{7},
		CallbackURL: "https://example.org/done",
		Nonce:       rand.Text(),
		Verifier:    rand.Text(),
		Next:        "/reports",
		Expires:     now.Add(time.Minute),
	}
	key := [32]byte{3}
	check(t, a.Put(ctx, key, v, now))
	changed := v
	changed.Next = "/other"
	if b.Put(ctx, key, changed, now) == nil {
		t.Fatal("collision overwrote a live attempt")
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := range 16 {
		s := []login.AttemptStore{a, b}[i%2]
		wg.Go(func() {
			got, ok, err := s.Take(ctx, key, now)
			if err != nil {
				t.Error(err)
			}
			if ok {
				if got != v {
					t.Error("incorrect record")
				}
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatal("expected one winner", wins.Load())
	}
	wins.Store(0)
	for i := range 16 {
		s := []login.AttemptStore{a, b}[i%2]
		wg.Go(func() {
			err := s.Put(ctx, [32]byte{byte(i)}, v, now)
			if err == nil {
				wins.Add(1)
			} else if !errors.Is(err, login.ErrFull) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 4 {
		t.Fatal("capacity violated", wins.Load())
	}
	for i := range 16 {
		_, ok, err := a.Take(ctx, [32]byte{byte(i)}, v.Expires)
		check(t, err)
		if ok {
			t.Fatal("accepted expired attempt")
		}
	}
	later := v
	later.Expires = v.Expires.Add(time.Minute)
	check(t, b.Put(ctx, key, later, v.Expires))
	if s, ok := a.(purger); ok {
		n, err := s.Purge(ctx, later.Expires)
		check(t, err)
		if n != 1 {
			t.Fatalf("purged %d rows", n)
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := a.Take(cancelled, key, now); err == nil {
		t.Fatal("ignored cancellation")
	}
	if err := a.Put(ctx, key, v, v.Expires); err == nil {
		t.Fatal("inserted expired attempt")
	}
}
