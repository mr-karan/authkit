package ratelimit_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mr-karan/authkit/ratelimit"
)

func TestMemoryAllowAndExpiry(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	lim := ratelimit.NewMemory(ratelimit.MemoryConfig{
		MaxKeys: 2,
		Now:     func() time.Time { return now },
	})
	ctx := t.Context()

	for i := range 3 {
		allowed, retry, err := lim.Allow(ctx, "k1", 3, time.Minute)
		if err != nil || !allowed || retry != 0 {
			t.Fatalf("call %d: allowed=%v retry=%v err=%v", i, allowed, retry, err)
		}
	}
	allowed, retry, err := lim.Allow(ctx, "k1", 3, time.Minute)
	if err != nil || allowed || retry != time.Minute {
		t.Fatalf("4th call: allowed=%v retry=%v err=%v", allowed, retry, err)
	}

	// Independent key still allowed.
	allowed, _, err = lim.Allow(ctx, "k2", 1, 30*time.Second)
	if err != nil || !allowed {
		t.Fatalf("k2 call: allowed=%v err=%v", allowed, err)
	}

	// At MaxKeys=2 with live entries, a new key is rejected.
	allowed, retry, err = lim.Allow(ctx, "k3", 1, time.Minute)
	if err != nil || allowed || retry <= 0 {
		t.Fatalf("k3 while full: allowed=%v retry=%v err=%v", allowed, retry, err)
	}

	// Advance past k2's window (30s) but before k1's (60s): k2 is reclaimed.
	now = now.Add(30 * time.Second)
	allowed, retry, err = lim.Allow(ctx, "k1", 3, time.Minute)
	if err != nil || allowed || retry != 30*time.Second {
		t.Fatalf("k1 at 30s: allowed=%v retry=%v err=%v", allowed, retry, err)
	}
	allowed, _, err = lim.Allow(ctx, "k3", 1, time.Minute)
	if err != nil || !allowed {
		t.Fatalf("k3 after k2 expiry: allowed=%v err=%v", allowed, err)
	}

	// Advance past k1's window: k1 resets.
	now = now.Add(30 * time.Second)
	allowed, retry, err = lim.Allow(ctx, "k1", 3, time.Minute)
	if err != nil || !allowed || retry != 0 {
		t.Fatalf("k1 after reset: allowed=%v retry=%v err=%v", allowed, retry, err)
	}
}

func TestMemoryInvalidAndCancelled(t *testing.T) {
	lim := ratelimit.NewMemory(ratelimit.MemoryConfig{})
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if allowed, _, err := lim.Allow(cancelled, "k", 5, time.Minute); allowed || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: allowed=%v err=%v", allowed, err)
	}
	for _, tc := range []struct {
		limit  int
		window time.Duration
	}{{0, time.Minute}, {-1, time.Minute}, {1, 0}, {1, -time.Second}} {
		if allowed, _, err := lim.Allow(t.Context(), "k", tc.limit, tc.window); allowed || err == nil {
			t.Fatalf("Allow(%d, %v): allowed=%v err=%v", tc.limit, tc.window, allowed, err)
		}
	}
}

func TestMemoryConcurrent(t *testing.T) {
	lim := ratelimit.NewMemory(ratelimit.MemoryConfig{MaxKeys: 16})
	var allowed atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			ok, _, err := lim.Allow(t.Context(), "shared", 10, time.Minute)
			if err != nil {
				t.Error(err)
			}
			if ok {
				allowed.Add(1)
			}
		})
	}
	wg.Wait()
	if allowed.Load() != 10 {
		t.Fatalf("allowed=%d, want 10", allowed.Load())
	}
}
