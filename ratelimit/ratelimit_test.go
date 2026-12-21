package ratelimit_test

import (
	"context"
	"math"
	"math/rand/v2"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mr-karan/authkit/ratelimit"
)

var epoch = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

const floodSize = 100_000

func newMemory(tb testing.TB, cfg ratelimit.MemoryConfig) *ratelimit.Memory {
	tb.Helper()
	lim, err := ratelimit.NewMemory(cfg)
	if err != nil {
		tb.Fatal(err)
	}
	return lim
}

func randomKey() string {
	return "flood-" + strconv.FormatUint(rand.Uint64(), 36)
}

// flood sends n random keys once each and returns how many were allowed.
func flood(t *testing.T, lim *ratelimit.Memory, n, limit int, window time.Duration) int {
	t.Helper()
	var allowed int
	for range n {
		ok, retry, err := lim.Allow(t.Context(), randomKey(), limit, window)
		if err != nil || ok != (retry == 0) {
			t.Fatalf("flood: allowed=%v retry=%v err=%v", ok, retry, err)
		}
		if ok {
			allowed++
		}
	}
	return allowed
}

func TestMemoryAllowAndExpiry(t *testing.T) {
	now := epoch
	lim := newMemory(t, ratelimit.MemoryConfig{Now: func() time.Time { return now }})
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

	// Advance past k2's window (30s) but before k1's (60s): only k2 resets.
	now = now.Add(30 * time.Second)
	allowed, retry, err = lim.Allow(ctx, "k1", 3, time.Minute)
	if err != nil || allowed || retry != 30*time.Second {
		t.Fatalf("k1 at 30s: allowed=%v retry=%v err=%v", allowed, retry, err)
	}
	allowed, _, err = lim.Allow(ctx, "k2", 1, 30*time.Second)
	if err != nil || !allowed {
		t.Fatalf("k2 after reset: allowed=%v err=%v", allowed, err)
	}

	// Advance past k1's window: k1 resets.
	now = now.Add(30 * time.Second)
	allowed, retry, err = lim.Allow(ctx, "k1", 3, time.Minute)
	if err != nil || !allowed || retry != 0 {
		t.Fatalf("k1 after reset: allowed=%v retry=%v err=%v", allowed, retry, err)
	}
}

func TestNewMemoryRejectsNegativeMaxKeys(t *testing.T) {
	if lim, err := ratelimit.NewMemory(ratelimit.MemoryConfig{MaxKeys: -1}); err == nil || lim != nil {
		t.Fatalf("NewMemory(MaxKeys: -1) = %v, %v; want nil, error", lim, err)
	}
}

// Keys at their limit are never evicted, so a flood of them is admitted until
// the limiter holds exactly its capacity.
func TestMemoryMaxKeys(t *testing.T) {
	for _, tc := range []struct{ maxKeys, capacity int }{
		{0, 8192}, {1, 64}, {64, 64}, {65, 128},
	} {
		lim := newMemory(t, ratelimit.MemoryConfig{MaxKeys: tc.maxKeys, Now: func() time.Time { return epoch }})
		if got := flood(t, lim, floodSize, 1, time.Minute); got != tc.capacity {
			t.Errorf("MaxKeys=%d: tracked %d keys, want %d", tc.maxKeys, got, tc.capacity)
		}
	}
}

func TestMemoryInvalidAndCancelled(t *testing.T) {
	lim := newMemory(t, ratelimit.MemoryConfig{})
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	expired, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	for _, tc := range []struct {
		ctx  context.Context
		want error
	}{{cancelled, context.Canceled}, {expired, context.DeadlineExceeded}} {
		if allowed, retry, err := lim.Allow(tc.ctx, "k", 1, time.Minute); allowed || retry != 0 || err != tc.want {
			t.Fatalf("want %v: allowed=%v retry=%v err=%v", tc.want, allowed, retry, err)
		}
	}
	for _, tc := range []struct {
		limit  int
		window time.Duration
	}{{0, time.Minute}, {-1, time.Minute}, {1, 0}, {1, -time.Second}} {
		if allowed, _, err := lim.Allow(t.Context(), "k", tc.limit, tc.window); allowed || err == nil {
			t.Fatalf("Allow(%d, %v): allowed=%v err=%v", tc.limit, tc.window, allowed, err)
		}
	}
	// Rejected calls consumed nothing.
	if allowed, _, err := lim.Allow(t.Context(), "k", 1, time.Minute); !allowed || err != nil {
		t.Fatalf("after rejected calls: allowed=%v err=%v", allowed, err)
	}
}

func TestMemoryFloodCannotLockOutNewKey(t *testing.T) {
	lim := newMemory(t, ratelimit.MemoryConfig{Now: func() time.Time { return epoch }})
	if got := flood(t, lim, floodSize, 5, time.Minute); got != floodSize {
		t.Fatalf("flood: %d of %d keys allowed", got, floodSize)
	}
	for i := range 5 {
		if allowed, _, err := lim.Allow(t.Context(), "legit", 5, time.Minute); !allowed || err != nil {
			t.Fatalf("legit call %d: allowed=%v err=%v", i, allowed, err)
		}
	}
	if allowed, retry, err := lim.Allow(t.Context(), "legit", 5, time.Minute); allowed || retry != time.Minute || err != nil {
		t.Fatalf("legit over limit: allowed=%v retry=%v err=%v", allowed, retry, err)
	}
}

// A full limiter makes room by dropping its oldest keys, so a recent key keeps
// its count through a burst of newer ones.
func TestMemoryEvictsOldestKeyFirst(t *testing.T) {
	lim := newMemory(t, ratelimit.MemoryConfig{Now: func() time.Time { return epoch }})
	flood(t, lim, floodSize, 5, time.Minute)
	if allowed, _, err := lim.Allow(t.Context(), "recent", 5, time.Minute); !allowed || err != nil {
		t.Fatalf("first call: allowed=%v err=%v", allowed, err)
	}
	flood(t, lim, 2000, 5, time.Minute)
	for i := range 4 {
		if allowed, _, err := lim.Allow(t.Context(), "recent", 5, time.Minute); !allowed || err != nil {
			t.Fatalf("call %d after burst: allowed=%v err=%v", i, allowed, err)
		}
	}
	if allowed, retry, err := lim.Allow(t.Context(), "recent", 5, time.Minute); allowed || retry != time.Minute || err != nil {
		t.Fatalf("over limit: allowed=%v retry=%v err=%v", allowed, retry, err)
	}
}

func TestMemoryFloodCannotEvictThrottledKey(t *testing.T) {
	now := epoch
	lim := newMemory(t, ratelimit.MemoryConfig{Now: func() time.Time { return now }})
	ctx := t.Context()
	for i := range 3 {
		if allowed, _, err := lim.Allow(ctx, "attacker", 3, time.Minute); !allowed || err != nil {
			t.Fatalf("call %d: allowed=%v err=%v", i, allowed, err)
		}
	}

	flood(t, lim, floodSize, 5, time.Minute)
	if allowed, retry, err := lim.Allow(ctx, "attacker", 3, time.Minute); allowed || retry != time.Minute || err != nil {
		t.Fatalf("after flood: allowed=%v retry=%v err=%v", allowed, retry, err)
	}

	now = now.Add(59 * time.Second)
	flood(t, lim, floodSize, 5, time.Minute)
	if allowed, retry, err := lim.Allow(ctx, "attacker", 3, time.Minute); allowed || retry != time.Second || err != nil {
		t.Fatalf("at 59s: allowed=%v retry=%v err=%v", allowed, retry, err)
	}

	now = now.Add(time.Second)
	if allowed, _, err := lim.Allow(ctx, "attacker", 3, time.Minute); !allowed || err != nil {
		t.Fatalf("after window: allowed=%v err=%v", allowed, err)
	}
}

func TestMemoryLimitOneSurvivesFlood(t *testing.T) {
	lim := newMemory(t, ratelimit.MemoryConfig{Now: func() time.Time { return epoch }})
	if allowed, _, err := lim.Allow(t.Context(), "once", 1, time.Minute); !allowed || err != nil {
		t.Fatalf("first call: allowed=%v err=%v", allowed, err)
	}
	flood(t, lim, floodSize, 5, time.Minute)
	if allowed, retry, err := lim.Allow(t.Context(), "once", 1, time.Minute); allowed || retry != time.Minute || err != nil {
		t.Fatalf("after flood: allowed=%v retry=%v err=%v", allowed, retry, err)
	}
}

func TestMemoryFullOfThrottledKeysFailsClosed(t *testing.T) {
	now := epoch
	lim := newMemory(t, ratelimit.MemoryConfig{MaxKeys: 64, Now: func() time.Time { return now }})
	if got := flood(t, lim, floodSize, 1, time.Minute); got != 64 {
		t.Fatalf("tracked %d keys, want 64", got)
	}

	if allowed, retry, err := lim.Allow(t.Context(), "new", 5, time.Hour); allowed || retry != time.Minute || err != nil {
		t.Fatalf("while full: allowed=%v retry=%v err=%v", allowed, retry, err)
	}
	now = now.Add(time.Minute - time.Nanosecond)
	if allowed, retry, err := lim.Allow(t.Context(), "new", 5, time.Hour); allowed || retry != time.Millisecond || err != nil {
		t.Fatalf("1ns before expiry: allowed=%v retry=%v err=%v", allowed, retry, err)
	}
	now = now.Add(time.Nanosecond)
	if allowed, _, err := lim.Allow(t.Context(), "new", 5, time.Hour); !allowed || err != nil {
		t.Fatalf("after expiry: allowed=%v err=%v", allowed, err)
	}
}

func TestMemoryMixedWindows(t *testing.T) {
	now := epoch
	lim := newMemory(t, ratelimit.MemoryConfig{Now: func() time.Time { return now }})
	windows := map[string]time.Duration{"short": 10 * time.Second, "medium": time.Minute, "long": time.Hour}
	for key, window := range windows {
		if allowed, _, err := lim.Allow(t.Context(), key, 1, window); !allowed || err != nil {
			t.Fatalf("%s: allowed=%v err=%v", key, allowed, err)
		}
	}
	for _, step := range []struct {
		at    time.Duration
		retry map[string]time.Duration // zero means allowed
	}{
		{5 * time.Second, map[string]time.Duration{"short": 5 * time.Second, "medium": 55 * time.Second, "long": 3595 * time.Second}},
		{10 * time.Second, map[string]time.Duration{"short": 0, "medium": 50 * time.Second, "long": 3590 * time.Second}},
		{time.Minute, map[string]time.Duration{"short": 0, "medium": 0, "long": 59 * time.Minute}},
	} {
		now = epoch.Add(step.at)
		for key, want := range step.retry {
			allowed, retry, err := lim.Allow(t.Context(), key, 1, windows[key])
			if err != nil || allowed != (want == 0) || retry != want {
				t.Fatalf("%s at %v: allowed=%v retry=%v err=%v, want retry %v", key, step.at, allowed, retry, err, want)
			}
		}
	}
}

// A key's window ends on time even while older keys with longer windows are
// still tracked ahead of it.
func TestMemoryKeyResetsAmongLongerWindows(t *testing.T) {
	now := epoch
	lim := newMemory(t, ratelimit.MemoryConfig{Now: func() time.Time { return now }})
	flood(t, lim, 2000, 2, time.Hour)
	if allowed, _, err := lim.Allow(t.Context(), "k", 2, 10*time.Second); !allowed || err != nil {
		t.Fatalf("first window: allowed=%v err=%v", allowed, err)
	}

	now = now.Add(10 * time.Second)
	for i, want := range []time.Duration{0, 0, 10 * time.Second} {
		allowed, retry, err := lim.Allow(t.Context(), "k", 2, 10*time.Second)
		if err != nil || allowed != (want == 0) || retry != want {
			t.Fatalf("second window call %d: allowed=%v retry=%v err=%v, want retry %v", i, allowed, retry, err, want)
		}
	}
}

// Throttled keys whose windows have all ended each get one fresh window,
// whatever order they return in.
func TestMemoryThrottledKeysResetInAnyOrder(t *testing.T) {
	now := epoch
	lim := newMemory(t, ratelimit.MemoryConfig{Now: func() time.Time { return now }})
	keys := clientKeys(2000)
	r := rand.New(rand.NewPCG(1, 2))
	hitAll := func(want bool) {
		t.Helper()
		r.Shuffle(len(keys), func(i, j int) { keys[i], keys[j] = keys[j], keys[i] })
		for _, key := range keys {
			window := time.Duration(1+r.IntN(60)) * time.Second
			if allowed, _, err := lim.Allow(t.Context(), key, 1, window); allowed != want || err != nil {
				t.Fatalf("%s: allowed=%v err=%v, want allowed=%v", key, allowed, err, want)
			}
		}
	}
	for range 3 {
		hitAll(true)
		hitAll(false)
		now = now.Add(time.Minute)
	}
}

// A full limiter frees exactly the slots whose windows have ended, whatever
// order the keys arrived in.
func TestMemoryMixedWindowsReclaimCapacity(t *testing.T) {
	now := epoch
	lim := newMemory(t, ratelimit.MemoryConfig{MaxKeys: 2048, Now: func() time.Time { return now }})
	windows := []time.Duration{time.Hour, 30 * time.Second, 10 * time.Second, 20 * time.Second}
	tracked := map[time.Duration]int{}
	for i := range floodSize {
		window := windows[i%len(windows)]
		allowed, _, err := lim.Allow(t.Context(), randomKey(), 1, window)
		if err != nil {
			t.Fatal(err)
		}
		if allowed {
			tracked[window]++
		}
	}
	for _, window := range []time.Duration{10 * time.Second, 20 * time.Second, 30 * time.Second} {
		if tracked[window] == 0 {
			t.Fatalf("no key tracked with window %v", window)
		}
		now = epoch.Add(window)
		if got := flood(t, lim, floodSize, 1, time.Hour); got != tracked[window] {
			t.Errorf("at %v: %d new keys allowed, want %d", window, got, tracked[window])
		}
	}
}

// Below capacity, Memory answers exactly like a plain fixed-window counter.
func TestMemoryMatchesFixedWindowModel(t *testing.T) {
	type window struct {
		count int
		reset time.Time
	}
	now := epoch
	lim := newMemory(t, ratelimit.MemoryConfig{Now: func() time.Time { return now }})
	model := map[string]window{}
	keys := clientKeys(300)
	r := rand.New(rand.NewPCG(1, 2))
	for i := range 200_000 {
		now = now.Add(time.Duration(r.IntN(40)) * time.Millisecond)
		key, limit := keys[r.IntN(len(keys))], 1+r.IntN(4)
		length := time.Duration(1+r.IntN(5)) * time.Second

		w, ok := model[key]
		if !ok || !now.Before(w.reset) {
			w = window{reset: now.Add(length)}
		}
		var wantRetry time.Duration
		if w.count >= limit {
			wantRetry = max(w.reset.Sub(now), time.Millisecond)
		} else {
			w.count++
		}
		model[key] = w

		allowed, retry, err := lim.Allow(t.Context(), key, limit, length)
		if err != nil || allowed != (wantRetry == 0) || retry != wantRetry {
			t.Fatalf("call %d: allowed=%v retry=%v err=%v, want retry %v", i, allowed, retry, err, wantRetry)
		}
	}
}

func TestMemoryConcurrent(t *testing.T) {
	lim := newMemory(t, ratelimit.MemoryConfig{MaxKeys: 16})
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

func TestMemoryConcurrentKeys(t *testing.T) {
	lim := newMemory(t, ratelimit.MemoryConfig{})
	keys := clientKeys(256)
	allowed := make([]atomic.Int32, len(keys))
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 20 {
				for i, key := range keys {
					ok, _, err := lim.Allow(t.Context(), key, 10, time.Hour)
					if err != nil {
						t.Error(err)
					}
					if ok {
						allowed[i].Add(1)
					}
				}
			}
		})
	}
	wg.Wait()
	for i := range allowed {
		if got := allowed[i].Load(); got != 10 {
			t.Fatalf("%s: allowed=%d, want 10", keys[i], got)
		}
	}
}

// Concurrent eviction, throttling and expiry on a full limiter keep the
// allowed/retryAfter contract.
func TestMemoryConcurrentChurn(t *testing.T) {
	lim := newMemory(t, ratelimit.MemoryConfig{MaxKeys: 64})
	keys := clientKeys(1024)
	var wg sync.WaitGroup
	for g := range 16 {
		wg.Go(func() {
			for i := range 20_000 {
				n := g*7919 + i
				window := time.Duration(n%3+1) * 50 * time.Microsecond
				ok, retry, err := lim.Allow(t.Context(), keys[n%len(keys)], n%3+1, window)
				if err != nil || ok != (retry == 0) || retry < 0 {
					t.Errorf("allowed=%v retry=%v err=%v", ok, retry, err)
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestMemoryTrackedKeyDoesNotAllocate(t *testing.T) {
	lim := newMemory(t, ratelimit.MemoryConfig{})
	ctx := t.Context()
	for _, tc := range []struct {
		name  string
		limit int
	}{{"allowed", math.MaxInt}, {"denied", 1}} {
		lim.Allow(ctx, tc.name, tc.limit, time.Hour)
		if allocs := testing.AllocsPerRun(1000, func() { lim.Allow(ctx, tc.name, tc.limit, time.Hour) }); allocs != 0 {
			t.Errorf("%s: %v allocs per call, want 0", tc.name, allocs)
		}
	}
}

func clientKeys(n int) []string {
	keys := make([]string, n)
	for i := range keys {
		keys[i] = "client-" + strconv.Itoa(i)
	}
	return keys
}

// BenchmarkMemoryAllow measures the steady-state hit on one tracked key.
func BenchmarkMemoryAllow(b *testing.B) {
	lim := newMemory(b, ratelimit.MemoryConfig{})
	ctx := b.Context()
	b.ReportAllocs()
	for b.Loop() {
		if ok, _, err := lim.Allow(ctx, "client", math.MaxInt, time.Hour); !ok || err != nil {
			b.Fatalf("allowed=%v err=%v", ok, err)
		}
	}
}

// BenchmarkMemoryAllowParallel measures hits on 1024 tracked keys from every P.
func BenchmarkMemoryAllowParallel(b *testing.B) {
	lim := newMemory(b, ratelimit.MemoryConfig{})
	keys := clientKeys(1024)
	ctx := b.Context()
	var offset atomic.Uint64
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		i := offset.Add(97)
		for pb.Next() {
			i++
			if ok, _, err := lim.Allow(ctx, keys[i%uint64(len(keys))], math.MaxInt, time.Hour); !ok || err != nil {
				b.Errorf("allowed=%v err=%v", ok, err)
				return
			}
		}
	})
}

// BenchmarkMemoryFlood measures a stream of one-hit keys far larger than
// MaxKeys. allowed/op is the share of the stream that was admitted.
func BenchmarkMemoryFlood(b *testing.B) {
	lim := newMemory(b, ratelimit.MemoryConfig{})
	keys := clientKeys(1 << 20)
	ctx := b.Context()
	var i, allowed int
	b.ReportAllocs()
	for b.Loop() {
		ok, _, err := lim.Allow(ctx, keys[i%len(keys)], 5, time.Hour)
		if err != nil {
			b.Fatal(err)
		}
		if ok {
			allowed++
		}
		i++
	}
	b.ReportMetric(float64(allowed)/float64(b.N), "allowed/op")
}
