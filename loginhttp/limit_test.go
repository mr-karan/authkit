package loginhttp_test

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mr-karan/authkit/login"
	"github.com/mr-karan/authkit/loginhttp"
	"github.com/mr-karan/authkit/logintest"
	"github.com/mr-karan/authkit/ratelimit"
	"github.com/mr-karan/authkit/store/memory"
)

func TestStartLimit(t *testing.T) {
	i := logintest.New(t)
	store, _ := memory.NewAttempts(64)
	c, err := login.New(t.Context(), i.Config(), store)
	if err != nil {
		t.Fatal(err)
	}
	var failure error
	failed := func(w http.ResponseWriter, r *http.Request, err error) {
		failure = err
		http.Error(w, "busy", http.StatusTooManyRequests)
	}
	admit := func(http.ResponseWriter, *http.Request, login.Identity) error { return nil }
	limited := loginhttp.New(c).WithStartLimit(0.001, 3)
	start, _, err := limited.Handlers("test", admit, failed)
	if err != nil {
		t.Fatal(err)
	}
	begin := func(h http.HandlerFunc) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest("GET", "/login", nil))
		return w
	}
	for range 3 {
		if w := begin(start); w.Code != http.StatusSeeOther {
			t.Fatalf("start within burst: %d", w.Code)
		}
	}
	w := begin(start)
	var f *login.Failure
	if w.Code != http.StatusTooManyRequests || !errors.As(failure, &f) || f.Kind != login.Limited ||
		f.Reason != "rate_limited" || f.Provider != "test" || len(w.Result().Cookies()) != 0 ||
		w.Header().Get("Retry-After") == "" {
		t.Fatalf("over the limit: %d %v %v", w.Code, failure, w.Header())
	}

	// Begin shares the same bucket and leaves the response untouched.
	untouched := httptest.NewRecorder()
	if err := limited.Begin(untouched, httptest.NewRequest("GET", "/login", nil), "test"); !errors.As(err, &f) ||
		f.Kind != login.Limited || len(untouched.Header()) != 0 {
		t.Fatalf("Begin over the limit: %v", err)
	}

	// The original Web has no limit of its own.
	plain, _, _ := loginhttp.New(c).Handlers("test", admit, failed)
	if w := begin(plain); w.Code != http.StatusSeeOther {
		t.Fatalf("unlimited start: %d", w.Code)
	}

	// Tokens come back at the configured rate.
	fast, _, _ := loginhttp.New(c).WithStartLimit(20, 1).Handlers("test", admit, failed)
	begin(fast)
	if w := begin(fast); w.Code != http.StatusTooManyRequests {
		t.Fatalf("second start in a burst of one: %d", w.Code)
	}
	time.Sleep(150 * time.Millisecond)
	if w := begin(fast); w.Code != http.StatusSeeOther {
		t.Fatalf("start after refill: %d", w.Code)
	}

	for _, bad := range []struct {
		rate  float64
		burst int
	}{{0, 1}, {-1, 1}, {1, 0}, {math.NaN(), 1}, {math.Inf(1), 1}} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("WithStartLimit(%v, %d) accepted", bad.rate, bad.burst)
				}
			}()
			loginhttp.New(c).WithStartLimit(bad.rate, bad.burst)
		}()
	}
}

type failingLimiter struct{}

func (failingLimiter) Allow(context.Context, string, int, time.Duration) (bool, time.Duration, error) {
	return false, 0, errors.New("backend down")
}

func TestWithRateLimiterAndClock(t *testing.T) {
	i := logintest.New(t)
	store, _ := memory.NewAttempts(16)
	c, err := login.New(t.Context(), i.Config(), store)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	mem := ratelimit.NewMemory(ratelimit.MemoryConfig{Now: clock})
	var lastErr error
	admit := func(http.ResponseWriter, *http.Request, login.Identity) error { return nil }
	failed := func(w http.ResponseWriter, _ *http.Request, err error) {
		lastErr = err
		var f *login.Failure
		if errors.As(err, &f) && f.Kind == login.Unavailable {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		http.Error(w, "limited", http.StatusTooManyRequests)
	}
	start, _, err := loginhttp.New(c).WithClock(clock).WithRateLimiter(mem, 2, 30*time.Second).Handlers("test", admit, failed)
	if err != nil {
		t.Fatal(err)
	}
	begin := func(h http.HandlerFunc) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest("GET", "/login", nil))
		return w
	}
	for range 2 {
		if w := begin(start); w.Code != http.StatusSeeOther {
			t.Fatalf("allowed start got %d", w.Code)
		}
	}
	w := begin(start)
	var f *login.Failure
	if w.Code != http.StatusTooManyRequests || !errors.As(lastErr, &f) || f.Kind != login.Limited ||
		f.Reason != "rate_limited" || w.Header().Get("Retry-After") != "30" {
		t.Fatalf("limited start: code=%d err=%v retry=%q", w.Code, lastErr, w.Header().Get("Retry-After"))
	}
	now = now.Add(30 * time.Second)
	if w := begin(start); w.Code != http.StatusSeeOther {
		t.Fatalf("start after window reset got %d", w.Code)
	}

	// Deterministic refill on WithStartLimit with WithClock.
	fast, _, err := loginhttp.New(c).WithClock(clock).WithStartLimit(1, 1).Handlers("test", admit, failed)
	if err != nil {
		t.Fatal(err)
	}
	if w := begin(fast); w.Code != http.StatusSeeOther {
		t.Fatalf("clocked start 1 got %d", w.Code)
	}
	if w := begin(fast); w.Code != http.StatusTooManyRequests {
		t.Fatalf("clocked start 2 got %d", w.Code)
	}
	now = now.Add(time.Second)
	if w := begin(fast); w.Code != http.StatusSeeOther {
		t.Fatalf("clocked start after refill got %d", w.Code)
	}

	// Limiter errors fail closed with login.Unavailable.
	broken, _, err := loginhttp.New(c).WithRateLimiter(failingLimiter{}, 10, time.Minute).Handlers("test", admit, failed)
	if err != nil {
		t.Fatal(err)
	}
	w = begin(broken)
	if w.Code != http.StatusServiceUnavailable || !errors.As(lastErr, &f) ||
		f.Kind != login.Unavailable || f.Stage != "start" || f.Reason != "rate_limit_unavailable" ||
		len(w.Result().Cookies()) != 0 {
		t.Fatalf("limiter error: code=%d err=%v cookies=%d", w.Code, lastErr, len(w.Result().Cookies()))
	}

	for _, fn := range []func(){
		func() { loginhttp.New(c).WithRateLimiter(nil, 1, time.Second) },
		func() { loginhttp.New(c).WithRateLimiter(mem, 0, time.Second) },
		func() { loginhttp.New(c).WithRateLimiter(mem, 1, 0) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatal("invalid WithRateLimiter did not panic")
				}
			}()
			fn()
		}()
	}
}
