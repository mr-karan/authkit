package loginhttp_test

import (
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mr-karan/authkit/attempt"
	"github.com/mr-karan/authkit/login"
	"github.com/mr-karan/authkit/loginhttp"
	"github.com/mr-karan/authkit/logintest"
)

func TestStartLimit(t *testing.T) {
	i := logintest.New(t)
	store, _ := attempt.NewMemory(64)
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
