package loginhttp_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mr-karan/authkit/login"
	"github.com/mr-karan/authkit/loginhttp"
	"github.com/mr-karan/authkit/logintest"
	"github.com/mr-karan/authkit/store/memory"
)

type limiterFunc func(context.Context, string, int, time.Duration) (bool, time.Duration, error)

func (f limiterFunc) Allow(ctx context.Context, key string, limit int, window time.Duration) (bool, time.Duration, error) {
	return f(ctx, key, limit, window)
}

func TestInvalidConfig(t *testing.T) {
	c := new(login.Client)
	limiter := limiterFunc(func(context.Context, string, int, time.Duration) (bool, time.Duration, error) {
		return true, 0, nil
	})
	for _, cfg := range []loginhttp.Config{
		{},
		{Client: c, Limiter: limiter, Window: time.Second},
		{Client: c, Limiter: limiter, Limit: -1, Window: time.Second},
		{Client: c, Limiter: limiter, Limit: 1},
		{Client: c, Limiter: limiter, Limit: 1, Window: -time.Second},
	} {
		web, err := loginhttp.New(cfg)
		var f *login.Failure
		if web != nil || !errors.Is(err, login.ErrMisconfigured) || !errors.As(err, &f) ||
			f.Stage != login.StageHandlers || f.Reason != login.ReasonInvalidConfig {
			t.Fatalf("invalid config returned (%v, %v)", web, err)
		}
	}
}

func TestStartLimit(t *testing.T) {
	cfg := logintest.New(t).Config()
	cfg.Store, _ = memory.NewAttempts(8)
	c, err := login.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	const window = 30 * time.Second
	clientKey := func(r *http.Request) string { return r.Header.Get("X-Test-Client") }
	backendErr := errors.New("backend down")
	for _, tc := range []struct {
		name            string
		clientKey       func(*http.Request) string
		suffix, wantKey string
		retry           time.Duration
		backendErr      error
		wantStatus      int
		wantErr         error
		wantReason      login.Reason
		wantRetry       string
	}{
		{"global", nil, "", "oidc:start", 0, nil, 429, login.ErrLimited, login.ReasonRateLimited, "30"},
		{"empty", clientKey, "", "oidc:start", time.Millisecond, nil, 429, login.ErrLimited, login.ReasonRateLimited, "1"},
		{"client", clientKey, "one", "oidc:start:one", 1500 * time.Millisecond, nil, 429, login.ErrLimited, login.ReasonRateLimited, "2"},
		{"offline", nil, "", "oidc:start", 0, backendErr, 503, login.ErrUnavailable, login.ReasonRateLimitUnavailable, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/login", nil)
			req.Header.Set("X-Test-Client", tc.suffix)
			calls := 0
			limiter := limiterFunc(func(ctx context.Context, key string, limit int, d time.Duration) (bool, time.Duration, error) {
				calls++
				if ctx != req.Context() || key != tc.wantKey || limit != 1 || d != window {
					t.Fatalf("unexpected limiter call: key=%q limit=%d window=%v", key, limit, d)
				}
				if calls == 1 {
					return true, 0, nil
				}
				return false, tc.retry, tc.backendErr
			})
			web := newWeb(t, loginhttp.Config{Client: c, Limiter: limiter, Limit: 1, Window: window, ClientKey: tc.clientKey})
			var failure error
			failed := func(w http.ResponseWriter, _ *http.Request, err error) {
				failure = err
				if errors.Is(err, login.ErrUnavailable) {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.WriteHeader(http.StatusTooManyRequests)
			}
			admit := func(http.ResponseWriter, *http.Request, login.Identity) error { return nil }
			start, _, err := web.Handlers("test", admit, failed)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			start(w, req)
			if w.Code != http.StatusSeeOther || len(w.Result().Cookies()) != 1 {
				t.Fatalf("allowed start: %d, %v", w.Code, failure)
			}
			w = httptest.NewRecorder()
			start(w, req)
			var f *login.Failure
			if w.Code != tc.wantStatus || !errors.Is(failure, tc.wantErr) || !errors.As(failure, &f) ||
				f.Stage != login.StageStart || f.Reason != tc.wantReason || f.Provider != "test" || errors.Unwrap(failure) != nil ||
				len(w.Result().Cookies()) != 0 || w.Header().Get("Retry-After") != tc.wantRetry {
				t.Fatalf("blocked start: %d %v retry=%q", w.Code, failure, w.Header().Get("Retry-After"))
			}
			w = httptest.NewRecorder()
			if err := web.Begin(w, req, "test"); !errors.Is(err, tc.wantErr) || len(w.Header()) != 0 || w.Body.Len() != 0 {
				t.Fatalf("blocked Begin: %v", err)
			}
		})
	}
}
