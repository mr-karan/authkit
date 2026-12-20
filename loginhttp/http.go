// Package loginhttp connects login.Client to net/http and compatible routers.
package loginhttp

import (
	"errors"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/mr-karan/authkit/login"
	"github.com/mr-karan/authkit/ratelimit"
)

// Web handles the temporary sign-in cookie, never an application session.
type Web struct {
	client  *login.Client
	clock   func() time.Time
	starts  *bucket
	limiter ratelimit.Limiter
	limit   int
	window  time.Duration
}

// New wraps a successfully constructed client.
func New(client *login.Client) *Web { return &Web{client: client, clock: time.Now} }

func (web *Web) now() time.Time {
	if web.clock != nil {
		return web.clock()
	}
	return time.Now()
}

// WithClock returns a copy of web using now for start rate limiting.
// Nil resets to time.Now.
func (web *Web) WithClock(now func() time.Time) *Web {
	if now == nil {
		now = time.Now
	}
	cp := *web
	cp.clock = now
	if web.starts != nil {
		web.starts.mu.Lock()
		rate, burst, tokens := web.starts.rate, web.starts.burst, web.starts.tokens
		web.starts.mu.Unlock()
		cp.starts = &bucket{rate: rate, burst: burst, tokens: tokens, last: now()}
	}
	return &cp
}

func request(r *http.Request) login.Request {
	return login.Request{Method: r.Method, EscapedPath: r.URL.EscapedPath(), RawQuery: r.URL.RawQuery, Cookies: r.Cookies()}
}

func (web *Web) checkStart(r *http.Request, key string) (time.Duration, error) {
	if web.limiter != nil {
		allowed, retry, err := web.limiter.Allow(r.Context(), "oidc:start", web.limit, web.window)
		if err != nil {
			return 0, &login.Failure{Kind: login.Unavailable, Stage: "start", Reason: "rate_limit_unavailable", Provider: key}
		}
		if !allowed {
			if retry <= 0 {
				retry = web.window
			}
			return retry, &login.Failure{Kind: login.Limited, Stage: "start", Reason: "rate_limited", Provider: key}
		}
		return 0, nil
	}
	if web.starts != nil && !web.starts.take(web.now()) {
		return time.Duration(math.Ceil(1/web.starts.rate)) * time.Second, &login.Failure{Kind: login.Limited, Stage: "start", Reason: "rate_limited", Provider: key}
	}
	return 0, nil
}

func retryHeader(d time.Duration) string {
	secs := int(math.Ceil(d.Seconds()))
	return strconv.Itoa(max(1, secs))
}

// Begin reads ?next=, sets a short-lived cookie and redirects to the provider.
// If it returns an error the response is untouched. See WithStartLimit and
// WithRateLimiter.
func (web *Web) Begin(w http.ResponseWriter, r *http.Request, key string) error {
	_, err := web.begin(w, r, key)
	return err
}

func (web *Web) begin(w http.ResponseWriter, r *http.Request, key string) (time.Duration, error) {
	if web.client.HasProvider(key) {
		if retry, err := web.checkStart(r, key); err != nil {
			return retry, err
		}
	}
	start, err := web.client.Begin(r.Context(), key, request(r))
	if err != nil {
		return 0, err
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.SetCookie(w, start.Cookie)
	http.Redirect(w, r, start.URL, http.StatusSeeOther)
	return 0, nil
}

// Finish verifies the callback. It may update headers even on failure but
// never writes a response body or status. Admit the account before redirecting.
func (web *Web) Finish(w http.ResponseWriter, r *http.Request, key string) (login.Result, error) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	result, clear, err := web.client.Finish(r.Context(), key, request(r))
	if clear != nil {
		http.SetCookie(w, clear)
	}
	return result, err
}

// SignIn admits an identity and creates a fresh session. It may set headers
// but must not commit the response. On error it must leave no session cookie.
type SignIn func(http.ResponseWriter, *http.Request, login.Identity) error

// Failed writes one response for either a login.Failure or a SignIn error.
type Failed func(http.ResponseWriter, *http.Request, error)

// Handlers binds a configured provider to a pair of GET handlers. The callback
// redirects to the validated return path only after SignIn succeeds.
func (web *Web) Handlers(key string, signIn SignIn, failed Failed) (start, callback http.HandlerFunc, err error) {
	if !web.client.HasProvider(key) || signIn == nil || failed == nil {
		return nil, nil, &login.Failure{Kind: login.Misconfigured, Stage: "handlers", Reason: "invalid_config"}
	}
	start = func(w http.ResponseWriter, r *http.Request) {
		if retry, err := web.begin(w, r, key); err != nil {
			var f *login.Failure
			if errors.As(err, &f) && f.Reason == "rate_limited" {
				w.Header().Set("Retry-After", retryHeader(retry))
			}
			failed(w, r, err)
		}
	}
	callback = func(w http.ResponseWriter, r *http.Request) {
		result, err := web.Finish(w, r, key)
		if err == nil {
			err = signIn(w, r, result.Identity)
		}
		if err != nil {
			failed(w, r, err)
			return
		}
		http.Redirect(w, r, result.Next, http.StatusSeeOther)
	}
	return start, callback, nil
}
