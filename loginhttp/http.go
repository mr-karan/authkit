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

// Config connects a login client to HTTP handlers. If Limiter is set, it
// permits up to Limit starts per Window. A limiter error blocks the start.
// With a nil Limiter, New ignores Limit, Window and ClientKey.
type Config struct {
	Client  *login.Client
	Limiter ratelimit.Limiter
	Limit   int
	Window  time.Duration
	// ClientKey selects a rate limit key suffix. A nil function or empty
	// result shares the "oidc:start" key across clients and providers.
	ClientKey func(*http.Request) string
}

// Web handles the temporary sign-in cookie, never an application session.
type Web struct {
	cfg Config
}

// New requires a client and, when a limiter is set, a positive limit and window.
func New(cfg Config) (*Web, error) {
	if cfg.Client == nil || cfg.Limiter != nil && (cfg.Limit < 1 || cfg.Window <= 0) {
		return nil, &login.Failure{Kind: login.Misconfigured, Stage: login.StageHandlers, Reason: login.ReasonInvalidConfig}
	}
	return &Web{cfg: cfg}, nil
}

func request(r *http.Request) login.Request {
	return login.Request{Method: r.Method, EscapedPath: r.URL.EscapedPath(), RawQuery: r.URL.RawQuery, Cookies: r.Cookies()}
}

func (web *Web) checkStart(r *http.Request, key string) (time.Duration, error) {
	cfg := web.cfg
	if cfg.Limiter == nil {
		return 0, nil
	}
	bucket := "oidc:start"
	if cfg.ClientKey != nil {
		if suffix := cfg.ClientKey(r); suffix != "" {
			bucket += ":" + suffix
		}
	}
	allowed, retry, err := cfg.Limiter.Allow(r.Context(), bucket, cfg.Limit, cfg.Window)
	if err != nil {
		return 0, &login.Failure{Kind: login.Unavailable, Stage: login.StageStart, Reason: login.ReasonRateLimitUnavailable, Provider: key}
	}
	if !allowed {
		if retry <= 0 {
			retry = cfg.Window
		}
		return retry, &login.Failure{Kind: login.Limited, Stage: login.StageStart, Reason: login.ReasonRateLimited, Provider: key}
	}
	return 0, nil
}

func retryHeader(d time.Duration) string {
	secs := int(math.Ceil(d.Seconds()))
	return strconv.Itoa(max(1, secs))
}

// Begin reads ?next=, sets a short-lived cookie and redirects to the provider.
// If it returns an error the response is untouched.
func (web *Web) Begin(w http.ResponseWriter, r *http.Request, key string) error {
	_, err := web.begin(w, r, key)
	return err
}

func (web *Web) begin(w http.ResponseWriter, r *http.Request, key string) (time.Duration, error) {
	if web.cfg.Client.HasProvider(key) {
		if retry, err := web.checkStart(r, key); err != nil {
			return retry, err
		}
	}
	start, err := web.cfg.Client.Begin(r.Context(), key, request(r))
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
	result, clear, err := web.cfg.Client.Finish(r.Context(), key, request(r))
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
// A rate-limited start sets Retry-After before calling failed.
func (web *Web) Handlers(key string, signIn SignIn, failed Failed) (start, callback http.HandlerFunc, err error) {
	if !web.cfg.Client.HasProvider(key) || signIn == nil || failed == nil {
		return nil, nil, &login.Failure{Kind: login.Misconfigured, Stage: login.StageHandlers, Reason: login.ReasonInvalidConfig}
	}
	start = func(w http.ResponseWriter, r *http.Request) {
		if retry, err := web.begin(w, r, key); err != nil {
			var f *login.Failure
			if errors.As(err, &f) && f.Reason == login.ReasonRateLimited {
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
