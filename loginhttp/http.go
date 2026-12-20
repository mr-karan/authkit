// Package loginhttp connects login.Client to net/http and compatible routers.
package loginhttp

import (
	"errors"
	"net/http"
	"time"

	"github.com/mr-karan/authkit/login"
)

// Web handles the temporary sign-in cookie, never an application session.
type Web struct {
	client *login.Client
	starts *bucket
}

// New wraps a successfully constructed client.
func New(client *login.Client) *Web { return &Web{client: client} }

func request(r *http.Request) login.Request {
	return login.Request{Method: r.Method, EscapedPath: r.URL.EscapedPath(), RawQuery: r.URL.RawQuery, Cookies: r.Cookies()}
}

// Begin reads ?next=, sets a short-lived cookie and redirects to the provider.
// If it returns an error the response is untouched. See WithStartLimit.
func (web *Web) Begin(w http.ResponseWriter, r *http.Request, key string) error {
	if web.starts != nil && web.client.HasProvider(key) && !web.starts.take(time.Now()) {
		return &login.Failure{Kind: login.Limited, Stage: "start", Reason: "rate_limited", Provider: key}
	}
	start, err := web.client.Begin(r.Context(), key, request(r))
	if err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.SetCookie(w, start.Cookie)
	http.Redirect(w, r, start.URL, http.StatusSeeOther)
	return nil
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
		if err := web.Begin(w, r, key); err != nil {
			var f *login.Failure
			if errors.As(err, &f) && f.Reason == "rate_limited" {
				w.Header().Set("Retry-After", web.starts.retryAfter())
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
