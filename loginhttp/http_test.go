package loginhttp_test

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mr-karan/authkit/login"
	"github.com/mr-karan/authkit/loginhttp"
	"github.com/mr-karan/authkit/logintest"
	"github.com/mr-karan/authkit/store/memory"
)

func newWeb(t *testing.T, cfg loginhttp.Config) *loginhttp.Web {
	t.Helper()
	web, err := loginhttp.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return web
}

func TestHandlers(t *testing.T) {
	i := logintest.New(t)
	i.Provider.CallbackURL = "https://app.example/auth/return"
	i.Provider.LocalCallbackPath = "/return"
	i.Provider.ReturnPrefix = "/reports"
	i.Provider.Fallback = "/reports"
	cfg := i.Config()
	cfg.Store, _ = memory.NewAttempts(8)
	c, err := login.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	web := newWeb(t, loginhttp.Config{Client: c})
	var admits, failures int
	admit := func(w http.ResponseWriter, r *http.Request, id login.Identity) error {
		admits++
		if _, ok := id.VerifiedEmail(); !ok {
			return errors.New("admission refused")
		}
		w.Header().Set("X-Test-Admitted", "yes")
		return nil
	}
	failed := func(w http.ResponseWriter, r *http.Request, err error) {
		failures++
		http.Error(w, "denied", 403)
	}
	if _, _, err := web.Handlers("invalid", admit, failed); err == nil {
		t.Fatal("accepted unknown provider")
	}
	if _, _, err := web.Handlers("test", nil, failed); err == nil {
		t.Fatal("accepted nil hook")
	}
	start, callback, err := web.Handlers("test", admit, failed)
	if err != nil {
		t.Fatal(err)
	}
	for _, allowed := range []bool{true, false} {
		req := httptest.NewRequest("GET", "/login?next="+url.QueryEscape("/reports/1?page=2#anchor"), nil)
		req.Header.Set("X-Forwarded-Host", "other.example")
		w := httptest.NewRecorder()
		start(w, req)
		cookies := w.Result().Cookies()
		if w.Code != 303 || len(cookies) != 1 {
			t.Fatal("start")
		}
		ck := cookies[0]
		if !strings.HasPrefix(ck.Name, "__Host-") ||
			ck.Path != "/" ||
			ck.Domain != "" ||
			!ck.HttpOnly ||
			!ck.Secure ||
			ck.SameSite != http.SameSiteLaxMode ||
			ck.MaxAge != 300 {
			t.Fatal("unexpected cookie attributes")
		}
		uri := i.Authorize(t, w.Header().Get("Location"), map[string]any{"email": "me@example.org", "email_verified": allowed})
		u, _ := url.Parse(uri)
		r := httptest.NewRequest("GET", "/return?"+u.RawQuery, nil)
		r.AddCookie(ck)
		w = httptest.NewRecorder()
		callback(w, r)
		if got := w.Result().Cookies(); len(got) != 1 || got[0].Name != ck.Name || got[0].MaxAge != -1 {
			t.Fatal("cookie not cleared")
		}
		if allowed {
			if w.Code != 303 || w.Header().Get("Location") != "/reports/1?page=2" || w.Header().Get("X-Test-Admitted") != "yes" {
				t.Fatal("lost destination or session")
			}
		} else if w.Code != 403 || w.Header().Get("Location") != "" {
			t.Fatal("redirect on denied admission")
		}
		w = httptest.NewRecorder()
		callback(w, r)
		if w.Code != 403 {
			t.Fatal("replay")
		}
	}
	if admits != 2 || failures != 3 {
		t.Fatal("hooks called incorrectly", admits, failures)
	}
}

func TestCustomHandler(t *testing.T) {
	i := logintest.New(t)
	cfg := i.Config()
	cfg.Store, _ = memory.NewAttempts(1)
	c, err := login.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/start?next=//other.example", nil)
	web := newWeb(t, loginhttp.Config{Client: c})
	if err = web.Begin(w, req, "test"); err != nil {
		t.Fatal(err)
	}
	blocked := httptest.NewRecorder()
	if web.Begin(blocked, req, "test") == nil || len(blocked.Header()) != 0 {
		t.Fatal("start committed a failed response")
	}
	r := httptest.NewRequest("GET", i.Authorize(t, w.Header().Get("Location"), nil), nil)
	r.AddCookie(w.Result().Cookies()[0])
	out := httptest.NewRecorder()
	result, err := web.Finish(out, r, "test")
	if err != nil || result.Next != "/" || result.Identity.Subject == "" {
		t.Fatal(err)
	}
	out.WriteHeader(http.StatusAccepted)
	if out.Code != 202 || out.Body.Len() != 0 {
		t.Fatal("Finish committed response")
	}
}

// Two independently discovered clients share one pending login store.
func TestTwoClients(t *testing.T) {
	i := logintest.New(t)
	store, _ := memory.NewAttempts(4)
	var callbacks []http.HandlerFunc
	var count atomic.Int32
	var request *http.Request
	for n := range 2 {
		cfg := i.Config()
		cfg.Store = store
		c, err := login.New(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		admit := func(http.ResponseWriter, *http.Request, login.Identity) error {
			count.Add(1)
			return nil
		}
		deny := func(w http.ResponseWriter, _ *http.Request, _ error) {
			w.WriteHeader(http.StatusForbidden)
		}
		start, finish, err := newWeb(t, loginhttp.Config{Client: c}).Handlers("test", admit, deny)
		if err != nil {
			t.Fatal(err)
		}
		callbacks = append(callbacks, finish)
		if n == 0 {
			w := httptest.NewRecorder()
			start(w, httptest.NewRequest("GET", "/start", nil))
			request = httptest.NewRequest("GET", i.Authorize(t, w.Header().Get("Location"), nil), nil)
			request.AddCookie(w.Result().Cookies()[0])
		}
	}
	done := make(chan int, 2)
	for _, finish := range callbacks {
		go func() {
			w := httptest.NewRecorder()
			finish(w, request.Clone(t.Context()))
			done <- w.Code
		}()
	}
	first, second := <-done, <-done
	if first > second {
		first, second = second, first
	}
	if first != http.StatusSeeOther || second != http.StatusForbidden || count.Load() != 1 || i.Exchanges() != 1 {
		t.Fatal("expected a single accepted callback")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestLazyDiscoveryHandlers(t *testing.T) {
	i := logintest.New(t)
	cfg := i.Config()
	cfg.LazyDiscovery = true
	base := cfg.Transport
	var down atomic.Bool
	down.Store(true)
	cfg.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/.well-known/openid-configuration" && down.Load() {
			return &http.Response{
				StatusCode: http.StatusServiceUnavailable,
				Header:     http.Header{},
				Body:       io.NopCloser(strings.NewReader("down")),
			}, nil
		}
		return base.RoundTrip(r)
	})
	cfg.Store, _ = memory.NewAttempts(4)
	c, err := login.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	var lastErr error
	start, callback, err := newWeb(t, loginhttp.Config{Client: c}).Handlers(
		"test",
		func(http.ResponseWriter, *http.Request, login.Identity) error { return nil },
		func(w http.ResponseWriter, _ *http.Request, err error) {
			lastErr = err
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	start(w, httptest.NewRequest(http.MethodGet, "/login", nil))
	var f *login.Failure
	if w.Code != http.StatusServiceUnavailable || !errors.As(lastErr, &f) || f.Kind != login.Unavailable || f.Stage != login.StageDiscovery {
		t.Fatalf("while down: code=%d err=%v", w.Code, lastErr)
	}

	down.Store(false)
	w = httptest.NewRecorder()
	start(w, httptest.NewRequest(http.MethodGet, "/login", nil))
	if w.Code != http.StatusSeeOther {
		t.Fatalf("after recovery: start code=%d", w.Code)
	}
	r := httptest.NewRequest(http.MethodGet, i.Authorize(t, w.Header().Get("Location"), nil), nil)
	r.AddCookie(w.Result().Cookies()[0])
	cb := httptest.NewRecorder()
	callback(cb, r)
	if cb.Code != http.StatusSeeOther || cb.Header().Get("Location") != "/" {
		t.Fatalf("after recovery: callback code=%d loc=%q", cb.Code, cb.Header().Get("Location"))
	}
}
