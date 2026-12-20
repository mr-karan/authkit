package login_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mr-karan/authkit/login"
	"github.com/mr-karan/authkit/logintest"
	"github.com/mr-karan/authkit/store/memory"
)

func TestRemoteFailures(t *testing.T) {
	i := logintest.New(t)
	i.Provider.UserInfo = login.WhenEmailMissing
	for _, tc := range []struct {
		path   string
		code   int
		kind   login.Kind
		reason string
	}{
		{"/.well-known/openid-configuration", 503, login.Unavailable, "provider_unavailable"},
		{"/keys", 503, login.Unavailable, "keys_unavailable"},
		{"/token", 400, login.Denied, "provider_rejected"},
		{"/token", 502, login.Unavailable, "provider_unavailable"},
		{"/userinfo", 401, login.Denied, "invalid_response"},
		{"/userinfo", 503, login.Unavailable, "provider_unavailable"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			cfg := i.Config()
			base := cfg.Transport
			cfg.Transport = transport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == tc.path {
					if r.Body != nil {
						r.Body.Close()
					}
					return &http.Response{StatusCode: tc.code, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"error":"private","error_description":"private"}`))}, nil
				}
				return base.RoundTrip(r)
			})
			m, _ := memory.NewAttempts(2)
			c, err := login.New(t.Context(), cfg, m)
			if err == nil {
				_, _, err = c.Finish(t.Context(), "test", begin(t, c, i, nil))
			}
			failure(t, err, tc.kind, tc.reason)
			var f *login.Failure
			if !errors.As(err, &f) || f.HTTPStatus != tc.code || f.OAuthCode != "" || strings.Contains(err.Error(), "private") {
				t.Fatal("wrong failure metadata")
			}
		})
	}
}

func TestBadSignature(t *testing.T) {
	i := logintest.New(t)
	foreign := logintest.New(t)
	cfg := i.Config()
	base := cfg.Transport
	cfg.Transport = transport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/keys" {
			return foreign.Server.Client().Get(foreign.Server.URL + "/keys")
		}
		return base.RoundTrip(r)
	})
	c := newClient(t, cfg)
	client := i.Provider.ClientID
	for _, claims := range []map[string]any{nil, {"aud": []string{client, "unknown"}, "azp": client}} {
		_, _, err := c.Finish(t.Context(), "test", begin(t, c, i, claims))
		failure(t, err, login.Denied, "bad_signature")
		var f *login.Failure
		if errors.As(err, &f) && f.Audiences != nil {
			t.Fatalf("got audiences %q, want none", f.Audiences)
		}
	}
}

func TestTimeout(t *testing.T) {
	i := logintest.New(t)
	cfg := i.Config()
	cfg.Timeout = 25 * time.Millisecond
	cfg.Transport = transport(func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done()
		return nil, r.Context().Err()
	})
	m, _ := memory.NewAttempts(1)
	_, err := login.New(context.Background(), cfg, m)
	failure(t, err, login.Unavailable, "timeout")
}

func TestChangedRegistration(t *testing.T) {
	i := logintest.New(t)
	cfg := i.Config()
	m, _ := memory.NewAttempts(1)
	a, err := login.New(t.Context(), cfg, m)
	if err != nil {
		t.Fatal(err)
	}
	r := begin(t, a, i, nil)
	cfg.Providers[0].ClientID = "another"
	b, err := login.New(t.Context(), cfg, m)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = b.Finish(t.Context(), "test", r)
	failure(t, err, login.Denied, "config_changed")
	if i.Exchanges() != 0 {
		t.Fatal("exchanged despite registration change")
	}
}

func TestUserInfoClaimsRequiresEndpoint(t *testing.T) {
	i := logintest.New(t)
	i.Provider.UserInfoClaims = []string{"groups"}
	cfg := i.Config()
	base := cfg.Transport
	cfg.Transport = transport(func(r *http.Request) (*http.Response, error) {
		resp, err := base.RoundTrip(r)
		if err != nil || r.URL.Path != "/.well-known/openid-configuration" {
			return resp, err
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		var doc map[string]any
		if err := json.Unmarshal(b, &doc); err != nil {
			return nil, err
		}
		delete(doc, "userinfo_endpoint")
		out, err := json.Marshal(doc)
		if err != nil {
			return nil, err
		}
		resp.Body = io.NopCloser(bytes.NewReader(out))
		return resp, nil
	})
	m, _ := memory.NewAttempts(1)
	_, err := login.New(t.Context(), cfg, m)
	var f *login.Failure
	if !errors.As(err, &f) || f.Kind != login.Misconfigured || f.Field != "UserInfoEndpoint" {
		t.Fatalf("got %v, want Misconfigured UserInfoEndpoint", err)
	}
}

func TestLazyDiscovery(t *testing.T) {
	i := logintest.New(t)
	cfg := i.Config()
	cfg.LazyDiscovery = true
	base := cfg.Transport

	var down atomic.Bool
	down.Store(true)
	var discoveries atomic.Int32
	gate := make(chan struct{})
	var gateOnce sync.Once
	var useGate atomic.Bool

	cfg.Transport = transport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			discoveries.Add(1)
			if down.Load() {
				return &http.Response{
					StatusCode: http.StatusServiceUnavailable,
					Header:     http.Header{},
					Body:       io.NopCloser(strings.NewReader("down")),
				}, nil
			}
			if useGate.Load() {
				<-gate
			}
		}
		return base.RoundTrip(r)
	})

	store, err := memory.NewAttempts(16)
	if err != nil {
		t.Fatal(err)
	}
	c, err := login.New(t.Context(), cfg, store)
	if err != nil {
		t.Fatalf("LazyDiscovery New failed while IdP down: %v", err)
	}
	if discoveries.Load() != 0 {
		t.Fatalf("New made %d discovery calls with LazyDiscovery", discoveries.Load())
	}

	_, err = c.Begin(t.Context(), "test", login.Request{Method: http.MethodGet})
	var f *login.Failure
	if !errors.As(err, &f) || f.Kind != login.Unavailable || f.Stage != "discovery" || f.Reason != "provider_unavailable" {
		t.Fatalf("Begin while down = %v, want Unavailable discovery provider_unavailable", err)
	}
	if discoveries.Load() != 1 {
		t.Fatalf("discoveries = %d, want 1", discoveries.Load())
	}

	// Bring IdP up and verify concurrent Begin calls coalesce into one discovery.
	down.Store(false)
	useGate.Store(true)

	const workers = 8
	starts := make([]login.Start, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for idx := range workers {
		wg.Go(func() {
			starts[idx], errs[idx] = c.Begin(t.Context(), "test", login.Request{Method: http.MethodGet})
		})
	}
	// Wait until the single coalesced discovery request is in flight.
	for discoveries.Load() < 2 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(10 * time.Millisecond)
	gateOnce.Do(func() { close(gate) })
	wg.Wait()

	for idx, err := range errs {
		if err != nil {
			t.Fatalf("worker %d failed: %v", idx, err)
		}
		if starts[idx].URL == "" || starts[idx].Cookie == nil {
			t.Fatalf("worker %d returned empty start", idx)
		}
	}
	if discoveries.Load() != 2 {
		t.Fatalf("discoveries = %d, want 2 (1 failed + 1 coalesced)", discoveries.Load())
	}

	// Subsequent logins reuse cached discovery state.
	if _, _, err := c.Finish(t.Context(), "test", begin(t, c, i, nil)); err != nil {
		t.Fatal(err)
	}
	if discoveries.Load() != 2 {
		t.Fatalf("discoveries after cached flow = %d, want 2", discoveries.Load())
	}
}

func TestLazyDiscoveryCrossReplicaFinish(t *testing.T) {
	i := logintest.New(t)
	store, _ := memory.NewAttempts(4)

	// Replica A discovers eagerly and begins a login.
	a, err := login.New(t.Context(), i.Config(), store)
	if err != nil {
		t.Fatal(err)
	}
	r := begin(t, a, i, nil)

	// Replica B starts lazily while the IdP is down, then finishes once the IdP is back.
	var down atomic.Bool
	down.Store(true)
	cfgB := i.Config()
	cfgB.LazyDiscovery = true
	base := cfgB.Transport
	cfgB.Transport = transport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/.well-known/openid-configuration" && down.Load() {
			return &http.Response{
				StatusCode: http.StatusServiceUnavailable,
				Header:     http.Header{},
				Body:       io.NopCloser(strings.NewReader("down")),
			}, nil
		}
		return base.RoundTrip(req)
	})
	b, err := login.New(t.Context(), cfgB, store)
	if err != nil {
		t.Fatal(err)
	}

	// While down, Finish reports Unavailable without consuming the attempt.
	_, clear, err := b.Finish(t.Context(), "test", r)
	var f *login.Failure
	if !errors.As(err, &f) || f.Kind != login.Unavailable || f.Stage != "discovery" || clear != nil {
		t.Fatalf("Finish while down = (%v, clear=%v), want Unavailable discovery without clear", err, clear)
	}

	down.Store(false)
	res, clear, err := b.Finish(t.Context(), "test", r)
	if err != nil || clear == nil || res.Identity.Subject != "person-1" {
		t.Fatalf("Finish after recovery = (%+v, clear=%v, err=%v)", res, clear, err)
	}
}

func TestLazyDiscoveryValidatesStaticConfig(t *testing.T) {
	i := logintest.New(t)
	cfg := i.Config()
	cfg.LazyDiscovery = true
	cfg.Providers[0].CallbackURL = "http://insecure.example/callback"
	m, _ := memory.NewAttempts(1)
	_, err := login.New(t.Context(), cfg, m)
	var f *login.Failure
	if !errors.As(err, &f) || f.Kind != login.Misconfigured || f.Field != "CallbackURL" {
		t.Fatalf("got %v, want Misconfigured CallbackURL", err)
	}
}
