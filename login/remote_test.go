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
		reason login.Reason
	}{
		{"/.well-known/openid-configuration", 503, login.Unavailable, login.ReasonProviderUnavailable},
		{"/keys", 503, login.Unavailable, login.ReasonKeysUnavailable},
		{"/token", 400, login.Denied, login.ReasonProviderRejected},
		{"/token", 502, login.Unavailable, login.ReasonProviderUnavailable},
		{"/userinfo", 401, login.Denied, login.ReasonInvalidResponse},
		{"/userinfo", 503, login.Unavailable, login.ReasonProviderUnavailable},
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
			cfg.Store, _ = memory.NewAttempts(2)
			c, err := login.New(t.Context(), cfg)
			if err == nil {
				_, _, err = c.Finish(t.Context(), "test", begin(t, c, i, nil))
			}
			failure(t, err, tc.kind, tc.reason)
			var f *login.Failure
			if !errors.As(err, &f) || f.HTTPStatus != tc.code || f.OAuthCode != "" || errors.Unwrap(err) != nil || strings.Contains(err.Error(), "private") {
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
		failure(t, err, login.Denied, login.ReasonBadSignature)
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
	cfg.Store, _ = memory.NewAttempts(1)
	_, err := login.New(context.Background(), cfg)
	failure(t, err, login.Unavailable, login.ReasonTimeout)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("discovery timeout lost its deadline")
	}
}

func TestRemoteDeadline(t *testing.T) {
	i := logintest.New(t)
	for path, stage := range map[string]login.Stage{
		"/.well-known/openid-configuration": login.StageDiscovery,
		"/token":                            login.StageExchange,
		"/keys":                             login.StageVerify,
		"/userinfo":                         login.StageUserInfo,
	} {
		t.Run(string(stage), func(t *testing.T) {
			cfg := i.Config()
			cfg.Providers[0].UserInfo = login.WhenEmailMissing
			cfg.Store, _ = memory.NewAttempts(1)
			base := cfg.Transport
			cfg.Transport = transport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path != path {
					return base.RoundTrip(r)
				}
				if r.Body != nil {
					r.Body.Close()
				}
				return nil, errors.Join(errors.New("private"), context.DeadlineExceeded)
			})
			c, err := login.New(t.Context(), cfg)
			if err == nil {
				_, _, err = c.Finish(t.Context(), "test", begin(t, c, i, nil))
			}
			var f *login.Failure
			if !errors.As(err, &f) || f.Stage != stage || f.Reason != login.ReasonTimeout ||
				!errors.Is(err, login.ErrUnavailable) || errors.Unwrap(err) != context.DeadlineExceeded {
				t.Fatalf("got %v, want unavailable with deadline at %s", err, stage)
			}
		})
	}
}

func TestChangedRegistration(t *testing.T) {
	i := logintest.New(t)
	cfg := i.Config()
	cfg.Store, _ = memory.NewAttempts(1)
	a, err := login.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := begin(t, a, i, nil)
	cfg.Providers[0].ClientID = "another"
	b, err := login.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = b.Finish(t.Context(), "test", r)
	failure(t, err, login.Denied, login.ReasonConfigChanged)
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
	cfg.Store, _ = memory.NewAttempts(1)
	_, err := login.New(t.Context(), cfg)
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
	cfg.Store = store
	c, err := login.New(t.Context(), cfg)
	if err != nil {
		t.Fatalf("LazyDiscovery New failed while IdP down: %v", err)
	}
	if discoveries.Load() != 0 {
		t.Fatalf("New made %d discovery calls with LazyDiscovery", discoveries.Load())
	}

	_, err = c.Begin(t.Context(), "test", login.Request{Method: http.MethodGet})
	var f *login.Failure
	if !errors.As(err, &f) || f.Kind != login.Unavailable || f.Stage != login.StageDiscovery || f.Reason != login.ReasonProviderUnavailable {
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

// Cancel the initiating caller when the second caller starts waiting.
type waiterContext struct {
	context.Context
	cancelFirst context.CancelFunc
}

func (w waiterContext) Done() <-chan struct{} {
	w.cancelFirst()
	return w.Context.Done()
}

func TestLazyDiscoveryCallerCancellation(t *testing.T) {
	cfg := logintest.New(t).Config()
	cfg.LazyDiscovery = true
	base := cfg.Transport
	var requests atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	cfg.Transport = transport(func(r *http.Request) (*http.Response, error) {
		if requests.Add(1) == 1 {
			close(started)
		}
		select {
		case <-release:
			return base.RoundTrip(r)
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	})
	c := newClient(t, cfg)
	req := login.Request{Method: http.MethodGet}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	first := make(chan error, 1)
	go func() {
		_, err := c.Begin(ctx, "test", req)
		first <- err
		close(release)
	}()
	<-started
	start, err := c.Begin(waiterContext{t.Context(), cancel}, "test", req)
	if err != nil || start.Cookie == nil || start.URL == "" {
		t.Fatalf("second caller failed: %v", err)
	}
	err = <-first
	if !errors.Is(err, login.ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("first caller got %v, want unavailable and canceled", err)
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("discovery requests = %d, want 1", got)
	}
}

func TestLazyDiscoveryRetryAfterPanic(t *testing.T) {
	cfg := logintest.New(t).Config()
	cfg.LazyDiscovery = true
	base := cfg.Transport
	var calls atomic.Int32
	cfg.Transport = transport(func(r *http.Request) (*http.Response, error) {
		if calls.Add(1) == 1 {
			panic("private transport error")
		}
		return base.RoundTrip(r)
	})
	c := newClient(t, cfg)
	req := login.Request{Method: http.MethodGet}
	_, err := c.Begin(t.Context(), "test", req)
	failure(t, err, login.Unavailable, login.ReasonProviderUnavailable)
	if strings.Contains(err.Error(), "private") || errors.Unwrap(err) != nil {
		t.Fatal("leaked transport panic")
	}
	if _, err := c.Begin(t.Context(), "test", req); err != nil {
		t.Fatalf("retry failed: %v", err)
	}
}

func TestLazyDiscoveryCrossReplicaFinish(t *testing.T) {
	i := logintest.New(t)
	store, _ := memory.NewAttempts(4)

	// Replica A discovers eagerly and begins a login.
	cfg := i.Config()
	cfg.Store = store
	a, err := login.New(t.Context(), cfg)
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
	cfgB.Store = store
	b, err := login.New(t.Context(), cfgB)
	if err != nil {
		t.Fatal(err)
	}

	// While down, Finish reports Unavailable without consuming the attempt.
	_, clear, err := b.Finish(t.Context(), "test", r)
	var f *login.Failure
	if !errors.As(err, &f) || f.Kind != login.Unavailable || f.Stage != login.StageDiscovery || clear != nil {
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
	cfg.Store, _ = memory.NewAttempts(1)
	_, err := login.New(t.Context(), cfg)
	var f *login.Failure
	if !errors.As(err, &f) || f.Kind != login.Misconfigured || f.Field != "CallbackURL" {
		t.Fatalf("got %v, want Misconfigured CallbackURL", err)
	}
}
