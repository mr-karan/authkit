package login_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mr-karan/authkit/login"
	"github.com/mr-karan/authkit/logintest"
	"github.com/mr-karan/authkit/store/memory"
)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newClient(t *testing.T, cfg login.Config) *login.Client {
	t.Helper()
	cfg.Store, _ = memory.NewAttempts(100)
	c, err := login.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func begin(t *testing.T, c *login.Client, i *logintest.Issuer, claims map[string]any) login.Request {
	t.Helper()
	start, err := c.Begin(t.Context(), "test", login.Request{Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(i.Authorize(t, start.URL, claims))
	if err != nil {
		t.Fatal(err)
	}
	return login.Request{
		Method:      "GET",
		RawQuery:    u.RawQuery,
		EscapedPath: u.EscapedPath(),
		Cookies:     []*http.Cookie{start.Cookie},
	}
}

func failure(t *testing.T, err error, kind login.Kind, reason login.Reason) {
	t.Helper()
	var f *login.Failure
	if !errors.As(err, &f) || f.Kind != kind || reason != "" && f.Reason != reason {
		t.Fatalf("got %v, want %v %v", err, kind, reason)
	}
}

func TestVerifiedClaims(t *testing.T) {
	i := logintest.New(t)
	i.Provider.TrustedAudiences = []string{"other"}
	c := newClient(t, i.Config())
	for _, tc := range []struct {
		name    string
		claims  map[string]any
		allowed bool
	}{
		{"wrong issuer", map[string]any{"iss": "https://another.example"}, false},
		{"expired", map[string]any{"exp": 1}, false},
		{"missing issued time", map[string]any{"iat": nil}, false},
		{"future issued time", map[string]any{"iat": time.Now().Add(time.Hour).Unix()}, false},
		{"wrong client", map[string]any{"aud": "other"}, false},
		{"untrusted additional audience", map[string]any{"aud": []string{"test-client", "bad"}, "azp": "test-client"}, false},
		{"missing azp", map[string]any{"aud": []string{"test-client", "other"}}, false},
		{"wrong azp", map[string]any{"azp": "other"}, false},
		{"valid multi audience", map[string]any{"aud": []string{"test-client", "other"}, "azp": "test-client"}, true},
		{"missing subject", map[string]any{"sub": ""}, false},
		{"missing nonce", map[string]any{"nonce": nil}, false},
		{"nonce mismatch", map[string]any{"nonce": "other"}, false},
		{"malformed flag", map[string]any{"email_verified": "true"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := begin(t, c, i, tc.claims)
			got, clear, err := c.Finish(t.Context(), "test", r)
			if clear == nil || clear.MaxAge != -1 {
				t.Fatal("cookie not cleared")
			}
			if tc.allowed {
				if err != nil || got.Identity.Subject == "" {
					t.Fatal(err)
				}
			} else {
				failure(t, err, login.Denied, "")
				if got.Identity.Subject != "" || got.Next != "" {
					t.Fatal("partial result")
				}
			}
		})
	}
}

func TestRefusedAudiences(t *testing.T) {
	i := logintest.New(t)
	i.Provider.TrustedAudiences = []string{"trusted"}
	c := newClient(t, i.Config())
	client := i.Provider.ClientID
	many := []string{client}
	for n := range 8 {
		many = append(many, fmt.Sprintf("extra-%d", n))
	}
	for _, tc := range []struct {
		name string
		aud  []string
		want []string
	}{
		{"one unknown", []string{client, "unknown"}, []string{"unknown"}},
		{"order kept around client", []string{"first", client, "second"}, []string{"first", "second"}},
		{"trusted value omitted", []string{"trusted", client, "unknown"}, []string{"unknown"}},
		{"count capped", many, many[1:6]},
		{"long value truncated", []string{client, strings.Repeat("a", 1000)}, []string{strings.Repeat("a", 128)}},
		{"split rune dropped", []string{client, strings.Repeat("€", 100)}, []string{strings.Repeat("€", 42)}},
		{"non-printable replaced", []string{client, "a\nb\x1b[0m\u202ec\u00a0d"}, []string{"a\ufffdb\ufffd[0m\ufffdc\ufffdd"}},
		{"cap after replacement", []string{client, strings.Repeat("a", 127) + "\n"}, []string{strings.Repeat("a", 127)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := c.Finish(t.Context(), "test", begin(t, c, i, map[string]any{"aud": tc.aud, "azp": client}))
			var f *login.Failure
			if !errors.As(err, &f) || f.Kind != login.Denied || f.Stage != login.StageVerify || f.Reason != login.ReasonAudienceInvalid {
				t.Fatalf("got %v, want Denied verify audience_invalid", err)
			}
			if !slices.Equal(f.Audiences, tc.want) {
				t.Fatalf("got %q, want %q", f.Audiences, tc.want)
			}
			for _, aud := range tc.want {
				if strings.Contains(err.Error(), aud) {
					t.Fatalf("error %q contains audience %q", err, aud)
				}
			}
		})
	}
	for _, tc := range []struct {
		name   string
		claims map[string]any
	}{
		{"client missing", map[string]any{"aud": "unknown"}},
		{"nonce mismatch", map[string]any{"aud": []string{client, "unknown"}, "azp": client, "nonce": "other"}},
		{"wrong azp", map[string]any{"aud": []string{client, "trusted"}, "azp": "trusted"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := c.Finish(t.Context(), "test", begin(t, c, i, tc.claims))
			var f *login.Failure
			if !errors.As(err, &f) || f.Kind != login.Denied || f.Reason == login.ReasonAudienceInvalid {
				t.Fatalf("got %v, want another denial", err)
			}
			if f.Audiences != nil {
				t.Fatalf("got audiences %q, want none", f.Audiences)
			}
		})
	}
}

func TestCallbackBinding(t *testing.T) {
	i := logintest.New(t)
	c := newClient(t, i.Config())
	good := begin(t, c, i, nil)
	for _, edit := range []func(*login.Request){
		func(r *login.Request) { r.RawQuery += "&state=second" },
		func(r *login.Request) { r.RawQuery += "&code=second" },
		func(r *login.Request) { r.RawQuery += "&bad=%xx" },
		func(r *login.Request) { r.RawQuery += "&error=access_denied" },
		func(r *login.Request) { r.RawQuery = strings.Replace(r.RawQuery, "iss=", "ignored=", 1) },
		func(r *login.Request) { r.RawQuery = strings.Replace(r.RawQuery, "iss=", "iss=other", 1) },
		func(r *login.Request) { r.EscapedPath = "/wrong" },
		func(r *login.Request) { r.Cookies = nil },
		func(r *login.Request) { r.Cookies = append(r.Cookies, r.Cookies[0]) },
		func(r *login.Request) { r.Cookies = []*http.Cookie{{Name: r.Cookies[0].Name, Value: rand.Text()}} },
	} {
		r := good
		edit(&r)
		_, _, err := c.Finish(t.Context(), "test", r)
		failure(t, err, login.Denied, "")
	}
	if i.Exchanges() != 0 {
		t.Fatal("exchanged before binding checks")
	}
	var wg sync.WaitGroup
	var successes atomic.Int32
	for range 8 {
		wg.Go(func() {
			_, _, err := c.Finish(t.Context(), "test", good)
			if err == nil {
				successes.Add(1)
			}
		})
	}
	wg.Wait()
	if successes.Load() != 1 || i.Exchanges() != 1 {
		t.Fatal("callback not single use")
	}
}

func TestCancellationAndRedaction(t *testing.T) {
	i := logintest.New(t)
	c := newClient(t, i.Config())
	for _, tc := range []struct {
		code string
		kind login.Kind
	}{
		{"access_denied", login.Denied}, {"temporarily_unavailable", login.Unavailable}, {"unauthorized_client", login.Misconfigured}, {"private-provider-text", login.Denied},
	} {
		r := begin(t, c, i, nil)
		query, _ := url.ParseQuery(r.RawQuery)
		query.Del("code")
		query.Set("error", tc.code)
		query.Set("error_description", "private-provider-text")
		r.RawQuery = query.Encode()
		_, clear, err := c.Finish(t.Context(), "test", r)
		failure(t, err, tc.kind, "")
		if clear == nil || strings.Contains(fmt.Sprintf("%#v", err), "private-provider-text") {
			t.Fatal("cancellation not sanitized")
		}
		_, _, err = c.Finish(t.Context(), "test", r)
		failure(t, err, login.Denied, login.ReasonStateInvalid)
	}
	if i.Exchanges() != 0 {
		t.Fatal("cancellation exchanged a code")
	}
}

func TestUserInfo(t *testing.T) {
	i := logintest.New(t)
	i.Provider.UserInfo = login.WhenEmailOrVerificationMissing
	i.Provider.TokenClaims = []string{"hd"}
	i.Provider.AllowStringEmailVerified = true
	c := newClient(t, i.Config())
	i.SetUserInfo(map[string]any{
		"sub":            "person-1",
		"email":          "a@example.org",
		"email_verified": true,
		"hd":             "other.example",
		"name":           "From profile",
	})
	r := begin(t, c, i, map[string]any{"email": "a@example.org", "hd": "example.org"})
	result, _, err := c.Finish(t.Context(), "test", r)
	if err != nil {
		t.Fatal(err)
	}
	id := result.Identity
	if x, ok := id.VerifiedEmail(); !ok ||
		x != "a@example.org" ||
		id.Source("email") != login.UserInfo ||
		id.Source("email_verified") != login.UserInfo {
		t.Fatal("incorrect email source")
	}
	if x, ok := id.TokenString("hd"); !ok || x != "example.org" || id.Source("hd") != login.IDToken || id.Name != "From profile" {
		t.Fatal("claim mixup")
	}
	if id.ExternalID() != (login.ExternalID{Issuer: i.Server.URL, Subject: "person-1"}) {
		t.Fatal("unstable key")
	}
	for _, flag := range []any{false, "false"} {
		r = begin(t, c, i, map[string]any{"email_verified": flag})
		result, _, err = c.Finish(t.Context(), "test", r)
		if err != nil || result.Identity.EmailVerified == nil || *result.Identity.EmailVerified || result.Identity.Email != "" {
			t.Fatal("upgraded false")
		}
	}
	for _, profile := range []map[string]any{
		{"sub": "other", "email": "a@example.org"},
		{"sub": "person-1", "email": "other@example.org"},
		{"sub": "person-1", "email_verified": true},
	} {
		i.SetUserInfo(profile)
		_, _, err = c.Finish(t.Context(), "test", begin(t, c, i, map[string]any{"email": "a@example.org"}))
		failure(t, err, login.Denied, "")
	}
}

func TestSigningAlgorithms(t *testing.T) {
	i := logintest.New(t)
	for _, alg := range []string{"RS256", "ES256", "ES384", "PS256", "EdDSA"} {
		t.Run(alg, func(t *testing.T) {
			i.SetAlgorithm(t, alg)
			cfg := i.Config()
			if !slices.Equal(cfg.Providers[0].SigningAlgorithms, []string{alg}) {
				t.Fatalf("unexpected signing algorithms: %v", cfg.Providers[0].SigningAlgorithms)
			}
			c := newClient(t, cfg)
			for pass := range 2 {
				if pass == 1 {
					i.Rotate(t)
				}
				res, _, err := c.Finish(t.Context(), "test", begin(t, c, i, nil))
				if err != nil || res.Identity.Subject != "person-1" {
					t.Fatalf("login %d with %s failed: %v", pass+1, alg, err)
				}
			}
		})
	}
}

func TestKeyRotationAndOutage(t *testing.T) {
	i := logintest.New(t)
	cfg := i.Config()
	base := cfg.Transport
	var down atomic.Bool
	cfg.Transport = transport(func(r *http.Request) (*http.Response, error) {
		if down.Load() && r.URL.Path == "/keys" {
			return &http.Response{StatusCode: 503, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("private"))}, nil
		}
		return base.RoundTrip(r)
	})
	c := newClient(t, cfg)
	accept := func() {
		_, _, err := c.Finish(t.Context(), "test", begin(t, c, i, nil))
		if err != nil {
			t.Fatal(err)
		}
	}
	accept()
	down.Store(true)
	accept() // cached key remains usable
	i.Rotate(t)
	var wg sync.WaitGroup
	for range 6 {
		r := begin(t, c, i, nil)
		wg.Go(func() {
			_, _, err := c.Finish(t.Context(), "test", r)
			var f *login.Failure
			if !errors.As(err, &f) || f.Kind != login.Unavailable || f.Reason != login.ReasonKeysUnavailable || f.HTTPStatus != 503 {
				t.Errorf("wrong failure: %v", err)
			}
		})
	}
	wg.Wait()
	down.Store(false)
	accept()
}

func TestClientAuth(t *testing.T) {
	i := logintest.New(t)
	secret := rand.Text()
	for _, tc := range []struct {
		auth login.Auth
		mode string
	}{
		{login.PublicClient(), "public"}, {login.ClientSecretBasic(secret), "basic"}, {login.ClientSecretPost(secret), "post"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			cfg := i.Config()
			cfg.Providers[0].Auth = tc.auth
			base := cfg.Transport
			cfg.Transport = transport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/token" {
					b, err := io.ReadAll(r.Body)
					if err != nil {
						return nil, err
					}
					r.Body.Close()
					r.Body = io.NopCloser(strings.NewReader(string(b)))
					body, _ := url.ParseQuery(string(b))
					_, s, basic := r.BasicAuth()
					if basic != (tc.mode == "basic") ||
						basic && s != secret ||
						body.Has("client_secret") != (tc.mode == "post") ||
						tc.mode == "post" && body.Get("client_secret") != secret {
						t.Error("incorrect client authentication")
					}
				}
				return base.RoundTrip(r)
			})
			c := newClient(t, cfg)
			_, _, err := c.Finish(t.Context(), "test", begin(t, c, i, nil))
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLimits(t *testing.T) {
	i := logintest.New(t)
	c := newClient(t, i.Config())
	r := login.Request{Method: "GET"}
	for range 4 {
		a, err := c.Begin(t.Context(), "test", r)
		if err != nil {
			t.Fatal(err)
		}
		r.Cookies = append(r.Cookies, a.Cookie)
	}
	_, err := c.Begin(t.Context(), "test", r)
	failure(t, err, login.Limited, login.ReasonTooManyAttempts)
}

func TestSessionCookieCoexistence(t *testing.T) {
	i := logintest.New(t)
	c := newClient(t, i.Config())
	session := &http.Cookie{Name: "__Host-test-session", Value: "app-session-value"}
	r := login.Request{Method: "GET", Cookies: []*http.Cookie{session}}
	var last login.Start
	for range 4 {
		var err error
		last, err = c.Begin(t.Context(), "test", r)
		if err != nil {
			t.Fatal(err)
		}
		if last.Cookie.Name == session.Name || !strings.HasPrefix(last.Cookie.Name, "__Host-test-oidc-") {
			t.Fatalf("unexpected login cookie name %q", last.Cookie.Name)
		}
		r.Cookies = append(r.Cookies, last.Cookie)
	}
	u, err := url.Parse(i.Authorize(t, last.URL, nil))
	if err != nil {
		t.Fatal(err)
	}
	cb := login.Request{
		Method:      "GET",
		RawQuery:    u.RawQuery,
		EscapedPath: u.EscapedPath(),
		Cookies:     []*http.Cookie{session, last.Cookie},
	}
	res, clear, err := c.Finish(t.Context(), "test", cb)
	if err != nil || res.Identity.Subject != "person-1" || clear == nil || clear.Name != last.Cookie.Name {
		t.Fatalf("Finish with session cookie failed: res=%+v clear=%v err=%v", res, clear, err)
	}
}

type badVerifier struct{ login.AttemptStore }

func (b badVerifier) Put(ctx context.Context, key [32]byte, a login.Attempt, now time.Time) error {
	a.Verifier = rand.Text()
	return b.AttemptStore.Put(ctx, key, a, now)
}

func TestProviderRejectsBadPKCE(t *testing.T) {
	i := logintest.New(t)
	m, _ := memory.NewAttempts(4)
	cfg := i.Config()
	cfg.Store = badVerifier{m}
	c, err := login.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = c.Finish(t.Context(), "test", begin(t, c, i, nil))
	failure(t, err, login.Denied, login.ReasonInvalidGrant)
	if i.Exchanges() != 1 {
		t.Fatal("repeated exchange")
	}
}

func TestTwoRegistrations(t *testing.T) {
	i := logintest.New(t)
	cfg := i.Config()
	other := i.Provider
	other.Key = "second"
	other.CallbackURL = "https://app.example/second"
	cfg.Providers = append(cfg.Providers, other)
	c := newClient(t, cfg)
	r := begin(t, c, i, nil)
	wrong := r
	wrong.EscapedPath = "/second"
	_, clear, err := c.Finish(t.Context(), "second", wrong)
	failure(t, err, login.Denied, login.ReasonStateInvalid)
	if clear != nil || i.Exchanges() != 0 {
		t.Fatal("another registration touched the pending login")
	}
	if _, _, err := c.Finish(t.Context(), "test", r); err != nil {
		t.Fatal(err)
	}
}

func TestLoopbackCookie(t *testing.T) {
	i := logintest.New(t)
	i.Provider.CallbackURL = "http://127.0.0.1:8080/callback"
	cfg := i.Config()
	cfg.AllowLoopbackHTTP = true
	c := newClient(t, cfg)
	r := begin(t, c, i, nil)
	cookie := r.Cookies[0]
	if cookie.Secure || !strings.HasPrefix(cookie.Name, "dev-") || !cookie.HttpOnly {
		t.Fatal("unexpected development cookie")
	}
	_, clear, err := c.Finish(t.Context(), "test", r)
	if err != nil || clear == nil || clear.Name != cookie.Name || clear.Secure {
		t.Fatal("failed to expire development cookie")
	}
}

type offlineStore struct{ login.AttemptStore }

func (offlineStore) Take(context.Context, [32]byte, time.Time) (login.Attempt, bool, error) {
	return login.Attempt{}, false, errors.New("private store error")
}

func TestStoreFailure(t *testing.T) {
	i := logintest.New(t)
	m, _ := memory.NewAttempts(1)
	cfg := i.Config()
	cfg.Store = offlineStore{m}
	c, err := login.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := begin(t, c, i, nil)
	_, err = c.Begin(t.Context(), "test", login.Request{Method: http.MethodGet})
	failure(t, err, login.Unavailable, login.ReasonStoreFull)
	_, clear, err := c.Finish(t.Context(), "test", r)
	failure(t, err, login.Unavailable, login.ReasonStoreDown)
	if clear != nil || i.Exchanges() != 0 || errors.Unwrap(err) != nil || strings.Contains(err.Error(), "private") {
		t.Fatal("cleared cookie, exchanged code or leaked store failure")
	}
}

func TestCanceledStoreCalls(t *testing.T) {
	i := logintest.New(t)
	c := newClient(t, i.Config())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, putErr := c.Begin(ctx, "test", login.Request{Method: http.MethodGet})
	_, _, takeErr := c.Finish(ctx, "test", begin(t, c, i, nil))
	for _, err := range []error{putErr, takeErr} {
		var f *login.Failure
		if !errors.As(err, &f) || f.Stage != login.StageStore || !errors.Is(err, login.ErrUnavailable) || !errors.Is(err, context.Canceled) {
			t.Errorf("store failure = %v, want unavailable and canceled", err)
		}
	}
}

func TestRawClaimIsolation(t *testing.T) {
	i := logintest.New(t)
	i.Provider.TokenClaims = []string{"role", "absent"}
	c := newClient(t, i.Config())
	res, _, err := c.Finish(t.Context(), "test", begin(t, c, i, map[string]any{"role": "reader", "absent": nil}))
	if err != nil {
		t.Fatal(err)
	}
	id := res.Identity
	raw, src, ok := id.RawClaim("role")
	if !ok || src != login.IDToken || string(raw) != `"reader"` {
		t.Fatalf("initial RawClaim = %s, %v, %v", raw, src, ok)
	}
	raw[1] = 'x'
	if got, src, ok := id.RawClaim("role"); !ok || src != login.IDToken || string(got) != `"reader"` {
		t.Fatalf("modified RawClaim = %s, %v, %v", got, src, ok)
	}
	if got, ok := id.ClaimString("role"); !ok || got != "reader" {
		t.Fatalf("ClaimString = %q, %v", got, ok)
	}
	if got, ok := id.TokenString("role"); !ok || got != "reader" {
		t.Fatalf("TokenString = %q, %v", got, ok)
	}
	for _, name := range []string{"absent", "sub", "unknown"} {
		if raw, src, ok := id.RawClaim(name); ok || raw != nil || src != login.Missing {
			t.Errorf("RawClaim(%q) = %s, %v, %v", name, raw, src, ok)
		}
	}
}

func TestTokenStrings(t *testing.T) {
	i := logintest.New(t)
	i.Provider.TokenClaims = []string{"groups"}
	c := newClient(t, i.Config())

	for _, tc := range []struct {
		name   string
		claims map[string]any
		want   []string
		ok     bool
	}{
		{"valid array", map[string]any{"groups": []string{"team-a-admin", "team-b-member"}}, []string{"team-a-admin", "team-b-member"}, true},
		{"empty array", map[string]any{"groups": []string{}}, []string{}, true},
		{"missing", nil, nil, false},
		{"null claim", map[string]any{"groups": nil}, nil, false},
		{"scalar string", map[string]any{"groups": "team-a-admin"}, nil, false},
		{"number", map[string]any{"groups": 42}, nil, false},
		{"object", map[string]any{"groups": map[string]string{"a": "b"}}, nil, false},
		{"null element", map[string]any{"groups": []any{"team-a-admin", nil}}, nil, false},
		{"non-string element", map[string]any{"groups": []any{"team-a-admin", 7}}, nil, false},
		{"empty string element", map[string]any{"groups": []string{"team-a-admin", ""}}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, _, err := c.Finish(t.Context(), "test", begin(t, c, i, tc.claims))
			if err != nil {
				t.Fatal(err)
			}
			got, ok := res.Identity.TokenStrings("groups")
			if ok != tc.ok || !slices.Equal(got, tc.want) {
				t.Fatalf("TokenStrings() = (%v, %v), want (%v, %v)", got, ok, tc.want, tc.ok)
			}
			if ok && len(got) > 0 {
				got[0] = "mutated"
				again, ok2 := res.Identity.TokenStrings("groups")
				if !ok2 || again[0] == "mutated" {
					t.Fatal("TokenStrings returned aliased slice")
				}
			}
		})
	}
}

func TestClaimKeys(t *testing.T) {
	i := logintest.New(t)
	i.Provider.TokenClaims = []string{"roles"}
	c := newClient(t, i.Config())

	for _, tc := range []struct {
		name   string
		claims map[string]any
		want   []string
		ok     bool
	}{
		{"keys sorted", map[string]any{"roles": json.RawMessage(`{"oncall":{"7":"example.org"},"admin":{"7":"example.org"}}`)}, []string{"admin", "oncall"}, true},
		{"values other than null or false", map[string]any{"roles": json.RawMessage(`{"a":[1],"b":"x","c":2,"d":true,"e":{},"f":0,"g":"","h":[],"i":{"enabled":false}}`)}, []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}, true},
		{"repeated name", map[string]any{"roles": json.RawMessage(`{"admin":{},"oncall":{},"admin":{"7":"example.org"}}`)}, []string{"admin", "oncall"}, true},
		{"names match exactly", map[string]any{"roles": json.RawMessage(`{"admin":{},"Admin":{},"admin ":{},"\u00e9":{},"e\u0301":{}}`)}, []string{"Admin", "admin", "admin ", "e\u0301", "\u00e9"}, true},
		{"empty object", map[string]any{"roles": map[string]any{}}, []string{}, true},
		{"missing", nil, nil, false},
		{"null claim", map[string]any{"roles": nil}, nil, false},
		{"array", map[string]any{"roles": []string{"admin"}}, nil, false},
		{"string", map[string]any{"roles": "admin"}, nil, false},
		{"number", map[string]any{"roles": 42}, nil, false},
		{"boolean", map[string]any{"roles": true}, nil, false},
		{"empty name", map[string]any{"roles": map[string]any{"": map[string]any{}, "admin": map[string]any{}}}, nil, false},
		{"false value", map[string]any{"roles": json.RawMessage(`{"admin":false,"oncall":{"7":"example.org"}}`)}, nil, false},
		{"null value", map[string]any{"roles": json.RawMessage(`{"admin":null,"oncall":{"7":"example.org"}}`)}, nil, false},
		{"false value under a repeated name", map[string]any{"roles": json.RawMessage(`{"admin":false,"admin":{"7":"example.org"}}`)}, nil, false},
		{"repeated name ending in false", map[string]any{"roles": json.RawMessage(`{"admin":{},"admin":false}`)}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, _, err := c.Finish(t.Context(), "test", begin(t, c, i, tc.claims))
			if err != nil {
				t.Fatal(err)
			}
			got, ok := res.Identity.ClaimKeys("roles")
			if ok != tc.ok || !slices.Equal(got, tc.want) || (got == nil) != (tc.want == nil) {
				t.Fatalf("ClaimKeys() = (%#v, %v), want (%#v, %v)", got, ok, tc.want, tc.ok)
			}
		})
	}

	t.Run("claim without a verified source", func(t *testing.T) {
		var id login.Identity
		if got, ok := id.ClaimKeys("roles"); ok || got != nil {
			t.Fatalf("ClaimKeys() = (%#v, %v), want (nil, false)", got, ok)
		}
	})
}

func TestObjectClaimSelection(t *testing.T) {
	tokenRoles := map[string]any{"oncall": map[string]string{"7": "example.org"}, "admin": map[string]string{"7": "example.org"}}
	infoRoles := map[string]any{"viewer": map[string]string{"7": "example.org"}}
	overage := map[string]any{
		"_claim_names": map[string]string{"roles": "src1"},
		"_claim_sources": map[string]any{
			"src1": map[string]string{"endpoint": "https://directory.example/roles"},
		},
	}
	keys := func(t *testing.T, id login.Identity, want []string, source login.Source) {
		t.Helper()
		signed, ok := id.TokenKeys("roles")
		if source == login.IDToken {
			if !ok || !slices.Equal(signed, want) {
				t.Fatalf("TokenKeys = %v, %v, want %v", signed, ok, want)
			}
		} else if ok || signed != nil {
			t.Fatalf("TokenKeys accepted UserInfo roles: %v", signed)
		}
		if got, ok := id.ClaimKeys("roles"); !ok || !slices.Equal(got, want) || id.Source("roles") != source {
			t.Fatalf("ClaimKeys(roles) = (%v, %v) source=%v, want %v from %v", got, ok, id.Source("roles"), want, source)
		}
	}

	t.Run("id token first then userinfo fallback", func(t *testing.T) {
		i := logintest.New(t)
		i.Provider.TokenClaims = []string{"roles"}
		i.Provider.UserInfoClaims = []string{"roles"}
		i.SetUserInfo(map[string]any{"sub": "person-1", "roles": infoRoles})
		c := newClient(t, i.Config())

		res, _, err := c.Finish(t.Context(), "test", begin(t, c, i, map[string]any{"roles": tokenRoles}))
		if err != nil {
			t.Fatal(err)
		}
		keys(t, res.Identity, []string{"admin", "oncall"}, login.IDToken)

		res, _, err = c.Finish(t.Context(), "test", begin(t, c, i, nil))
		if err != nil {
			t.Fatal(err)
		}
		keys(t, res.Identity, []string{"viewer"}, login.UserInfo)
	})

	t.Run("userinfo only", func(t *testing.T) {
		i := logintest.New(t)
		i.Provider.UserInfoClaims = []string{"roles"}
		i.SetUserInfo(map[string]any{"sub": "person-1", "roles": infoRoles})
		c := newClient(t, i.Config())

		res, _, err := c.Finish(t.Context(), "test", begin(t, c, i, nil))
		if err != nil {
			t.Fatal(err)
		}
		keys(t, res.Identity, []string{"viewer"}, login.UserInfo)
	})

	t.Run("userinfo satisfies id token overage", func(t *testing.T) {
		i := logintest.New(t)
		i.Provider.TokenClaims = []string{"roles"}
		i.Provider.UserInfoClaims = []string{"roles"}
		i.SetUserInfo(map[string]any{"sub": "person-1", "roles": infoRoles})
		c := newClient(t, i.Config())

		res, _, err := c.Finish(t.Context(), "test", begin(t, c, i, overage))
		if err != nil {
			t.Fatal(err)
		}
		keys(t, res.Identity, []string{"viewer"}, login.UserInfo)
	})
}

func TestUserInfoClaims(t *testing.T) {
	t.Run("userinfo only without email lookup", func(t *testing.T) {
		i := logintest.New(t)
		i.Provider.UserInfoClaims = []string{"groups", "department"}
		i.SetUserInfo(map[string]any{
			"sub":        "person-1",
			"groups":     []string{"team-a-admin", "team-b-member"},
			"department": "platform",
			"extra":      "ignored",
		})
		c := newClient(t, i.Config())
		res, _, err := c.Finish(t.Context(), "test", begin(t, c, i, map[string]any{
			"email":          "user@example.org",
			"email_verified": true,
		}))
		if err != nil {
			t.Fatal(err)
		}
		id := res.Identity
		if groups, ok := id.ClaimStrings("groups"); !ok || !slices.Equal(groups, []string{"team-a-admin", "team-b-member"}) {
			t.Fatalf("ClaimStrings(groups) = (%v, %v)", groups, ok)
		}
		if id.Source("groups") != login.UserInfo {
			t.Fatalf("Source(groups) = %v, want UserInfo", id.Source("groups"))
		}
		if _, ok := id.TokenStrings("groups"); ok {
			t.Fatal("UserInfo groups satisfied TokenStrings")
		}
		if dept, ok := id.ClaimString("department"); !ok || dept != "platform" || id.Source("department") != login.UserInfo {
			t.Fatalf("ClaimString(department) = (%q, %v)", dept, ok)
		}
		if _, ok := id.TokenString("department"); ok {
			t.Fatal("UserInfo department satisfied TokenString")
		}
		if _, _, ok := id.RawClaim("extra"); ok {
			t.Fatal("unrequested UserInfo claim leaked")
		}
		if email, ok := id.VerifiedEmail(); !ok || email != "user@example.org" || id.Source("email") != login.IDToken {
			t.Fatal("ID token email clobbered by UserInfoClaims lookup")
		}
	})

	t.Run("token first then userinfo fallback", func(t *testing.T) {
		i := logintest.New(t)
		i.Provider.TokenClaims = []string{"groups"}
		i.Provider.UserInfoClaims = []string{"groups"}
		i.SetUserInfo(map[string]any{
			"sub":    "person-1",
			"groups": []string{"from-userinfo"},
		})
		cfg := i.Config()
		base := cfg.Transport
		var userInfoCalls atomic.Int32
		cfg.Transport = transport(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/userinfo" {
				userInfoCalls.Add(1)
			}
			return base.RoundTrip(r)
		})
		c := newClient(t, cfg)

		res, _, err := c.Finish(t.Context(), "test", begin(t, c, i, map[string]any{"groups": []string{"from-token"}}))
		if err != nil {
			t.Fatal(err)
		}
		if userInfoCalls.Load() != 0 {
			t.Fatalf("called UserInfo %d times when ID token already had groups", userInfoCalls.Load())
		}
		if groups, ok := res.Identity.TokenStrings("groups"); !ok || !slices.Equal(groups, []string{"from-token"}) {
			t.Fatalf("TokenStrings(groups) = (%v, %v)", groups, ok)
		}
		if groups, ok := res.Identity.ClaimStrings("groups"); !ok || !slices.Equal(groups, []string{"from-token"}) || res.Identity.Source("groups") != login.IDToken {
			t.Fatalf("ClaimStrings(groups) = (%v, %v) source=%v", groups, ok, res.Identity.Source("groups"))
		}

		res, _, err = c.Finish(t.Context(), "test", begin(t, c, i, nil))
		if err != nil {
			t.Fatal(err)
		}
		if userInfoCalls.Load() != 1 {
			t.Fatalf("UserInfo calls = %d, want 1", userInfoCalls.Load())
		}
		if groups, ok := res.Identity.ClaimStrings("groups"); !ok || !slices.Equal(groups, []string{"from-userinfo"}) || res.Identity.Source("groups") != login.UserInfo {
			t.Fatalf("fallback ClaimStrings(groups) = (%v, %v) source=%v", groups, ok, res.Identity.Source("groups"))
		}
		if _, ok := res.Identity.TokenStrings("groups"); ok {
			t.Fatal("fallback UserInfo claim satisfied TokenStrings")
		}
	})

	t.Run("single call for email and claims while preserving explicit false", func(t *testing.T) {
		i := logintest.New(t)
		i.Provider.UserInfo = login.WhenEmailMissing
		i.Provider.UserInfoClaims = []string{"groups"}
		i.SetUserInfo(map[string]any{
			"sub":            "person-1",
			"email":          "user@example.org",
			"email_verified": true,
			"groups":         []string{"team-a"},
		})
		cfg := i.Config()
		base := cfg.Transport
		var userInfoCalls atomic.Int32
		cfg.Transport = transport(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/userinfo" {
				userInfoCalls.Add(1)
			}
			return base.RoundTrip(r)
		})
		c := newClient(t, cfg)

		res, _, err := c.Finish(t.Context(), "test", begin(t, c, i, nil))
		if err != nil {
			t.Fatal(err)
		}
		if userInfoCalls.Load() != 1 {
			t.Fatalf("UserInfo calls = %d, want 1", userInfoCalls.Load())
		}
		if email, ok := res.Identity.VerifiedEmail(); !ok || email != "user@example.org" {
			t.Fatal("missing email from combined UserInfo lookup")
		}
		if groups, ok := res.Identity.ClaimStrings("groups"); !ok || !slices.Equal(groups, []string{"team-a"}) {
			t.Fatal("missing groups from combined UserInfo lookup")
		}

		res, _, err = c.Finish(t.Context(), "test", begin(t, c, i, map[string]any{"email": "user@example.org", "email_verified": false}))
		if err != nil {
			t.Fatal(err)
		}
		if res.Identity.EmailVerified == nil || *res.Identity.EmailVerified {
			t.Fatal("UserInfoClaims upgraded explicit false email_verified")
		}
		if groups, ok := res.Identity.ClaimStrings("groups"); !ok || !slices.Equal(groups, []string{"team-a"}) {
			t.Fatal("missing groups when email_verified was false")
		}
	})
}

func TestClaimOverage(t *testing.T) {
	overage := map[string]any{
		"_claim_names": map[string]string{"groups": "src1"},
		"_claim_sources": map[string]any{
			"src1": map[string]string{"endpoint": "https://directory.example/groups"},
		},
	}

	t.Run("id token overage fails with typed reason", func(t *testing.T) {
		i := logintest.New(t)
		i.Provider.TokenClaims = []string{"groups"}
		c := newClient(t, i.Config())

		_, clear, err := c.Finish(t.Context(), "test", begin(t, c, i, overage))
		if clear == nil || clear.MaxAge != -1 {
			t.Fatal("cookie not cleared")
		}
		var f *login.Failure
		if !errors.As(err, &f) || f.Kind != login.Denied || f.Stage != login.StageVerify || f.Reason != login.ReasonClaimOverage || f.Field != "groups" {
			t.Fatalf("got %v, want Denied verify claim_overage groups", err)
		}
	})

	t.Run("claim_sources without claim_names fails when requested claim missing", func(t *testing.T) {
		i := logintest.New(t)
		i.Provider.TokenClaims = []string{"groups"}
		c := newClient(t, i.Config())

		_, _, err := c.Finish(t.Context(), "test", begin(t, c, i, map[string]any{
			"_claim_sources": map[string]any{
				"src1": map[string]string{"endpoint": "https://directory.example/groups"},
			},
		}))
		var f *login.Failure
		if !errors.As(err, &f) || f.Kind != login.Denied || f.Stage != login.StageVerify || f.Reason != login.ReasonClaimOverage {
			t.Fatalf("got %v, want Denied verify claim_overage", err)
		}
	})

	t.Run("unrequested overaged claim is ignored", func(t *testing.T) {
		i := logintest.New(t)
		i.Provider.TokenClaims = []string{"hd"}
		c := newClient(t, i.Config())

		res, _, err := c.Finish(t.Context(), "test", begin(t, c, i, map[string]any{
			"hd":           "example.org",
			"_claim_names": map[string]string{"groups": "src1"},
			"_claim_sources": map[string]any{
				"src1": map[string]string{"endpoint": "https://directory.example/groups"},
			},
		}))
		if err != nil {
			t.Fatal(err)
		}
		if hd, ok := res.Identity.TokenString("hd"); !ok || hd != "example.org" {
			t.Fatal("lost hd claim")
		}
	})

	t.Run("userinfo can satisfy id token overage when configured", func(t *testing.T) {
		i := logintest.New(t)
		i.Provider.TokenClaims = []string{"groups"}
		i.Provider.UserInfoClaims = []string{"groups"}
		i.SetUserInfo(map[string]any{
			"sub":    "person-1",
			"groups": []string{"team-a-admin"},
		})
		c := newClient(t, i.Config())

		res, _, err := c.Finish(t.Context(), "test", begin(t, c, i, overage))
		if err != nil {
			t.Fatal(err)
		}
		if groups, ok := res.Identity.ClaimStrings("groups"); !ok || !slices.Equal(groups, []string{"team-a-admin"}) || res.Identity.Source("groups") != login.UserInfo {
			t.Fatalf("got (%v, %v) source=%v", groups, ok, res.Identity.Source("groups"))
		}
	})

	t.Run("userinfo omitting groups still fails id token overage", func(t *testing.T) {
		i := logintest.New(t)
		i.Provider.TokenClaims = []string{"groups"}
		i.Provider.UserInfoClaims = []string{"groups"}
		i.SetUserInfo(map[string]any{"sub": "person-1"})
		c := newClient(t, i.Config())

		_, _, err := c.Finish(t.Context(), "test", begin(t, c, i, overage))
		var f *login.Failure
		if !errors.As(err, &f) || f.Kind != login.Denied || f.Stage != login.StageVerify || f.Reason != login.ReasonClaimOverage || f.Field != "groups" {
			t.Fatalf("got %v, want Denied verify claim_overage groups", err)
		}
	})

	t.Run("userinfo overage fails with userinfo stage", func(t *testing.T) {
		i := logintest.New(t)
		i.Provider.UserInfoClaims = []string{"groups"}
		i.SetUserInfo(map[string]any{
			"sub":          "person-1",
			"_claim_names": map[string]string{"groups": "src1"},
			"_claim_sources": map[string]any{
				"src1": map[string]string{"endpoint": "https://directory.example/groups"},
			},
		})
		c := newClient(t, i.Config())

		_, _, err := c.Finish(t.Context(), "test", begin(t, c, i, nil))
		var f *login.Failure
		if !errors.As(err, &f) || f.Kind != login.Denied || f.Stage != login.StageUserInfo || f.Reason != login.ReasonClaimOverage || f.Field != "groups" {
			t.Fatalf("got %v, want Denied userinfo claim_overage groups", err)
		}
	})
}

func TestClaimGenerics(t *testing.T) {
	type roleMeta struct {
		Level int `json:"level"`
	}
	i := logintest.New(t)
	i.Provider.TokenClaims = []string{"meta", "tenant_id", "active", "null_claim", "counts"}
	i.Provider.UserInfoClaims = []string{"ui_meta"}
	i.SetUserInfo(map[string]any{
		"sub":     "person-1",
		"ui_meta": map[string]int{"level": 3},
	})
	c := newClient(t, i.Config())

	res, _, err := c.Finish(t.Context(), "test", begin(t, c, i, map[string]any{
		"meta":       map[string]int{"level": 2},
		"tenant_id":  42,
		"active":     true,
		"null_claim": nil,
		"counts":     map[string]int{"a": 1, "b": 2},
	}))
	if err != nil {
		t.Fatal(err)
	}
	id := res.Identity

	if m, ok := login.TokenClaim[roleMeta](id, "meta"); !ok || m.Level != 2 {
		t.Fatalf("TokenClaim(meta) = (%+v, %v)", m, ok)
	}
	if m, ok := login.Claim[roleMeta](id, "meta"); !ok || m.Level != 2 {
		t.Fatalf("Claim(meta) = (%+v, %v)", m, ok)
	}
	if tid, ok := login.TokenClaim[int64](id, "tenant_id"); !ok || tid != 42 {
		t.Fatalf("TokenClaim(tenant_id) = (%d, %v)", tid, ok)
	}
	if active, ok := login.TokenClaim[bool](id, "active"); !ok || !active {
		t.Fatalf("TokenClaim(active) = (%v, %v)", active, ok)
	}
	if counts, ok := login.Claim[map[string]int](id, "counts"); !ok || counts["a"] != 1 || counts["b"] != 2 {
		t.Fatalf("Claim(counts) = (%v, %v)", counts, ok)
	}
	if m, ok := login.Claim[roleMeta](id, "ui_meta"); !ok || m.Level != 3 {
		t.Fatalf("Claim(ui_meta) = (%+v, %v)", m, ok)
	}
	if _, ok := login.TokenClaim[roleMeta](id, "ui_meta"); ok {
		t.Fatal("UserInfo claim satisfied TokenClaim")
	}
	if _, ok := login.Claim[roleMeta](id, "missing"); ok {
		t.Fatal("missing claim succeeded")
	}
	if _, ok := login.Claim[roleMeta](id, "null_claim"); ok {
		t.Fatal("null claim succeeded")
	}
	if _, ok := login.Claim[string](id, "tenant_id"); ok {
		t.Fatal("mismatched type succeeded")
	}
	if _, ok := login.Claim[*roleMeta](id, "null_claim"); ok {
		t.Fatal("null pointer claim succeeded")
	}
}

func TestConfigClockAndLimits(t *testing.T) {
	i := logintest.New(t)
	now := time.Now()
	cfg := i.Config()
	cfg.Now = func() time.Time { return now }
	cfg.AttemptLifetime = 2 * time.Minute
	cfg.MaxPending = 2

	store, err := memory.NewAttempts(8)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Store = store
	c, err := login.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := login.Request{Method: http.MethodGet}
	first, err := c.Begin(t.Context(), "test", r)
	if err != nil {
		t.Fatal(err)
	}
	if first.Cookie.MaxAge != 120 {
		t.Fatalf("cookie MaxAge = %d, want 120", first.Cookie.MaxAge)
	}
	r.Cookies = append(r.Cookies, first.Cookie)
	second, err := c.Begin(t.Context(), "test", r)
	if err != nil {
		t.Fatal(err)
	}
	r.Cookies = append(r.Cookies, second.Cookie)
	_, err = c.Begin(t.Context(), "test", r)
	failure(t, err, login.Limited, login.ReasonTooManyAttempts)

	// Advance clock right to AttemptLifetime: attempt must be expired.
	u, err := url.Parse(i.Authorize(t, first.URL, nil))
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	_, _, err = c.Finish(t.Context(), "test", login.Request{
		Method:      http.MethodGet,
		RawQuery:    u.RawQuery,
		EscapedPath: u.EscapedPath(),
		Cookies:     []*http.Cookie{first.Cookie},
	})
	failure(t, err, login.Denied, login.ReasonStateInvalid)

	// iat ahead of injected clock beyond 1m skew is rejected.
	now = time.Now()
	cb := begin(t, c, i, map[string]any{"iat": now.Add(5 * time.Minute).Unix(), "exp": now.Add(10 * time.Minute).Unix()})
	_, _, err = c.Finish(t.Context(), "test", cb)
	failure(t, err, login.Denied, "")
}

func TestUserInfoBestEffort(t *testing.T) {
	cases := []struct {
		name           string
		idClaims       map[string]any
		allowStrFlag   bool
		userInfoClaims []string
		uiStatus       int
		uiBody         map[string]any
		uiRaw          string
		wantCalls      int
		wantKind       login.Kind
		wantReason     login.Reason
		wantEmail      string
		wantEmailSrc   login.Source
		wantVerified   bool
		wantFlagNil    bool
		wantFlagSrc    login.Source
		wantName       string
		wantPicture    string
		wantGroups     []string
	}{
		{
			name:         "missing email filled verified",
			idClaims:     map[string]any{"sub": "u1"},
			uiBody:       map[string]any{"sub": "u1", "email": "u1@example.org", "email_verified": true},
			wantCalls:    1,
			wantEmail:    "u1@example.org",
			wantEmailSrc: login.UserInfo,
			wantVerified: true,
			wantFlagSrc:  login.UserInfo,
		},
		{
			name:         "missing email filled unverified",
			idClaims:     map[string]any{"sub": "u1"},
			uiBody:       map[string]any{"sub": "u1", "email": "u1@example.org"},
			wantCalls:    1,
			wantEmail:    "u1@example.org",
			wantEmailSrc: login.UserInfo,
			wantFlagNil:  true,
		},
		{
			name:         "missing email filled false",
			idClaims:     map[string]any{"sub": "u1"},
			uiBody:       map[string]any{"sub": "u1", "email": "u1@example.org", "email_verified": false},
			wantCalls:    1,
			wantEmail:    "u1@example.org",
			wantEmailSrc: login.UserInfo,
			wantFlagSrc:  login.UserInfo,
		},
		{
			name:           "missing email absent in userinfo still reads groups",
			idClaims:       map[string]any{"sub": "u1"},
			userInfoClaims: []string{"groups"},
			uiBody:         map[string]any{"sub": "u1", "groups": []string{"ops"}},
			wantCalls:      1,
			wantEmailSrc:   login.Missing,
			wantFlagNil:    true,
			wantGroups:     []string{"ops"},
		},
		{
			name:         "blank email in both stays empty",
			idClaims:     map[string]any{"sub": "u1", "email": ""},
			uiBody:       map[string]any{"sub": "u1", "email": "   ", "email_verified": true},
			wantCalls:    1,
			wantEmailSrc: login.Missing,
			wantFlagNil:  true,
		},
		{
			name:         "null email in userinfo stays empty",
			idClaims:     map[string]any{"sub": "u1"},
			uiBody:       map[string]any{"sub": "u1", "email": nil},
			wantCalls:    1,
			wantEmailSrc: login.Missing,
			wantFlagNil:  true,
		},
		{
			name:         "token email verified by userinfo",
			idClaims:     map[string]any{"sub": "u1", "email": "u1@example.org"},
			uiBody:       map[string]any{"sub": "u1", "email": "u1@example.org", "email_verified": true},
			wantCalls:    1,
			wantEmail:    "u1@example.org",
			wantEmailSrc: login.UserInfo,
			wantVerified: true,
			wantFlagSrc:  login.UserInfo,
		},
		{
			name:         "token email kept unverified when userinfo omits flag",
			idClaims:     map[string]any{"sub": "u1", "email": "u1@example.org"},
			uiBody:       map[string]any{"sub": "u1", "email": "u1@example.org"},
			wantCalls:    1,
			wantEmail:    "u1@example.org",
			wantEmailSrc: login.UserInfo,
			wantFlagNil:  true,
		},
		{
			name:         "token email kept unverified when userinfo omits email",
			idClaims:     map[string]any{"sub": "u1", "email": "u1@example.org"},
			uiBody:       map[string]any{"sub": "u1", "email_verified": true},
			wantCalls:    1,
			wantEmail:    "u1@example.org",
			wantEmailSrc: login.IDToken,
			wantFlagNil:  true,
		},
		{
			name:         "token email kept unverified on mismatch",
			idClaims:     map[string]any{"sub": "u1", "email": "u1@example.org"},
			uiBody:       map[string]any{"sub": "u1", "email": "other@example.org", "email_verified": true},
			wantCalls:    1,
			wantEmail:    "u1@example.org",
			wantEmailSrc: login.IDToken,
			wantFlagNil:  true,
		},
		{
			name:         "explicit false skips userinfo",
			idClaims:     map[string]any{"sub": "u1", "email": "u1@example.org", "email_verified": false},
			wantCalls:    0,
			wantEmail:    "u1@example.org",
			wantEmailSrc: login.IDToken,
			wantFlagSrc:  login.IDToken,
		},
		{
			name:       "subject mismatch still denied",
			idClaims:   map[string]any{"sub": "u1"},
			uiBody:     map[string]any{"sub": "u2", "email": "u1@example.org", "email_verified": true},
			wantCalls:  1,
			wantKind:   login.Denied,
			wantReason: login.ReasonSubjectMismatch,
		},
		{
			name:       "http 500 still unavailable",
			idClaims:   map[string]any{"sub": "u1"},
			uiStatus:   http.StatusInternalServerError,
			wantCalls:  1,
			wantKind:   login.Unavailable,
			wantReason: login.ReasonProviderUnavailable,
		},
		{
			name:       "malformed json still invalid_response",
			idClaims:   map[string]any{"sub": "u1"},
			uiRaw:      "{not-json",
			wantCalls:  1,
			wantKind:   login.Denied,
			wantReason: login.ReasonInvalidResponse,
		},
		{
			name:       "wrong email type still invalid_response",
			idClaims:   map[string]any{"sub": "u1"},
			uiBody:     map[string]any{"sub": "u1", "email": 123},
			wantCalls:  1,
			wantKind:   login.Denied,
			wantReason: login.ReasonInvalidResponse,
		},
		{
			name:         "string email_verified accepted when enabled",
			idClaims:     map[string]any{"sub": "u1"},
			allowStrFlag: true,
			uiBody:       map[string]any{"sub": "u1", "email": "u1@example.org", "email_verified": "true"},
			wantCalls:    1,
			wantEmail:    "u1@example.org",
			wantEmailSrc: login.UserInfo,
			wantVerified: true,
			wantFlagSrc:  login.UserInfo,
		},
		{
			name:         "name and picture filled when email absent in userinfo",
			idClaims:     map[string]any{"sub": "u1"},
			uiBody:       map[string]any{"sub": "u1", "name": "Ada", "picture": "https://cdn.example/ada.png"},
			wantCalls:    1,
			wantEmailSrc: login.Missing,
			wantFlagNil:  true,
			wantName:     "Ada",
			wantPicture:  "https://cdn.example/ada.png",
		},
		{
			name:         "whitespace token email filled verified from userinfo",
			idClaims:     map[string]any{"sub": "u1", "email": "   "},
			uiBody:       map[string]any{"sub": "u1", "email": "u1@example.org", "email_verified": true},
			wantCalls:    1,
			wantEmail:    "u1@example.org",
			wantEmailSrc: login.UserInfo,
			wantVerified: true,
			wantFlagSrc:  login.UserInfo,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			i := logintest.New(t)
			if tc.uiBody != nil {
				i.SetUserInfo(tc.uiBody)
			}
			cfg := i.Config()
			cfg.Providers[0].UserInfo = login.UserInfoBestEffort
			cfg.Providers[0].AllowStringEmailVerified = tc.allowStrFlag
			cfg.Providers[0].UserInfoClaims = tc.userInfoClaims
			base := cfg.Transport
			var calls atomic.Int32
			cfg.Transport = transport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/userinfo" {
					calls.Add(1)
					if tc.uiStatus != 0 {
						return &http.Response{
							StatusCode: tc.uiStatus,
							Header:     http.Header{"Content-Type": {"application/json"}},
							Body:       io.NopCloser(strings.NewReader(`{}`)),
							Request:    r,
						}, nil
					}
					if tc.uiRaw != "" {
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     http.Header{"Content-Type": {"application/json"}},
							Body:       io.NopCloser(strings.NewReader(tc.uiRaw)),
							Request:    r,
						}, nil
					}
				}
				return base.RoundTrip(r)
			})
			c := newClient(t, cfg)
			res, _, err := c.Finish(t.Context(), "test", begin(t, c, i, tc.idClaims))
			if int(calls.Load()) != tc.wantCalls {
				t.Fatalf("userinfo calls = %d, want %d", calls.Load(), tc.wantCalls)
			}
			if tc.wantKind != "" {
				failure(t, err, tc.wantKind, tc.wantReason)
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			id := res.Identity
			if id.Email != tc.wantEmail || id.Source("email") != tc.wantEmailSrc {
				t.Fatalf("email=(%q src=%v), want (%q src=%v)", id.Email, id.Source("email"), tc.wantEmail, tc.wantEmailSrc)
			}
			_, verified := id.VerifiedEmail()
			if verified != tc.wantVerified {
				t.Fatalf("VerifiedEmail()=%v, want %v", verified, tc.wantVerified)
			}
			if tc.wantFlagNil && id.EmailVerified != nil {
				t.Fatalf("EmailVerified=%v, want nil", *id.EmailVerified)
			}
			if id.Source("email_verified") != tc.wantFlagSrc {
				t.Fatalf("Source(email_verified)=%v, want %v", id.Source("email_verified"), tc.wantFlagSrc)
			}
			if tc.wantName != "" && id.Name != tc.wantName {
				t.Fatalf("Name=%q, want %q", id.Name, tc.wantName)
			}
			if tc.wantPicture != "" && id.Picture != tc.wantPicture {
				t.Fatalf("Picture=%q, want %q", id.Picture, tc.wantPicture)
			}
			if tc.wantGroups != nil {
				gotGroups, ok := id.ClaimStrings("groups")
				if !ok || !slices.Equal(gotGroups, tc.wantGroups) {
					t.Fatalf("groups=(%q ok=%v), want %q", gotGroups, ok, tc.wantGroups)
				}
			}
		})
	}
}

func TestProfileClaimConsistency(t *testing.T) {
	t.Run("email_verified replaced by userinfo clears stale token claim", func(t *testing.T) {
		for _, mode := range []login.UserInfoMode{login.WhenEmailOrVerificationMissing, login.UserInfoBestEffort} {
			t.Run(modeName(mode), func(t *testing.T) {
				i := logintest.New(t)
				i.SetUserInfo(map[string]any{"sub": "u1", "email": "u1@example.org", "email_verified": false})
				cfg := i.Config()
				cfg.Providers[0].UserInfo = mode
				cfg.Providers[0].TokenClaims = []string{"email_verified"}
				c := newClient(t, cfg)
				res, _, err := c.Finish(t.Context(), "test", begin(t, c, i, map[string]any{"sub": "u1", "email_verified": true}))
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				id := res.Identity
				if id.Email != "u1@example.org" {
					t.Fatalf("Email=%q, want u1@example.org", id.Email)
				}
				if id.EmailVerified == nil || *id.EmailVerified {
					t.Fatalf("EmailVerified=%v, want false", id.EmailVerified)
				}
				if id.Source("email_verified") != login.UserInfo {
					t.Fatalf("Source(email_verified)=%v, want UserInfo", id.Source("email_verified"))
				}
				if got, ok := login.Claim[bool](id, "email_verified"); ok || got {
					t.Fatalf("Claim[bool](email_verified)=(%v, %v), want (false, false)", got, ok)
				}
				if raw, _, present := id.RawClaim("email_verified"); present {
					t.Fatalf("stale RawClaim(email_verified) present: %s", raw)
				}
				if _, ok := id.VerifiedEmail(); ok {
					t.Fatal("VerifiedEmail() succeeded, want unverified")
				}
			})
		}
	})

	t.Run("best effort fallback keeps token email and clears email_verified", func(t *testing.T) {
		i := logintest.New(t)
		i.SetUserInfo(map[string]any{"sub": "u1", "email": "other@example.org", "email_verified": true})
		cfg := i.Config()
		cfg.Providers[0].UserInfo = login.UserInfoBestEffort
		cfg.Providers[0].TokenClaims = []string{"email", "email_verified"}
		c := newClient(t, cfg)
		res, _, err := c.Finish(t.Context(), "test", begin(t, c, i, map[string]any{"sub": "u1", "email": "u1@example.org"}))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		id := res.Identity
		if id.Email != "u1@example.org" || id.Source("email") != login.IDToken {
			t.Fatalf("email=(%q src=%v), want (u1@example.org IDToken)", id.Email, id.Source("email"))
		}
		if got, ok := id.ClaimString("email"); !ok || got != "u1@example.org" {
			t.Fatalf("ClaimString(email)=(%q, %v), want (u1@example.org, true)", got, ok)
		}
		if id.EmailVerified != nil || id.Source("email_verified") != login.Missing {
			t.Fatalf("EmailVerified=%v src=%v, want nil/Missing", id.EmailVerified, id.Source("email_verified"))
		}
		if raw, _, present := id.RawClaim("email_verified"); present {
			t.Fatalf("RawClaim(email_verified) present: %s", raw)
		}
	})

	t.Run("userinfo name exposed via ClaimString when requested", func(t *testing.T) {
		for _, mode := range []login.UserInfoMode{login.WhenEmailMissing, login.UserInfoBestEffort} {
			t.Run(modeName(mode), func(t *testing.T) {
				i := logintest.New(t)
				i.SetUserInfo(map[string]any{"sub": "u1", "email": "u1@example.org", "email_verified": true, "name": "Ada"})
				cfg := i.Config()
				cfg.Providers[0].UserInfo = mode
				cfg.Providers[0].UserInfoClaims = []string{"name"}
				c := newClient(t, cfg)
				res, _, err := c.Finish(t.Context(), "test", begin(t, c, i, map[string]any{"sub": "u1"}))
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				id := res.Identity
				if id.Name != "Ada" || id.Source("name") != login.UserInfo {
					t.Fatalf("name=(%q src=%v), want (Ada UserInfo)", id.Name, id.Source("name"))
				}
				if got, ok := id.ClaimString("name"); !ok || got != "Ada" {
					t.Fatalf("ClaimString(name)=(%q, %v), want (Ada, true)", got, ok)
				}
			})
		}
	})

	t.Run("token name not overwritten by userinfo claim", func(t *testing.T) {
		for _, mode := range []login.UserInfoMode{login.WhenEmailMissing, login.UserInfoBestEffort} {
			t.Run(modeName(mode), func(t *testing.T) {
				i := logintest.New(t)
				i.SetUserInfo(map[string]any{"sub": "u1", "email": "u1@example.org", "email_verified": true, "name": "Ada"})
				cfg := i.Config()
				cfg.Providers[0].UserInfo = mode
				cfg.Providers[0].UserInfoClaims = []string{"name"}
				c := newClient(t, cfg)
				res, _, err := c.Finish(t.Context(), "test", begin(t, c, i, map[string]any{"sub": "u1", "name": "TokenAda"}))
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				id := res.Identity
				if id.Name != "TokenAda" || id.Source("name") != login.IDToken {
					t.Fatalf("name=(%q src=%v), want (TokenAda IDToken)", id.Name, id.Source("name"))
				}
				if got, ok := id.ClaimString("name"); ok || got != "" {
					t.Fatalf("ClaimString(name)=(%q, %v), want (\"\", false)", got, ok)
				}
			})
		}
	})
}

func modeName(m login.UserInfoMode) string {
	switch m {
	case login.WhenEmailMissing:
		return "WhenEmailMissing"
	case login.WhenEmailOrVerificationMissing:
		return "WhenEmailOrVerificationMissing"
	case login.UserInfoBestEffort:
		return "UserInfoBestEffort"
	default:
		return "other"
	}
}
