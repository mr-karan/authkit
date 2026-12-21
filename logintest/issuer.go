// Package logintest provides a loopback TLS identity provider for application
// integration tests. It signs synthetic identities and must only be used in tests.
package logintest

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/coreos/go-oidc/v3/oidc/oidctest"
	"github.com/go-jose/go-jose/v4"
	"github.com/mr-karan/authkit/login"
	"golang.org/x/oauth2"
)

type grant struct {
	challenge, redirect, client string
	claims                      map[string]any
}

// Issuer is a test server with one signing key. Use Server.Client().Transport
// to trust its certificate. Configure the provider before constructing a client.
type Issuer struct {
	Server    *httptest.Server
	Provider  login.Provider
	mu        sync.Mutex
	key       jose.JSONWebKey
	codes     map[string]grant
	userInfo  map[string]any
	exchanges atomic.Int64
}

// New starts a test issuer for a single public client. The server shuts down
// automatically during test cleanup.
func New(t testing.TB) *Issuer {
	t.Helper()
	i := &Issuer{codes: make(map[string]grant), key: signingKey(t, oidc.RS256)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", i.discovery)
	mux.HandleFunc("POST /token", i.exchange)
	mux.HandleFunc("GET /keys", i.keys)
	mux.HandleFunc("GET /userinfo", i.info)
	i.Server = httptest.NewTLSServer(mux)
	t.Cleanup(i.Server.Close)
	i.Provider = login.Provider{
		Key:          "test",
		Issuer:       i.Server.URL,
		ClientID:     "test-client",
		Auth:         login.PublicClient(),
		CallbackURL:  "https://app.example/callback",
		ReturnPrefix: "/",
		Fallback:     "/",
		Scopes:       []string{"email", "profile"},
	}
	return i
}

// Config constructs a single-provider configuration using the TLS test transport.
// Set Store before calling login.New.
func (i *Issuer) Config() login.Config {
	i.mu.Lock()
	defer i.mu.Unlock()
	return login.Config{CookiePrefix: "test", Providers: []login.Provider{i.Provider}, Transport: i.Server.Client().Transport}
}

// SetAlgorithm generates a fresh signing key and configures Provider to
// accept alg. Call it before creating the client. The default is RS256.
func (i *Issuer) SetAlgorithm(t testing.TB, alg string) {
	t.Helper()
	i.mu.Lock()
	defer i.mu.Unlock()
	i.key = signingKey(t, alg)
	i.Provider.SigningAlgorithms = []string{alg}
}

// Rotate replaces the signing key without changing the algorithm.
func (i *Issuer) Rotate(t testing.TB) {
	t.Helper()
	i.mu.Lock()
	defer i.mu.Unlock()
	i.key = signingKey(t, i.key.Algorithm)
}

func signingKey(t testing.TB, alg string) jose.JSONWebKey {
	t.Helper()
	key := jose.JSONWebKey{KeyID: rand.Text(), Algorithm: alg, Use: "sig"}
	var err error
	switch alg {
	case oidc.RS256, oidc.PS256:
		key.Key, err = rsa.GenerateKey(rand.Reader, 2048)
	case oidc.ES256:
		key.Key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case oidc.ES384:
		key.Key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case oidc.EdDSA:
		_, key.Key, err = ed25519.GenerateKey(rand.Reader)
	default:
		t.Fatalf("unsupported signing algorithm %q", alg)
	}
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// SetUserInfo sets the claims served by the optional UserInfo endpoint.
func (i *Issuer) SetUserInfo(claims map[string]any) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.userInfo = maps.Clone(claims)
}

// Exchanges counts requests to the token endpoint, including rejected requests.
func (i *Issuer) Exchanges() int64 { return i.exchanges.Load() }

// Authorize replaces the browser consent step. Pass the start response's
// Location header. The returned URL is ready for the application's callback.
// Overrides may replace any default claim, including nonce, aud, iss and exp.
func (i *Issuer) Authorize(t testing.TB, location string, overrides map[string]any) string {
	t.Helper()
	u, err := url.Parse(location)
	if err != nil {
		t.Fatal("invalid authorization URL")
	}
	q := u.Query()
	if !strings.HasPrefix(location, i.Server.URL+"/authorize?") ||
		q.Get("response_type") != "code" ||
		q.Get("code_challenge_method") != "S256" ||
		q.Get("code_challenge") == "" ||
		q.Get("nonce") == "" ||
		q.Get("state") == "" ||
		q.Get("client_id") != i.Provider.ClientID ||
		q.Get("redirect_uri") != i.Provider.CallbackURL {
		t.Fatal("unexpected authorization request")
	}
	now := time.Now()
	claims := map[string]any{
		"iss":   i.Server.URL,
		"sub":   "person-1",
		"aud":   i.Provider.ClientID,
		"nonce": q.Get("nonce"),
		"iat":   now.Unix(),
		"exp":   now.Add(time.Minute).Unix(),
	}
	maps.Copy(claims, overrides)
	code := rand.Text()
	i.mu.Lock()
	i.codes[code] = grant{q.Get("code_challenge"), q.Get("redirect_uri"), q.Get("client_id"), claims}
	i.mu.Unlock()
	return i.Provider.CallbackURL + "?" + url.Values{"code": {code}, "state": {q.Get("state")}, "iss": {i.Server.URL}}.Encode()
}

func respond(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (i *Issuer) discovery(w http.ResponseWriter, _ *http.Request) {
	i.mu.Lock()
	alg := i.key.Algorithm
	i.mu.Unlock()
	base := i.Server.URL
	respond(w, map[string]any{
		"issuer":                                base,
		"authorization_endpoint":                base + "/authorize",
		"token_endpoint":                        base + "/token",
		"jwks_uri":                              base + "/keys",
		"userinfo_endpoint":                     base + "/userinfo",
		"id_token_signing_alg_values_supported": []string{alg},
		"authorization_response_iss_parameter_supported": true,
	})
}

func (i *Issuer) keys(w http.ResponseWriter, _ *http.Request) {
	i.mu.Lock()
	public := i.key.Public()
	i.mu.Unlock()
	respond(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{public}})
}

func (i *Issuer) info(w http.ResponseWriter, _ *http.Request) {
	i.mu.Lock()
	defer i.mu.Unlock()
	respond(w, i.userInfo)
}

func (i *Issuer) exchange(w http.ResponseWriter, r *http.Request) {
	i.exchanges.Add(1)
	code := r.PostFormValue("code")
	i.mu.Lock()
	g, ok := i.codes[code]
	delete(i.codes, code)
	key := i.key
	i.mu.Unlock()
	client, _, basic := r.BasicAuth()
	if !basic {
		client = r.PostFormValue("client_id")
	}
	if !ok ||
		client != g.client ||
		r.PostFormValue("redirect_uri") != g.redirect ||
		r.PostFormValue("grant_type") != "authorization_code" ||
		oauth2.S256ChallengeFromVerifier(r.PostFormValue("code_verifier")) != g.challenge {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		respond(w, map[string]string{"error": "invalid_grant"})
		return
	}
	raw, err := json.Marshal(g.claims)
	if err != nil {
		http.Error(w, "invalid fixture", 500)
		return
	}
	signed := oidctest.SignIDToken(key.Key, key.KeyID, key.Algorithm, string(raw))
	respond(w, map[string]any{"access_token": rand.Text(), "token_type": "Bearer", "id_token": signed})
}
