package login

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Config is read once by New. Transport can supply custom TLS roots. It must
// be safe for concurrent use. Timeout defaults to ten seconds per provider flow.
// Set LazyDiscovery to allow New to succeed while an issuer is temporarily
// unreachable. Begin and Finish then share one discovery request per provider.
// Canceling a caller stops its wait while discovery continues until Timeout.
//
// CookiePrefix reserves only __Host-<CookiePrefix>-oidc-* cookies (and
// dev-<CookiePrefix>-oidc-* when AllowLoopbackHTTP is enabled). Applications
// may safely use __Host-<CookiePrefix>-session for their own session cookie.
type Config struct {
	Store             AttemptStore // required, shared by all providers
	CookiePrefix      string
	Providers         []Provider
	Transport         http.RoundTripper
	Timeout           time.Duration
	AllowLoopbackHTTP bool             // development only
	LazyDiscovery     bool             // defer discovery until first Begin or Finish
	Now               func() time.Time // defaults to time.Now
	AttemptLifetime   time.Duration    // default 5m; allowed range 30s to 1h
	MaxPending        int              // default 4; allowed range 1 to 32
}

// Auth describes how the client authenticates at the token endpoint.
// The zero value is invalid. Secrets are deliberately unexported.
type Auth struct {
	mode   string
	secret string
}

func (Auth) String() string { return "[redacted]" }

func (Auth) GoString() string { return "[redacted]" }

func (Auth) LogValue() slog.Value { return slog.StringValue("[redacted]") }

// PublicClient explicitly selects a client without a secret.
func PublicClient() Auth { return Auth{mode: "none"} }

// ClientSecretBasic sends confidential client credentials using HTTP Basic.
func ClientSecretBasic(secret string) Auth { return Auth{"client_secret_basic", secret} }

// ClientSecretPost sends confidential client credentials in the token request body.
func ClientSecretPost(secret string) Auth { return Auth{"client_secret_post", secret} }

// Provider describes one trusted registration. Issuer and CallbackURL are exact
// URLs. LocalCallbackPath is only needed if a proxy rewrites the callback path.
// SigningAlgorithms defaults to RS256. It also accepts ES256, ES384, PS256 and EdDSA.
type Provider struct {
	Key, Issuer, ClientID               string
	Auth                                Auth
	CallbackURL, LocalCallbackPath      string
	ReturnPrefix, Fallback              string
	Scopes                              []string
	SigningAlgorithms, TrustedAudiences []string
	TokenClaims                         []string // additional ID token fields to expose, e.g. hd
	UserInfoClaims                      []string // additional UserInfo fields to expose when absent from the ID token, e.g. groups
	UserInfo                            UserInfoMode
	AllowStringEmailVerified            bool
}

type discoveredState struct {
	responseIssuer bool
	fingerprint    [32]byte
	oauth          *oauth2.Config
	provider       *oidc.Provider
	verifier       *oidc.IDTokenVerifier
}

type discoveryAttempt struct {
	done  chan struct{}
	state *discoveredState
	err   error
}

type provider struct {
	Provider
	secure        bool
	allowLoopback bool
	timeout       time.Duration
	transport     http.RoundTripper
	clock         func() time.Time
	state         atomic.Pointer[discoveredState]
	discoverMu    sync.Mutex
	inflight      *discoveryAttempt
}

var label = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$`)

func endpoint(raw string, dev bool) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.ContainsAny(raw, "#\\") {
		return nil, false
	}
	for _, r := range u.Hostname() {
		if r < 33 || r > 126 {
			return nil, false
		}
	}
	if port := u.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil || port[0] == '0' {
			return nil, false
		}
	}
	local := dev && u.Scheme == "http" && slices.Contains([]string{"localhost", "127.0.0.1", "::1"}, u.Hostname())
	return u, u.Scheme == "https" || local
}

func spaceOrControl(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }

func cleanPath(s string) bool {
	if !strings.HasPrefix(s, "/") ||
		strings.HasPrefix(s, "//") ||
		strings.ContainsAny(s, "?#%\\") ||
		strings.IndexFunc(s, spaceOrControl) >= 0 {
		return false
	}
	return s == "/" || path.Clean(s) == strings.TrimSuffix(s, "/")
}

func (p *provider) destination(raw string) string {
	return ReturnPath(p.ReturnPrefix, p.Fallback, raw)
}

// ReturnPath returns raw if it is a safe local destination inside prefix,
// and fallback otherwise. A safe destination is a clean absolute path with an
// optional query and at most 2048 bytes. It refuses absolute and
// scheme-relative URLs, backslashes, control characters, dot segments and
// non-canonical percent-encoding, such as an encoded slash or "%61". The path must equal prefix or continue it at a
// segment boundary. The fragment is dropped. Use "/" as prefix to allow any
// local path. Providers apply the same check to the next query field.
func ReturnPath(prefix, fallback, raw string) string {
	if len(raw) > 2048 || strings.ContainsAny(raw, "\\") || strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		return fallback
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.HasPrefix(raw, "/") || u.IsAbs() || u.Host != "" || u.User != nil ||
		!cleanPath(u.Path) || u.RawPath != "" {
		return fallback
	}
	prefix = strings.TrimSuffix(prefix, "/")
	if u.Path != prefix && !strings.HasPrefix(u.Path, prefix+"/") {
		return fallback
	}
	query, err := url.QueryUnescape(u.RawQuery)
	if err != nil || strings.IndexFunc(query, unicode.IsControl) >= 0 || strings.Contains(query, "\\") {
		return fallback
	}
	return u.RequestURI()
}

func (p *provider) validate(dev bool) string {
	u, ok := endpoint(p.Issuer, dev)
	if !ok || u.RawQuery != "" || u.ForceQuery {
		return "Issuer"
	}
	if strings.TrimSpace(p.ClientID) == "" {
		return "ClientID"
	}
	if p.Auth.mode == "" || p.Auth.mode != "none" && p.Auth.secret == "" {
		return "Auth"
	}
	u, ok = endpoint(p.CallbackURL, dev)
	if !ok || u.RawQuery != "" || u.ForceQuery || !cleanPath(u.EscapedPath()) {
		return "CallbackURL"
	}
	p.secure = u.Scheme == "https"
	if p.LocalCallbackPath == "" {
		p.LocalCallbackPath = u.Path
	}
	if !cleanPath(p.LocalCallbackPath) {
		return "LocalCallbackPath"
	}
	if !cleanPath(p.ReturnPrefix) {
		return "ReturnPrefix"
	}
	if p.Fallback == "" || ReturnPath(p.ReturnPrefix, "", p.Fallback) != p.Fallback {
		return "Fallback"
	}
	if p.UserInfo > UserInfoBestEffort {
		return "UserInfo"
	}
	if len(p.SigningAlgorithms) == 0 {
		p.SigningAlgorithms = []string{oidc.RS256}
	}
	for _, alg := range p.SigningAlgorithms {
		switch alg {
		case oidc.RS256, oidc.ES256, oidc.ES384, oidc.PS256, oidc.EdDSA:
		default:
			return "SigningAlgorithms"
		}
	}
	for _, s := range p.Scopes {
		if s == "" || strings.IndexFunc(s, unicode.IsSpace) >= 0 {
			return "Scopes"
		}
	}
	for _, aud := range p.TrustedAudiences {
		if aud == "" {
			return "TrustedAudiences"
		}
	}
	for _, name := range p.UserInfoClaims {
		if name == "" || strings.IndexFunc(name, spaceOrControl) >= 0 || reservedUserInfoClaim(name) {
			return "UserInfoClaims"
		}
	}
	return ""
}

func reservedUserInfoClaim(name string) bool {
	switch name {
	case "iss", "sub", "email", "email_verified", "_claim_names", "_claim_sources":
		return true
	}
	return false
}

func invalid(key, field string) *Failure {
	return &Failure{Kind: Misconfigured, Stage: StageConfig, Reason: ReasonInvalidConfig, Provider: key, Field: field}
}

// New validates every registration before discovering providers. Unless
// Config.LazyDiscovery is set, it discovers every provider eagerly and returns
// no partial client if discovery fails. Reconstruct the client to reload config.
func New(ctx context.Context, cfg Config) (*Client, error) {
	if cfg.Store == nil {
		return nil, invalid("", "Store")
	}
	if !label.MatchString(cfg.CookiePrefix) {
		return nil, invalid("", "CookiePrefix")
	}
	if len(cfg.Providers) == 0 {
		return nil, invalid("", "Providers")
	}
	if cfg.Timeout < 0 {
		return nil, invalid("", "Timeout")
	}
	cfg.Timeout = cmp.Or(cfg.Timeout, 10*time.Second)
	cfg.AttemptLifetime = cmp.Or(cfg.AttemptLifetime, defaultLifetime)
	if cfg.AttemptLifetime < 30*time.Second || cfg.AttemptLifetime > time.Hour {
		return nil, invalid("", "AttemptLifetime")
	}
	cfg.MaxPending = cmp.Or(cfg.MaxPending, defaultMaxPending)
	if cfg.MaxPending < 1 || cfg.MaxPending > 32 {
		return nil, invalid("", "MaxPending")
	}
	clock := cfg.Now
	if clock == nil {
		clock = time.Now
	}
	if cfg.Transport == nil {
		cfg.Transport = http.DefaultTransport
	}
	c := &Client{
		prefix:          "__Host-" + cfg.CookiePrefix + "-oidc-",
		store:           cfg.Store,
		providers:       make(map[string]*provider),
		clock:           clock,
		attemptLifetime: cfg.AttemptLifetime,
		maxPending:      cfg.MaxPending,
	}
	urls, paths := map[string]bool{}, map[string]bool{}
	for _, reg := range cfg.Providers {
		if !label.MatchString(reg.Key) || c.HasProvider(reg.Key) {
			return nil, invalid("", "Key")
		}
		reg.SigningAlgorithms = slices.Clone(reg.SigningAlgorithms)
		reg.TrustedAudiences = slices.Clone(reg.TrustedAudiences)
		reg.TokenClaims = slices.Clone(reg.TokenClaims)
		reg.UserInfoClaims = slices.Clone(reg.UserInfoClaims)
		reg.Scopes = slices.Clone(reg.Scopes)
		p := &provider{
			Provider:      reg,
			allowLoopback: cfg.AllowLoopbackHTTP,
			timeout:       cfg.Timeout,
			transport:     cfg.Transport,
			clock:         c.clock,
		}
		if field := p.validate(cfg.AllowLoopbackHTTP); field != "" {
			return nil, invalid(reg.Key, field)
		}
		if urls[p.CallbackURL] || paths[p.LocalCallbackPath] {
			return nil, invalid(p.Key, "CallbackURL")
		}
		urls[p.CallbackURL], paths[p.LocalCallbackPath] = true, true
		c.providers[p.Key] = p
	}
	if !cfg.LazyDiscovery {
		for _, reg := range cfg.Providers {
			if _, err := c.providers[reg.Key].ready(ctx); err != nil {
				return nil, err
			}
		}
	}
	return c, nil
}

func (p *provider) ready(ctx context.Context) (*discoveredState, error) {
	if s := p.state.Load(); s != nil {
		return s, nil
	}
	p.discoverMu.Lock()
	if s := p.state.Load(); s != nil {
		p.discoverMu.Unlock()
		return s, nil
	}
	in := p.inflight
	if in == nil {
		in = &discoveryAttempt{done: make(chan struct{})}
		p.inflight = in
		// The provider timeout bounds discovery even if every caller leaves.
		go p.runDiscovery(context.WithoutCancel(ctx), in)
	}
	p.discoverMu.Unlock()

	select {
	case <-in.done:
		return in.state, in.err
	case <-ctx.Done():
		f := p.fail(Unavailable, StageDiscovery, ReasonTimeout)
		f.cause = ctx.Err()
		return nil, f
	}
}

func (p *provider) runDiscovery(ctx context.Context, in *discoveryAttempt) {
	defer func() {
		if recover() != nil {
			in.err = p.fail(Unavailable, StageDiscovery, ReasonProviderUnavailable)
		}
		p.discoverMu.Lock()
		if in.err == nil {
			p.state.Store(in.state)
		}
		p.inflight = nil
		close(in.done)
		p.discoverMu.Unlock()
	}()
	in.state, in.err = p.discover(ctx)
}

func (p *provider) discover(ctx context.Context) (*discoveredState, error) {
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	call := p.call(false)
	d, err := oidc.NewProvider(oidc.ClientContext(ctx, call.client()), p.Issuer)
	if err != nil {
		var mismatch *oidc.IssuerMismatchError
		if errors.As(err, &mismatch) {
			return nil, p.fail(Misconfigured, StageDiscovery, ReasonWrongDiscoveryIssuer)
		}
		return nil, p.requestFailure(ctx, StageDiscovery, call, err)
	}
	var meta struct {
		Keys          string   `json:"jwks_uri"`
		Algs          []string `json:"id_token_signing_alg_values_supported"`
		RequireIssuer bool     `json:"authorization_response_iss_parameter_supported"`
	}
	if d.Claims(&meta) != nil {
		return nil, invalid(p.Key, "Discovery")
	}
	ep := d.Endpoint()
	for _, raw := range []string{ep.AuthURL, ep.TokenURL, meta.Keys} {
		if _, ok := endpoint(raw, p.allowLoopback); !ok {
			return nil, invalid(p.Key, "DiscoveryEndpoint")
		}
	}
	if p.UserInfo != 0 || len(p.UserInfoClaims) > 0 {
		if _, ok := endpoint(d.UserInfoEndpoint(), p.allowLoopback); !ok {
			return nil, invalid(p.Key, "UserInfoEndpoint")
		}
	}
	for _, alg := range p.SigningAlgorithms {
		if len(meta.Algs) > 0 && !slices.Contains(meta.Algs, alg) {
			return nil, invalid(p.Key, "SigningAlgorithms")
		}
	}
	ep.AuthStyle = oauth2.AuthStyleInParams
	if p.Auth.mode == "client_secret_basic" {
		ep.AuthStyle = oauth2.AuthStyleInHeader
	}
	scopes := []string{oidc.ScopeOpenID}
	for _, s := range p.Scopes {
		if !slices.Contains(scopes, s) {
			scopes = append(scopes, s)
		}
	}
	data, _ := json.Marshal(p.Provider) // Auth fields are private. Bind the mode separately.
	keys := oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), p.call(true).client()), meta.Keys)
	return &discoveredState{
		responseIssuer: meta.RequireIssuer,
		fingerprint:    digest(string(data), p.Auth.mode, ep.AuthURL, ep.TokenURL, meta.Keys, d.UserInfoEndpoint(), strconv.FormatBool(meta.RequireIssuer)),
		oauth: &oauth2.Config{
			ClientID:     p.ClientID,
			ClientSecret: p.Auth.secret,
			Endpoint:     ep,
			RedirectURL:  p.CallbackURL,
			Scopes:       scopes,
		},
		provider: d,
		verifier: oidc.NewVerifier(p.Issuer, observedKeys{keys}, &oidc.Config{ClientID: p.ClientID, SupportedSigningAlgs: p.SigningAlgorithms, Now: p.clock}),
	}, nil
}
