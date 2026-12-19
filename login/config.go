package login

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// Config is read once by New. Transport can supply custom TLS roots. It must
// be safe for concurrent use. Timeout defaults to ten seconds per provider flow.
type Config struct {
	CookiePrefix      string
	Providers         []Provider
	Transport         http.RoundTripper
	Timeout           time.Duration
	AllowLoopbackHTTP bool // development only
}

// Auth describes how the client authenticates at the token endpoint.
// The zero value is invalid. Secrets are deliberately unexported.
type Auth struct {
	mode   string
	secret string
}

func (Auth) String() string { return "[redacted]" }

func (Auth) GoString() string { return "[redacted]" }

// PublicClient explicitly selects a client without a secret.
func PublicClient() Auth { return Auth{mode: "none"} }

// ClientSecretBasic sends confidential client credentials using HTTP Basic.
func ClientSecretBasic(secret string) Auth { return Auth{"client_secret_basic", secret} }

// ClientSecretPost sends confidential client credentials in the token request body.
func ClientSecretPost(secret string) Auth { return Auth{"client_secret_post", secret} }

// Provider describes one trusted registration. Issuer and CallbackURL are exact
// URLs. LocalCallbackPath is only needed if a proxy rewrites the callback path.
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

type provider struct {
	Provider
	secure, responseIssuer bool
	fingerprint            [32]byte
	oauth                  *oauth2.Config
	discovered             *oidc.Provider
	verifier               *oidc.IDTokenVerifier
	timeout                time.Duration
	transport              http.RoundTripper
	clock                  func() time.Time
}

var label = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$`)

func endpoint(raw string, dev bool) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.ContainsAny(raw, "#\\") {
		return nil, false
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
	if len(raw) > 2048 || strings.ContainsAny(raw, "\\") || strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		return p.Fallback
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.HasPrefix(raw, "/") || u.IsAbs() || u.Host != "" || u.User != nil ||
		!cleanPath(u.Path) || u.RawPath != "" {
		return p.Fallback
	}
	prefix := strings.TrimSuffix(p.ReturnPrefix, "/")
	if u.Path != prefix && !strings.HasPrefix(u.Path, prefix+"/") {
		return p.Fallback
	}
	query, err := url.QueryUnescape(u.RawQuery)
	if err != nil || strings.IndexFunc(query, unicode.IsControl) >= 0 || strings.Contains(query, "\\") {
		return p.Fallback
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
	fallback := p.Fallback
	p.Fallback = ""
	if fallback == "" || p.destination(fallback) != fallback {
		return "Fallback"
	}
	p.Fallback = fallback
	if p.UserInfo > WhenEmailOrVerificationMissing {
		return "UserInfo"
	}
	if len(p.SigningAlgorithms) == 0 {
		p.SigningAlgorithms = []string{oidc.RS256}
	}
	for _, alg := range p.SigningAlgorithms {
		if alg != oidc.RS256 && alg != oidc.ES256 {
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
	return &Failure{Kind: Misconfigured, Stage: "config", Reason: "invalid_config", Provider: key, Field: field}
}

// New validates every registration before discovering providers. It returns
// no partial client if discovery fails. Reconstruct the client to reload config.
func New(ctx context.Context, cfg Config, store AttemptStore) (*Client, error) {
	if store == nil {
		return nil, invalid("", "AttemptStore")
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
	if cfg.Timeout == 0 {
		cfg.Timeout = 10 * time.Second
	}
	if cfg.Transport == nil {
		cfg.Transport = http.DefaultTransport
	}
	c := &Client{
		prefix:    "__Host-" + cfg.CookiePrefix + "-oidc-",
		store:     store,
		providers: make(map[string]*provider),
		clock:     time.Now,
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
		p := &provider{Provider: reg, timeout: cfg.Timeout, transport: cfg.Transport, clock: c.clock}
		if field := p.validate(cfg.AllowLoopbackHTTP); field != "" {
			return nil, invalid(reg.Key, field)
		}
		if urls[p.CallbackURL] || paths[p.LocalCallbackPath] {
			return nil, invalid(p.Key, "CallbackURL")
		}
		urls[p.CallbackURL], paths[p.LocalCallbackPath] = true, true
		c.providers[p.Key] = p
	}
	for _, reg := range cfg.Providers {
		if err := c.providers[reg.Key].discover(ctx, cfg.AllowLoopbackHTTP); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (p *provider) discover(ctx context.Context, dev bool) error {
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	call := p.call(false)
	d, err := oidc.NewProvider(oidc.ClientContext(ctx, call.client()), p.Issuer)
	if err != nil {
		var mismatch *oidc.IssuerMismatchError
		if errors.As(err, &mismatch) {
			return p.fail(Misconfigured, "discovery", "wrong_discovery_issuer")
		}
		return p.requestFailure(ctx, "discovery", call, err)
	}
	var meta struct {
		Keys          string   `json:"jwks_uri"`
		Algs          []string `json:"id_token_signing_alg_values_supported"`
		RequireIssuer bool     `json:"authorization_response_iss_parameter_supported"`
	}
	if d.Claims(&meta) != nil {
		return invalid(p.Key, "Discovery")
	}
	ep := d.Endpoint()
	for _, raw := range []string{ep.AuthURL, ep.TokenURL, meta.Keys} {
		if _, ok := endpoint(raw, dev); !ok {
			return invalid(p.Key, "DiscoveryEndpoint")
		}
	}
	if p.UserInfo != 0 || len(p.UserInfoClaims) > 0 {
		if _, ok := endpoint(d.UserInfoEndpoint(), dev); !ok {
			return invalid(p.Key, "UserInfoEndpoint")
		}
	}
	for _, alg := range p.SigningAlgorithms {
		if len(meta.Algs) > 0 && !slices.Contains(meta.Algs, alg) {
			return invalid(p.Key, "SigningAlgorithms")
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
	p.oauth = &oauth2.Config{
		ClientID:     p.ClientID,
		ClientSecret: p.Auth.secret,
		Endpoint:     ep,
		RedirectURL:  p.CallbackURL,
		Scopes:       scopes,
	}
	p.discovered = d
	p.responseIssuer = meta.RequireIssuer
	data, _ := json.Marshal(p.Provider) // Auth fields are private. Bind the mode separately.
	p.fingerprint = digest(string(data), p.Auth.mode, ep.AuthURL, ep.TokenURL, meta.Keys, d.UserInfoEndpoint(), strconv.FormatBool(meta.RequireIssuer))
	keys := oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), p.call(true).client()), meta.Keys)
	p.verifier = oidc.NewVerifier(p.Issuer, observedKeys{keys}, &oidc.Config{ClientID: p.ClientID, SupportedSigningAlgs: p.SigningAlgorithms, Now: p.clock})
	return nil
}
