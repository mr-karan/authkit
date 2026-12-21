// Package login implements the browser OpenID Connect authorization code flow.
// A successful result identifies a subject. The application decides whether
// to admit that subject and owns the authenticated session.
package login

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	defaultLifetime   = 5 * time.Minute
	defaultMaxPending = 4
)

// Attempt holds private, short-lived data. Never log it or send it to a browser.
// MarshalJSON is intentionally omitted so custom AttemptStore implementations can
// serialize attempts; never marshal an Attempt into logs or HTTP responses.
type Attempt struct {
	Fingerprint                        [32]byte
	CallbackURL, Nonce, Verifier, Next string
	Expires                            time.Time
}

func (Attempt) String() string { return "[private login attempt]" }

func (Attempt) GoString() string { return "[private login attempt]" }

func (Attempt) LogValue() slog.Value { return slog.StringValue("[private login attempt]") }

// ErrFull means the store cannot accept another live attempt.
var ErrFull = errors.New("login attempt store full")

// AttemptStore binds a login to one browser and one provider. Put must never
// overwrite a live key. Take atomically removes a record and returns it only
// if Expires is strictly after now. All methods must be safe for concurrent use.
type AttemptStore interface {
	Put(ctx context.Context, key [32]byte, a Attempt, now time.Time) error
	Take(ctx context.Context, key [32]byte, now time.Time) (Attempt, bool, error)
}

// Request is the unmodified browser input for an adapter. Preserve duplicate
// cookie names and use URL.EscapedPath and URL.RawQuery, without a leading ?.
type Request struct {
	Method, EscapedPath, RawQuery string
	Cookies                       []*http.Cookie
}

// Start contains the cookie to set before redirecting to URL.
type Start struct {
	URL    string
	Cookie *http.Cookie
}

// Result contains no tokens. Next is a local path for use after admission.
type Result struct {
	Identity Identity
	Next     string
}

// Client is an immutable registry of providers and is safe for concurrent use.
type Client struct {
	providers       map[string]*provider
	store           AttemptStore
	clock           func() time.Time
	prefix          string
	attemptLifetime time.Duration
	maxPending      int
}

// HasProvider reports whether key names a configured provider.
func (c *Client) HasProvider(key string) bool { return c.providers[key] != nil }

func digest(parts ...string) [32]byte {
	h := sha256.New()
	for _, s := range parts {
		h.Write(binary.BigEndian.AppendUint64(nil, uint64(len(s))))
		h.Write([]byte(s))
	}
	return [32]byte(h.Sum(nil))
}

func random() string {
	var buf [32]byte
	rand.Read(buf[:])
	return base64.RawURLEncoding.EncodeToString(buf[:])
}

func (c *Client) cookiePrefix(p *provider) string {
	if p.secure {
		return c.prefix
	}
	return "dev-" + strings.TrimPrefix(c.prefix, "__Host-")
}

func (c *Client) cookie(p *provider, state, binding string) *http.Cookie {
	hash := digest(p.Key, state)
	prefix := c.cookiePrefix(p)
	return &http.Cookie{
		Name:     prefix + base64.RawURLEncoding.EncodeToString(hash[:]),
		Value:    binding,
		Path:     "/",
		HttpOnly: true,
		Secure:   p.secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(c.attemptLifetime / time.Second),
	}
}

// Begin saves a fresh login and returns the redirect and binding cookie.
// Rate-limit starts in the application. An omitted or unsafe next uses Fallback.
func (c *Client) Begin(ctx context.Context, key string, r Request) (Start, error) {
	p := c.providers[key]
	if p == nil {
		return Start{}, unknownProvider()
	}
	if r.Method != http.MethodGet {
		return Start{}, p.fail(Denied, StageStart, ReasonWrongMethod)
	}
	state, binding := random(), random()
	cookie := c.cookie(p, state, binding)
	prefix := c.cookiePrefix(p)
	names := map[string]bool{}
	for _, ck := range r.Cookies {
		if ck != nil && strings.HasPrefix(ck.Name, prefix) && len(ck.Name) == len(cookie.Name) {
			names[ck.Name] = true
			if len(names) >= c.maxPending {
				return Start{}, p.fail(Limited, StageStart, ReasonTooManyAttempts)
			}
		}
	}
	s, err := p.ready(ctx)
	if err != nil {
		return Start{}, err
	}
	next := p.Fallback
	if query, err := url.ParseQuery(r.RawQuery); err == nil && len(query["next"]) == 1 {
		next = p.destination(query.Get("next"))
	}
	now := c.clock()
	a := Attempt{
		Fingerprint: s.fingerprint,
		CallbackURL: p.CallbackURL,
		Nonce:       random(),
		Verifier:    oauth2.GenerateVerifier(),
		Next:        next,
		Expires:     now.Add(c.attemptLifetime),
	}
	if err := c.store.Put(ctx, digest(c.prefix, key, state, binding), a, now); err != nil {
		f := p.fail(Unavailable, StageStore, ReasonStoreDown)
		if errors.Is(err, ErrFull) {
			f.Reason = ReasonStoreFull
		}
		f.cause = ctx.Err()
		return Start{}, f
	}
	return Start{
		URL: s.oauth.AuthCodeURL(state,
			oidc.Nonce(a.Nonce),
			oauth2.S256ChallengeOption(a.Verifier)),
		Cookie: cookie,
	}, nil
}

func callbackQuery(raw string) (url.Values, bool) {
	q, err := url.ParseQuery(raw)
	if err != nil || q.Get("state") == "" || q.Has("code") == q.Has("error") {
		return nil, false
	}
	if q.Get("code") == "" && q.Get("error") == "" {
		return nil, false
	}
	for name, values := range q {
		if name == "" || len(values) != 1 {
			return nil, false
		}
	}
	return q, true
}

// Finish consumes one matching login. Apply the returned deletion cookie
// whenever non-nil, even on failure, before writing response headers.
func (c *Client) Finish(ctx context.Context, key string, r Request) (Result, *http.Cookie, error) {
	p := c.providers[key]
	if p == nil {
		return Result{}, nil, unknownProvider()
	}
	q, ok := callbackQuery(r.RawQuery)
	if !ok || r.Method != http.MethodGet || r.EscapedPath != p.LocalCallbackPath {
		return Result{}, nil, p.fail(Denied, StageCallback, ReasonInvalidCallback)
	}
	s, err := p.ready(ctx)
	if err != nil {
		return Result{}, nil, err
	}
	if (s.responseIssuer || q.Has("iss")) && q.Get("iss") != p.Issuer {
		return Result{}, nil, p.fail(Denied, StageCallback, ReasonWrongIssuer)
	}
	state := q.Get("state")
	clear := c.cookie(p, state, "")
	clear.MaxAge = -1
	var binding string
	matches := 0
	for _, ck := range r.Cookies {
		if ck != nil && ck.Name == clear.Name {
			binding = ck.Value
			matches++
		}
	}
	if matches != 1 || binding == "" {
		return Result{}, nil, p.fail(Denied, StageCallback, ReasonStateInvalid)
	}
	now := c.clock()
	a, found, err := c.store.Take(ctx, digest(c.prefix, key, state, binding), now)
	if err != nil {
		f := p.fail(Unavailable, StageStore, ReasonStoreDown)
		f.cause = ctx.Err()
		return Result{}, nil, f
	}
	if !found || !a.Expires.After(now) {
		return Result{}, clear, p.fail(Denied, StageCallback, ReasonStateInvalid)
	}
	if a.Fingerprint != s.fingerprint || a.CallbackURL != p.CallbackURL {
		return Result{}, clear, p.fail(Denied, StageCallback, ReasonConfigChanged)
	}
	if q.Has("error") {
		return Result{}, clear, p.remoteFailure(StageCallback, q.Get("error"), 0)
	}
	id, err := p.exchange(ctx, s, q.Get("code"), a)
	if err != nil {
		return Result{}, clear, err
	}
	return Result{Identity: id, Next: p.destination(a.Next)}, clear, nil
}
