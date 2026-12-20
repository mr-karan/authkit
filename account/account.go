// Package account provides optional pluggable accounts for Go web apps.
// Use one service per application. Each account is either local, with a
// password, or bound to an exact OIDC issuer and subject, provisioned ahead
// of time or created through the application's admission hook.
package account

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mr-karan/authkit/login"
	"github.com/mr-karan/authkit/ratelimit"
)

var (
	// ErrDenied covers invalid credentials, ineligible users and invalid links.
	ErrDenied = errors.New("account: request denied")
	// ErrPassword indicates a new password failed policy.
	ErrPassword = errors.New("account: password rejected")
	// ErrDelivery means the mail transport failed.
	ErrDelivery = errors.New("account: delivery failed")
	// ErrConflict means another account already uses the username, email
	// address or OIDC identity.
	ErrConflict = errors.New("account: username, email or identity already in use")
	// ErrUnavailable indicates a storage or capacity failure.
	ErrUnavailable = errors.New("account: unavailable")
)

// RateLimits configures the built-in form throttles. Zero fields use defaults:
// 1 minute window, 20 form submissions per client, 10 password sign-in
// attempts per normalized username, and 10 reset requests per client.
type RateLimits struct {
	Window           time.Duration
	FormPerClient    int
	LoginPerUsername int
	ForgotPerClient  int
}

// Config describes a single app. Use a trusted HTTPS origin without a path.
// Development permits HTTP on 127.0.0.1, localhost or [::1] only.
type Config struct {
	// Store persists accounts. Required. Built-in implementations live in
	// store/sqlite, store/postgres, and store/memory.
	Store Store
	// Sessions optionally separates browser session storage from Store.
	// When nil, Store must also implement SessionStore.
	Sessions SessionStore
	// Links optionally separates one-time invite and reset token storage from
	// Store. Required only when Mailer is non-nil. When nil, Store must also
	// implement LinkStore.
	Links       LinkStore
	Origin      string
	CookieName  string
	Development bool
	Roles       map[string][]string
	// BasePath is the mount prefix for account routes, redirects, and mail
	// links. Default "/auth". Must be a clean absolute path without a trailing
	// slash and must not be "/".
	BasePath string
	// Passwords enables password sign-in for local accounts, the login and
	// change forms, and sessions of local accounts. Administrators set
	// passwords with CreateLocal and SetPassword.
	Passwords bool
	// Hasher hashes and verifies local passwords. When nil and Passwords is
	// true, New constructs a default Argon2id hasher via NewArgon2id.
	Hasher PasswordHasher
	// MinPasswordLength sets the minimum rune length for new passwords.
	// Default 15. Values below 8 or above 1024 are rejected.
	MinPasswordLength int
	// Mailer adds email invitations and password recovery. It requires
	// Passwords and a LinkStore. Leave nil when there is no mail relay.
	Mailer Mailer
	// FormatMail optionally formats invitation, reset, and password-changed
	// emails. Nil uses built-in plain-text templates.
	FormatMail func(MailData) Message
	// InviteTTL sets how long invitation links stay valid. Default 7 days.
	InviteTTL time.Duration
	// ResetTTL sets how long password reset links stay valid. Default 30 minutes.
	ResetTTL time.Duration
	// ResetCooldown sets the minimum interval between reset emails per account.
	// Default 5 minutes.
	ResetCooldown time.Duration
	// RejectPassword optionally checks a local breached-password blocklist.
	// Never log the supplied password or send it to a remote service.
	RejectPassword func(string) bool
	// RateLimiter backs form throttling. Nil uses ratelimit.NewMemory.
	RateLimiter ratelimit.Limiter
	// ClientKey derives the rate-limit client identifier from a request.
	// Nil uses RemoteAddr with IPv6 grouped by /64.
	ClientKey func(*http.Request) string
	// Limits configures the form throttle thresholds and window.
	Limits RateLimits
	// SessionLifetime is how long a browser session lasts after sign-in,
	// without sliding renewal. Zero means eight hours. Other values must lie
	// between one minute and 30 days.
	SessionLifetime time.Duration
	// ReturnPrefix bounds where password sign-in may return the browser,
	// as checked by login.ReturnPath. The login form posts the target in
	// its next field. Default "/".
	ReturnPrefix string
	// Fallback is where password sign-in goes when next is missing or
	// refused. It must lie inside ReturnPrefix. Default ReturnPrefix.
	Fallback string
	// AfterLogout is the local path a browser is sent to after signing out.
	// Default "/".
	AfterLogout string
	// Render writes the account pages, form results and the refusals of
	// Require and RequireLogin, so the application can use its own
	// templates and send a signed-out browser to its login page. Nil uses
	// DefaultRender. See Page.
	Render func(http.ResponseWriter, *http.Request, Page)
	// OnEvent receives sign-in outcomes and account changes after they
	// commit. It runs synchronously on the request path, so it must return
	// quickly and be safe for concurrent use. See Event.
	OnEvent func(context.Context, Event)
	// OnError receives bounded operational failures from the mail worker
	// and throttled reset requests. It must be concurrency safe. No account
	// or provider data is included.
	OnError func(error)
	// Now returns the current time. Nil defaults to time.Now.
	Now func() time.Time
	// NewID generates IDs for newly created accounts. Nil defaults to
	// crypto/rand.Text.
	NewID func() string
}

// Service owns a bounded mail worker when Mailer is configured.
// Close it before shutting down the underlying store.
type Service struct {
	store             Store
	sessions          SessionStore
	links             LinkStore
	authFast          SessionAuthenticator
	startFast         SessionStarter
	origin, cookie    string
	basePath          string
	secure            bool
	roles             map[string]map[string]bool
	passwords         bool
	hasher            PasswordHasher
	minPasswordLength int
	mailer            Mailer
	formatMail        func(MailData) Message
	inviteTTL         time.Duration
	resetTTL          time.Duration
	resetCooldown     time.Duration
	reject            func(string) bool
	report            func(error)
	onEvent           func(context.Context, Event)
	render            func(http.ResponseWriter, *http.Request, Page)
	custom            bool
	prefix            string
	fallback          string
	afterLogout       string
	now               func() time.Time
	newID             func() string
	lifetime          time.Duration
	dummy             string
	limiter           ratelimit.Limiter
	clientKey         func(*http.Request) string
	limits            RateLimits
	jobs              chan job
	cancel            context.CancelFunc
	wg                sync.WaitGroup
}

// loopback matches the hosts login permits under AllowLoopbackHTTP.
var loopback = []string{"127.0.0.1", "localhost", "::1"}

var label = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)

func validEmail(s string) bool {
	a, err := mail.ParseAddress(s)
	return err == nil && a.Address == s && a.Name == "" && len(s) <= 254 &&
		strings.Count(s, "@") == 1 && strings.IndexFunc(s, func(r rune) bool { return r < 33 || r > 126 }) < 0
}

func normalize(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func validID(id string) bool {
	return len(id) > 0 && len(id) <= 128 &&
		strings.IndexFunc(id, func(r rune) bool { return r < 33 || r > 126 }) < 0
}

func mapStoreError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrNotFound):
		return ErrDenied
	case errors.Is(err, ErrConflict):
		return ErrConflict
	default:
		return ErrUnavailable
	}
}

// New starts an independent service. Use the same configuration on every replica.
func New(cfg Config) (*Service, error) {
	u, err := url.Parse(cfg.Origin)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Scheme+"://"+u.Host != cfg.Origin ||
		u.Host != strings.ToLower(u.Host) || strings.HasSuffix(u.Host, ":") ||
		(u.Scheme == "https" && u.Port() == "443") || (u.Scheme == "http" && u.Port() == "80") ||
		(u.Scheme != "https" && !(cfg.Development && u.Scheme == "http" && slices.Contains(loopback, u.Hostname()))) ||
		cfg.Store == nil || !label.MatchString(cfg.CookieName) || len(cfg.Roles) == 0 {
		return nil, errors.New("account: invalid origin, store, cookie name or roles")
	}
	sessions := cfg.Sessions
	var authFast SessionAuthenticator
	var startFast SessionStarter
	if sessions == nil {
		var ok bool
		sessions, ok = cfg.Store.(SessionStore)
		if !ok {
			return nil, errors.New("account: Store does not implement SessionStore; set Config.Sessions")
		}
		authFast, _ = cfg.Store.(SessionAuthenticator)
		startFast, _ = cfg.Store.(SessionStarter)
	}
	links := cfg.Links
	if links == nil {
		links, _ = cfg.Store.(LinkStore)
	}
	if cfg.Mailer != nil && !cfg.Passwords {
		return nil, errors.New("account: Mailer requires Passwords")
	}
	if cfg.Mailer != nil && links == nil {
		return nil, errors.New("account: Mailer requires a LinkStore")
	}
	basePath := cmp.Or(cfg.BasePath, "/auth")
	if basePath == "/" || strings.HasSuffix(basePath, "/") || strings.Contains(basePath, "?") ||
		login.ReturnPath("/", "", basePath) != basePath {
		return nil, errors.New("account: invalid BasePath")
	}
	prefix := cmp.Or(cfg.ReturnPrefix, "/")
	fallback, after := cmp.Or(cfg.Fallback, prefix), cmp.Or(cfg.AfterLogout, "/")
	if login.ReturnPath("/", "", prefix) != prefix || strings.Contains(prefix, "?") ||
		login.ReturnPath(prefix, "", fallback) != fallback || login.ReturnPath("/", "", after) != after {
		return nil, errors.New("account: invalid ReturnPrefix, Fallback or AfterLogout")
	}
	lifetime := cmp.Or(cfg.SessionLifetime, 8*time.Hour)
	if lifetime < time.Minute || lifetime > 30*24*time.Hour {
		return nil, errors.New("account: session lifetime must be between one minute and 30 days")
	}
	minLen := cmp.Or(cfg.MinPasswordLength, 15)
	if minLen < 8 || minLen > 1024 {
		return nil, errors.New("account: MinPasswordLength must be between 8 and 1024")
	}
	inviteTTL := cmp.Or(cfg.InviteTTL, 7*24*time.Hour)
	resetTTL := cmp.Or(cfg.ResetTTL, 30*time.Minute)
	resetCooldown := cmp.Or(cfg.ResetCooldown, 5*time.Minute)
	if inviteTTL <= 0 || resetTTL <= 0 || resetCooldown < 0 {
		return nil, errors.New("account: invalid link TTL or cooldown")
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	newID := cfg.NewID
	if newID == nil {
		newID = rand.Text
	}
	lim := cfg.RateLimiter
	if lim == nil {
		lim = ratelimit.NewMemory(ratelimit.MemoryConfig{Now: now})
	}
	clientKey := cfg.ClientKey
	if clientKey == nil {
		clientKey = defaultClientKey
	}
	limits := RateLimits{
		Window:           cmp.Or(cfg.Limits.Window, time.Minute),
		FormPerClient:    cmp.Or(cfg.Limits.FormPerClient, 20),
		LoginPerUsername: cmp.Or(cfg.Limits.LoginPerUsername, 10),
		ForgotPerClient:  cmp.Or(cfg.Limits.ForgotPerClient, 10),
	}
	if limits.Window <= 0 || limits.FormPerClient < 1 || limits.LoginPerUsername < 1 || limits.ForgotPerClient < 1 {
		return nil, errors.New("account: invalid rate limits")
	}
	formatMail := cfg.FormatMail
	if formatMail == nil {
		formatMail = defaultFormatMail
	}
	render := cfg.Render
	if render == nil {
		render = DefaultRender
	}
	s := &Service{
		store:             cfg.Store,
		sessions:          sessions,
		links:             links,
		authFast:          authFast,
		startFast:         startFast,
		origin:            cfg.Origin,
		basePath:          basePath,
		secure:            u.Scheme == "https",
		roles:             make(map[string]map[string]bool),
		passwords:         cfg.Passwords,
		hasher:            cfg.Hasher,
		minPasswordLength: minLen,
		mailer:            cfg.Mailer,
		formatMail:        formatMail,
		inviteTTL:         inviteTTL,
		resetTTL:          resetTTL,
		resetCooldown:     resetCooldown,
		reject:            cfg.RejectPassword,
		report:            cfg.OnError,
		onEvent:           cfg.OnEvent,
		render:            render,
		custom:            cfg.Render != nil,
		prefix:            prefix,
		fallback:          fallback,
		afterLogout:       after,
		now:               now,
		newID:             newID,
		lifetime:          lifetime,
		limiter:           lim,
		clientKey:         clientKey,
		limits:            limits,
	}
	s.cookie = "__Host-" + cfg.CookieName
	if !s.secure {
		s.cookie = "dev-" + cfg.CookieName
	}
	for role, grants := range cfg.Roles {
		if !label.MatchString(role) {
			return nil, errors.New("account: invalid role")
		}
		s.roles[role] = make(map[string]bool)
		for _, action := range grants {
			if strings.TrimSpace(action) == "" {
				return nil, errors.New("account: empty permission")
			}
			s.roles[role][action] = true
		}
	}
	if s.passwords {
		if s.hasher == nil {
			s.hasher, err = NewArgon2id(Argon2idConfig{})
			if err != nil {
				return nil, ErrUnavailable
			}
		}
		s.dummy, err = s.hasher.Hash(context.Background(), rand.Text())
		if err != nil {
			return nil, ErrUnavailable
		}
	}
	if s.mailer != nil {
		s.jobs = make(chan job, 64)
		ctx, cancel := context.WithCancel(context.Background())
		s.cancel = cancel
		s.wg.Go(func() { s.worker(ctx) })
	}
	return s, nil
}

// Close stops the worker. Pending messages can be lost on shutdown.
func (s *Service) Close() {
	if s.cancel != nil {
		s.cancel()
		s.wg.Wait()
	}
}

func token() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func digest(raw string) string {
	h := sha256.Sum256([]byte(raw))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func (s *Service) genID() (string, error) {
	id := s.newID()
	if !validID(id) {
		return "", ErrUnavailable
	}
	return id, nil
}

// ProvisionOIDC registers an exact identity obtained by a trusted provisioning
// process. Never take the role, issuer or subject from an unauthenticated form.
// The email address is optional. It returns ErrConflict when the username,
// email or identity is taken.
func (s *Service) ProvisionOIDC(ctx context.Context, username, email, role string, id login.ExternalID) error {
	username, email = normalize(username), normalize(email)
	if !label.MatchString(username) || (email != "" && !validEmail(email)) || s.roles[role] == nil ||
		id.Issuer == "" || id.Subject == "" {
		return ErrDenied
	}
	uid, err := s.genID()
	if err != nil {
		return err
	}
	err = mapStoreError(s.store.Create(ctx, StoredUser{
		ID:       uid,
		Username: username,
		Email:    email,
		Role:     role,
		Revision: 1,
		Issuer:   id.Issuer,
		Subject:  id.Subject,
	}))
	if err != nil {
		return err
	}
	s.emit(ctx, Event{Kind: EventCreated, Method: "oidc", Reason: ReasonProvisioned, UserID: uid, Username: username,
		Issuer: id.Issuer, Subject: id.Subject, Role: role})
	return nil
}

// SetRole is a privileged operation. Active sessions see changes on their next request.
func (s *Service) SetRole(ctx context.Context, id, role string) error {
	if s.roles[role] == nil {
		return ErrDenied
	}
	username, err := s.store.SetRole(ctx, id, role)
	if err != nil {
		return mapStoreError(err)
	}
	s.emit(ctx, Event{Kind: EventRoleChanged, Reason: ReasonAdmin, UserID: id, Username: username, Role: role})
	return nil
}

// Disable invalidates all sessions and outstanding links in the same update.
func (s *Service) Disable(ctx context.Context, id string) error {
	username, err := s.store.SetDisabled(ctx, id, true)
	if err != nil {
		return mapStoreError(err)
	}
	s.emit(ctx, Event{Kind: EventDisabled, UserID: id, Username: username})
	return nil
}

// RevokeAll invalidates every current session, including the caller's.
func (s *Service) RevokeAll(ctx context.Context, id string) error {
	username, err := s.store.BumpRevision(ctx, id)
	if err != nil {
		return mapStoreError(err)
	}
	s.emit(ctx, Event{Kind: EventRevoked, UserID: id, Username: username})
	return nil
}

// Purge removes expired or invalidated sessions and clears expired link digests.
// It never removes users, including unclaimed invitations.
func (s *Service) Purge(ctx context.Context) error {
	now := s.now()
	if err := s.sessions.PurgeSessions(ctx, now); err != nil {
		return ErrUnavailable
	}
	if s.links != nil {
		if err := s.links.PurgeLinks(ctx, now); err != nil {
			return ErrUnavailable
		}
	}
	return nil
}

// LookupID resolves a username for privileged administrative operations,
// including revoking an unclaimed invitation. Do not expose it publicly.
func (s *Service) LookupID(ctx context.Context, username string) (string, error) {
	u, err := s.store.GetByUsername(ctx, normalize(username))
	if err != nil {
		return "", mapStoreError(err)
	}
	return u.ID, nil
}

// Enable restores a disabled account. Previous sessions and links stay invalid.
// A pending user needs a new invitation.
func (s *Service) Enable(ctx context.Context, id string) error {
	username, err := s.store.SetDisabled(ctx, id, false)
	if err != nil {
		return mapStoreError(err)
	}
	s.emit(ctx, Event{Kind: EventEnabled, UserID: id, Username: username})
	return nil
}
