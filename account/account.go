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
	"fmt"
	"net/http"
	"reflect"
	"regexp"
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

// RefusedError reports a refused sign-in with the same stable Reason recorded
// on EventLoginFailed for server-side handling (for example, choosing an OIDC
// error message). It matches errors.Is(err, ErrDenied) and Error always
// returns ErrDenied.Error() so callers that format err do not expose Reason.
// Treat Reason as server-side data; do not return it verbatim on
// unauthenticated password login responses. SignInPassword collapses all
// denied sign-ins to ReasonCredentials on the returned error while recording
// the specific Reason on EventLoginFailed.
type RefusedError struct {
	Reason Reason
}

func (e *RefusedError) Error() string { return ErrDenied.Error() }

func (e *RefusedError) Unwrap() error { return ErrDenied }

func refused(reason Reason) error { return &RefusedError{Reason: reason} }

// RateLimits configures form throttling. Zero fields use defaults:
// ratelimit.NewMemory, RemoteAddr with IPv6 grouped by /64, 1 minute window,
// 20 form submissions per client, 10 password sign-in attempts per normalized
// username, and 10 reset requests per client.
type RateLimits struct {
	// Limiter backs form throttling. Nil uses ratelimit.NewMemory.
	Limiter ratelimit.Limiter
	// ClientKey derives the rate-limit client identifier from a request.
	// Nil or an empty return value falls back to RemoteAddr with IPv6 grouped by /64.
	ClientKey        func(*http.Request) string
	Window           time.Duration
	FormPerClient    int
	LoginPerUsername int
	ForgotPerClient  int
}

// Config describes a single app. Use a trusted HTTPS origin without a path.
// Development permits HTTP on 127.0.0.1, localhost or [::1] only.
type Config struct {
	// Storage.
	// Store persists accounts. Required. Built-in implementations live in
	// store/sqlite, store/postgres, and store/memory. When Mailer is non-nil,
	// Store must also implement LinkStore.
	Store Store
	// Sessions optionally separates browser session storage from Store.
	// When nil, Store must also implement SessionStore. Passing the same
	// backend as Store keeps AtomicSessionStore fast paths enabled.
	Sessions SessionStore

	// Identity & routing.
	Origin      string
	CookieName  string
	Development bool
	Roles       map[string][]string
	// BasePath is the mount prefix for account routes, redirects, and mail
	// links. Default "/auth". Must be a clean absolute path without a trailing
	// slash and must not be "/".
	BasePath string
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
	// SessionLifetime is how long a browser session lasts after sign-in,
	// without sliding renewal. Zero means eight hours. Other values must lie
	// between one minute and 30 days.
	SessionLifetime time.Duration

	// Passwords & mail.
	// Passwords enables password sign-in for local accounts, the login and
	// change forms, and sessions of local accounts. Administrators set
	// passwords with CreateLocal and SetPassword.
	Passwords bool
	// Hasher hashes and verifies local passwords. When nil, New constructs a
	// default Argon2id hasher via NewArgon2id.
	Hasher PasswordHasher
	// MinPasswordLength sets the minimum rune length for new passwords.
	// Default 15. Values below 8 or above 1024 are rejected.
	MinPasswordLength int
	// RejectPassword optionally checks a local breached-password blocklist.
	// Never log the supplied password or send it to a remote service.
	RejectPassword func(string) bool
	// Mailer adds email invitations and password recovery. It requires
	// Passwords and a Store implementing LinkStore. Leave nil when there is no
	// mail relay.
	Mailer Mailer
	// FormatMail optionally formats invitation, reset, and password-changed
	// emails. Nil uses built-in plain-text templates. The recipient address
	// is always overwritten with MailData.To.
	FormatMail func(MailData) Message
	// InviteTTL sets how long invitation links stay valid. Default 7 days.
	InviteTTL time.Duration
	// ResetTTL sets how long password reset links stay valid. Default 30 minutes.
	ResetTTL time.Duration
	// ResetCooldown sets the minimum interval between reset emails per account.
	// Default 5 minutes.
	ResetCooldown time.Duration

	// Limits & hooks.
	// Limits configures the form throttle backend, client key, thresholds, and window.
	Limits RateLimits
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
	// crypto/rand.Text. Custom generators must return globally unique IDs that
	// are never reused across deletions, database recreations, or restarts;
	// reusing an ID at revision 1 with split Sessions can allow an old cookie
	// to authenticate a different account.
	NewID func() string
}

// Service owns a bounded mail worker when Mailer is configured.
// Close it before shutting down the underlying store.
type Service struct {
	store             Store
	sessions          SessionStore
	links             LinkStore
	atomic            AtomicSessionStore
	cop               *http.CrossOriginProtection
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

var label = regexp.MustCompile(fmt.Sprintf(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,%d}$`, MaxUsernameLength-1))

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

func parseOrigin(raw string, dev bool) (bool, error) {
	_, isDev, err := ParseOrigin(raw)
	if err != nil || (isDev && !dev) {
		return false, errors.New("account: invalid origin")
	}
	return !isDev, nil
}

func parseRoles(in map[string][]string) (map[string]map[string]bool, error) {
	if len(in) == 0 {
		return nil, errors.New("account: roles must not be empty")
	}
	out := make(map[string]map[string]bool, len(in))
	for role, grants := range in {
		if !label.MatchString(role) {
			return nil, errors.New("account: invalid role")
		}
		out[role] = make(map[string]bool, len(grants))
		for _, action := range grants {
			if strings.TrimSpace(action) == "" {
				return nil, errors.New("account: empty permission")
			}
			out[role][action] = true
		}
	}
	return out, nil
}

func sameStore(a Store, b SessionStore) bool {
	if a == nil || b == nil {
		return false
	}
	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	return va.Type() == vb.Type() && va.Comparable() && vb.Comparable() && va.Equal(vb)
}

func resolveStores(cfg Config) (SessionStore, AtomicSessionStore, LinkStore, error) {
	if cfg.Store == nil {
		return nil, nil, nil, errors.New("account: nil store")
	}
	sessions := cfg.Sessions
	var atomic AtomicSessionStore
	if sessions == nil {
		var ok bool
		sessions, ok = cfg.Store.(SessionStore)
		if !ok {
			return nil, nil, nil, errors.New("account: Store does not implement SessionStore; set Config.Sessions")
		}
		atomic, _ = cfg.Store.(AtomicSessionStore)
	} else if sameStore(cfg.Store, sessions) {
		atomic, _ = cfg.Store.(AtomicSessionStore)
	}
	links, _ := cfg.Store.(LinkStore)
	if cfg.Mailer != nil && !cfg.Passwords {
		return nil, nil, nil, errors.New("account: Mailer requires Passwords")
	}
	if cfg.Mailer != nil && links == nil {
		return nil, nil, nil, errors.New("account: Mailer requires Store to implement LinkStore")
	}
	return sessions, atomic, links, nil
}

func resolveLimits(in RateLimits, now func() time.Time) (RateLimits, error) {
	out := RateLimits{
		Limiter:          in.Limiter,
		ClientKey:        in.ClientKey,
		Window:           cmp.Or(in.Window, time.Minute),
		FormPerClient:    cmp.Or(in.FormPerClient, 20),
		LoginPerUsername: cmp.Or(in.LoginPerUsername, 10),
		ForgotPerClient:  cmp.Or(in.ForgotPerClient, 10),
	}
	if out.Window <= 0 || out.FormPerClient < 1 || out.LoginPerUsername < 1 || out.ForgotPerClient < 1 {
		return RateLimits{}, errors.New("account: invalid rate limits")
	}
	if out.Limiter == nil {
		limiter, err := ratelimit.NewMemory(ratelimit.MemoryConfig{Now: now})
		if err != nil {
			return RateLimits{}, err
		}
		out.Limiter = limiter
	}
	if out.ClientKey == nil {
		out.ClientKey = defaultClientKey
	}
	return out, nil
}

// New starts an independent service. Use the same configuration on every replica.
func New(cfg Config) (*Service, error) {
	secure, err := parseOrigin(cfg.Origin, cfg.Development)
	if err != nil {
		return nil, err
	}
	if !label.MatchString(cfg.CookieName) {
		return nil, errors.New("account: invalid cookie name")
	}
	roles, err := parseRoles(cfg.Roles)
	if err != nil {
		return nil, err
	}
	sessions, atomic, links, err := resolveStores(cfg)
	if err != nil {
		return nil, err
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
	limits, err := resolveLimits(cfg.Limits, now)
	if err != nil {
		return nil, err
	}
	formatMail := cfg.FormatMail
	if formatMail == nil {
		formatMail = defaultFormatMail
	}
	render := cfg.Render
	if render == nil {
		render = DefaultRender
	}
	cookie := "__Host-" + cfg.CookieName
	if !secure {
		cookie = "dev-" + cfg.CookieName
	}
	s := &Service{
		store:             cfg.Store,
		sessions:          sessions,
		links:             links,
		atomic:            atomic,
		cop:               http.NewCrossOriginProtection(),
		origin:            cfg.Origin,
		cookie:            cookie,
		basePath:          basePath,
		secure:            secure,
		roles:             roles,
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
		limiter:           limits.Limiter,
		clientKey:         limits.ClientKey,
		limits:            limits,
	}
	if s.hasher == nil {
		s.hasher, err = NewArgon2id(Argon2idConfig{})
		if err != nil {
			return nil, ErrUnavailable
		}
	}
	if s.passwords {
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

// MinPasswordLength returns the configured minimum rune length for new passwords.
func (s *Service) MinPasswordLength() int { return s.minPasswordLength }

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
	username, okUser := NormalizeUsername(username)
	okEmail := true
	if strings.TrimSpace(email) != "" {
		email, okEmail = NormalizeEmail(email)
	} else {
		email = ""
	}
	if !okUser || !okEmail || s.roles[role] == nil || id.Issuer == "" || id.Subject == "" {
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

// Purge removes expired sessions (and stale-revision sessions when using a
// combined AtomicSessionStore) and clears expired link digests. It never
// removes users, including unclaimed invitations.
func (s *Service) Purge(ctx context.Context) error {
	now := s.now()
	var err error
	if s.atomic != nil {
		err = s.atomic.PurgeStaleSessions(ctx, now)
	} else {
		err = s.sessions.PurgeSessions(ctx, now)
	}
	if err != nil {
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
