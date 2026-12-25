// Package account provides optional pluggable accounts for Go web apps.
// Use one service per application. Each account is either local, with a
// password, or bound to an exact OIDC issuer and subject, provisioned ahead
// of time or created through the application's admission hook. Optional
// passkeys provide a separate sign-in method for existing accounts.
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
	"regexp"
	"strings"
	"time"

	"github.com/mr-karan/authkit/login"
)

var (
	// ErrDenied covers invalid credentials, ineligible users and invalid links.
	ErrDenied = errors.New("account: request denied")
	// ErrFreshSignInRequired means passkey enrollment needs a new sign-in.
	// It also matches ErrDenied.
	ErrFreshSignInRequired = fmt.Errorf("%w: sign in again to add a passkey", ErrDenied)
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

// Config describes a single app. Use a trusted HTTPS origin without a path.
// Development permits HTTP on 127.0.0.1, localhost or [::1] only.
type Config struct {
	// Store persists accounts. Required.
	Store Store
	// Sessions selects a separate session store when non-nil, even if it is
	// the same backend as Store. When nil, Store must implement SessionStore.
	// In that mode Service uses SessionAuthenticator and SessionTx when
	// available, falling back to separate reads and writes otherwise.
	Sessions SessionStore

	// Identity & routing.
	Origin      string
	CookieName  string
	Development bool
	// Roles maps role names to exact actions. Nil accepts accounts without
	// role checks and grants no actions. A non-nil map must have at least one role.
	Roles map[string][]string
	// BasePath is the prefix for invitation and reset URLs. Default "/auth".
	// Use a clean absolute path other than "/" without a trailing slash.
	BasePath string
	// SessionLifetime is how long a browser session lasts after sign-in,
	// without sliding renewal. Zero means eight hours. Other values must lie
	// between one minute and 30 days.
	SessionLifetime time.Duration

	// Passwords & mail.
	// Passwords enables password sign-in for local accounts, the login and
	// change forms, and sessions of local accounts. Administrators set
	// passwords with CreateLocal and SetPassword.
	Passwords bool
	// Passkeys enables discoverable WebAuthn sign-in and local sessions.
	// Nil disables passkeys. Store must implement PasskeyStore.
	Passkeys *PasskeyConfig
	// Hasher hashes and verifies local passwords. When nil, New constructs a
	// default Argon2id hasher via NewArgon2id.
	Hasher PasswordHasher
	// MinPasswordLength sets the minimum rune length for new passwords.
	// Default 15. Values below 8 or above 1024 are rejected.
	MinPasswordLength int
	// RejectPassword optionally checks a local breached-password blocklist.
	// Never log the supplied password or send it to a remote service.
	RejectPassword func(string) bool
	// Mailer enables email invitations and recovery. Requires Passwords.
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

	// OnEvent receives sign-in outcomes and account changes after they
	// commit. It runs synchronously on the request path, so it must return
	// quickly and be safe for concurrent use. See Event.
	OnEvent func(context.Context, Event)
	// OnError receives delivery failures for password change notices.
	// It must be safe for concurrent use.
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

// Service manages accounts and sessions synchronously. It starts no workers.
type Service struct {
	store             Store
	sessions          SessionStore
	combined          bool
	auth              SessionAuthenticator
	cop               *http.CrossOriginProtection
	origin, cookie    string
	basePath          string
	secure            bool
	hasRoles          bool
	roles             map[string]map[string]bool
	passkeys          *passkeyService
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
	now               func() time.Time
	newID             func() string
	lifetime          time.Duration
	dummy             string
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
	case errors.Is(err, ErrFreshSignInRequired):
		return ErrFreshSignInRequired
	case errors.Is(err, ErrNotFound), errors.Is(err, ErrDenied):
		return ErrDenied
	case errors.Is(err, ErrConflict):
		return ErrConflict
	default:
		return operationalError(err)
	}
}

func operationalError(err error) error {
	switch {
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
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
	if in == nil {
		return nil, nil
	}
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

func (s *Service) sessionTx(tx AccountTx) SessionTx {
	if !s.combined {
		return nil
	}
	stx, _ := tx.(SessionTx)
	return stx
}

func (s *Service) roleAllowed(role string) bool {
	return !s.hasRoles || s.HasRole(role)
}

func (s *Service) validAssignRole(role string) bool {
	if s.hasRoles {
		return s.HasRole(role)
	}
	return role == "" || label.MatchString(role)
}

func (s *Service) validRequiredRole(role string) bool {
	return (!s.hasRoles || role != "") && s.validAssignRole(role)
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
	if cfg.Store == nil {
		return nil, errors.New("account: nil store")
	}
	sessions := cfg.Sessions
	var auth SessionAuthenticator
	if sessions == nil {
		var ok bool
		sessions, ok = cfg.Store.(SessionStore)
		if !ok {
			return nil, errors.New("account: Store must implement SessionStore when Sessions is nil")
		}
		auth, _ = cfg.Store.(SessionAuthenticator)
	}
	if cfg.Mailer != nil && !cfg.Passwords {
		return nil, errors.New("account: Mailer requires Passwords")
	}
	basePath := cmp.Or(cfg.BasePath, "/auth")
	if basePath == "/" || strings.HasSuffix(basePath, "/") || strings.Contains(basePath, "?") ||
		login.ReturnPath("/", "", basePath) != basePath {
		return nil, errors.New("account: invalid BasePath")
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
	formatMail := cfg.FormatMail
	if formatMail == nil {
		formatMail = defaultFormatMail
	}
	cookie := "__Host-" + cfg.CookieName
	if !secure {
		cookie = "dev-" + cfg.CookieName
	}
	s := &Service{
		store:             cfg.Store,
		sessions:          sessions,
		combined:          cfg.Sessions == nil,
		auth:              auth,
		hasRoles:          cfg.Roles != nil,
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
		now:               now,
		newID:             newID,
		lifetime:          lifetime,
	}
	if cfg.Passkeys != nil {
		s.passkeys, err = newPasskeys(cfg.Store, cfg.Origin, *cfg.Passkeys)
		if err != nil {
			return nil, err
		}
	}
	if s.hasher == nil {
		s.hasher, err = NewArgon2id(Argon2idConfig{})
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
	}
	if s.passwords {
		s.dummy, err = s.hasher.Hash(context.Background(), rand.Text())
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
	}
	return s, nil
}

// MinPasswordLength returns the configured minimum rune length for new passwords.
func (s *Service) MinPasswordLength() int { return s.minPasswordLength }

// Origin returns the trusted browser origin.
func (s *Service) Origin() string { return s.origin }

// BasePath returns the path prefix used for links in account mail.
func (s *Service) BasePath() string { return s.basePath }

// PasswordsEnabled reports whether local password sign-in is enabled.
func (s *Service) PasswordsEnabled() bool { return s.passwords }

// RecoveryEnabled reports whether invitations and password resets are enabled.
func (s *Service) RecoveryEnabled() bool { return s.mailer != nil }

// HasRoles reports whether role checks are configured.
func (s *Service) HasRoles() bool { return s.hasRoles }

// HasRole reports whether role is configured.
func (s *Service) HasRole(role string) bool { return s.roles[role] != nil }

// HasAction reports whether any configured role grants action.
func (s *Service) HasAction(action string) bool {
	for _, grants := range s.roles {
		if grants[action] {
			return true
		}
	}
	return false
}

// Now returns the current time on the service clock.
func (s *Service) Now() time.Time { return s.now() }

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
