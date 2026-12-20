// Package account provides optional SQL-backed accounts for Go web apps.
// Use one service per application database. Each account is either local,
// with a password, or bound to an exact OIDC issuer and subject, provisioned
// ahead of time or created through the application's admission hook.
package account

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/base64"
	"errors"
	"io/fs"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/alexedwards/argon2id"
	"github.com/mr-karan/authkit/login"
)

//go:embed migrations
var migrations embed.FS

// SQLiteMigrations and PostgresMigrations list the schema steps for SQLite
// 3.35+ and PostgreSQL, in order. Apply each step once, in its own
// transaction, through the application's migration runner, and record how
// many steps ran. A release only appends steps and never edits a released
// one, so an upgrade applies the steps past that count. New never executes or
// checks them. The SQL ships in account/migrations for review. Each step's
// header says how to apply it. SQLite step 2 rebuilds authkit_users: it
// needs foreign keys turned off first when the table already has rows, and
// it refuses a second run, application columns, triggers and indexes on the
// table; see the operations guide.
var (
	SQLiteMigrations   = load("sqlite")
	PostgresMigrations = load("postgres")
)

func load(engine string) []string {
	names, err := fs.Glob(migrations, "migrations/"+engine+"/*.sql")
	if err != nil || len(names) == 0 {
		panic("account: missing migrations")
	}
	steps := make([]string, len(names))
	for i, name := range names {
		b, err := migrations.ReadFile(name)
		if err != nil {
			panic(err)
		}
		steps[i] = string(b)
	}
	return steps
}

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

// Config describes a single app. Use a trusted HTTPS origin without a path.
// Development permits HTTP on 127.0.0.1, localhost or [::1] only.
type Config struct {
	DB *sql.DB
	// ReadDB optionally serves Authenticate, LookupID and List, so session
	// checks do not wait for a single-writer DB pool. It must read the same
	// database as DB and see every committed write at once, such as a second
	// SQLite pool on the same file. Never use an asynchronous replica: a
	// revoked session could stay valid until the replica catches up.
	ReadDB      *sql.DB
	Origin      string
	CookieName  string
	Development bool
	Roles       map[string][]string
	// Passwords enables password sign-in for local accounts, the
	// /auth/login and /auth/change forms, and sessions of local accounts.
	// Administrators set passwords with CreateLocal and SetPassword.
	Passwords bool
	// Mailer adds email invitations and password recovery. It requires
	// Passwords. Leave nil when there is no mail relay.
	Mailer Mailer
	// RejectPassword optionally checks a local breached-password blocklist.
	// Never log the supplied password or send it to a remote service.
	RejectPassword func(string) bool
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
	// minimal built-in forms and plain-text errors. See Page.
	Render func(http.ResponseWriter, *http.Request, Page)
	// OnEvent receives sign-in outcomes and account changes after they
	// commit. It runs synchronously on the request path, so it must return
	// quickly and be safe for concurrent use. See Event.
	OnEvent func(context.Context, Event)
	// OnError receives bounded operational failures from the mail worker.
	// It must be concurrency safe. No account or provider data is included.
	OnError func(error)
}

// Service owns a bounded mail worker when local passwords are enabled.
// Close it before closing the application database.
type Service struct {
	db, read       *sql.DB
	origin, cookie string
	secure         bool
	roles          map[string]map[string]bool
	passwords      bool
	mailer         Mailer
	reject         func(string) bool
	report         func(error)
	onEvent        func(context.Context, Event)
	render         func(http.ResponseWriter, *http.Request, Page)
	custom         bool
	prefix         string
	fallback       string
	afterLogout    string
	now            func() time.Time
	lifetime       time.Duration
	dummy          string
	slots          chan struct{}
	jobs           chan job
	cancel         context.CancelFunc
	wg             sync.WaitGroup
	limits         limiter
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

// New starts an independent service. Use the same configuration on every replica.
func New(cfg Config) (*Service, error) {
	u, err := url.Parse(cfg.Origin)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Scheme+"://"+u.Host != cfg.Origin ||
		u.Host != strings.ToLower(u.Host) || strings.HasSuffix(u.Host, ":") ||
		(u.Scheme == "https" && u.Port() == "443") || (u.Scheme == "http" && u.Port() == "80") ||
		(u.Scheme != "https" && !(cfg.Development && u.Scheme == "http" && slices.Contains(loopback, u.Hostname()))) ||
		cfg.DB == nil || !label.MatchString(cfg.CookieName) || len(cfg.Roles) == 0 {
		return nil, errors.New("account: invalid origin, database, cookie name or roles")
	}
	prefix := cmp.Or(cfg.ReturnPrefix, "/")
	fallback, after := cmp.Or(cfg.Fallback, prefix), cmp.Or(cfg.AfterLogout, "/")
	if login.ReturnPath("/", "", prefix) != prefix || strings.Contains(prefix, "?") ||
		login.ReturnPath(prefix, "", fallback) != fallback || login.ReturnPath("/", "", after) != after {
		return nil, errors.New("account: invalid ReturnPrefix, Fallback or AfterLogout")
	}
	if cfg.Mailer != nil && !cfg.Passwords {
		return nil, errors.New("account: Mailer requires Passwords")
	}
	lifetime := cmp.Or(cfg.SessionLifetime, 8*time.Hour)
	if lifetime < time.Minute || lifetime > 30*24*time.Hour {
		return nil, errors.New("account: session lifetime must be between one minute and 30 days")
	}
	s := &Service{db: cfg.DB, read: cmp.Or(cfg.ReadDB, cfg.DB), origin: cfg.Origin, secure: u.Scheme == "https", roles: make(map[string]map[string]bool),
		passwords: cfg.Passwords, mailer: cfg.Mailer, reject: cfg.RejectPassword, report: cfg.OnError, onEvent: cfg.OnEvent, now: time.Now, lifetime: lifetime, render: cfg.Render, custom: cfg.Render != nil,
		prefix: prefix, fallback: fallback, afterLogout: after, slots: make(chan struct{}, 2)}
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
	if s.render == nil {
		s.render = builtin
	}
	if s.passwords {
		s.dummy, err = argon2id.CreateHash(rand.Text(), &params)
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

func affected(res sql.Result, err error) error {
	if err != nil {
		return ErrUnavailable
	}
	n, err := res.RowsAffected()
	if err != nil {
		return ErrUnavailable
	}
	if n != 1 {
		return ErrDenied
	}
	return nil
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
	var address any
	if email != "" {
		address = email
	}
	uid := rand.Text()
	err := affected(s.db.ExecContext(ctx, `INSERT INTO authkit_users
        (id,username,email,role,issuer,subject) VALUES ($1,$2,$3,$4,$5,$6)
        ON CONFLICT DO NOTHING`, uid, username, address, role, id.Issuer, id.Subject))
	if errors.Is(err, ErrDenied) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	s.emit(ctx, Event{Kind: EventCreated, Method: "oidc", Reason: ReasonProvisioned, UserID: uid, Username: username,
		Issuer: id.Issuer, Subject: id.Subject, Role: role})
	return nil
}

// change updates one account row and reports the event to OnEvent.
func (s *Service) change(ctx context.Context, e Event, query string, args ...any) error {
	err := s.db.QueryRowContext(ctx, query+" RETURNING username", args...).Scan(&e.Username)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDenied
	}
	if err != nil {
		return ErrUnavailable
	}
	s.emit(ctx, e)
	return nil
}

// SetRole is a privileged operation. Active sessions see changes on their next request.
func (s *Service) SetRole(ctx context.Context, id, role string) error {
	if s.roles[role] == nil {
		return ErrDenied
	}
	return s.change(ctx, Event{Kind: EventRoleChanged, Reason: ReasonAdmin, UserID: id, Role: role},
		`UPDATE authkit_users SET role=$1 WHERE id=$2 AND (password_hash IS NOT NULL OR issuer IS NOT NULL)`, role, id)
}

// Disable invalidates all sessions and outstanding links in the same update.
func (s *Service) Disable(ctx context.Context, id string) error {
	return s.change(ctx, Event{Kind: EventDisabled, UserID: id}, `UPDATE authkit_users SET disabled=1,
        revision=revision+1,link_digest=NULL,link_kind=NULL,link_until=NULL WHERE id=$1`, id)
}

// RevokeAll invalidates every current session, including the caller's.
func (s *Service) RevokeAll(ctx context.Context, id string) error {
	return s.change(ctx, Event{Kind: EventRevoked, UserID: id}, `UPDATE authkit_users SET revision=revision+1 WHERE id=$1`, id)
}

// Purge removes expired or invalidated sessions and clears expired link digests.
// It never removes users, including unclaimed invitations.
func (s *Service) Purge(ctx context.Context) error {
	now := s.now().Unix()
	if _, err := s.db.ExecContext(ctx, `DELETE FROM authkit_sessions WHERE expires<=$1
        OR NOT EXISTS (SELECT 1 FROM authkit_users u WHERE u.id=authkit_sessions.user_id
        AND u.revision=authkit_sessions.revision)`, now); err != nil {
		return ErrUnavailable
	}
	_, err := s.db.ExecContext(ctx, `UPDATE authkit_users SET link_digest=NULL,link_kind=NULL,link_until=NULL
        WHERE link_until<=$1`, now)
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

// LookupID resolves a username for privileged administrative operations,
// including revoking an unclaimed invitation. Do not expose it publicly.
func (s *Service) LookupID(ctx context.Context, username string) (string, error) {
	var id string
	err := s.read.QueryRowContext(ctx, "SELECT id FROM authkit_users WHERE username=$1", normalize(username)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrDenied
	}
	if err != nil {
		return "", ErrUnavailable
	}
	return id, nil
}

// Enable restores a disabled account. Previous sessions and links stay invalid.
// A pending user needs a new invitation.
func (s *Service) Enable(ctx context.Context, id string) error {
	return s.change(ctx, Event{Kind: EventEnabled, UserID: id}, "UPDATE authkit_users SET disabled=0 WHERE id=$1 AND disabled=1", id)
}
