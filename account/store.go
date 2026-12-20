package account

import (
	"context"
	"errors"
	"time"
)

// ErrNotFound reports that no matching account, session, or link exists.
var ErrNotFound = errors.New("account: not found")

// StoredUser holds the persisted state of one account. Never expose password
// hashes outside PasswordHasher or include them in logs, events, or UI views.
type StoredUser struct {
	ID           string
	Username     string
	Email        string // empty for an OIDC account created without one
	Role         string
	Disabled     bool
	Revision     int64
	PasswordHash string // empty for OIDC and pending local accounts
	Issuer       string
	Subject      string
	Groups       []string
}

// OIDCUpdate describes fields to apply to an enabled OIDC account.
// SetEmail replaces the stored email (empty clears it). Role, when non-empty,
// replaces the stored role; an empty Role keeps the current stored role.
// Groups always replaces the stored group snapshot (nil or empty clears it).
type OIDCUpdate struct {
	SetEmail bool
	Email    string
	Role     string
	Groups   []string
}

// Store persists accounts. All methods must be safe for concurrent use.
// Return ErrNotFound for missing rows and ErrConflict for uniqueness clashes.
// Any other error is mapped to ErrUnavailable by Service.
type Store interface {
	Create(ctx context.Context, u StoredUser) error
	GetByID(ctx context.Context, id string) (StoredUser, error)
	GetByUsername(ctx context.Context, username string) (StoredUser, error)
	GetByOIDC(ctx context.Context, issuer, subject string) (StoredUser, error)
	List(ctx context.Context) ([]StoredUser, error)

	// UpdateOIDC applies upd only when the account exists, is an OIDC account,
	// and is enabled, returning the current revision (or ErrNotFound / ErrConflict).
	UpdateOIDC(ctx context.Context, id string, upd OIDCUpdate) (revision int64, err error)

	// SetRole updates the role of a claimed account (password or OIDC),
	// returning its username (or ErrNotFound).
	SetRole(ctx context.Context, id, role string) (username string, err error)

	// SetDisabled sets disabled. When disabling, it must atomically bump
	// Revision and clear any pending link associated with the account.
	// When enabling, it succeeds only if the account is currently disabled.
	SetDisabled(ctx context.Context, id string, disabled bool) (username string, err error)

	// BumpRevision increments the account revision, ending all existing sessions.
	BumpRevision(ctx context.Context, id string) (username string, err error)

	// SetPassword replaces the password hash of a local account (issuer == ""),
	// atomically bumps Revision, and clears any pending link. When
	// expectRevision is 0 it applies to any local account (including pending);
	// when positive it requires Revision == expectRevision and !Disabled.
	SetPassword(ctx context.Context, id, hash string, expectRevision int64) (username, email string, err error)

	// Delete removes the account and returns its username (or ErrNotFound).
	Delete(ctx context.Context, id string) (username string, err error)
}

// Session represents one browser session keyed by the SHA-256 digest of its
// cookie value.
type Session struct {
	Digest   string
	UserID   string
	Revision int64
	Expires  time.Time
}

// SessionStore persists browser sessions. Optional on Config when Store also
// implements SessionStore. SQL SessionStore implementations require pairing
// with their own Store because authkit_sessions references authkit_users.
type SessionStore interface {
	CreateSession(ctx context.Context, s Session) error
	GetSession(ctx context.Context, digest string, now time.Time) (Session, error)
	DeleteSession(ctx context.Context, digest string) (userID string, err error)
	DeleteUserSessions(ctx context.Context, userID string) error
	// PurgeSessions removes only expired sessions (expires <= now).
	// Standalone session stores do not inspect account revisions.
	PurgeSessions(ctx context.Context, now time.Time) error
}

// AtomicSessionStore is an optional fast path implemented by stores that
// back both accounts and sessions in the same storage engine (such as
// store/sqlite, store/postgres, and store/memory). Service uses it when
// Config.Sessions is nil or references the same backend as Config.Store.
// On an AtomicSessionStore, Store.Delete must atomically remove both the
// account and its sessions in one transaction or lock.
type AtomicSessionStore interface {
	// AuthenticateSession resolves a live session and its enabled,
	// matching-revision account in one read.
	AuthenticateSession(ctx context.Context, digest string, now time.Time) (StoredUser, error)
	// StartSession atomically verifies the account is enabled with
	// Revision == s.Revision and (when allowRole is non-nil) allowRole(u.Role)
	// before inserting s and deleting replaceDigest if non-empty. It returns
	// ErrNotFound for missing, disabled, or stale-revision accounts, and
	// ErrDenied when allowRole rejects the role (leaving replaceDigest intact).
	StartSession(ctx context.Context, s Session, replaceDigest string, allowRole func(string) bool) (StoredUser, error)
	// PurgeStaleSessions removes expired sessions and sessions whose account
	// no longer exists or has a different revision.
	PurgeStaleSessions(ctx context.Context, now time.Time) error
}

// LinkKind identifies a one-time emailed account link.
type LinkKind string

const (
	LinkInvite LinkKind = "invite"
	LinkReset  LinkKind = "reset"
)

// LinkStore persists single-use invitation and password reset links.
// It is an optional capability interface implemented by Config.Store and is
// required only when Config.Mailer is non-nil, because link mutations must be
// atomic with account password, revision, and disabled state.
type LinkStore interface {
	// UpsertInvite creates a pending local account with digest, or rotates the
	// invite link when email matches an enabled pending local account with the
	// same username and role. Otherwise it returns ErrConflict.
	UpsertInvite(ctx context.Context, user StoredUser, digest string, expires time.Time) (userID string, err error)

	// IssueReset records a reset link for an enabled local account whose
	// cooldown has elapsed (reset_after <= now), setting reset_after to
	// nextAllowed and returning its username (or ErrNotFound).
	IssueReset(ctx context.Context, email, digest string, expires, nextAllowed, now time.Time) (username string, err error)

	// FindLink returns the account ID for an unexpired link matching kind on
	// an enabled account (or ErrNotFound).
	FindLink(ctx context.Context, digest string, kind LinkKind, now time.Time) (userID string, err error)

	// RedeemLink atomically verifies digest, kind, expiry, enabled state, and
	// account eligibility (pending local for LinkInvite, active local for
	// LinkReset), sets passwordHash, bumps Revision, and consumes the link.
	RedeemLink(ctx context.Context, userID, digest string, kind LinkKind, passwordHash string, now time.Time) (username, email string, err error)

	// ClearLink invalidates one exact link digest (used after delivery failure).
	ClearLink(ctx context.Context, digest string) error

	// PurgeLinks clears expired link digests (link_until <= now).
	PurgeLinks(ctx context.Context, now time.Time) error
}
