package account

import (
	"context"
	"errors"
	"time"
)

// ErrNotFound reports that no matching account, session, or link exists.
var ErrNotFound = errors.New("account: not found")

// LinkKind identifies a one-time emailed account link.
type LinkKind string

const (
	LinkInvite LinkKind = "invite"
	LinkReset  LinkKind = "reset"
)

// PendingLink holds the digest of an outstanding link. The zero value means none.
// SQL backends persist Expires at whole-second Unix precision.
type PendingLink struct {
	Digest  string
	Kind    LinkKind
	Expires time.Time
}

// StoredUser is the complete persisted account. Keep hashes and link digests
// out of logs, events and UI views. A pending local account has neither a
// password hash nor an issuer. SQL backends persist ResetAfter at whole-second
// Unix precision.
type StoredUser struct {
	ID, Username, Email, Role     string
	Disabled                      bool
	Revision                      int64
	PasswordHash, Issuer, Subject string
	Groups                        []string
	Link                          PendingLink
	ResetAfter                    time.Time
}

// Lookup selects exactly one key: ID, Username, Email, Issuer together with
// Subject, or LinkDigest. Get must reject empty, incomplete or ambiguous keys.
type Lookup struct {
	ID, Username, Email, Issuer, Subject, LinkDigest string
}

// Store persists accounts and is safe for concurrent use. Return ErrNotFound
// for missing rows and ErrConflict for uniqueness violations. Get and List
// return independent snapshots. List orders accounts by username.
//
// Tx runs fn with exclusive access to the accounts it reads for update.
// Commit only on nil. On error, roll back all writes and propagate the error.
// Concurrent transactions must never lose an update or redeem a link twice.
type Store interface {
	Get(ctx context.Context, by Lookup) (StoredUser, error)
	List(ctx context.Context) ([]StoredUser, error)
	Tx(ctx context.Context, fn func(AccountTx) error) error
}

// AccountTx is valid only during the Store.Tx callback. Create defaults a zero
// Revision to 1. Update replaces the record by ID. PurgeLinks clears links
// expiring at or before now.
type AccountTx interface {
	Get(ctx context.Context, by Lookup) (StoredUser, error)
	Create(ctx context.Context, u StoredUser) error
	Update(ctx context.Context, u StoredUser) error
	Delete(ctx context.Context, id string) error
	PurgeLinks(ctx context.Context, now time.Time) error
}

// Session represents one browser session keyed by the SHA-256 digest of its
// cookie value. SQL backends persist Expires at whole-second Unix precision.
type Session struct {
	Digest, UserID string
	Revision       int64
	Expires        time.Time
}

// SessionStore persists browser sessions. GetSession returns ErrNotFound for
// missing or expired sessions. PurgeSessions removes only expired sessions.
type SessionStore interface {
	CreateSession(ctx context.Context, s Session) error
	GetSession(ctx context.Context, digest string, now time.Time) (Session, error)
	DeleteSession(ctx context.Context, digest string) (userID string, err error)
	DeleteUserSessions(ctx context.Context, userID string) error
	PurgeSessions(ctx context.Context, now time.Time) error
}

// SessionTx optionally extends a combined store's AccountTx. All writes share
// the account transaction. PurgeStaleSessions removes expired sessions and
// sessions with a missing account or a stale revision.
type SessionTx interface {
	CreateSession(ctx context.Context, s Session) error
	DeleteSession(ctx context.Context, digest string) (userID string, err error)
	DeleteUserSessions(ctx context.Context, userID string) error
	PurgeStaleSessions(ctx context.Context, now time.Time) error
}

// SessionAuthenticator optionally resolves a live session and its enabled,
// matching-revision account in one read. Otherwise return ErrNotFound.
type SessionAuthenticator interface {
	AuthenticateSession(ctx context.Context, digest string, now time.Time) (StoredUser, error)
}
