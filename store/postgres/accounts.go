package postgres

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/mr-karan/authkit/account"
	"github.com/mr-karan/authkit/internal/sqlstore"
)

var dialect = sqlstore.Dialect{
	Name:              "postgres",
	WithWriteTx:       beginTx,
	LockInviteRow:     " FOR UPDATE",
	IsUniqueViolation: isUniqueViolation,
	LockAttempts:      lockAttempts,
}

func beginTx(ctx context.Context, db *sql.DB, fn func(q sqlstore.Querier) error) error {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func isUniqueViolation(err error) bool {
	var sqlErr interface{ SQLState() string }
	return errors.As(err, &sqlErr) && sqlErr.SQLState() == "23505"
}

func lockAttempts(ctx context.Context, q sqlstore.Querier) error {
	var guard int
	return q.QueryRowContext(ctx, "SELECT id FROM oidc_attempt_guard WHERE id = 1 FOR UPDATE").Scan(&guard)
}

type accountOptions struct {
	read *sql.DB
}

// AccountOption configures NewAccounts.
type AccountOption func(*accountOptions)

// WithReadDB routes read operations (GetByID, GetByUsername, GetByOIDC, List,
// AuthenticateSession, GetSession, FindLink) to read instead of the primary DB.
// It must see every committed write immediately; never use an async replica.
func WithReadDB(read *sql.DB) AccountOption {
	return func(o *accountOptions) { o.read = read }
}

// Accounts implements account.Store, account.SessionStore, account.LinkStore,
// and account.AtomicSessionStore on PostgreSQL.
type Accounts struct {
	core *sqlstore.Accounts
}

var (
	_ account.Store              = (*Accounts)(nil)
	_ account.SessionStore       = (*Accounts)(nil)
	_ account.LinkStore          = (*Accounts)(nil)
	_ account.AtomicSessionStore = (*Accounts)(nil)
)

// NewAccounts wraps an application-owned PostgreSQL database with
// AccountMigrations already applied. NewAccounts never runs migrations.
func NewAccounts(db *sql.DB, opts ...AccountOption) (*Accounts, error) {
	var o accountOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	core, err := sqlstore.NewAccounts(db, o.read, dialect)
	if err != nil {
		return nil, err
	}
	return &Accounts{core: core}, nil
}

func (a *Accounts) Create(ctx context.Context, u account.StoredUser) error {
	return a.core.Create(ctx, u)
}
func (a *Accounts) GetByID(ctx context.Context, id string) (account.StoredUser, error) {
	return a.core.GetByID(ctx, id)
}
func (a *Accounts) GetByUsername(ctx context.Context, username string) (account.StoredUser, error) {
	return a.core.GetByUsername(ctx, username)
}
func (a *Accounts) GetByOIDC(ctx context.Context, issuer, subject string) (account.StoredUser, error) {
	return a.core.GetByOIDC(ctx, issuer, subject)
}
func (a *Accounts) List(ctx context.Context) ([]account.StoredUser, error) {
	return a.core.List(ctx)
}
func (a *Accounts) UpdateOIDC(ctx context.Context, id string, upd account.OIDCUpdate) (int64, error) {
	return a.core.UpdateOIDC(ctx, id, upd)
}
func (a *Accounts) SetRole(ctx context.Context, id, role string) (string, error) {
	return a.core.SetRole(ctx, id, role)
}
func (a *Accounts) SetDisabled(ctx context.Context, id string, disabled bool) (string, error) {
	return a.core.SetDisabled(ctx, id, disabled)
}
func (a *Accounts) BumpRevision(ctx context.Context, id string) (string, error) {
	return a.core.BumpRevision(ctx, id)
}
func (a *Accounts) SetPassword(ctx context.Context, id, hash string, expectRevision int64) (string, string, error) {
	return a.core.SetPassword(ctx, id, hash, expectRevision)
}
func (a *Accounts) Delete(ctx context.Context, id string) (string, error) {
	return a.core.Delete(ctx, id)
}
func (a *Accounts) CreateSession(ctx context.Context, s account.Session) error {
	return a.core.CreateSession(ctx, s)
}
func (a *Accounts) GetSession(ctx context.Context, digest string, now time.Time) (account.Session, error) {
	return a.core.GetSession(ctx, digest, now)
}
func (a *Accounts) DeleteSession(ctx context.Context, digest string) (string, error) {
	return a.core.DeleteSession(ctx, digest)
}
func (a *Accounts) DeleteUserSessions(ctx context.Context, userID string) error {
	return a.core.DeleteUserSessions(ctx, userID)
}
func (a *Accounts) PurgeSessions(ctx context.Context, now time.Time) error {
	return a.core.PurgeSessions(ctx, now)
}
func (a *Accounts) PurgeStaleSessions(ctx context.Context, now time.Time) error {
	return a.core.PurgeStaleSessions(ctx, now)
}
func (a *Accounts) AuthenticateSession(ctx context.Context, digest string, now time.Time) (account.StoredUser, error) {
	return a.core.AuthenticateSession(ctx, digest, now)
}
func (a *Accounts) StartSession(ctx context.Context, s account.Session, replaceDigest string, allowRole func(string) bool) (account.StoredUser, error) {
	return a.core.StartSession(ctx, s, replaceDigest, allowRole)
}
func (a *Accounts) UpsertInvite(ctx context.Context, user account.StoredUser, digest string, expires time.Time) (string, error) {
	return a.core.UpsertInvite(ctx, user, digest, expires)
}
func (a *Accounts) IssueReset(ctx context.Context, email, digest string, expires, nextAllowed, now time.Time) (string, error) {
	return a.core.IssueReset(ctx, email, digest, expires, nextAllowed, now)
}
func (a *Accounts) FindLink(ctx context.Context, digest string, kind account.LinkKind, now time.Time) (string, error) {
	return a.core.FindLink(ctx, digest, kind, now)
}
func (a *Accounts) RedeemLink(ctx context.Context, userID, digest string, kind account.LinkKind, passwordHash string, now time.Time) (string, string, error) {
	return a.core.RedeemLink(ctx, userID, digest, kind, passwordHash, now)
}
func (a *Accounts) ClearLink(ctx context.Context, digest string) error {
	return a.core.ClearLink(ctx, digest)
}
func (a *Accounts) PurgeLinks(ctx context.Context, now time.Time) error {
	return a.core.PurgeLinks(ctx, now)
}
