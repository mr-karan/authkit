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
	ForUpdate:         true,
	IsUniqueViolation: isUniqueViolation,
	LockAttempts:      lockAttempts,
	LockCeremonies:    lockCeremonies,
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

// Serialize capacity checks without blocking ordinary deletes, including
// the expiry purge that each writer already ran in this transaction.
func lockCeremonies(ctx context.Context, q sqlstore.Querier) error {
	_, err := q.ExecContext(ctx, "LOCK TABLE authkit_ceremonies IN SHARE UPDATE EXCLUSIVE MODE")
	return err
}

func lockAttempts(ctx context.Context, q sqlstore.Querier) error {
	var guard int
	return q.QueryRowContext(ctx, "SELECT id FROM oidc_attempt_guard WHERE id = 1 FOR UPDATE").Scan(&guard)
}

// AccountsConfig selects application-owned database pools for NewAccounts.
type AccountsConfig struct {
	DB *sql.DB
	// ReadDB optionally serves reads outside transactions. It must see
	// committed writes immediately. An asynchronous replica is unsafe.
	ReadDB *sql.DB
}

// Accounts stores accounts and sessions on PostgreSQL.
type Accounts struct {
	core *sqlstore.Accounts
}

var (
	_ account.Store                = (*Accounts)(nil)
	_ account.SessionStore         = (*Accounts)(nil)
	_ account.SessionAuthenticator = (*Accounts)(nil)
)

// NewAccounts wraps a database with AccountMigrations already applied.
// It never runs or validates migrations.
func NewAccounts(cfg AccountsConfig) (*Accounts, error) {
	core, err := sqlstore.NewAccounts(cfg.DB, cfg.ReadDB, dialect)
	if err != nil {
		return nil, err
	}
	return &Accounts{core: core}, nil
}

func (a *Accounts) Get(ctx context.Context, by account.Lookup) (account.StoredUser, error) {
	return a.core.Get(ctx, by)
}

func (a *Accounts) List(ctx context.Context) ([]account.StoredUser, error) {
	return a.core.List(ctx)
}

func (a *Accounts) Tx(ctx context.Context, fn func(account.AccountTx) error) error {
	return a.core.Tx(ctx, fn)
}

func (a *Accounts) GetPasskey(ctx context.Context, id string) (account.StoredPasskey, error) {
	return a.core.GetPasskey(ctx, id)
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

func (a *Accounts) AuthenticateSession(ctx context.Context, digest string, now time.Time) (account.StoredUser, error) {
	return a.core.AuthenticateSession(ctx, digest, now)
}
