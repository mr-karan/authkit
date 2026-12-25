package sqlite

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"strings"
	"time"

	"github.com/mr-karan/authkit/account"
	"github.com/mr-karan/authkit/internal/sqlstore"
)

var dialect = sqlstore.Dialect{
	Name:              "sqlite",
	WithWriteTx:       beginImmediate,
	IsUniqueViolation: isUniqueViolation,
}

func beginImmediate(ctx context.Context, db *sql.DB, fn func(q sqlstore.Querier) error) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	committed := false
	defer func() {
		if !committed {
			if _, rollbackErr := conn.ExecContext(context.Background(), "ROLLBACK"); rollbackErr != nil &&
				!strings.Contains(rollbackErr.Error(), "no transaction is active") {
				_ = conn.Raw(func(any) error { return driver.ErrBadConn })
			}
		}
	}()
	if _, err = conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	if err = fn(conn); err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx, "COMMIT")
	committed = err == nil
	return err
}

func isUniqueViolation(err error) bool {
	var coded interface{ Code() int }
	if errors.As(err, &coded) && (coded.Code() == 2067 || coded.Code() == 1555) {
		return true
	}
	return strings.Contains(err.Error(), "UNIQUE constraint failed")
}

// AccountsConfig selects application-owned database pools for NewAccounts.
type AccountsConfig struct {
	DB *sql.DB
	// ReadDB optionally serves reads outside transactions. It must see
	// committed writes immediately. An asynchronous replica is unsafe.
	ReadDB *sql.DB
}

// Accounts stores accounts and sessions on SQLite 3.35+.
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
