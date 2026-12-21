package postgres

import (
	"context"
	"database/sql"
	"time"

	"github.com/mr-karan/authkit/internal/sqlstore"
	"github.com/mr-karan/authkit/login"
)

// Attempts implements login.AttemptStore on PostgreSQL. Callers own migrations
// and cleanup.
type Attempts struct {
	core *sqlstore.Attempts
}

var _ login.AttemptStore = (*Attempts)(nil)

// AttemptsConfig configures the pending login store.
type AttemptsConfig struct {
	DB       *sql.DB
	Capacity int // Positive limit shared by all handles.
}

// NewAttempts wraps an application-owned PostgreSQL database with
// AttemptMigrations already applied. Configure the same capacity on every
// replica sharing the tables.
func NewAttempts(cfg AttemptsConfig) (*Attempts, error) {
	core, err := sqlstore.NewAttempts(cfg.DB, cfg.Capacity, dialect)
	if err != nil {
		return nil, err
	}
	return &Attempts{core: core}, nil
}

// Purge removes expired attempts, including during periods with no new logins.
func (s *Attempts) Purge(ctx context.Context, now time.Time) (int64, error) {
	return s.core.Purge(ctx, now)
}

// Put serializes the capacity check and insert across concurrent writers using
// the oidc_attempt_guard row lock.
func (s *Attempts) Put(ctx context.Context, key [32]byte, a login.Attempt, now time.Time) error {
	return s.core.Put(ctx, key, a, now)
}

// Take uses a single atomic delete. No transaction survives the return.
func (s *Attempts) Take(ctx context.Context, key [32]byte, now time.Time) (login.Attempt, bool, error) {
	return s.core.Take(ctx, key, now)
}
