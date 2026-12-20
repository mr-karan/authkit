package sqlite

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"time"

	"github.com/mr-karan/authkit/login"
)

var (
	errCapacity = errors.New("sqlite: capacity must be positive")
	errExpiry   = errors.New("sqlite: expiration must be in the future")
)

const purgeAttemptsSQL = "DELETE FROM oidc_attempts WHERE expires_ns <= $1"

// Attempts implements login.AttemptStore on SQLite 3.35+. Configure a bounded
// busy timeout on every connection. Callers own migrations and cleanup.
type Attempts struct {
	db       *sql.DB
	capacity int
}

var _ login.AttemptStore = (*Attempts)(nil)

// NewAttempts wraps an application-owned SQLite database with AttemptMigrations
// already applied. Configure the same capacity across handles sharing the file.
func NewAttempts(db *sql.DB, capacity int) (*Attempts, error) {
	if db == nil {
		return nil, errors.New("sqlite: nil database")
	}
	if capacity <= 0 {
		return nil, errCapacity
	}
	return &Attempts{db: db, capacity: capacity}, nil
}

// Purge removes expired attempts, including during periods with no new logins.
func (s *Attempts) Purge(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, purgeAttemptsSQL, now.UnixNano())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Put serializes the capacity check and insert across concurrent writers using
// BEGIN IMMEDIATE.
func (s *Attempts) Put(ctx context.Context, key [32]byte, a login.Attempt, now time.Time) error {
	if !a.Expires.After(now) {
		return errExpiry
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err = conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			if _, rollbackErr := conn.ExecContext(context.Background(), "ROLLBACK"); rollbackErr != nil {
				_ = conn.Raw(func(any) error { return driver.ErrBadConn })
			}
		}
	}()
	if _, err = conn.ExecContext(ctx, purgeAttemptsSQL, now.UnixNano()); err != nil {
		return err
	}
	var count int
	if err = conn.QueryRowContext(ctx, "SELECT count(*) FROM oidc_attempts").Scan(&count); err != nil {
		return err
	}
	if count >= s.capacity {
		return login.ErrFull
	}
	if _, err = conn.ExecContext(ctx, `INSERT INTO oidc_attempts
		(attempt_key, fingerprint, callback_url, nonce, verifier, next_path, expires_ns)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		key[:], a.Fingerprint[:], a.CallbackURL, a.Nonce, a.Verifier, a.Next, a.Expires.UnixNano()); err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx, "COMMIT")
	committed = err == nil
	return err
}

// Take uses a single atomic delete. No transaction survives the return.
func (s *Attempts) Take(ctx context.Context, key [32]byte, now time.Time) (login.Attempt, bool, error) {
	var a login.Attempt
	var fp []byte
	var expires int64
	err := s.db.QueryRowContext(ctx, `DELETE FROM oidc_attempts
		WHERE attempt_key = $1 AND expires_ns > $2
		RETURNING fingerprint, callback_url, nonce, verifier, next_path, expires_ns`,
		key[:], now.UnixNano()).Scan(&fp, &a.CallbackURL, &a.Nonce, &a.Verifier, &a.Next, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return login.Attempt{}, false, nil
	}
	if err != nil {
		return login.Attempt{}, false, err
	}
	if len(fp) != 32 {
		return login.Attempt{}, false, errors.New("sqlite: invalid fingerprint")
	}
	a.Fingerprint = [32]byte(fp)
	a.Expires = time.Unix(0, expires).UTC()
	return a, true, nil
}
