package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/mr-karan/authkit/login"
)

const purgeAttemptsSQL = "DELETE FROM oidc_attempts WHERE expires_ns <= $1"

// Attempts implements login.AttemptStore over a database/sql handle.
type Attempts struct {
	db       *sql.DB
	capacity int
	dialect  Dialect
}

// NewAttempts wraps db using dialect and a positive capacity.
func NewAttempts(db *sql.DB, capacity int, dialect Dialect) (*Attempts, error) {
	if db == nil {
		return nil, errors.New(dialect.Name + ": nil database")
	}
	if capacity <= 0 {
		return nil, errors.New(dialect.Name + ": capacity must be positive")
	}
	return &Attempts{db: db, capacity: capacity, dialect: dialect}, nil
}

// Purge removes expired attempts, including during periods with no new logins.
func (s *Attempts) Purge(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, purgeAttemptsSQL, now.UnixNano())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Put serializes the capacity check and insert across concurrent writers.
func (s *Attempts) Put(ctx context.Context, key [32]byte, a login.Attempt, now time.Time) error {
	if !a.Expires.After(now) {
		return errors.New(s.dialect.Name + ": expiration must be in the future")
	}
	return s.dialect.WithWriteTx(ctx, s.db, func(q Querier) error {
		if s.dialect.LockAttempts != nil {
			if err := s.dialect.LockAttempts(ctx, q); err != nil {
				return err
			}
		}
		if _, err := q.ExecContext(ctx, purgeAttemptsSQL, now.UnixNano()); err != nil {
			return err
		}
		var count int
		if err := q.QueryRowContext(ctx, "SELECT count(*) FROM oidc_attempts").Scan(&count); err != nil {
			return err
		}
		if count >= s.capacity {
			return login.ErrFull
		}
		_, err := q.ExecContext(ctx, `INSERT INTO oidc_attempts
			(attempt_key, fingerprint, callback_url, nonce, verifier, next_path, expires_ns)
			VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			key[:], a.Fingerprint[:], a.CallbackURL, a.Nonce, a.Verifier, a.Next, a.Expires.UnixNano())
		return err
	})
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
		return login.Attempt{}, false, errors.New(s.dialect.Name + ": invalid fingerprint")
	}
	a.Fingerprint = [32]byte(fp)
	a.Expires = time.Unix(0, expires).UTC()
	return a, true, nil
}
