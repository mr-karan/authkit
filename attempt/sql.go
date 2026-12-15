package attempt

import (
	"context"
	"database/sql"
	"database/sql/driver"
	_ "embed"
	"errors"
	"time"

	"github.com/mr-karan/authkit/login"
)

// SQLiteSchema is the initial migration for SQLite 3.35 or later.
//
//go:embed sqlite.sql
var SQLiteSchema string

// PostgresSchema is the initial migration for PostgreSQL.
//
//go:embed postgres.sql
var PostgresSchema string

// SQL uses an application-owned database. Configure the same capacity on
// every replica sharing the tables. The caller owns migrations and cleanup.
type SQL struct {
	db       *sql.DB
	capacity int
	postgres bool
}

// NewSQLite uses a database with SQLiteSchema already installed. Configure a
// bounded busy timeout on every connection (see the storage guide).
func NewSQLite(db *sql.DB, capacity int) (*SQL, error) { return newSQL(db, capacity, false) }

// NewPostgres uses a database with PostgresSchema already installed.
func NewPostgres(db *sql.DB, capacity int) (*SQL, error) { return newSQL(db, capacity, true) }

func newSQL(db *sql.DB, capacity int, postgres bool) (*SQL, error) {
	if db == nil {
		return nil, errors.New("attempt: nil database")
	}
	if capacity <= 0 {
		return nil, errCapacity
	}
	return &SQL{db, capacity, postgres}, nil
}

type executor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

const purgeSQL = "DELETE FROM oidc_attempts WHERE expires_ns <= $1"

// Purge removes expired attempts, including during periods with no new logins.
func (s *SQL) Purge(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, purgeSQL, now.UnixNano())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// Put serializes the capacity check and insert across concurrent writers.
func (s *SQL) Put(ctx context.Context, key [32]byte, a login.Attempt, now time.Time) error {
	if !a.Expires.After(now) {
		return errExpiry
	}
	if s.postgres {
		tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
		if err != nil {
			return err
		}
		defer tx.Rollback()
		var guard int
		if err := tx.QueryRowContext(ctx, "SELECT id FROM oidc_attempt_guard WHERE id = 1 FOR UPDATE").Scan(&guard); err != nil {
			return err
		}
		if err := s.insert(ctx, tx, key, a, now); err != nil {
			return err
		}
		return tx.Commit()
	}
	// database/sql has no portable immediate-write transaction option.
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
				// Do not put a connection with unknown transaction state back in the pool.
				_ = conn.Raw(func(any) error { return driver.ErrBadConn })
			}
		}
	}()
	if err = s.insert(ctx, conn, key, a, now); err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx, "COMMIT")
	committed = err == nil
	return err
}

func (s *SQL) insert(ctx context.Context, db executor, key [32]byte, a login.Attempt, now time.Time) error {
	if _, err := db.ExecContext(ctx, purgeSQL, now.UnixNano()); err != nil {
		return err
	}
	var count int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM oidc_attempts").Scan(&count); err != nil {
		return err
	}
	if count >= s.capacity {
		return login.ErrFull
	}
	_, err := db.ExecContext(ctx, `INSERT INTO oidc_attempts
 (attempt_key, fingerprint, callback_url, nonce, verifier, next_path, expires_ns)
 VALUES ($1,$2,$3,$4,$5,$6,$7)`, key[:], a.Fingerprint[:], a.CallbackURL, a.Nonce, a.Verifier, a.Next, a.Expires.UnixNano())
	return err
}

// Take uses a single atomic delete. No transaction survives the return.
func (s *SQL) Take(ctx context.Context, key [32]byte, now time.Time) (login.Attempt, bool, error) {
	var a login.Attempt
	var fp []byte
	var expires int64
	err := s.db.QueryRowContext(ctx, `DELETE FROM oidc_attempts
 WHERE attempt_key = $1 AND expires_ns > $2
 RETURNING fingerprint, callback_url, nonce, verifier, next_path, expires_ns`, key[:], now.UnixNano()).Scan(&fp, &a.CallbackURL, &a.Nonce, &a.Verifier, &a.Next, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return login.Attempt{}, false, nil
	}
	if err != nil {
		return login.Attempt{}, false, err
	}
	if len(fp) != 32 {
		return login.Attempt{}, false, errors.New("attempt: invalid fingerprint")
	}
	a.Fingerprint = [32]byte(fp)
	a.Expires = time.Unix(0, expires).UTC()
	return a, true, nil
}
