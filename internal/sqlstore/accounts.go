package sqlstore

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/mr-karan/authkit/account"
)

// Querier is satisfied by *sql.DB, *sql.Tx, and *sql.Conn.
type Querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Dialect captures the SQL locking and error differences between SQLite and
// PostgreSQL while sharing identical schema queries.
type Dialect struct {
	Name              string
	WithWriteTx       func(ctx context.Context, db *sql.DB, fn func(q Querier) error) error
	ForUpdate         bool
	IsUniqueViolation func(error) bool
	LockAttempts      func(ctx context.Context, q Querier) error
	LockCeremonies    func(ctx context.Context, q Querier) error
}

// Accounts stores accounts and sessions in the same database.
type Accounts struct {
	db, read *sql.DB
	dialect  Dialect
}

// NewAccounts wraps db (and optional read pool) using dialect.
func NewAccounts(db, read *sql.DB, dialect Dialect) (*Accounts, error) {
	if db == nil {
		return nil, errors.New(dialect.Name + ": nil database")
	}
	return &Accounts{db: db, read: cmp.Or(read, db), dialect: dialect}, nil
}

func nullableString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func nullableGroups(groups []string) (any, error) {
	if len(groups) == 0 {
		return nil, nil
	}
	b, err := json.Marshal(groups)
	if err != nil {
		return nil, err
	}
	return string(b), nil
}

// Create and Update share the same parameter order, with the immutable ID last.
func userArgs(u account.StoredUser) ([]any, error) {
	var until any
	if link := u.Link; link != (account.PendingLink{}) {
		if link.Digest == "" || (link.Kind != account.LinkInvite && link.Kind != account.LinkReset) || link.Expires.IsZero() {
			return nil, errors.New("sqlstore: invalid pending link")
		}
		until = link.Expires.Unix()
	}
	var resetAfter int64
	if !u.ResetAfter.IsZero() {
		resetAfter = u.ResetAfter.Unix()
	}
	groups, err := nullableGroups(u.Groups)
	if err != nil {
		return nil, err
	}
	disabled := 0
	if u.Disabled {
		disabled = 1
	}
	return []any{u.Username, nullableString(u.Email), u.Role, disabled, u.Revision,
		nullableString(u.PasswordHash), nullableString(u.Issuer), nullableString(u.Subject), groups,
		nullableString(u.Link.Digest), nullableString(string(u.Link.Kind)), until, resetAfter, u.ID}, nil
}

const userCols = `u.id,u.username,COALESCE(u.email,''),u.role,u.disabled,u.revision,
	COALESCE(u.password_hash,''),COALESCE(u.issuer,''),COALESCE(u.subject,''),u.oidc_groups,
	COALESCE(u.link_digest,''),COALESCE(u.link_kind,''),COALESCE(u.link_until,0),u.reset_after`

func scanUser(sc interface{ Scan(...any) error }) (account.StoredUser, error) {
	var u account.StoredUser
	var groups sql.NullString
	var until, resetAfter int64
	err := sc.Scan(&u.ID, &u.Username, &u.Email, &u.Role, &u.Disabled, &u.Revision,
		&u.PasswordHash, &u.Issuer, &u.Subject, &groups, &u.Link.Digest, &u.Link.Kind, &until, &resetAfter)
	if errors.Is(err, sql.ErrNoRows) {
		return account.StoredUser{}, account.ErrNotFound
	}
	if err != nil {
		return account.StoredUser{}, err
	}
	if u.Link.Digest != "" {
		u.Link.Expires = time.Unix(until, 0).UTC()
	}
	if resetAfter != 0 {
		u.ResetAfter = time.Unix(resetAfter, 0).UTC()
	}
	if groups.Valid && groups.String != "" {
		if err := json.Unmarshal([]byte(groups.String), &u.Groups); err != nil {
			return account.StoredUser{}, err
		}
		if len(u.Groups) == 0 {
			u.Groups = nil
		}
	}
	return u, nil
}

func get(ctx context.Context, q Querier, by account.Lookup, lock string) (account.StoredUser, error) {
	const query = `SELECT ` + userCols + ` FROM authkit_users u WHERE `
	switch by {
	case account.Lookup{}:
	case account.Lookup{ID: by.ID}:
		return scanUser(q.QueryRowContext(ctx, query+"id=$1"+lock, by.ID))
	case account.Lookup{Username: by.Username}:
		return scanUser(q.QueryRowContext(ctx, query+"username=$1"+lock, by.Username))
	case account.Lookup{Email: by.Email}:
		return scanUser(q.QueryRowContext(ctx, query+"email=$1"+lock, by.Email))
	case account.Lookup{LinkDigest: by.LinkDigest}:
		return scanUser(q.QueryRowContext(ctx, query+"link_digest=$1"+lock, by.LinkDigest))
	case account.Lookup{Issuer: by.Issuer, Subject: by.Subject}:
		if by.Issuer != "" && by.Subject != "" {
			return scanUser(q.QueryRowContext(ctx, query+"issuer=$1 AND subject=$2"+lock, by.Issuer, by.Subject))
		}
	}
	return account.StoredUser{}, errors.New("sqlstore: expected exactly one complete lookup key")
}

func (a *Accounts) Get(ctx context.Context, by account.Lookup) (account.StoredUser, error) {
	return get(ctx, a.read, by, "")
}

func (a *Accounts) List(ctx context.Context) ([]account.StoredUser, error) {
	rows, err := a.read.QueryContext(ctx, `SELECT `+userCols+` FROM authkit_users u ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []account.StoredUser
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, u)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return list, nil
}

type accountTx struct {
	q       Querier
	dialect Dialect
	done    bool
}

var (
	_ account.AccountTx = (*accountTx)(nil)
	_ account.SessionTx = (*accountTx)(nil)
)

func (a *Accounts) Tx(ctx context.Context, fn func(account.AccountTx) error) error {
	if fn == nil {
		return errors.New("sqlstore: nil transaction callback")
	}
	return a.dialect.WithWriteTx(ctx, a.db, func(q Querier) error {
		tx := &accountTx{q: q, dialect: a.dialect}
		defer func() { tx.done = true }()
		return fn(tx)
	})
}

func (tx *accountTx) Get(ctx context.Context, by account.Lookup) (account.StoredUser, error) {
	if tx.done {
		return account.StoredUser{}, sql.ErrTxDone
	}
	lock := ""
	if tx.dialect.ForUpdate {
		lock = " FOR UPDATE"
	}
	return get(ctx, tx.q, by, lock)
}

func (d Dialect) execOne(ctx context.Context, q Querier, missing error, query string, args ...any) error {
	res, err := q.ExecContext(ctx, query, args...)
	if err != nil {
		if d.IsUniqueViolation(err) {
			return account.ErrConflict
		}
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return missing
	}
	return nil
}

func (tx *accountTx) Create(ctx context.Context, u account.StoredUser) error {
	if tx.done {
		return sql.ErrTxDone
	}
	u.Revision = cmp.Or(u.Revision, int64(1))
	args, err := userArgs(u)
	if err != nil {
		return err
	}
	return tx.dialect.execOne(ctx, tx.q, account.ErrConflict, `INSERT INTO authkit_users
		(username,email,role,disabled,revision,password_hash,issuer,subject,oidc_groups,
		link_digest,link_kind,link_until,reset_after,id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) ON CONFLICT DO NOTHING`, args...)
}

func (tx *accountTx) Update(ctx context.Context, u account.StoredUser) error {
	if tx.done {
		return sql.ErrTxDone
	}
	args, err := userArgs(u)
	if err != nil {
		return err
	}
	return tx.dialect.execOne(ctx, tx.q, account.ErrNotFound, `UPDATE authkit_users SET
		username=$1,email=$2,role=$3,disabled=$4,revision=$5,password_hash=$6,issuer=$7,subject=$8,
		oidc_groups=$9,link_digest=$10,link_kind=$11,link_until=$12,reset_after=$13 WHERE id=$14`, args...)
}

func (tx *accountTx) Delete(ctx context.Context, id string) error {
	if tx.done {
		return sql.ErrTxDone
	}
	return tx.dialect.execOne(ctx, tx.q, account.ErrNotFound, `DELETE FROM authkit_users WHERE id=$1`, id)
}

func (tx *accountTx) PurgeLinks(ctx context.Context, now time.Time) error {
	if tx.done {
		return sql.ErrTxDone
	}
	_, err := tx.q.ExecContext(ctx, `UPDATE authkit_users SET link_digest=NULL,
		link_kind=NULL,link_until=NULL WHERE link_until<=$1`, now.Unix())
	return err
}

func (d Dialect) createSession(ctx context.Context, q Querier, s account.Session) error {
	return d.execOne(ctx, q, account.ErrConflict, `INSERT INTO authkit_sessions (digest,user_id,revision,expires)
		VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`, s.Digest, s.UserID, s.Revision, s.Expires.Unix())
}

func (a *Accounts) CreateSession(ctx context.Context, s account.Session) error {
	return a.dialect.createSession(ctx, a.db, s)
}

func (tx *accountTx) CreateSession(ctx context.Context, s account.Session) error {
	if tx.done {
		return sql.ErrTxDone
	}
	return tx.dialect.createSession(ctx, tx.q, s)
}

func (a *Accounts) GetSession(ctx context.Context, digest string, now time.Time) (account.Session, error) {
	var s account.Session
	var exp int64
	err := a.read.QueryRowContext(ctx, `SELECT user_id,revision,expires FROM authkit_sessions
		WHERE digest=$1 AND expires>$2`, digest, now.Unix()).Scan(&s.UserID, &s.Revision, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return account.Session{}, account.ErrNotFound
	}
	if err != nil {
		return account.Session{}, err
	}
	s.Digest = digest
	s.Expires = time.Unix(exp, 0).UTC()
	return s, nil
}

func deleteSession(ctx context.Context, q Querier, digest string) (string, error) {
	var userID string
	err := q.QueryRowContext(ctx, `DELETE FROM authkit_sessions WHERE digest=$1 RETURNING user_id`, digest).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", account.ErrNotFound
	}
	return userID, err
}

func (a *Accounts) DeleteSession(ctx context.Context, digest string) (string, error) {
	return deleteSession(ctx, a.db, digest)
}

func (tx *accountTx) DeleteSession(ctx context.Context, digest string) (string, error) {
	if tx.done {
		return "", sql.ErrTxDone
	}
	return deleteSession(ctx, tx.q, digest)
}

func deleteUserSessions(ctx context.Context, q Querier, userID string) error {
	_, err := q.ExecContext(ctx, `DELETE FROM authkit_sessions WHERE user_id=$1`, userID)
	return err
}

func (a *Accounts) DeleteUserSessions(ctx context.Context, userID string) error {
	return deleteUserSessions(ctx, a.db, userID)
}

func (tx *accountTx) DeleteUserSessions(ctx context.Context, userID string) error {
	if tx.done {
		return sql.ErrTxDone
	}
	return deleteUserSessions(ctx, tx.q, userID)
}

func (a *Accounts) PurgeSessions(ctx context.Context, now time.Time) error {
	_, err := a.db.ExecContext(ctx, `DELETE FROM authkit_sessions WHERE expires<=$1`, now.Unix())
	return err
}

func (tx *accountTx) PurgeStaleSessions(ctx context.Context, now time.Time) error {
	if tx.done {
		return sql.ErrTxDone
	}
	_, err := tx.q.ExecContext(ctx, `DELETE FROM authkit_sessions WHERE expires<=$1
		OR NOT EXISTS (SELECT 1 FROM authkit_users u WHERE u.id=authkit_sessions.user_id
		AND u.revision=authkit_sessions.revision)`, now.Unix())
	return err
}

func (a *Accounts) AuthenticateSession(ctx context.Context, digest string, now time.Time) (account.StoredUser, error) {
	return scanUser(a.read.QueryRowContext(ctx, `SELECT `+userCols+`
		FROM authkit_sessions s JOIN authkit_users u ON u.id=s.user_id
		WHERE s.digest=$1 AND s.expires>$2 AND s.revision=u.revision AND u.disabled=0`,
		digest, now.Unix()))
}
