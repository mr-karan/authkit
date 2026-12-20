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
	LockInviteRow     string // "" for SQLite, " FOR UPDATE" for PostgreSQL
	IsUniqueViolation func(error) bool
	LockAttempts      func(ctx context.Context, q Querier) error
}

// Accounts implements account.Store, account.SessionStore, account.LinkStore,
// and account.AtomicSessionStore over a database/sql handle.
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

func (a *Accounts) isUnique(err error) bool {
	return a.dialect.IsUniqueViolation != nil && a.dialect.IsUniqueViolation(err)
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

func scanUser(sc interface{ Scan(...any) error }) (account.StoredUser, error) {
	var u account.StoredUser
	var groups sql.NullString
	err := sc.Scan(&u.ID, &u.Username, &u.Email, &u.Role, &u.Disabled, &u.Revision,
		&u.PasswordHash, &u.Issuer, &u.Subject, &groups)
	if err != nil {
		return account.StoredUser{}, err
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

func execOne(ctx context.Context, q Querier, query string, args ...any) error {
	res, err := q.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return account.ErrConflict
	}
	return nil
}

const userCols = `id,username,COALESCE(email,''),role,disabled,revision,
	COALESCE(password_hash,''),COALESCE(issuer,''),COALESCE(subject,''),oidc_groups`

func (a *Accounts) Create(ctx context.Context, u account.StoredUser) error {
	groups, err := nullableGroups(u.Groups)
	if err != nil {
		return err
	}
	disabled := 0
	if u.Disabled {
		disabled = 1
	}
	rev := cmp.Or(u.Revision, int64(1))
	return execOne(ctx, a.db, `INSERT INTO authkit_users
		(id,username,email,role,disabled,revision,password_hash,issuer,subject,oidc_groups)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT DO NOTHING`,
		u.ID, u.Username, nullableString(u.Email), u.Role, disabled, rev,
		nullableString(u.PasswordHash), nullableString(u.Issuer), nullableString(u.Subject), groups)
}

func (a *Accounts) getOne(ctx context.Context, where string, args ...any) (account.StoredUser, error) {
	u, err := scanUser(a.read.QueryRowContext(ctx, `SELECT `+userCols+` FROM authkit_users WHERE `+where, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return account.StoredUser{}, account.ErrNotFound
	}
	return u, err
}

func (a *Accounts) GetByID(ctx context.Context, id string) (account.StoredUser, error) {
	return a.getOne(ctx, `id=$1`, id)
}

func (a *Accounts) GetByUsername(ctx context.Context, username string) (account.StoredUser, error) {
	return a.getOne(ctx, `username=$1`, username)
}

func (a *Accounts) GetByOIDC(ctx context.Context, issuer, subject string) (account.StoredUser, error) {
	return a.getOne(ctx, `issuer=$1 AND subject=$2`, issuer, subject)
}

func (a *Accounts) List(ctx context.Context) ([]account.StoredUser, error) {
	rows, err := a.read.QueryContext(ctx, `SELECT `+userCols+` FROM authkit_users ORDER BY username`)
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

func (a *Accounts) UpdateOIDC(ctx context.Context, id string, upd account.OIDCUpdate) (int64, error) {
	g, err := nullableGroups(upd.Groups)
	if err != nil {
		return 0, err
	}
	var rev int64
	if !upd.SetEmail {
		err = a.db.QueryRowContext(ctx, `UPDATE authkit_users SET role=COALESCE(NULLIF($1,''),role),oidc_groups=$2
			WHERE id=$3 AND issuer IS NOT NULL AND disabled=0 RETURNING revision`,
			upd.Role, g, id).Scan(&rev)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, account.ErrNotFound
		}
		return rev, err
	}
	err = a.dialect.WithWriteTx(ctx, a.db, func(q Querier) error {
		if upd.Email != "" {
			var taken bool
			if err := q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM authkit_users WHERE email=$1 AND id<>$2)`, upd.Email, id).Scan(&taken); err != nil {
				return err
			}
			if taken {
				return account.ErrConflict
			}
		}
		err := q.QueryRowContext(ctx, `UPDATE authkit_users SET email=$1,role=COALESCE(NULLIF($2,''),role),oidc_groups=$3
			WHERE id=$4 AND issuer IS NOT NULL AND disabled=0 RETURNING revision`,
			nullableString(upd.Email), upd.Role, g, id).Scan(&rev)
		if errors.Is(err, sql.ErrNoRows) {
			return account.ErrNotFound
		}
		if a.isUnique(err) {
			return account.ErrConflict
		}
		return err
	})
	if err != nil {
		return 0, err
	}
	return rev, nil
}

func (a *Accounts) SetRole(ctx context.Context, id, role string) (string, error) {
	var username string
	err := a.db.QueryRowContext(ctx, `UPDATE authkit_users SET role=$1
		WHERE id=$2 AND (password_hash IS NOT NULL OR issuer IS NOT NULL) RETURNING username`,
		role, id).Scan(&username)
	if errors.Is(err, sql.ErrNoRows) {
		return "", account.ErrNotFound
	}
	return username, err
}

func (a *Accounts) SetDisabled(ctx context.Context, id string, disabled bool) (string, error) {
	var username string
	var err error
	if disabled {
		err = a.db.QueryRowContext(ctx, `UPDATE authkit_users SET disabled=1,revision=revision+1,
			link_digest=NULL,link_kind=NULL,link_until=NULL WHERE id=$1 RETURNING username`, id).Scan(&username)
	} else {
		err = a.db.QueryRowContext(ctx, `UPDATE authkit_users SET disabled=0
			WHERE id=$1 AND disabled=1 RETURNING username`, id).Scan(&username)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return "", account.ErrNotFound
	}
	return username, err
}

func (a *Accounts) BumpRevision(ctx context.Context, id string) (string, error) {
	var username string
	err := a.db.QueryRowContext(ctx, `UPDATE authkit_users SET revision=revision+1
		WHERE id=$1 RETURNING username`, id).Scan(&username)
	if errors.Is(err, sql.ErrNoRows) {
		return "", account.ErrNotFound
	}
	return username, err
}

func (a *Accounts) SetPassword(ctx context.Context, id, hash string, expectRevision int64) (string, string, error) {
	var username, email string
	var err error
	if expectRevision == 0 {
		err = a.db.QueryRowContext(ctx, `UPDATE authkit_users SET password_hash=$1,revision=revision+1,
			link_digest=NULL,link_kind=NULL,link_until=NULL
			WHERE id=$2 AND issuer IS NULL RETURNING username,COALESCE(email,'')`,
			hash, id).Scan(&username, &email)
	} else {
		err = a.db.QueryRowContext(ctx, `UPDATE authkit_users SET password_hash=$1,revision=revision+1,
			link_digest=NULL,link_kind=NULL,link_until=NULL
			WHERE id=$2 AND revision=$3 AND disabled=0 AND issuer IS NULL RETURNING username,COALESCE(email,'')`,
			hash, id, expectRevision).Scan(&username, &email)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", account.ErrNotFound
	}
	return username, email, err
}

func (a *Accounts) Delete(ctx context.Context, id string) (string, error) {
	var username string
	err := a.dialect.WithWriteTx(ctx, a.db, func(q Querier) error {
		if _, err := q.ExecContext(ctx, `DELETE FROM authkit_sessions WHERE user_id=$1`, id); err != nil {
			return err
		}
		err := q.QueryRowContext(ctx, `DELETE FROM authkit_users WHERE id=$1 RETURNING username`, id).Scan(&username)
		if errors.Is(err, sql.ErrNoRows) {
			return account.ErrNotFound
		}
		return err
	})
	if err != nil {
		return "", err
	}
	return username, nil
}

func (a *Accounts) CreateSession(ctx context.Context, s account.Session) error {
	return execOne(ctx, a.db, `INSERT INTO authkit_sessions (digest,user_id,revision,expires)
		VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`, s.Digest, s.UserID, s.Revision, s.Expires.Unix())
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

func (a *Accounts) DeleteSession(ctx context.Context, digest string) (string, error) {
	var userID string
	err := a.db.QueryRowContext(ctx, `DELETE FROM authkit_sessions WHERE digest=$1 RETURNING user_id`, digest).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", account.ErrNotFound
	}
	return userID, err
}

func (a *Accounts) DeleteUserSessions(ctx context.Context, userID string) error {
	_, err := a.db.ExecContext(ctx, `DELETE FROM authkit_sessions WHERE user_id=$1`, userID)
	return err
}

func (a *Accounts) PurgeSessions(ctx context.Context, now time.Time) error {
	_, err := a.db.ExecContext(ctx, `DELETE FROM authkit_sessions WHERE expires<=$1`, now.Unix())
	return err
}

func (a *Accounts) PurgeStaleSessions(ctx context.Context, now time.Time) error {
	_, err := a.db.ExecContext(ctx, `DELETE FROM authkit_sessions WHERE expires<=$1
		OR NOT EXISTS (SELECT 1 FROM authkit_users u WHERE u.id=authkit_sessions.user_id
		AND u.revision=authkit_sessions.revision)`, now.Unix())
	return err
}

func (a *Accounts) AuthenticateSession(ctx context.Context, digest string, now time.Time) (account.StoredUser, error) {
	u, err := scanUser(a.read.QueryRowContext(ctx, `SELECT u.id,u.username,COALESCE(u.email,''),u.role,
		u.disabled,u.revision,COALESCE(u.password_hash,''),COALESCE(u.issuer,''),COALESCE(u.subject,''),u.oidc_groups
		FROM authkit_sessions s JOIN authkit_users u ON u.id=s.user_id
		WHERE s.digest=$1 AND s.expires>$2 AND s.revision=u.revision AND u.disabled=0`,
		digest, now.Unix()))
	if errors.Is(err, sql.ErrNoRows) {
		return account.StoredUser{}, account.ErrNotFound
	}
	return u, err
}

func (a *Accounts) StartSession(ctx context.Context, s account.Session, replaceDigest string, allowRole func(string) bool) (account.StoredUser, error) {
	var u account.StoredUser
	err := a.dialect.WithWriteTx(ctx, a.db, func(q Querier) error {
		var uid string
		err := q.QueryRowContext(ctx, `INSERT INTO authkit_sessions (digest,expires,user_id,revision)
			SELECT $1,$2,id,revision FROM authkit_users WHERE id=$3 AND revision=$4 AND disabled=0
			RETURNING user_id`,
			s.Digest, s.Expires.Unix(), s.UserID, s.Revision).Scan(&uid)
		if errors.Is(err, sql.ErrNoRows) {
			return account.ErrNotFound
		}
		if err != nil {
			return err
		}
		u, err = scanUser(q.QueryRowContext(ctx, `SELECT `+userCols+` FROM authkit_users WHERE id=$1`, uid))
		if err != nil {
			return err
		}
		if allowRole != nil && !allowRole(u.Role) {
			return account.ErrDenied
		}
		if replaceDigest != "" && replaceDigest != s.Digest {
			if _, err := q.ExecContext(ctx, `DELETE FROM authkit_sessions WHERE digest=$1`, replaceDigest); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return account.StoredUser{}, err
	}
	return u, nil
}

func (a *Accounts) UpsertInvite(ctx context.Context, u account.StoredUser, digest string, expires time.Time) (string, error) {
	var outID string
	err := a.dialect.WithWriteTx(ctx, a.db, func(q Querier) error {
		var existingID, existingUser, existingRole string
		var disabled, hasPW, hasIssuer bool
		err := q.QueryRowContext(ctx, `SELECT id,username,role,disabled,password_hash IS NOT NULL,issuer IS NOT NULL
			FROM authkit_users WHERE email=$1`+a.dialect.LockInviteRow, u.Email).
			Scan(&existingID, &existingUser, &existingRole, &disabled, &hasPW, &hasIssuer)
		if err == nil {
			if existingUser != u.Username || existingRole != u.Role || disabled || hasPW || hasIssuer {
				return account.ErrConflict
			}
			err = execOne(ctx, q, `UPDATE authkit_users SET link_digest=$1,link_kind='invite',link_until=$2
				WHERE id=$3 AND NOT EXISTS (SELECT 1 FROM authkit_users WHERE link_digest=$1 AND id<>$3)`,
				digest, expires.Unix(), existingID)
			if a.isUnique(err) {
				return account.ErrConflict
			}
			if err != nil {
				return err
			}
			outID = existingID
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err := execOne(ctx, q, `INSERT INTO authkit_users
			(id,username,email,role,link_digest,link_kind,link_until)
			VALUES ($1,$2,$3,$4,$5,'invite',$6) ON CONFLICT DO NOTHING`,
			u.ID, u.Username, u.Email, u.Role, digest, expires.Unix()); err != nil {
			return err
		}
		outID = u.ID
		return nil
	})
	if err != nil {
		return "", err
	}
	return outID, nil
}

func (a *Accounts) IssueReset(ctx context.Context, email, digest string, expires, nextAllowed, now time.Time) (string, error) {
	var username string
	err := a.db.QueryRowContext(ctx, `UPDATE authkit_users SET link_digest=$1,
		link_kind='reset',link_until=$2,reset_after=$3
		WHERE email=$4 AND reset_after<=$5 AND disabled=0 AND issuer IS NULL
		AND password_hash IS NOT NULL RETURNING username`,
		digest, expires.Unix(), nextAllowed.Unix(), email, now.Unix()).Scan(&username)
	if errors.Is(err, sql.ErrNoRows) {
		return "", account.ErrNotFound
	}
	if a.isUnique(err) {
		return "", account.ErrConflict
	}
	return username, err
}

func (a *Accounts) FindLink(ctx context.Context, digest string, kind account.LinkKind, now time.Time) (string, error) {
	var id string
	err := a.read.QueryRowContext(ctx, `SELECT id FROM authkit_users
		WHERE link_digest=$1 AND link_kind=$2 AND link_until>$3 AND disabled=0`,
		digest, string(kind), now.Unix()).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", account.ErrNotFound
	}
	return id, err
}

func (a *Accounts) RedeemLink(ctx context.Context, userID, digest string, kind account.LinkKind, passwordHash string, now time.Time) (string, string, error) {
	var username, email string
	err := a.db.QueryRowContext(ctx, `UPDATE authkit_users SET password_hash=$1,
		revision=revision+1,link_digest=NULL,link_until=NULL,link_kind=NULL
		WHERE id=$2 AND link_digest=$3 AND link_kind=$4 AND link_until>$5
		AND disabled=0 AND issuer IS NULL AND
		((link_kind='invite' AND password_hash IS NULL) OR
		 (link_kind='reset' AND password_hash IS NOT NULL)) RETURNING username,COALESCE(email,'')`,
		passwordHash, userID, digest, string(kind), now.Unix()).Scan(&username, &email)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", account.ErrNotFound
	}
	return username, email, err
}

func (a *Accounts) ClearLink(ctx context.Context, digest string) error {
	_, err := a.db.ExecContext(ctx, `UPDATE authkit_users SET link_digest=NULL,
		link_kind=NULL,link_until=NULL WHERE link_digest=$1`, digest)
	return err
}

func (a *Accounts) PurgeLinks(ctx context.Context, now time.Time) error {
	_, err := a.db.ExecContext(ctx, `UPDATE authkit_users SET link_digest=NULL,
		link_kind=NULL,link_until=NULL WHERE link_until<=$1`, now.Unix())
	return err
}
