package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/mr-karan/authkit/account"
)

var _ account.PasskeyTx = (*accountTx)(nil)

const passkeySelect = `SELECT id,user_id,rp_id,name,credential FROM authkit_passkeys WHERE `

func scanPasskey(sc interface{ Scan(...any) error }) (account.StoredPasskey, error) {
	var k account.StoredPasskey
	err := sc.Scan(&k.ID, &k.UserID, &k.RPID, &k.Name, &k.Credential)
	if errors.Is(err, sql.ErrNoRows) {
		err = account.ErrNotFound
	}
	return k, err
}

func (a *Accounts) GetPasskey(ctx context.Context, id string) (account.StoredPasskey, error) {
	return scanPasskey(a.read.QueryRowContext(ctx, passkeySelect+"id=$1", id))
}

func (tx *accountTx) ListPasskeys(ctx context.Context, userID, rpID string) ([]account.StoredPasskey, error) {
	if tx.done {
		return nil, sql.ErrTxDone
	}
	rows, err := tx.q.QueryContext(ctx, passkeySelect+"user_id=$1 AND rp_id=$2 ORDER BY id", userID, rpID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []account.StoredPasskey
	for rows.Next() {
		k, err := scanPasskey(rows)
		if err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

func (tx *accountTx) CreatePasskey(ctx context.Context, k account.StoredPasskey) error {
	if tx.done {
		return sql.ErrTxDone
	}
	return tx.dialect.execOne(ctx, tx.q, account.ErrConflict, `INSERT INTO authkit_passkeys
 (id,user_id,rp_id,name,credential) VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`, k.ID, k.UserID, k.RPID, k.Name, k.Credential)
}

func (tx *accountTx) UpdatePasskey(ctx context.Context, k account.StoredPasskey) error {
	if tx.done {
		return sql.ErrTxDone
	}
	return tx.dialect.execOne(ctx, tx.q, account.ErrNotFound, `UPDATE authkit_passkeys SET name=$1,credential=$2
 WHERE id=$3 AND user_id=$4 AND rp_id=$5`, k.Name, k.Credential, k.ID, k.UserID, k.RPID)
}

func (tx *accountTx) DeletePasskey(ctx context.Context, userID, rpID, id string) error {
	if tx.done {
		return sql.ErrTxDone
	}
	return tx.dialect.execOne(ctx, tx.q, account.ErrNotFound, `DELETE FROM authkit_passkeys
 WHERE user_id=$1 AND rp_id=$2 AND id=$3`, userID, rpID, id)
}

func (tx *accountTx) CreateCeremony(ctx context.Context, c account.Ceremony) error {
	if tx.done {
		return sql.ErrTxDone
	}
	// SQLite already holds the write lock via BEGIN IMMEDIATE. PostgreSQL
	// must serialize creators before taking the count query's snapshot.
	if lock := tx.dialect.LockCeremonies; lock != nil {
		if err := lock(ctx, tx.q); err != nil {
			return err
		}
	}
	var count int
	if err := tx.q.QueryRowContext(ctx, "SELECT count(*) FROM authkit_ceremonies").Scan(&count); err != nil {
		return err
	}
	if count >= account.MaxPendingCeremonies {
		return account.ErrUnavailable
	}
	return tx.dialect.execOne(ctx, tx.q, account.ErrConflict, `INSERT INTO authkit_ceremonies
 (digest,user_id,state,expires) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`, c.Digest, nullableString(c.UserID), c.State, c.Expires.UnixMilli())
}

func (tx *accountTx) TakeCeremony(ctx context.Context, d string, now time.Time) (account.Ceremony, error) {
	if tx.done {
		return account.Ceremony{}, sql.ErrTxDone
	}
	var c account.Ceremony
	var exp int64
	err := tx.q.QueryRowContext(ctx, `DELETE FROM authkit_ceremonies WHERE digest=$1 AND expires>$2
 RETURNING COALESCE(user_id,''),state,expires`, d, now.UnixMilli()).Scan(&c.UserID, &c.State, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return account.Ceremony{}, account.ErrNotFound
	}
	if err != nil {
		return account.Ceremony{}, err
	}
	c.Digest, c.Expires = d, time.UnixMilli(exp).UTC()
	return c, nil
}

func (tx *accountTx) PurgeCeremonies(ctx context.Context, now time.Time) error {
	if tx.done {
		return sql.ErrTxDone
	}
	_, err := tx.q.ExecContext(ctx, `DELETE FROM authkit_ceremonies WHERE expires<=$1`, now.UnixMilli())
	return err
}
