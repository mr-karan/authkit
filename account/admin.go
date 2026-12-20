package account

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

// Record is the administrative view of one account. It never carries a
// password hash, a link digest or a session.
type Record struct {
	ID, Username, Role string
	// Email is empty for an OIDC account created without one.
	Email string
	// Issuer and Subject identify an OIDC account. Both are empty for a
	// local account.
	Issuer, Subject string
	// Groups is the snapshot stored at the last OIDC sign-in, if any.
	Groups []string
	// Disabled accounts cannot sign in. Pending local accounts have no
	// password yet.
	Disabled, Pending bool
}

// List returns every account ordered by username, for administrative tools.
// Do not expose it publicly.
func (s *Service) List(ctx context.Context) ([]Record, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT id,username,COALESCE(email,''),role,disabled,
        COALESCE(issuer,''),COALESCE(subject,''),oidc_groups,
        issuer IS NULL AND password_hash IS NULL FROM authkit_users ORDER BY username`)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	var list []Record
	for rows.Next() {
		var r Record
		var groups sql.NullString
		if rows.Scan(&r.ID, &r.Username, &r.Email, &r.Role, &r.Disabled, &r.Issuer, &r.Subject,
			&groups, &r.Pending) != nil {
			return nil, ErrUnavailable
		}
		if groups.Valid && json.Unmarshal([]byte(groups.String), &r.Groups) != nil {
			return nil, ErrUnavailable
		}
		list = append(list, r)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return list, nil
}

// Delete is a privileged operation that removes an account and its sessions.
// Records in the application that hold the ID keep a dangling reference.
// Prefer Disable to keep the username reserved.
func (s *Service) Delete(ctx context.Context, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "DELETE FROM authkit_sessions WHERE user_id=$1", id); err != nil {
		return ErrUnavailable
	}
	var username string
	err = tx.QueryRowContext(ctx, "DELETE FROM authkit_users WHERE id=$1 RETURNING username", id).Scan(&username)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDenied
	}
	if err != nil || tx.Commit() != nil {
		return ErrUnavailable
	}
	s.emit(ctx, Event{Kind: EventDeleted, UserID: id, Username: username})
	return nil
}
