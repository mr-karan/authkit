package account

import (
	"context"
	"database/sql"
	"errors"
	"unicode/utf8"

	"github.com/alexedwards/argon2id"
)

var params = argon2id.Params{Memory: 64 * 1024, Iterations: 3, Parallelism: 2, SaltLength: 16, KeyLength: 32}

func (s *Service) hash(password string) (string, error) {
	if !utf8.ValidString(password) || len(password) > 1024 || utf8.RuneCountInString(password) < 15 ||
		(s.reject != nil && s.reject(password)) {
		return "", ErrPassword
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		return "", ErrUnavailable
	}
	h, err := argon2id.CreateHash(password, &params)
	if err != nil {
		return "", ErrUnavailable
	}
	return h, nil
}

type credential struct {
	id       string
	revision int64
}

func (s *Service) verify(ctx context.Context, username, password string) (credential, error) {
	if s.mailer == nil || len(password) > 1024 {
		return credential{}, ErrDenied
	}
	var c credential
	var stored string
	err := s.db.QueryRowContext(ctx, `SELECT id,revision,password_hash FROM authkit_users
        WHERE username=$1 AND disabled=0 AND issuer IS NULL AND password_hash IS NOT NULL`,
		normalize(username)).Scan(&c.id, &c.revision, &stored)
	if errors.Is(err, sql.ErrNoRows) {
		stored = s.dummy
	} else if err != nil {
		return credential{}, ErrUnavailable
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		return credential{}, ErrUnavailable
	}
	// Only accept hashes generated with our bounded work factors.
	p, salt, key, err := argon2id.DecodeHash(stored)
	if err != nil || p.Memory != params.Memory || p.Iterations != params.Iterations ||
		p.Parallelism != params.Parallelism || len(salt) != int(params.SaltLength) || len(key) != int(params.KeyLength) {
		return credential{}, ErrUnavailable
	}
	ok, err := argon2id.ComparePasswordAndHash(password, stored)
	if err != nil || !ok || c.id == "" {
		return credential{}, ErrDenied
	}
	return c, nil
}

// AcceptInvite sets the initial password. The account must still be pending.
// Neither accepting an invitation nor resetting a password signs the user in.
func (s *Service) AcceptInvite(ctx context.Context, raw, password string) error {
	return s.redeem(ctx, "invite", raw, password)
}

// ResetPassword replaces a local password and revokes all sessions atomically.
func (s *Service) ResetPassword(ctx context.Context, raw, password string) error {
	return s.redeem(ctx, "reset", raw, password)
}

func (s *Service) redeem(ctx context.Context, kind, raw, password string) error {
	if s.mailer == nil || len(raw) != 43 {
		return ErrDenied
	}
	key := digest(raw)
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT id FROM authkit_users WHERE link_digest=$1
        AND link_kind=$2 AND link_until>$3 AND disabled=0`, key, kind, s.now().Unix()).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDenied
	}
	if err != nil {
		return ErrUnavailable
	}
	hash, err := s.hash(password)
	if err != nil {
		return err
	}
	// Recheck all predicates after hashing. The write is the sole consumption point.
	var email string
	err = s.db.QueryRowContext(ctx, `UPDATE authkit_users SET password_hash=$1,
        revision=revision+1,link_digest=NULL,link_until=NULL,link_kind=NULL
        WHERE id=$2 AND link_digest=$3 AND link_kind=$4 AND link_until>$5
        AND disabled=0 AND issuer IS NULL AND
        ((link_kind='invite' AND password_hash IS NULL) OR
         (link_kind='reset' AND password_hash IS NOT NULL)) RETURNING email`,
		hash, id, key, kind, s.now().Unix()).Scan(&email)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDenied
	}
	if err != nil {
		return ErrUnavailable
	}
	if kind == "reset" {
		s.enqueue(job{address: email, changed: true})
	}
	return nil
}

// ChangePassword verifies the current password and revokes all sessions and
// pending reset links. Pass the principal from the authenticated request.
func (s *Service) ChangePassword(ctx context.Context, user User, old, next string) error {
	c, err := s.verify(ctx, user.Username, old)
	if err != nil {
		return err
	}
	if user.ID != c.id {
		return ErrDenied
	}
	hash, err := s.hash(next)
	if err != nil {
		return err
	}
	var email string
	err = s.db.QueryRowContext(ctx, `UPDATE authkit_users SET password_hash=$1,revision=revision+1,
        link_digest=NULL,link_until=NULL,link_kind=NULL WHERE id=$2 AND revision=$3
        AND disabled=0 AND issuer IS NULL RETURNING email`, hash, c.id, c.revision).Scan(&email)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDenied
	}
	if err != nil {
		return ErrUnavailable
	}
	s.enqueue(job{address: email, changed: true})
	return nil
}
