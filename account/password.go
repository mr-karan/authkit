package account

import (
	"context"
	"errors"
	"unicode/utf8"
)

func (s *Service) hash(ctx context.Context, password string) (string, error) {
	if !utf8.ValidString(password) || len(password) > 1024 || utf8.RuneCountInString(password) < s.minPasswordLength ||
		(s.reject != nil && s.reject(password)) {
		return "", ErrPassword
	}
	h, err := s.hasher.Hash(ctx, password)
	if err != nil {
		return "", ErrUnavailable
	}
	return h, nil
}

type credential struct {
	id       string
	revision int64
}

// verify checks a password. On ErrDenied, the credential still names the
// matched active local account, if any, for the audit event. Never start a
// session from it.
func (s *Service) verify(ctx context.Context, username, password string) (credential, error) {
	if !s.passwords || len(password) > 1024 {
		return credential{}, ErrDenied
	}
	var c credential
	stored := s.dummy
	u, err := s.store.GetByUsername(ctx, normalize(username))
	if err == nil {
		if !u.Disabled && u.Issuer == "" && u.PasswordHash != "" {
			c = credential{id: u.ID, revision: u.Revision}
			stored = u.PasswordHash
		}
	} else if !errors.Is(err, ErrNotFound) {
		return credential{}, ErrUnavailable
	}
	ok, err := s.hasher.Verify(ctx, password, stored)
	if err != nil {
		return credential{}, ErrUnavailable
	}
	if !ok || c.id == "" {
		return credential{id: c.id}, ErrDenied
	}
	return c, nil
}

// AcceptInvite sets the initial password. The account must still be pending.
// Neither accepting an invitation nor resetting a password signs the user in.
func (s *Service) AcceptInvite(ctx context.Context, raw, password string) error {
	return s.redeem(ctx, LinkInvite, raw, password)
}

// ResetPassword replaces a local password and revokes all sessions atomically.
func (s *Service) ResetPassword(ctx context.Context, raw, password string) error {
	return s.redeem(ctx, LinkReset, raw, password)
}

func (s *Service) redeem(ctx context.Context, kind LinkKind, raw, password string) error {
	if s.mailer == nil || s.links == nil || len(raw) != 43 {
		return ErrDenied
	}
	key := digest(raw)
	id, err := s.links.FindLink(ctx, key, kind, s.now())
	if err != nil {
		return mapStoreError(err)
	}
	hash, err := s.hash(ctx, password)
	if err != nil {
		return err
	}
	// Recheck all predicates in the store's sole consumption write after hashing.
	username, email, err := s.links.RedeemLink(ctx, id, key, kind, hash, s.now())
	if err != nil {
		return mapStoreError(err)
	}
	s.emit(ctx, Event{Kind: EventPasswordSet, Reason: Reason(kind), UserID: id, Username: username})
	if kind == LinkReset {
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
	hash, err := s.hash(ctx, next)
	if err != nil {
		return err
	}
	_, email, err := s.store.SetPassword(ctx, c.id, hash, c.revision)
	if err != nil {
		return mapStoreError(err)
	}
	s.emit(ctx, Event{Kind: EventPasswordSet, Reason: ReasonChange, UserID: user.ID, Username: user.Username})
	s.enqueue(job{address: email, changed: true})
	return nil
}

// CreateLocal is a privileged operation that adds an active local account
// with an administrator-chosen password. It needs no mailer. The email
// address is required and unique. It returns the new account ID, or
// ErrConflict when the username or email is taken.
func (s *Service) CreateLocal(ctx context.Context, username, email, role, password string) (string, error) {
	if !s.passwords {
		return "", ErrDenied
	}
	username, email = normalize(username), normalize(email)
	if !label.MatchString(username) || !validEmail(email) || s.roles[role] == nil {
		return "", ErrDenied
	}
	hash, err := s.hash(ctx, password)
	if err != nil {
		return "", err
	}
	id, err := s.genID()
	if err != nil {
		return "", err
	}
	if err := s.store.Create(ctx, StoredUser{
		ID:           id,
		Username:     username,
		Email:        email,
		Role:         role,
		Revision:     1,
		PasswordHash: hash,
	}); err != nil {
		return "", mapStoreError(err)
	}
	s.emit(ctx, Event{Kind: EventCreated, Reason: ReasonLocal, UserID: id, Username: username, Role: role})
	return id, nil
}

// SetPassword is a privileged operation that replaces the password of a
// local account, including a pending invitation, without the old password.
// It ends every session and cancels outstanding links in the same update.
// OIDC accounts never get a password.
func (s *Service) SetPassword(ctx context.Context, id, password string) error {
	if !s.passwords {
		return ErrDenied
	}
	hash, err := s.hash(ctx, password)
	if err != nil {
		return err
	}
	username, email, err := s.store.SetPassword(ctx, id, hash, 0)
	if err != nil {
		return mapStoreError(err)
	}
	s.emit(ctx, Event{Kind: EventPasswordSet, Reason: ReasonAdmin, UserID: id, Username: username})
	s.enqueue(job{address: email, changed: true})
	return nil
}
