package account

import (
	"context"
	"errors"
	"time"
	"unicode/utf8"
)

func (s *Service) hash(ctx context.Context, password string) (string, error) {
	if !utf8.ValidString(password) || len(password) > 1024 || utf8.RuneCountInString(password) < s.minPasswordLength ||
		(s.reject != nil && s.reject(password)) {
		return "", ErrPassword
	}
	h, err := s.hasher.Hash(ctx, password)
	if err != nil {
		return "", operationalError(err)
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
	if name, ok := NormalizeUsername(username); ok {
		u, err := s.store.Get(ctx, Lookup{Username: name})
		if err != nil && !errors.Is(err, ErrNotFound) {
			return credential{}, operationalError(err)
		}
		if err == nil && !u.Disabled && u.Issuer == "" && u.PasswordHash != "" {
			c = credential{id: u.ID, revision: u.Revision}
			stored = u.PasswordHash
		}
	}
	ok, err := s.hasher.Verify(ctx, password, stored)
	if err != nil {
		return credential{}, operationalError(err)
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

func eligibleLink(u StoredUser, kind LinkKind, key string, now time.Time) bool {
	if u.Disabled || u.Issuer != "" || u.Link.Digest != key || u.Link.Kind != kind || !u.Link.Expires.After(now) {
		return false
	}
	return (kind == LinkInvite && u.PasswordHash == "") || (kind == LinkReset && u.PasswordHash != "")
}

func (s *Service) redeem(ctx context.Context, kind LinkKind, raw, password string) error {
	if s.mailer == nil || len(raw) != 43 {
		return ErrDenied
	}
	key := digest(raw)
	u, err := s.store.Get(ctx, Lookup{LinkDigest: key})
	if err != nil {
		return mapStoreError(err)
	}
	if !eligibleLink(u, kind, key, s.now()) {
		return ErrDenied
	}
	return s.replacePassword(ctx, u.ID, password, Reason(kind), func(current StoredUser) bool {
		return eligibleLink(current, kind, key, s.now())
	})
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
	return s.replacePassword(ctx, c.id, next, ReasonChange, func(current StoredUser) bool {
		return !current.Disabled && current.Revision == c.revision
	})
}

// CreateLocal is a privileged operation that adds an active local account
// with an administrator-chosen password. It needs no mailer. The email
// address is required and unique. It returns the new account ID, or
// ErrConflict when the username or email is taken.
func (s *Service) CreateLocal(ctx context.Context, username, email, role, password string) (string, error) {
	username, okUser := NormalizeUsername(username)
	email, okEmail := NormalizeEmail(email)
	if !okUser || !okEmail || !s.validAssignRole(role) {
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
	if err := s.store.Tx(ctx, func(tx AccountTx) error {
		return tx.Create(ctx, StoredUser{
			ID:           id,
			Username:     username,
			Email:        email,
			Role:         role,
			Revision:     1,
			PasswordHash: hash,
		})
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
	return s.replacePassword(ctx, id, password, ReasonAdmin, nil)
}

// replacePassword rechecks the authorization against the current account
// after hashing. Changing the hash also revokes every session and link.
func (s *Service) replacePassword(ctx context.Context, id, password string, reason Reason, allowed func(StoredUser) bool) error {
	hash, err := s.hash(ctx, password)
	if err != nil {
		return err
	}
	u, err := s.update(ctx, id, func(u *StoredUser) error {
		if u.Issuer != "" || (allowed != nil && !allowed(*u)) {
			return ErrNotFound
		}
		u.PasswordHash = hash
		u.Revision++
		u.Link = PendingLink{}
		return nil
	})
	if err != nil {
		return err
	}
	s.emit(ctx, Event{Kind: EventPasswordSet, Reason: reason, UserID: id, Username: u.Username})
	if s.mailer != nil && reason != ReasonInvite {
		err := s.send(ctx, MailData{Kind: MailPasswordChanged, To: u.Email, Username: u.Username, Origin: s.origin})
		if err != nil && s.report != nil {
			s.report(err)
		}
	}
	return nil
}
