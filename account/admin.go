package account

import (
	"context"
	"slices"

	"github.com/mr-karan/authkit/login"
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
	users, err := s.store.List(ctx)
	if err != nil {
		return nil, mapStoreError(err)
	}
	list := make([]Record, len(users))
	for i, u := range users {
		list[i] = Record{
			ID:       u.ID,
			Username: u.Username,
			Role:     u.Role,
			Email:    u.Email,
			Issuer:   u.Issuer,
			Subject:  u.Subject,
			Groups:   slices.Clone(u.Groups),
			Disabled: u.Disabled,
			Pending:  u.Issuer == "" && u.PasswordHash == "",
		}
	}
	return list, nil
}

// ProvisionOIDC registers an exact identity obtained by a trusted provisioning
// process. Never take the role, issuer or subject from an unauthenticated form.
// The email address is optional. It returns ErrConflict when the username,
// email or identity is taken.
func (s *Service) ProvisionOIDC(ctx context.Context, username, email, role string, id login.ExternalID) error {
	username, okUser := NormalizeUsername(username)
	email, okEmail := optionalEmail(email)
	if !okUser || !okEmail || !s.validAssignRole(role) || id.Issuer == "" || id.Subject == "" {
		return ErrDenied
	}
	uid, err := s.genID()
	if err != nil {
		return err
	}
	err = s.store.Tx(ctx, func(tx AccountTx) error {
		return tx.Create(ctx, StoredUser{
			ID:       uid,
			Username: username,
			Email:    email,
			Role:     role,
			Revision: 1,
			Issuer:   id.Issuer,
			Subject:  id.Subject,
		})
	})
	if err != nil {
		return mapStoreError(err)
	}
	s.emit(ctx, Event{Kind: EventCreated, Method: "oidc", Reason: ReasonProvisioned, UserID: uid, Username: username,
		Issuer: id.Issuer, Subject: id.Subject, Role: role})
	return nil
}

// LookupID resolves a username for privileged administrative operations,
// including revoking an unclaimed invitation. Do not expose it publicly.
func (s *Service) LookupID(ctx context.Context, username string) (string, error) {
	name, ok := NormalizeUsername(username)
	if !ok {
		return "", ErrDenied
	}
	u, err := s.store.Get(ctx, Lookup{Username: name})
	if err != nil {
		return "", mapStoreError(err)
	}
	return u.ID, nil
}

// update applies a change to the current record and returns the committed state.
func (s *Service) update(ctx context.Context, id string, change func(*StoredUser) error) (StoredUser, error) {
	if id == "" {
		return StoredUser{}, ErrDenied
	}
	var u StoredUser
	err := s.store.Tx(ctx, func(tx AccountTx) error {
		var err error
		u, err = tx.Get(ctx, Lookup{ID: id})
		if err != nil {
			return err
		}
		if err := change(&u); err != nil {
			return err
		}
		return tx.Update(ctx, u)
	})
	return u, mapStoreError(err)
}

// SetRole changes a claimed account's role. Sessions see it on the next request.
func (s *Service) SetRole(ctx context.Context, id, role string) error {
	if !s.validAssignRole(role) {
		return ErrDenied
	}
	u, err := s.update(ctx, id, func(u *StoredUser) error {
		if u.PasswordHash == "" && u.Issuer == "" {
			return ErrNotFound
		}
		u.Role = role
		return nil
	})
	if err != nil {
		return err
	}
	s.emit(ctx, Event{Kind: EventRoleChanged, Reason: ReasonAdmin, UserID: id, Username: u.Username, Role: role})
	return nil
}

// Disable invalidates all sessions and outstanding links in the same update.
func (s *Service) Disable(ctx context.Context, id string) error {
	u, err := s.update(ctx, id, func(u *StoredUser) error {
		u.Disabled = true
		u.Revision++
		u.Link = PendingLink{}
		return nil
	})
	if err != nil {
		return err
	}
	s.emit(ctx, Event{Kind: EventDisabled, UserID: id, Username: u.Username})
	return nil
}

// Enable restores a disabled account. Previous sessions and links stay invalid.
// A pending user needs a new invitation.
func (s *Service) Enable(ctx context.Context, id string) error {
	u, err := s.update(ctx, id, func(u *StoredUser) error {
		if !u.Disabled {
			return ErrNotFound
		}
		u.Disabled = false
		return nil
	})
	if err != nil {
		return err
	}
	s.emit(ctx, Event{Kind: EventEnabled, UserID: id, Username: u.Username})
	return nil
}

// RevokeAll invalidates every current session, including the caller's.
func (s *Service) RevokeAll(ctx context.Context, id string) error {
	u, err := s.update(ctx, id, func(u *StoredUser) error {
		u.Revision++
		return nil
	})
	if err != nil {
		return err
	}
	s.emit(ctx, Event{Kind: EventRevoked, UserID: id, Username: u.Username})
	return nil
}

// Delete removes an account and its sessions. With separate stores, session
// cleanup can fail after the account has been deleted.
func (s *Service) Delete(ctx context.Context, id string) error {
	if id == "" {
		return ErrDenied
	}
	var username string
	var separate bool
	err := s.store.Tx(ctx, func(tx AccountTx) error {
		u, err := tx.Get(ctx, Lookup{ID: id})
		if err != nil {
			return err
		}
		username = u.Username
		stx := s.sessionTx(tx)
		separate = stx == nil
		if stx != nil {
			if err := stx.DeleteUserSessions(ctx, id); err != nil {
				return err
			}
		}
		return tx.Delete(ctx, id)
	})
	if err != nil {
		return mapStoreError(err)
	}
	s.emit(ctx, Event{Kind: EventDeleted, UserID: id, Username: username})
	if separate {
		return mapStoreError(s.sessions.DeleteUserSessions(ctx, id))
	}
	return nil
}

// AdminListPasskeys lists the account's credentials for this relying party,
// even if the account is disabled. The caller must authorize the administrator.
func (s *Service) AdminListPasskeys(ctx context.Context, userID string) ([]Passkey, error) {
	var out []Passkey
	err := s.adminPasskeys(ctx, userID, func(tx PasskeyTx) error {
		keys, err := tx.ListPasskeys(ctx, userID, s.passkeys.rpID)
		if err != nil {
			return err
		}
		out = passkeyList(keys)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// AdminDeletePasskey removes a credential for this account and relying party,
// even the last login method. Authorize the administrator first. Existing
// sessions remain valid until revoked separately with RevokeAll.
func (s *Service) AdminDeletePasskey(ctx context.Context, userID, passkeyID string) error {
	if passkeyID == "" {
		return ErrDenied
	}
	return s.adminDeletePasskeys(ctx, userID, passkeyID)
}

// AdminDeleteAllPasskeys removes all credentials for this account and relying
// party in one transaction. The same precautions as AdminDeletePasskey apply.
func (s *Service) AdminDeleteAllPasskeys(ctx context.Context, userID string) error {
	return s.adminDeletePasskeys(ctx, userID, "")
}

func (s *Service) adminDeletePasskeys(ctx context.Context, userID, id string) error {
	var deleted bool
	err := s.adminPasskeys(ctx, userID, func(tx PasskeyTx) error {
		if id != "" {
			deleted = true
			return tx.DeletePasskey(ctx, userID, s.passkeys.rpID, id)
		}
		keys, err := tx.ListPasskeys(ctx, userID, s.passkeys.rpID)
		if err != nil {
			return err
		}
		for _, k := range keys {
			if err := tx.DeletePasskey(ctx, userID, s.passkeys.rpID, k.ID); err != nil {
				return err
			}
			deleted = true
		}
		return nil
	})
	if err == nil && deleted {
		s.emit(ctx, Event{Kind: EventPasskeyDeleted, Reason: ReasonAdmin, UserID: userID})
	}
	return err
}

func (s *Service) adminPasskeys(ctx context.Context, userID string, fn func(PasskeyTx) error) error {
	if userID == "" {
		return ErrDenied
	}
	return s.passkeyTx(ctx, func(tx PasskeyTx) error {
		if _, err := tx.Get(ctx, Lookup{ID: userID}); err != nil {
			return err
		}
		return fn(tx)
	})
}

// Purge clears expired links and sessions, plus expired ceremonies when
// passkeys are enabled. Combined transactions also remove sessions for
// deleted accounts and stale revisions.
func (s *Service) Purge(ctx context.Context) error {
	now := s.now()
	if !s.combined {
		if err := s.sessions.PurgeSessions(ctx, now); err != nil {
			return mapStoreError(err)
		}
	}
	var purgeSessionsAfterTx bool
	err := s.store.Tx(ctx, func(tx AccountTx) error {
		if stx := s.sessionTx(tx); stx != nil {
			if err := stx.PurgeStaleSessions(ctx, now); err != nil {
				return err
			}
		} else {
			purgeSessionsAfterTx = s.combined
		}
		if s.PasskeysEnabled() {
			p, ok := tx.(PasskeyTx)
			if !ok {
				return ErrUnavailable
			}
			if err := p.PurgeCeremonies(ctx, now); err != nil {
				return err
			}
		}
		return tx.PurgeLinks(ctx, now)
	})
	if err == nil && purgeSessionsAfterTx {
		err = s.sessions.PurgeSessions(ctx, now)
	}
	return mapStoreError(err)
}
