package account

import (
	"context"
	"slices"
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
		return nil, ErrUnavailable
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

// Delete is a privileged operation that removes an account and its sessions.
// Records in the application that hold the ID keep a dangling reference.
// Prefer Disable to keep the username reserved.
func (s *Service) Delete(ctx context.Context, id string) error {
	username, err := s.store.Delete(ctx, id)
	if err != nil {
		return mapStoreError(err)
	}
	s.emit(ctx, Event{Kind: EventDeleted, UserID: id, Username: username})
	if s.atomic == nil {
		if err := s.sessions.DeleteUserSessions(ctx, id); err != nil {
			return ErrUnavailable
		}
	}
	return nil
}
