package account

import (
	"context"
	"errors"
	"time"
)

// Event reports a sign-in outcome or an account change to Config.OnEvent,
// for an audit log or metrics. It never carries a password, cookie, token,
// link secret or email address. Username and Subject are personal data:
// retain them as your audit policy requires.
type Event struct {
	// Kind is one of login, login_failed, logout, created, invited,
	// password_set, role_changed, revoked, disabled, enabled or deleted.
	Kind string
	// Method is "password" or "oidc" for sign-in events and for accounts
	// created through OIDC. It is empty for administrative changes.
	Method string
	// UserID and Username name the account when one is known. A failed
	// password sign-in names the account only when the username matched
	// an active local account, so a password typed into the username field
	// is never reported.
	UserID, Username string
	// Issuer and Subject carry the verified identity of an OIDC sign-in.
	Issuer, Subject string
	// Role is the account's role after login, created and role_changed.
	Role string
	// Reason is a stable code that qualifies Kind:
	//   - login_failed: credentials, limited, unavailable, not_provisioned,
	//     disabled, refused, conflict or invalid_admission
	//   - created: local, provisioned or oidc
	//   - invited: invite
	//   - password_set: admin, change, invite or reset
	//   - role_changed: admin or sign_in
	Reason string
	// Time is when the service recorded the event.
	Time time.Time
}

func (s *Service) emit(ctx context.Context, e Event) {
	if s.onEvent != nil {
		e.Time = s.now()
		s.onEvent(ctx, e)
	}
}

// failed reports a refused sign-in. Storage failures override reason.
func (s *Service) failed(ctx context.Context, e Event, err error) {
	e.Kind = "login_failed"
	if errors.Is(err, ErrUnavailable) {
		e.Reason = "unavailable"
	}
	s.emit(ctx, e)
}
