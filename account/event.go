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
	// Kind says what happened. See the EventKind constants.
	Kind EventKind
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
	// Reason qualifies Kind with a stable code. See the Reason constants.
	Reason Reason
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
	e.Kind = EventLoginFailed
	if errors.Is(err, ErrUnavailable) {
		e.Reason = ReasonUnavailable
	}
	s.emit(ctx, e)
}
