package account

import (
	"context"
	"errors"
	"log/slog"
	"time"
)

// Event reports a sign-in outcome or an account change to Config.OnEvent,
// for an audit log or metrics. It never carries a password, cookie, token,
// link secret or email address. Username and Subject are personal data:
// retain them as your audit policy requires.
type Event struct {
	// Kind says what happened. See the EventKind constants.
	Kind EventKind
	// Method is "password", "passkey" or "oidc" for sign-in events and for accounts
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

// failed reports a refused sign-in. Operational failures override reason.
func (s *Service) failed(ctx context.Context, e Event, err error) {
	e.Kind = EventLoginFailed
	if errors.Is(err, ErrUnavailable) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		e.Reason = ReasonUnavailable
	}
	s.emit(ctx, e)
}

// LogValue returns the audit fields without exposing account credentials.
func (e Event) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("kind", string(e.Kind)), slog.String("method", e.Method),
		slog.String("user_id", e.UserID), slog.String("username", e.Username),
		slog.String("issuer", e.Issuer), slog.String("subject", e.Subject),
		slog.String("role", e.Role), slog.String("reason", string(e.Reason)), slog.Time("time", e.Time),
	)
}

// LogValue omits email, external identity, groups and grants.
func (u User) LogValue() slog.Value {
	return slog.GroupValue(slog.String("id", u.ID), slog.String("username", u.Username), slog.String("role", u.Role))
}

// LogValue exposes the refusal reason to server logs.
func (e *RefusedError) LogValue() slog.Value {
	if e == nil {
		return slog.Value{}
	}
	return slog.GroupValue(slog.String("reason", string(e.Reason)))
}

// ReportLoginLimit records a password attempt blocked before verification.
// Pass the limiter error if the check failed, or nil for a throttled request.
func (s *Service) ReportLoginLimit(ctx context.Context, err error) {
	reason := ReasonLimited
	if err != nil {
		reason = ReasonUnavailable
	}
	s.emit(ctx, Event{Kind: EventLoginFailed, Method: "password", Reason: reason})
}
