package account

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// Message is a plain-text transactional email. Body may contain a one-time link.
// Never record it in logs, metrics, analytics or delivery errors.
type Message struct {
	To, Subject, Body string
}

func (Message) String() string               { return "[private account mail]" }
func (Message) GoString() string             { return "[private account mail]" }
func (Message) LogValue() slog.Value         { return slog.StringValue("[private account mail]") }
func (Message) MarshalJSON() ([]byte, error) { return nil, errors.New("account: private mail") }

// MailKind identifies an account email template.
type MailKind string

const (
	MailInvite          MailKind = "invite"
	MailReset           MailKind = "reset"
	MailPasswordChanged MailKind = "password_changed"
)

// MailData supplies fields for Config.FormatMail. Link is empty for
// MailPasswordChanged and redacted by String, GoString, LogValue, and MarshalJSON.
type MailData struct {
	Kind     MailKind
	To       string
	Username string
	Origin   string
	Link     string // contains a one-time token in the URL fragment
	TTL      time.Duration
}

func (MailData) String() string               { return "[private account mail data]" }
func (MailData) GoString() string             { return "[private account mail data]" }
func (MailData) LogValue() slog.Value         { return slog.StringValue("[private account mail data]") }
func (MailData) MarshalJSON() ([]byte, error) { return nil, errors.New("account: private mail data") }

// Mailer delivers a message to exactly one recipient. Implementations must be
// concurrency safe and honor cancellation. Only ErrDelivery reaches a caller.
type Mailer interface {
	Send(context.Context, Message) error
}

func formatDuration(d time.Duration) string {
	switch {
	case d%(24*time.Hour) == 0:
		days := int(d / (24 * time.Hour))
		if days == 1 {
			return "1 day"
		}
		return fmt.Sprintf("%d days", days)
	case d%time.Hour == 0:
		hours := int(d / time.Hour)
		if hours == 1 {
			return "1 hour"
		}
		return fmt.Sprintf("%d hours", hours)
	case d%time.Minute == 0:
		mins := int(d / time.Minute)
		if mins == 1 {
			return "1 minute"
		}
		return fmt.Sprintf("%d minutes", mins)
	default:
		return d.String()
	}
}

func defaultFormatMail(d MailData) Message {
	switch d.Kind {
	case MailInvite:
		return Message{
			To:      d.To,
			Subject: "Account invitation",
			Body: "You have been invited to " + d.Origin + " as " + d.Username +
				". Choose a password within " + formatDuration(d.TTL) + ".\n\n" +
				d.Link + "\n\nIf you did not expect this invitation, ignore it.",
		}
	case MailReset:
		return Message{
			To:      d.To,
			Subject: "Reset your password",
			Body: "Someone requested a password reset for " + d.Username + " at " + d.Origin +
				". Choose a new password within " + formatDuration(d.TTL) + ".\n\n" +
				d.Link + "\n\nIf this was not you, ignore this message.",
		}
	default:
		return Message{
			To:      d.To,
			Subject: "Password changed",
			Body: "Your password at " + d.Origin +
				" has changed. All previous sessions have ended. If this was unexpected, contact your administrator.",
		}
	}
}

type job struct {
	address string
	changed bool
}

func (s *Service) enqueue(j job) {
	if s.mailer == nil {
		return
	}
	select {
	case s.jobs <- j:
	default:
		if s.report != nil {
			s.report(ErrUnavailable)
		}
	}
}

// RequestReset schedules a lookup without disclosing account eligibility.
// Always return the same public response, including on an empty or full queue.
func (s *Service) RequestReset(email string) {
	if len(email) <= 254 {
		s.enqueue(job{address: normalize(email)})
	}
}

func (s *Service) buildMailSafe(d MailData) (m Message, err error) {
	defer func() {
		if recover() != nil {
			m = Message{}
			err = ErrUnavailable
		}
	}()
	m = s.formatMail(d)
	// Never allow a custom formatter to redirect links or notices to another mailbox.
	m.To = d.To
	return m, nil
}

func (s *Service) runJob(ctx context.Context, j job) (err error) {
	defer func() {
		if recover() != nil {
			err = ErrUnavailable
		}
	}()
	work, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if j.changed {
		m, err := s.buildMailSafe(MailData{
			Kind:   MailPasswordChanged,
			To:     j.address,
			Origin: s.origin,
		})
		if err != nil {
			return err
		}
		return s.send(work, m)
	}
	return s.issueReset(work, j.address)
}

func (s *Service) worker(ctx context.Context) {
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case j := <-s.jobs:
			if err := s.runJob(ctx, j); err != nil && s.report != nil {
				s.report(err)
			}
		}
	}
}

// Invite is a privileged operation. Check that the inviter can grant role.
// Repeating a pending invitation with the same address, name and role rotates
// the link. Active or disabled accounts can never be invited over.
func (s *Service) Invite(ctx context.Context, username, email, role string) error {
	username, okUser := NormalizeUsername(username)
	email, okEmail := NormalizeEmail(email)
	if s.mailer == nil || s.links == nil || !okUser || !okEmail || s.roles[role] == nil {
		return ErrDenied
	}
	uid, err := s.genID()
	if err != nil {
		return err
	}
	raw := token()
	expires := s.now().Add(s.inviteTTL)
	id, err := s.links.UpsertInvite(ctx, StoredUser{
		ID:       uid,
		Username: username,
		Email:    email,
		Role:     role,
		Revision: 1,
	}, digest(raw), expires)
	if errors.Is(err, ErrConflict) || errors.Is(err, ErrNotFound) {
		return ErrDenied
	}
	if err != nil {
		return ErrUnavailable
	}
	if err := s.deliverLink(ctx, raw, MailData{
		Kind:     MailInvite,
		To:       email,
		Username: username,
		Origin:   s.origin,
		Link:     s.origin + s.basePath + "/invite#" + raw,
		TTL:      s.inviteTTL,
	}); err != nil {
		return err
	}
	s.emit(ctx, Event{Kind: EventInvited, Reason: ReasonInvite, UserID: id, Username: username, Role: role})
	return nil
}

func (s *Service) issueReset(ctx context.Context, email string) error {
	email, ok := NormalizeEmail(email)
	if s.links == nil || !ok {
		return nil
	}
	raw := token()
	now := s.now()
	username, err := s.links.IssueReset(ctx, email, digest(raw), now.Add(s.resetTTL), now.Add(s.resetCooldown), now)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return ErrUnavailable
	}
	return s.deliverLink(ctx, raw, MailData{
		Kind:     MailReset,
		To:       email,
		Username: username,
		Origin:   s.origin,
		Link:     s.origin + s.basePath + "/reset#" + raw,
		TTL:      s.resetTTL,
	})
}

func (s *Service) send(ctx context.Context, m Message) (err error) {
	defer func() {
		if recover() != nil {
			err = ErrUnavailable
		}
	}()
	if sendErr := s.mailer.Send(ctx, m); sendErr != nil {
		return ErrDelivery
	}
	return nil
}

func (s *Service) deliverLink(ctx context.Context, raw string, d MailData) error {
	m, err := s.buildMailSafe(d)
	if err == nil {
		err = s.send(ctx, m)
	}
	if err != nil {
		// A timeout or panic might happen before or after delivery. Only invalidate this exact link.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		if dbErr := s.links.ClearLink(cleanup, digest(raw)); dbErr != nil {
			return ErrUnavailable
		}
		return err
	}
	return nil
}
