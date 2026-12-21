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
// concurrency safe and honor cancellation. Transport error details stay private.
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

// Invite is a privileged operation. Check that the inviter can grant role.
// Repeating a pending invitation with the same address, name and role rotates
// the link. Active or disabled accounts can never be invited over.
func (s *Service) Invite(ctx context.Context, username, email, role string) error {
	username, okUser := NormalizeUsername(username)
	email, okEmail := NormalizeEmail(email)
	if s.mailer == nil || !okUser || !okEmail || !s.validRequiredRole(role) {
		return ErrDenied
	}
	raw := token()
	var id string
	err := s.store.Tx(ctx, func(tx AccountTx) error {
		u, err := tx.Get(ctx, Lookup{Email: email})
		link := PendingLink{Digest: digest(raw), Kind: LinkInvite, Expires: s.now().Add(s.inviteTTL)}
		if errors.Is(err, ErrNotFound) {
			id, err = s.genID()
			if err != nil {
				return err
			}
			return tx.Create(ctx, StoredUser{
				ID: id, Username: username, Email: email, Role: role, Revision: 1, Link: link,
			})
		}
		if err != nil {
			return err
		}
		if u.Disabled || u.PasswordHash != "" || u.Issuer != "" || u.Username != username || u.Role != role {
			return ErrConflict
		}
		id, u.Link = u.ID, link
		return tx.Update(ctx, u)
	})
	if errors.Is(err, ErrConflict) {
		return ErrDenied
	}
	if err != nil {
		return mapStoreError(err)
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

// RequestReset sends a reset email synchronously if the account is eligible.
// Return a generic response to the browser regardless of the result.
func (s *Service) RequestReset(ctx context.Context, email string) error {
	if s.mailer == nil {
		return nil
	}
	email, ok := NormalizeEmail(email)
	if !ok {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	raw := token()
	var username string
	err := s.store.Tx(ctx, func(tx AccountTx) error {
		u, err := tx.Get(ctx, Lookup{Email: email})
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		now := s.now()
		if u.Disabled || u.Issuer != "" || u.PasswordHash == "" || now.Before(u.ResetAfter) {
			return nil
		}
		username = u.Username
		u.Link = PendingLink{Digest: digest(raw), Kind: LinkReset, Expires: now.Add(s.resetTTL)}
		u.ResetAfter = now.Add(s.resetCooldown)
		return tx.Update(ctx, u)
	})
	if err != nil || username == "" {
		return mapStoreError(err)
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

func (s *Service) send(ctx context.Context, d MailData) (err error) {
	defer func() {
		if recover() != nil {
			err = ErrUnavailable
		}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	m := s.formatMail(d)
	// A custom formatter cannot redirect an account link or notice.
	m.To = d.To
	if err := s.mailer.Send(ctx, m); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrDelivery
	}
	return nil
}

func (s *Service) deliverLink(ctx context.Context, raw string, d MailData) error {
	err := s.send(ctx, d)
	if err == nil {
		return nil
	}
	// A delayed failure must not invalidate a newer link for this account.
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	key := digest(raw)
	dbErr := s.store.Tx(cleanup, func(tx AccountTx) error {
		u, err := tx.Get(cleanup, Lookup{LinkDigest: key})
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		u.Link = PendingLink{}
		return tx.Update(cleanup, u)
	})
	if dbErr != nil && ctx.Err() == nil {
		return ErrUnavailable
	}
	return err
}
