package account

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Message is a plain-text transactional email. Body may contain a one-time link.
// Never record it in logs, metrics, analytics or delivery errors.
type Message struct {
	To, Subject, Body string
}

func (Message) String() string               { return "[private account mail]" }
func (Message) GoString() string             { return "[private account mail]" }
func (Message) MarshalJSON() ([]byte, error) { return nil, errors.New("account: private mail") }

// Mailer delivers a message to exactly one recipient. Implementations must be
// concurrency safe and honor cancellation. Only ErrDelivery reaches a caller.
type Mailer interface {
	Send(context.Context, Message) error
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

func (s *Service) worker(ctx context.Context) {
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case j := <-s.jobs:
			work, cancel := context.WithTimeout(ctx, 20*time.Second)
			var err error
			if j.changed {
				err = s.send(work, Message{j.address, "Password changed",
					"Your password at " + s.origin + " has changed. All previous sessions have ended. If this was unexpected, contact your administrator."})
			} else {
				err = s.issueReset(work, j.address)
			}
			cancel()
			if err != nil && s.report != nil {
				s.report(err)
			}
		}
	}
}

// Invite is a privileged operation. Check that the inviter can grant role.
// Repeating a pending invitation with the same address, name and role rotates
// the link. Active or disabled accounts can never be invited over.
func (s *Service) Invite(ctx context.Context, username, email, role string) error {
	username, email = normalize(username), normalize(email)
	if s.mailer == nil || !label.MatchString(username) || !validEmail(email) || s.roles[role] == nil {
		return ErrDenied
	}
	raw := token()
	until := s.now().Add(7 * 24 * time.Hour).Unix()
	// Avoid a conflict on a different username or email silently repurposing a user.
	var id string
	err := s.db.QueryRowContext(ctx, `INSERT INTO authkit_users
        (id,username,email,role,link_digest,link_kind,link_until)
        VALUES ($1,$2,$3,$4,$5,'invite',$6)
        ON CONFLICT (email) DO UPDATE SET link_digest=excluded.link_digest,
            link_kind='invite',link_until=excluded.link_until
        WHERE authkit_users.username=excluded.username AND authkit_users.role=excluded.role
            AND authkit_users.disabled=0 AND authkit_users.password_hash IS NULL
            AND authkit_users.issuer IS NULL RETURNING id`, token(), username, email, role, digest(raw), until).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDenied
	}
	if err != nil {
		return ErrUnavailable
	}
	if err := s.deliverLink(ctx, raw, Message{email, "Account invitation",
		"You have been invited to " + s.origin + " as " + username + ". Choose a password within seven days.\n\n" +
			s.origin + "/auth/invite#" + raw + "\n\nIf you did not expect this invitation, ignore it."}); err != nil {
		return err
	}
	s.emit(ctx, Event{Kind: EventInvited, Reason: ReasonInvite, UserID: id, Username: username, Role: role})
	return nil
}

func (s *Service) issueReset(ctx context.Context, email string) error {
	if !validEmail(email) {
		return nil
	}
	raw := token()
	var username string
	now := s.now()
	err := s.db.QueryRowContext(ctx, `UPDATE authkit_users SET link_digest=$1,
        link_kind='reset',link_until=$2,reset_after=$3
        WHERE email=$4 AND reset_after<=$5 AND disabled=0 AND issuer IS NULL
        AND password_hash IS NOT NULL RETURNING username`, digest(raw), now.Add(30*time.Minute).Unix(),
		now.Add(5*time.Minute).Unix(), email, now.Unix()).Scan(&username)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return ErrUnavailable
	}
	return s.deliverLink(ctx, raw, Message{email, "Reset your password",
		"Someone requested a password reset for " + username + " at " + s.origin + ". Choose a new password within 30 minutes.\n\n" +
			s.origin + "/auth/reset#" + raw + "\n\nIf this was not you, ignore this message."})
}

func (s *Service) send(ctx context.Context, m Message) error {
	if err := s.mailer.Send(ctx, m); err != nil {
		return ErrDelivery
	}
	return nil
}

func (s *Service) deliverLink(ctx context.Context, raw string, m Message) error {
	if err := s.send(ctx, m); err != nil {
		// A timeout might happen after delivery. Only invalidate this exact link.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		_, dbErr := s.db.ExecContext(cleanup, `UPDATE authkit_users SET link_digest=NULL,
            link_kind=NULL,link_until=NULL WHERE link_digest=$1`, digest(raw))
		if dbErr != nil {
			return ErrUnavailable
		}
		return err
	}
	return nil
}
