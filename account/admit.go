package account

import (
	"cmp"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mr-karan/authkit/login"
	"github.com/mr-karan/authkit/loginhttp"
)

// Admission is an application's decision about a verified OIDC identity.
// Email and Groups replace the stored values at every sign-in. An empty
// Role keeps the stored role. Username and Create matter only when no
// account exists for the identity yet.
type Admission struct {
	// Username names a new account. It follows the username rules of
	// CreateLocal and must not be taken.
	Username string
	// Email is an optional address the hook has checked, for example with
	// login.Identity.VerifiedEmail. It must not belong to another account.
	// Authkit never links accounts by email.
	Email string
	// Role is a configured role. It is required for a new account.
	Role string
	// Groups is a snapshot of the identity's groups, exposed as User.Groups.
	// Duplicates are removed and the order is not kept. Each name has 1 to
	// 256 bytes of printable UTF-8. At most 1024 names are kept.
	Groups []string
	// Create allows a first sign-in to create the account. Without it only
	// accounts provisioned earlier are admitted.
	Create bool
}

// Admit decides whether a verified identity may sign in and on what terms.
// Return an error to refuse. AdmitOIDC hands that error unchanged to the
// loginhttp failure handler and sets no session cookie.
type Admit func(context.Context, login.Identity) (Admission, error)

// AdmitOIDC returns a loginhttp.SignIn hook that asks admit about each
// verified identity, then creates or updates the account bound to the exact
// issuer and subject and starts a session. The application owns the policy,
// including the role. Authkit stores the result. A disabled account is
// refused whatever admit returns.
func (s *Service) AdmitOIDC(admit Admit) loginhttp.SignIn {
	if admit == nil {
		panic("account: nil Admit")
	}
	return func(w http.ResponseWriter, r *http.Request, id login.Identity) error {
		ctx := r.Context()
		e := Event{Method: "oidc", Issuer: id.Issuer, Subject: id.Subject}
		if id.Issuer == "" || id.Subject == "" {
			e.Reason = ReasonInvalidAdmission
			s.failed(ctx, e, ErrDenied)
			return ErrDenied
		}
		a, err := admit(ctx, id)
		if err != nil {
			e.Reason = ReasonRefused
			s.failed(ctx, e, nil)
			return err
		}
		c, err := s.admit(ctx, id, a, &e)
		if err == nil {
			err = s.start(w, r, c, &e)
		}
		if err != nil {
			s.failed(ctx, e, err)
		}
		return err
	}
}

func groupsJSON(groups []string) (any, bool) {
	if len(groups) == 0 {
		return nil, true
	}
	groups = slices.Compact(slices.Sorted(slices.Values(groups)))
	if len(groups) > 1024 {
		return nil, false
	}
	for _, g := range groups {
		if len(g) == 0 || len(g) > 256 || !utf8.ValidString(g) || strings.IndexFunc(g, unicode.IsControl) >= 0 {
			return nil, false
		}
	}
	b, err := json.Marshal(groups)
	return string(b), err == nil
}

// admit finds or creates the account for id and applies the admission.
func (s *Service) admit(ctx context.Context, id login.Identity, a Admission, e *Event) (credential, error) {
	a.Username, a.Email = normalize(a.Username), normalize(a.Email)
	groups, ok := groupsJSON(a.Groups)
	var email any
	if a.Email != "" {
		email = a.Email
		ok = ok && validEmail(a.Email)
	}
	if !ok || (a.Role != "" && s.roles[a.Role] == nil) {
		e.Reason = ReasonInvalidAdmission
		return credential{}, ErrDenied
	}
	for range 2 {
		var c credential
		var role string
		var disabled bool
		err := s.db.QueryRowContext(ctx, `SELECT id,revision,username,role,disabled FROM authkit_users
            WHERE issuer=$1 AND subject=$2`, id.Issuer, id.Subject).Scan(&c.id, &c.revision, &e.Username, &role, &disabled)
		if errors.Is(err, sql.ErrNoRows) {
			if !a.Create {
				e.Reason = ReasonNotProvisioned
				return credential{}, ErrDenied
			}
			if !label.MatchString(a.Username) || a.Role == "" {
				e.Reason = ReasonInvalidAdmission
				return credential{}, ErrDenied
			}
			c.id, c.revision = rand.Text(), 1
			res, err := s.db.ExecContext(ctx, `INSERT INTO authkit_users (id,username,email,role,issuer,subject,oidc_groups)
                VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`, c.id, a.Username, email, a.Role, id.Issuer, id.Subject, groups)
			if err != nil {
				return credential{}, ErrUnavailable
			}
			if n, err := res.RowsAffected(); err != nil {
				return credential{}, ErrUnavailable
			} else if n == 1 {
				s.emit(ctx, Event{Kind: EventCreated, Method: "oidc", Reason: ReasonOIDC, UserID: c.id, Username: a.Username,
					Issuer: id.Issuer, Subject: id.Subject, Role: a.Role})
				return c, nil
			}
			// Another sign-in created this identity first, or the name or
			// address is taken. Look again to tell them apart.
			continue
		}
		if err != nil {
			return credential{}, ErrUnavailable
		}
		e.UserID = c.id
		if disabled {
			e.Reason = ReasonDisabled
			return credential{}, ErrDenied
		}
		if email != nil {
			var taken bool
			if s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM authkit_users WHERE email=$1 AND id<>$2)`,
				email, c.id).Scan(&taken) != nil {
				return credential{}, ErrUnavailable
			}
			if taken {
				e.Reason = ReasonConflict
				return credential{}, ErrConflict
			}
		}
		next := cmp.Or(a.Role, role)
		err = s.db.QueryRowContext(ctx, `UPDATE authkit_users SET email=$1,role=$2,oidc_groups=$3
            WHERE id=$4 AND disabled=0 RETURNING revision`, email, next, groups, c.id).Scan(&c.revision)
		if errors.Is(err, sql.ErrNoRows) {
			e.Reason = ReasonChanged
			return credential{}, ErrDenied
		}
		if err != nil {
			return credential{}, ErrUnavailable
		}
		if next != role {
			s.emit(ctx, Event{Kind: EventRoleChanged, Method: "oidc", Reason: ReasonSignIn, UserID: c.id,
				Username: e.Username, Issuer: id.Issuer, Subject: id.Subject, Role: next})
		}
		return c, nil
	}
	e.Reason = ReasonConflict
	return credential{}, ErrConflict
}
