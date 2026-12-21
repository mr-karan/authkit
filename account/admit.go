package account

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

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
	// Role is required for a new account when Config.Roles is set.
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
// refused whatever admit returns. Authkit refusals return *RefusedError
// (matching errors.Is(err, ErrDenied)); errors returned by admit pass through
// unchanged.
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
			return refused(e.Reason)
		}
		a, err := admit(ctx, id)
		if err != nil {
			e.Reason = ReasonRefused
			s.failed(ctx, e, nil)
			return err
		}
		var ok, emailOK bool
		a.Groups, ok = cleanGroups(a.Groups)
		a.Email, emailOK = optionalEmail(a.Email)
		if !ok || !emailOK || (a.Role != "" && !s.validAssignRole(a.Role)) {
			e.Reason = ReasonInvalidAdmission
			s.failed(ctx, e, ErrDenied)
			return refused(e.Reason)
		}
		return s.signInOIDC(w, r, e, &a)
	}
}

// SignInOIDC signs in a pre-provisioned identity and clears any groups from
// an earlier admission. Refusals return *RefusedError matching ErrDenied.
func (s *Service) SignInOIDC(w http.ResponseWriter, r *http.Request, id login.Identity) error {
	e := Event{Method: "oidc", Issuer: id.Issuer, Subject: id.Subject}
	if id.Issuer == "" || id.Subject == "" {
		e.Reason = ReasonNotProvisioned
		s.failed(r.Context(), e, ErrDenied)
		return refused(e.Reason)
	}
	return s.signInOIDC(w, r, e, nil)
}

func optionalEmail(email string) (string, bool) {
	if strings.TrimSpace(email) == "" {
		return "", true
	}
	return NormalizeEmail(email)
}

func cleanGroups(groups []string) ([]string, bool) {
	if len(groups) == 0 {
		return nil, true
	}
	groups = slices.Compact(slices.Sorted(slices.Values(groups)))
	if len(groups) > MaxGroups {
		return nil, false
	}
	for _, g := range groups {
		if !ValidGroup(g) {
			return nil, false
		}
	}
	return groups, true
}

func (s *Service) signInOIDC(w http.ResponseWriter, r *http.Request, e Event, a *Admission) error {
	ctx := r.Context()
	e.Reason = ReasonChanged
	err := s.start(w, r, &e, func(tx AccountTx) (StoredUser, EventKind, error) {
		u, err := tx.Get(ctx, Lookup{Issuer: e.Issuer, Subject: e.Subject})
		if errors.Is(err, ErrNotFound) {
			if a == nil || !a.Create {
				e.Reason = ReasonNotProvisioned
				return StoredUser{}, "", ErrDenied
			}
			username, ok := NormalizeUsername(a.Username)
			if !ok || !s.validRequiredRole(a.Role) {
				e.Reason = ReasonInvalidAdmission
				return StoredUser{}, "", ErrDenied
			}
			id, err := s.genID()
			if err != nil {
				return StoredUser{}, "", err
			}
			u = StoredUser{
				ID: id, Username: username, Email: a.Email, Role: a.Role, Revision: 1,
				Issuer: e.Issuer, Subject: e.Subject, Groups: a.Groups,
			}
			return u, EventCreated, tx.Create(ctx, u)
		}
		if err != nil {
			return StoredUser{}, "", err
		}
		e.UserID, e.Username = u.ID, u.Username
		if u.Disabled {
			e.Reason = ReasonDisabled
			return StoredUser{}, "", ErrDenied
		}
		var change EventKind
		u.Groups = nil
		if a != nil {
			u.Email, u.Groups = a.Email, a.Groups
			if a.Role != "" && a.Role != u.Role {
				u.Role, change = a.Role, EventRoleChanged
			}
		}
		return u, change, tx.Update(ctx, u)
	})
	if err != nil {
		s.failed(ctx, e, err)
		if errors.Is(err, ErrDenied) {
			return refused(e.Reason)
		}
	}
	return err
}
