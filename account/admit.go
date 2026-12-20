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
		c, err := s.admit(ctx, id, a, &e)
		if err == nil {
			err = s.start(w, r, c, &e)
		}
		if err != nil {
			s.failed(ctx, e, err)
			if errors.Is(err, ErrDenied) {
				return refused(e.Reason)
			}
		}
		return err
	}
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

// admit finds or creates the account for id and applies the admission.
func (s *Service) admit(ctx context.Context, id login.Identity, a Admission, e *Event) (credential, error) {
	groups, ok := cleanGroups(a.Groups)
	if strings.TrimSpace(a.Email) != "" {
		var okEmail bool
		a.Email, okEmail = NormalizeEmail(a.Email)
		ok = ok && okEmail
	} else {
		a.Email = ""
	}
	if !ok || (a.Role != "" && s.roles[a.Role] == nil) {
		e.Reason = ReasonInvalidAdmission
		return credential{}, ErrDenied
	}
	for range 2 {
		u, err := s.store.GetByOIDC(ctx, id.Issuer, id.Subject)
		if errors.Is(err, ErrNotFound) {
			if !a.Create {
				e.Reason = ReasonNotProvisioned
				return credential{}, ErrDenied
			}
			username, okUser := NormalizeUsername(a.Username)
			if !okUser || a.Role == "" {
				e.Reason = ReasonInvalidAdmission
				return credential{}, ErrDenied
			}
			a.Username = username
			uid, err := s.genID()
			if err != nil {
				return credential{}, err
			}
			err = s.store.Create(ctx, StoredUser{
				ID:       uid,
				Username: a.Username,
				Email:    a.Email,
				Role:     a.Role,
				Revision: 1,
				Issuer:   id.Issuer,
				Subject:  id.Subject,
				Groups:   groups,
			})
			if err == nil {
				s.emit(ctx, Event{Kind: EventCreated, Method: "oidc", Reason: ReasonOIDC, UserID: uid, Username: a.Username,
					Issuer: id.Issuer, Subject: id.Subject, Role: a.Role})
				return credential{id: uid, revision: 1}, nil
			}
			if errors.Is(err, ErrConflict) {
				// Another sign-in created this identity first, or the name or
				// address is taken. Look again to tell them apart.
				continue
			}
			return credential{}, ErrUnavailable
		}
		if err != nil {
			return credential{}, ErrUnavailable
		}
		e.UserID = u.ID
		e.Username = u.Username
		if u.Disabled {
			e.Reason = ReasonDisabled
			return credential{}, ErrDenied
		}
		rev, err := s.store.UpdateOIDC(ctx, u.ID, OIDCUpdate{
			SetEmail: true,
			Email:    a.Email,
			Role:     a.Role,
			Groups:   groups,
		})
		if errors.Is(err, ErrNotFound) {
			e.Reason = ReasonChanged
			return credential{}, ErrDenied
		}
		if errors.Is(err, ErrConflict) {
			e.Reason = ReasonConflict
			return credential{}, ErrConflict
		}
		if err != nil {
			return credential{}, ErrUnavailable
		}
		if a.Role != "" && a.Role != u.Role {
			s.emit(ctx, Event{Kind: EventRoleChanged, Method: "oidc", Reason: ReasonSignIn, UserID: u.ID,
				Username: u.Username, Issuer: id.Issuer, Subject: id.Subject, Role: a.Role})
		}
		return credential{id: u.ID, revision: rev}, nil
	}
	e.Reason = ReasonConflict
	return credential{}, ErrConflict
}
