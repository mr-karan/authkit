package account

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/mr-karan/authkit/login"
)

// User is a snapshot of the current account for one request.
// Can checks exact global permissions. The zero value grants nothing.
type User struct {
	ID, Username, Role string
	// Email is empty for an OIDC account stored without one.
	Email string
	// Issuer and Subject identify an OIDC account. Both are empty for a
	// local account.
	Issuer, Subject string
	// Groups is the snapshot an Admit hook stored at the last sign-in.
	// Treat it as data for the application's own access decisions.
	Groups []string
	grants map[string]bool
}

// Can reports whether the account's role grants the exact action.
func (u User) Can(action string) bool { return u.ID != "" && u.grants[action] }

type userKey struct{}

// Current returns the user loaded by RequireLogin or Require.
func Current(r *http.Request) (User, bool) {
	u, ok := r.Context().Value(userKey{}).(User)
	return u, ok
}

func (s *Service) cookieValue(r *http.Request) string {
	cs := r.CookiesNamed(s.cookie)
	if len(cs) != 1 || len(cs[0].Value) != 43 {
		return ""
	}
	return cs[0].Value
}

func (s *Service) setCookie(w http.ResponseWriter, raw string) {
	age := int(s.lifetime / time.Second)
	if raw == "" {
		age = -1
	}
	http.SetCookie(w, &http.Cookie{Name: s.cookie, Value: raw, Path: "/", Secure: s.secure,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: age})
}

// SignInOIDC is a loginhttp.SignIn hook for verified callbacks. Accounts
// must have been provisioned for this exact issuer and subject. It stores no
// groups and clears any snapshot an earlier AdmitOIDC sign-in stored.
// Authkit refusals return *RefusedError, which matches errors.Is(err, ErrDenied).
func (s *Service) SignInOIDC(w http.ResponseWriter, r *http.Request, id login.Identity) error {
	ctx := r.Context()
	e := Event{Method: "oidc", Issuer: id.Issuer, Subject: id.Subject}
	if id.Issuer == "" || id.Subject == "" {
		e.Reason = ReasonNotProvisioned
		s.failed(ctx, e, ErrDenied)
		return refused(e.Reason)
	}
	u, err := s.store.GetByOIDC(ctx, id.Issuer, id.Subject)
	switch {
	case errors.Is(err, ErrNotFound):
		e.Reason, err = ReasonNotProvisioned, ErrDenied
	case err != nil:
		err = ErrUnavailable
	case u.Disabled:
		e.UserID, e.Username, e.Reason, err = u.ID, u.Username, ReasonDisabled, ErrDenied
	default:
		e.UserID, e.Username = u.ID, u.Username
		rev, uerr := s.store.UpdateOIDC(ctx, u.ID, OIDCUpdate{})
		switch {
		case errors.Is(uerr, ErrNotFound):
			e.Reason, err = ReasonChanged, ErrDenied
		case uerr != nil:
			err = ErrUnavailable
		default:
			err = s.start(w, r, credential{id: u.ID, revision: rev}, &e)
		}
	}
	if err != nil {
		s.failed(ctx, e, err)
		if errors.Is(err, ErrDenied) {
			return refused(e.Reason)
		}
	}
	return err
}

// SignInPassword verifies credentials and rotates the current session.
// Custom handlers must enforce rate limits and same-origin requests.
// Denied sign-ins return *RefusedError with ReasonCredentials (matching
// errors.Is(err, ErrDenied)), while EventLoginFailed records the specific
// refusal reason.
func (s *Service) SignInPassword(w http.ResponseWriter, r *http.Request, username, password string) error {
	c, err := s.verify(r.Context(), username, password)
	e := Event{Method: "password", Reason: ReasonCredentials, UserID: c.id}
	if c.id != "" {
		e.Username = normalize(username)
	}
	if err == nil {
		err = s.start(w, r, c, &e)
	}
	if err != nil {
		s.failed(r.Context(), e, err)
		if errors.Is(err, ErrDenied) {
			return refused(ReasonCredentials)
		}
	}
	return err
}

func (s *Service) persistSession(ctx context.Context, sess Session, replaceDigest string, e *Event) (StoredUser, error) {
	if s.atomic != nil {
		u, err := s.atomic.StartSession(ctx, sess, replaceDigest, func(role string) bool {
			return s.roles[role] != nil
		})
		switch {
		case errors.Is(err, ErrNotFound):
			e.Reason = ReasonChanged
			return StoredUser{}, ErrDenied
		case errors.Is(err, ErrDenied):
			e.Reason = ReasonUnknownRole
			return StoredUser{}, ErrDenied
		case err != nil:
			return StoredUser{}, ErrUnavailable
		}
		return u, nil
	}
	return s.persistSplitSession(ctx, sess, replaceDigest, e)
}

func (s *Service) persistSplitSession(ctx context.Context, sess Session, replaceDigest string, e *Event) (StoredUser, error) {
	u, err := s.store.GetByID(ctx, sess.UserID)
	if errors.Is(err, ErrNotFound) || (err == nil && (u.Disabled || u.Revision != sess.Revision)) {
		e.Reason = ReasonChanged
		return StoredUser{}, ErrDenied
	}
	if err != nil {
		return StoredUser{}, ErrUnavailable
	}
	if s.roles[u.Role] == nil {
		e.Reason = ReasonUnknownRole
		return StoredUser{}, ErrDenied
	}
	if err := s.sessions.CreateSession(ctx, sess); err != nil {
		return StoredUser{}, ErrUnavailable
	}
	// Recheck after writing to the session store so a concurrent disable,
	// revocation, or role removal cannot leave a live cookie behind.
	u2, err := s.store.GetByID(ctx, sess.UserID)
	if err != nil || u2.Disabled || u2.Revision != sess.Revision || s.roles[u2.Role] == nil {
		_, _ = s.sessions.DeleteSession(context.WithoutCancel(ctx), sess.Digest)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return StoredUser{}, ErrUnavailable
		}
		if err == nil && !u2.Disabled && u2.Revision == sess.Revision && s.roles[u2.Role] == nil {
			e.Reason = ReasonUnknownRole
		} else {
			e.Reason = ReasonChanged
		}
		return StoredUser{}, ErrDenied
	}
	if replaceDigest != "" && replaceDigest != sess.Digest {
		if _, err := s.sessions.DeleteSession(ctx, replaceDigest); err != nil && !errors.Is(err, ErrNotFound) {
			_, _ = s.sessions.DeleteSession(context.WithoutCancel(ctx), sess.Digest)
			return StoredUser{}, ErrUnavailable
		}
	}
	return u2, nil
}

// start rotates the browser's session and reports the login. When the
// account changed since c was read, it sets the reason for the caller's
// login_failed event.
func (s *Service) start(w http.ResponseWriter, r *http.Request, c credential, e *Event) error {
	ctx := r.Context()
	raw := token()
	sess := Session{
		Digest:   digest(raw),
		UserID:   c.id,
		Revision: c.revision,
		Expires:  s.now().Add(s.lifetime),
	}
	var replaceDigest string
	if old := s.cookieValue(r); old != "" {
		replaceDigest = digest(old)
	}
	u, err := s.persistSession(ctx, sess, replaceDigest, e)
	if err != nil {
		return err
	}
	e.Role, e.Username = u.Role, u.Username
	s.setCookie(w, raw)
	ev := *e
	ev.Kind, ev.Reason, ev.UserID = EventLogin, "", c.id
	s.emit(ctx, ev)
	return nil
}

// Logout invalidates the presented session. Call only after CSRF checks.
func (s *Service) Logout(w http.ResponseWriter, r *http.Request) error {
	var emitLogout *Event
	if raw := s.cookieValue(r); raw != "" {
		uid, err := s.sessions.DeleteSession(r.Context(), digest(raw))
		if err != nil && !errors.Is(err, ErrNotFound) {
			return ErrUnavailable
		}
		if err == nil {
			var username string
			if u, uerr := s.store.GetByID(r.Context(), uid); uerr == nil {
				username = u.Username
			}
			emitLogout = &Event{Kind: EventLogout, UserID: uid, Username: username}
		}
	}
	s.setCookie(w, "")
	if emitLogout != nil {
		s.emit(r.Context(), *emitLogout)
	}
	return nil
}

// Authenticate loads the session and current role.
func (s *Service) Authenticate(r *http.Request) (User, error) {
	raw := s.cookieValue(r)
	if raw == "" {
		return User{}, ErrDenied
	}
	ctx := r.Context()
	now := s.now()
	var su StoredUser
	var err error
	if s.atomic != nil {
		su, err = s.atomic.AuthenticateSession(ctx, digest(raw), now)
	} else {
		sess, serr := s.sessions.GetSession(ctx, digest(raw), now)
		if serr != nil {
			return User{}, mapStoreError(serr)
		}
		su, err = s.store.GetByID(ctx, sess.UserID)
		if err == nil && (su.Disabled || su.Revision != sess.Revision) {
			return User{}, ErrDenied
		}
	}
	if err != nil {
		return User{}, mapStoreError(err)
	}
	grants := s.roles[su.Role]
	if grants == nil || (su.Issuer == "" && !s.passwords) {
		return User{}, ErrDenied
	}
	return User{
		ID:       su.ID,
		Username: su.Username,
		Role:     su.Role,
		Email:    su.Email,
		Issuer:   su.Issuer,
		Subject:  su.Subject,
		Groups:   slices.Clone(su.Groups),
		grants:   grants,
	}, nil
}

// RequireLogin protects a browser route and makes Current available. A
// request without a valid session gets an error page from Config.Render
// with status 401, or 503 when storage fails.
func (s *Service) RequireLogin(next http.Handler) http.Handler { return s.require("", next) }

// Require also checks an exact permission against the current role. A
// signed-in user without it gets an error page with status 403.
func (s *Service) Require(action string, next http.Handler) http.Handler {
	if action == "" {
		panic("account: empty required action")
	}
	return s.require(action, next)
}

func (s *Service) require(action string, next http.Handler) http.Handler {
	return s.Protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, err := s.Authenticate(r)
		if err != nil || (action != "" && !u.Can(action)) {
			p := Page{Kind: PageError, Title: "Sign in"}
			switch p.Status, p.Message = s.refusal(err); {
			case err == nil:
				p.Title, p.Status, p.Message = "Forbidden", http.StatusForbidden, "Forbidden"
			case p.Status == http.StatusUnauthorized:
				p.Message = "Sign in to continue"
			}
			if r.Method == "GET" || r.Method == "HEAD" {
				p.Next = login.ReturnPath(s.prefix, s.fallback, r.URL.RequestURI())
			}
			s.page(w, r, p)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey{}, u)))
	}))
}
