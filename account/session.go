package account

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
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
	Groups   []string
	revision int64
	grants   map[string]bool
}

// Can reports whether the account's role grants the exact action.
func (u User) Can(action string) bool { return u.ID != "" && u.grants[action] }

type userKey struct{}

// WithUser returns a context carrying an authenticated account for Current.
func WithUser(ctx context.Context, u User) context.Context {
	return context.WithValue(ctx, userKey{}, u)
}

// Current returns the account set by WithUser, if any.
func Current(r *http.Request) (User, bool) {
	u, ok := r.Context().Value(userKey{}).(User)
	return u, ok
}

func (s *Service) cookieValue(r *http.Request) string {
	cs := r.CookiesNamed(s.cookie)
	if len(cs) != 1 {
		return ""
	}
	raw := cs[0].Value
	if len(raw) != 43 && (len(raw) < 45 || len(raw) > 64 || raw[43] != '.') {
		return ""
	}
	return raw
}

// Only read the timestamp after Authenticate has checked the digest of the
// entire cookie. Legacy sessions have no timestamp and cannot enroll.
func (s *Service) freshEnrollmentSession(r *http.Request) bool {
	_, stamp, _ := strings.Cut(s.cookieValue(r), ".")
	ns, err := strconv.ParseInt(stamp, 10, 64)
	if err != nil {
		return false
	}
	age := s.now().Sub(time.Unix(0, ns))
	return age >= 0 && age <= s.passkeys.maxEnrollmentSessionAge
}

func (s *Service) setCookie(w http.ResponseWriter, raw string) {
	age := int(s.lifetime / time.Second)
	if raw == "" {
		age = -1
	}
	http.SetCookie(w, &http.Cookie{Name: s.cookie, Value: raw, Path: "/", Secure: s.secure,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: age})
}

// Protect guards a browser handler against cross-site requests. GET, HEAD
// and OPTIONS pass. Every other method needs exactly one Origin header equal
// to Config.Origin and must pass http.CrossOriginProtection, which refuses a
// cross-site or same-site Sec-Fetch-Site. Refused requests get 403. Protect
// also sets Cache-Control: no-store and Referrer-Policy: same-origin.
// accounthttp.Web.Routes, Require, and RequireLogin already use it. Wrap your
// own state-changing handlers that rely on Authenticate in it, and keep GET
// handlers free of side effects.
func (s *Service) Protect(next http.Handler) http.Handler {
	guarded := s.cop.Handler(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		// A no-referrer policy can send Origin: null on form POSTs.
		w.Header().Set("Referrer-Policy", "same-origin")
		if r.Method != "GET" && r.Method != "HEAD" && r.Method != "OPTIONS" {
			origins := r.Header.Values("Origin")
			if len(origins) != 1 || origins[0] != s.origin {
				http.Error(w, "Forbidden", 403)
				return
			}
		}
		guarded.ServeHTTP(w, r)
	})
}

// ClearSessionCookie expires the browser cookie without modifying storage.
func (s *Service) ClearSessionCookie(w http.ResponseWriter) { s.setCookie(w, "") }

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
		e.Reason = ReasonChanged
		err = s.start(w, r, &e, func(tx AccountTx) (StoredUser, EventKind, error) {
			u, err := tx.Get(r.Context(), Lookup{ID: c.id})
			if err == nil && (u.Disabled || u.Issuer != "" || u.Revision != c.revision) {
				err = ErrNotFound
			}
			return u, "", err
		})
	}
	if err != nil {
		s.failed(r.Context(), e, err)
		if errors.Is(err, ErrDenied) {
			return refused(ReasonCredentials)
		}
	}
	return err
}

func (s *Service) start(w http.ResponseWriter, r *http.Request, e *Event, resolve func(AccountTx) (StoredUser, EventKind, error)) error {
	ctx := r.Context()
	raw := token()
	if s.PasskeysEnabled() {
		// Bind sign-in time to the session digest independently of changes
		// to SessionLifetime or the choice of session store.
		raw += "." + strconv.FormatInt(s.now().UnixNano(), 10)
	}
	var replace string
	if old := s.cookieValue(r); old != "" {
		replace = digest(old)
	}
	var u StoredUser
	var change EventKind
	var sess Session
	var separate bool
	for attempt := 0; ; attempt++ {
		err := s.store.Tx(ctx, func(tx AccountTx) error {
			var err error
			u, change, err = resolve(tx)
			if err != nil {
				return err
			}
			if !s.roleAllowed(u.Role) {
				e.Reason = ReasonUnknownRole
				return ErrDenied
			}
			sess = Session{Digest: digest(raw), UserID: u.ID, Revision: u.Revision, Expires: s.now().Add(s.lifetime)}
			stx := s.sessionTx(tx)
			separate = stx == nil
			if separate {
				return nil
			}
			if err := stx.CreateSession(ctx, sess); err != nil {
				return err
			}
			if replace != "" && replace != sess.Digest {
				if _, err := stx.DeleteSession(ctx, replace); err != nil && !errors.Is(err, ErrNotFound) {
					return err
				}
			}
			return nil
		})
		if attempt == 0 && change == EventCreated && errors.Is(err, ErrConflict) {
			continue
		}
		if err != nil {
			if errors.Is(err, ErrConflict) {
				e.Reason = ReasonConflict
			}
			return mapStoreError(err)
		}
		break
	}
	e.UserID, e.Username, e.Role = u.ID, u.Username, u.Role
	if change != "" {
		ev := *e
		ev.Kind, ev.Reason = change, ReasonSignIn
		if change == EventCreated {
			ev.Reason = ReasonOIDC
		}
		s.emit(ctx, ev)
	}
	if separate {
		if err := s.persistSplitSession(ctx, sess, replace, e); err != nil {
			return err
		}
	}
	s.setCookie(w, raw)
	e.Kind, e.Reason = EventLogin, ""
	s.emit(ctx, *e)
	return nil
}

func (s *Service) persistSplitSession(ctx context.Context, sess Session, replace string, e *Event) error {
	if err := s.sessions.CreateSession(ctx, sess); err != nil {
		return operationalError(err)
	}
	u, err := s.recheckSplitSession(ctx, sess, replace, e)
	if err != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		_, _ = s.sessions.DeleteSession(cleanup, sess.Digest)
		return err
	}
	e.Role, e.Username = u.Role, u.Username
	return nil
}

func (s *Service) recheckSplitSession(ctx context.Context, sess Session, replace string, e *Event) (StoredUser, error) {
	u, err := s.store.Get(ctx, Lookup{ID: sess.UserID})
	switch {
	case err != nil:
		return StoredUser{}, mapStoreError(err)
	case u.Disabled || u.Revision != sess.Revision:
		e.Reason = ReasonChanged
		return StoredUser{}, ErrDenied
	case !s.roleAllowed(u.Role):
		e.Reason = ReasonUnknownRole
		return StoredUser{}, ErrDenied
	case replace != "" && replace != sess.Digest:
		if _, delErr := s.sessions.DeleteSession(ctx, replace); delErr != nil && !errors.Is(delErr, ErrNotFound) {
			return StoredUser{}, operationalError(delErr)
		}
	}
	return u, nil
}

// Logout invalidates the presented session. Call only after CSRF checks.
func (s *Service) Logout(w http.ResponseWriter, r *http.Request) error {
	var emitLogout *Event
	if raw := s.cookieValue(r); raw != "" {
		uid, err := s.sessions.DeleteSession(r.Context(), digest(raw))
		if err != nil && !errors.Is(err, ErrNotFound) {
			return operationalError(err)
		}
		if err == nil {
			var username string
			if u, uerr := s.store.Get(r.Context(), Lookup{ID: uid}); uerr == nil {
				username = u.Username
			}
			emitLogout = &Event{Kind: EventLogout, UserID: uid, Username: username}
		}
	}
	s.ClearSessionCookie(w)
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
	if s.auth != nil {
		su, err = s.auth.AuthenticateSession(ctx, digest(raw), now)
	} else {
		sess, serr := s.sessions.GetSession(ctx, digest(raw), now)
		if serr != nil {
			return User{}, mapStoreError(serr)
		}
		su, err = s.store.Get(ctx, Lookup{ID: sess.UserID})
		if err == nil && su.Revision != sess.Revision {
			return User{}, ErrDenied
		}
	}
	if err != nil {
		return User{}, mapStoreError(err)
	}
	if su.Disabled || !s.roleAllowed(su.Role) || (su.Issuer == "" && !s.passwords && !s.PasskeysEnabled()) {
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
		revision: su.Revision,
		grants:   s.roles[su.Role],
	}, nil
}
