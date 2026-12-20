package account

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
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
func (s *Service) SignInOIDC(w http.ResponseWriter, r *http.Request, id login.Identity) error {
	e := Event{Method: "oidc", Issuer: id.Issuer, Subject: id.Subject}
	if id.Issuer == "" || id.Subject == "" {
		e.Reason = ReasonNotProvisioned
		s.failed(r.Context(), e, ErrDenied)
		return ErrDenied
	}
	var c credential
	var disabled bool
	err := s.db.QueryRowContext(r.Context(), `UPDATE authkit_users SET oidc_groups=NULL
        WHERE issuer=$1 AND subject=$2 RETURNING id,revision,username,disabled`, id.Issuer, id.Subject).Scan(&c.id, &c.revision, &e.Username, &disabled)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		e.Reason, err = ReasonNotProvisioned, ErrDenied
	case err != nil:
		err = ErrUnavailable
	case disabled:
		e.UserID, e.Reason, err = c.id, ReasonDisabled, ErrDenied
	default:
		e.UserID = c.id
		err = s.start(w, r, c, &e)
	}
	if err != nil {
		s.failed(r.Context(), e, err)
	}
	return err
}

// SignInPassword verifies credentials and rotates the current session.
// Custom handlers must enforce rate limits and same-origin requests.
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
	}
	return err
}

// start rotates the browser's session and reports the login. When the
// account changed since c was read, it sets the reason for the caller's
// login_failed event.
func (s *Service) start(w http.ResponseWriter, r *http.Request, c credential, e *Event) error {
	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback()
	raw := token()
	err = tx.QueryRowContext(ctx, `INSERT INTO authkit_sessions (digest,expires,user_id,revision)
        SELECT $1,$2,id,revision FROM authkit_users WHERE id=$3 AND revision=$4 AND disabled=0
        RETURNING (SELECT role FROM authkit_users WHERE id=user_id),
            (SELECT username FROM authkit_users WHERE id=user_id)`,
		digest(raw), s.now().Add(s.lifetime).Unix(), c.id, c.revision).Scan(&e.Role, &e.Username)
	if errors.Is(err, sql.ErrNoRows) {
		e.Reason = ReasonChanged
		return ErrDenied
	}
	if err != nil {
		return ErrUnavailable
	}
	if s.roles[e.Role] == nil {
		e.Reason = ReasonUnknownRole
		return ErrDenied
	}
	if old := s.cookieValue(r); old != "" {
		if _, err := tx.ExecContext(ctx, "DELETE FROM authkit_sessions WHERE digest=$1", digest(old)); err != nil {
			return ErrUnavailable
		}
	}
	if tx.Commit() != nil {
		return ErrUnavailable
	}
	s.setCookie(w, raw)
	login := *e
	login.Kind, login.Reason, login.UserID = EventLogin, "", c.id
	s.emit(ctx, login)
	return nil
}

// Logout invalidates the presented session. Call only after CSRF checks.
func (s *Service) Logout(w http.ResponseWriter, r *http.Request) error {
	if raw := s.cookieValue(r); raw != "" {
		e := Event{Kind: EventLogout}
		err := s.db.QueryRowContext(r.Context(), `DELETE FROM authkit_sessions WHERE digest=$1
            RETURNING user_id,(SELECT username FROM authkit_users WHERE id=user_id)`, digest(raw)).Scan(&e.UserID, &e.Username)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return ErrUnavailable
		}
		if err == nil {
			defer s.emit(r.Context(), e)
		}
	}
	s.setCookie(w, "")
	return nil
}

// Authenticate loads the session and current role from ReadDB, or DB when
// ReadDB is nil.
func (s *Service) Authenticate(r *http.Request) (User, error) {
	raw := s.cookieValue(r)
	if raw == "" {
		return User{}, ErrDenied
	}
	var u User
	var groups sql.NullString
	err := s.read.QueryRowContext(r.Context(), `SELECT u.id,u.username,COALESCE(u.email,''),u.role,
        COALESCE(u.issuer,''),COALESCE(u.subject,''),u.oidc_groups
        FROM authkit_sessions s JOIN authkit_users u ON u.id=s.user_id
        WHERE s.digest=$1 AND s.expires>$2 AND s.revision=u.revision AND u.disabled=0`,
		digest(raw), s.now().Unix()).Scan(&u.ID, &u.Username, &u.Email, &u.Role, &u.Issuer, &u.Subject, &groups)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrDenied
	}
	if err != nil || (groups.Valid && json.Unmarshal([]byte(groups.String), &u.Groups) != nil) {
		return User{}, ErrUnavailable
	}
	u.grants = s.roles[u.Role]
	if u.grants == nil || (u.Issuer == "" && !s.passwords) {
		return User{}, ErrDenied
	}
	return u, nil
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
			switch p.Status, p.Message = refusal(err); {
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
