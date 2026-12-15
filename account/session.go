package account

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/mr-karan/authkit/login"
)

const sessionLifetime = 8 * time.Hour

// User is a snapshot of the current account for one request.
// Can checks exact global permissions. The zero value grants nothing.
type User struct {
	ID, Username, Email, Role string
	grants                    map[string]bool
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
	age := int(sessionLifetime / time.Second)
	if raw == "" {
		age = -1
	}
	http.SetCookie(w, &http.Cookie{Name: s.cookie, Value: raw, Path: "/", Secure: s.secure,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: age})
}

// SignInOIDC is a loginhttp.SignIn hook for verified callbacks. Accounts
// must have been provisioned for this exact issuer and subject.
func (s *Service) SignInOIDC(w http.ResponseWriter, r *http.Request, id login.Identity) error {
	if id.Issuer == "" || id.Subject == "" {
		return ErrDenied
	}
	var c credential
	err := s.db.QueryRowContext(r.Context(), `SELECT id,revision FROM authkit_users
        WHERE issuer=$1 AND subject=$2 AND disabled=0`, id.Issuer, id.Subject).Scan(&c.id, &c.revision)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDenied
	}
	if err != nil {
		return ErrUnavailable
	}
	return s.start(w, r, c)
}

// SignInPassword verifies credentials and rotates the current session.
// Custom handlers must enforce rate limits and same-origin requests.
func (s *Service) SignInPassword(w http.ResponseWriter, r *http.Request, username, password string) error {
	c, err := s.verify(r.Context(), username, password)
	if err != nil {
		return err
	}
	return s.start(w, r, c)
}

func (s *Service) start(w http.ResponseWriter, r *http.Request, c credential) error {
	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback()
	raw := token()
	var role string
	err = tx.QueryRowContext(ctx, `INSERT INTO authkit_sessions (digest,expires,user_id,revision)
        SELECT $1,$2,id,revision FROM authkit_users WHERE id=$3 AND revision=$4 AND disabled=0
        RETURNING (SELECT role FROM authkit_users WHERE id=user_id)`,
		digest(raw), s.now().Add(sessionLifetime).Unix(), c.id, c.revision).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDenied
	}
	if err != nil {
		return ErrUnavailable
	}
	if s.roles[role] == nil {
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
	return nil
}

// Logout invalidates the presented session. Call only after CSRF checks.
func (s *Service) Logout(w http.ResponseWriter, r *http.Request) error {
	if raw := s.cookieValue(r); raw != "" {
		if _, err := s.db.ExecContext(r.Context(), "DELETE FROM authkit_sessions WHERE digest=$1", digest(raw)); err != nil {
			return ErrUnavailable
		}
	}
	s.setCookie(w, "")
	return nil
}

// Authenticate loads the session and current role from the primary database.
func (s *Service) Authenticate(r *http.Request) (User, error) {
	raw := s.cookieValue(r)
	if raw == "" {
		return User{}, ErrDenied
	}
	var u User
	var local bool
	err := s.db.QueryRowContext(r.Context(), `SELECT u.id,u.username,u.email,u.role,u.issuer IS NULL
        FROM authkit_sessions s JOIN authkit_users u ON u.id=s.user_id
        WHERE s.digest=$1 AND s.expires>$2 AND s.revision=u.revision AND u.disabled=0`,
		digest(raw), s.now().Unix()).Scan(&u.ID, &u.Username, &u.Email, &u.Role, &local)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrDenied
	}
	if err != nil {
		return User{}, ErrUnavailable
	}
	u.grants = s.roles[u.Role]
	if u.grants == nil || (local && s.mailer == nil) {
		return User{}, ErrDenied
	}
	return u, nil
}

// RequireLogin protects a browser route and makes Current available.
func (s *Service) RequireLogin(next http.Handler) http.Handler { return s.require("", next) }

// Require also checks an exact permission against the current role.
func (s *Service) Require(action string, next http.Handler) http.Handler {
	if action == "" {
		panic("account: empty required action")
	}
	return s.require(action, next)
}

func (s *Service) require(action string, next http.Handler) http.Handler {
	return s.protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, err := s.Authenticate(r)
		if err != nil {
			failure(w, err)
			return
		}
		if action != "" && !u.Can(action) {
			http.Error(w, "Forbidden", 403)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey{}, u)))
	}))
}
