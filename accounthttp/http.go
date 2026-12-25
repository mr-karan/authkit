// Package accounthttp serves browser forms and access checks for an account service.
package accounthttp

import (
	"cmp"
	"context"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/mr-karan/authkit/account"
	"github.com/mr-karan/authkit/login"
)

// Config configures browser routes for one account service.
type Config struct {
	Accounts *account.Service
	// ReturnPrefix bounds local destinations after sign-in. Default "/".
	ReturnPrefix string
	// Fallback is used for a missing or refused destination. Default ReturnPrefix.
	Fallback string
	// AfterLogout is the local destination after sign-out. Default "/".
	AfterLogout string
	// Render writes forms, results and refusals. Nil uses DefaultRender.
	Render func(http.ResponseWriter, *http.Request, Page)
	Limits RateLimits
	// OnError receives bounded errors for throttled, dropped or failed reset
	// requests. It must return quickly and be safe for concurrent use.
	OnError func(error)
}

// Web serves the configured account pages. Call Shutdown or Close before
// closing the underlying stores when recovery is enabled.
type Web struct {
	accounts                      *account.Service
	prefix, fallback, afterLogout string
	render                        func(http.ResponseWriter, *http.Request, Page)
	forms                         map[PageKind]string
	limits                        RateLimits
	report                        func(error)
	resets                        *resetQueue
}

// New validates cfg and starts one reset worker only when recovery is enabled.
func New(cfg Config) (*Web, error) {
	if cfg.Accounts == nil || cfg.Accounts.Origin() == "" {
		return nil, errors.New("accounthttp: Accounts is required")
	}
	prefix := cmp.Or(cfg.ReturnPrefix, "/")
	fallback, after := cmp.Or(cfg.Fallback, prefix), cmp.Or(cfg.AfterLogout, "/")
	if login.ReturnPath("/", "", prefix) != prefix || strings.Contains(prefix, "?") ||
		login.ReturnPath(prefix, "", fallback) != fallback || login.ReturnPath("/", "", after) != after {
		return nil, errors.New("accounthttp: invalid ReturnPrefix, Fallback or AfterLogout")
	}
	limits, err := resolveLimits(cfg.Limits, cfg.Accounts.Now)
	if err != nil {
		return nil, err
	}
	s := &Web{
		accounts:    cfg.Accounts,
		prefix:      prefix,
		fallback:    fallback,
		afterLogout: after,
		render:      cfg.Render,
		limits:      limits,
		report:      cfg.OnError,
		forms:       map[PageKind]string{PageLogout: "Sign out"},
	}
	if s.render == nil {
		s.render = DefaultRender
	}
	if s.accounts.PasswordsEnabled() || cfg.Render != nil {
		s.forms[PageLogin] = "Sign in"
	}
	if s.accounts.PasswordsEnabled() {
		s.forms[PageChange] = "Change password"
	}
	if s.accounts.RecoveryEnabled() {
		s.forms[PageForgot], s.forms[PageInvite], s.forms[PageReset] = "Forgot password", "Accept invitation", "Reset password"
		s.resets = &resetQueue{jobs: make(chan resetJob, 64), done: make(chan struct{})}
		go s.runResets()
	}
	return s, nil
}

// Protect applies the account service's origin and response header checks.
func (s *Web) Protect(next http.Handler) http.Handler { return s.accounts.Protect(next) }

func (s *Web) formHandler(kind PageKind, title string) http.Handler {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" || r.Method == "HEAD":
			next := ""
			if q, err := url.ParseQuery(r.URL.RawQuery); err == nil && len(q["next"]) == 1 {
				next = login.ReturnPath(s.prefix, s.fallback, q.Get("next"))
			}
			s.page(w, r, Page{Kind: kind, Title: title, Status: http.StatusOK, Next: next})
		case r.Method == "POST" && kind == PageLogout:
			if err := s.accounts.Logout(w, r); err != nil {
				s.refuse(w, r, Page{Kind: kind, Title: title}, err)
				return
			}
			http.Redirect(w, r, s.afterLogout, http.StatusSeeOther)
		case r.Method == "POST" && (kind != PageLogin || s.accounts.PasswordsEnabled()):
			s.post(w, r, kind, title, "")
		case r.Method == "POST":
			http.NotFound(w, r)
		default:
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "Method not allowed", 405)
		}
	})
	if kind == PageChange {
		return s.require("", h)
	}
	return h
}

// Handler returns a protected handler for one enabled page, or an error
// for an unsupported or disabled kind.
func (s *Web) Handler(kind PageKind) (http.Handler, error) {
	title, ok := s.forms[kind]
	if !ok {
		return nil, errors.New("accounthttp: page kind not enabled")
	}
	return s.Protect(s.formHandler(kind, title)), nil
}

// Routes serves the account pages and actions under Accounts.BasePath()
// (default /auth/). Mount it at BasePath+"/" without stripping the prefix.
// GET and POST logout always work. Passwords adds login and change. Passkeys adds the passkey JSON endpoints. A Mailer
// adds forgot, invite, and reset. With a custom Render, GET login is served
// even without Passwords, so one page can offer every sign-in method.
func (s *Web) Routes() http.Handler {
	mux := http.NewServeMux()
	for kind, title := range s.forms {
		mux.Handle(s.accounts.BasePath()+"/"+string(kind), s.formHandler(kind, title))
	}
	if s.accounts.PasskeysEnabled() {
		s.mountPasskeys(mux)
	}
	return s.Protect(mux)
}

// InviteHandler serves a protected invitation form at an application route.
// The caller fixes the role at registration. Only users explicitly granted
// "accounts.invite."+role may issue invitations for that role.
func (s *Web) InviteHandler(role string) (http.Handler, error) {
	if !s.accounts.RecoveryEnabled() || !s.accounts.HasRoles() || !s.accounts.HasRole(role) {
		return nil, errors.New("accounthttp: invalid invitation configuration")
	}
	return s.Require("accounts.invite."+role, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		title := "Invite a " + role
		switch r.Method {
		case "GET", "HEAD":
			s.page(w, r, Page{Kind: PageSend, Title: title, Status: http.StatusOK})
		case "POST":
			s.post(w, r, PageSend, title, role)
		default:
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "Method not allowed", 405)
		}
	}))
}

func form(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || typ != "application/x-www-form-urlencoded" || r.URL.RawQuery != "" {
		return nil, false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if r.ParseForm() != nil {
		return nil, false
	}
	for _, v := range r.PostForm {
		if len(v) != 1 {
			return nil, false
		}
	}
	return r.PostForm, true
}

func (s *Web) post(w http.ResponseWriter, r *http.Request, kind PageKind, title, role string) {
	p := Page{Kind: kind, Title: title}
	f, ok := form(w, r)
	if !ok {
		p.Status, p.Message = http.StatusBadRequest, "Invalid form"
		s.page(w, r, p)
		return
	}
	if kind == PageForgot {
		allowed, _, err := s.allow(r, string(kind), s.limits.ForgotPerClient)
		queued := err == nil && allowed && s.resets.enqueue(r.Context(), f.Get("email"))
		if !queued && s.report != nil {
			s.report(account.ErrUnavailable)
		}
		p.Status, p.Message = http.StatusAccepted, "If an account is eligible, a reset link will be sent."
		s.page(w, r, p)
		return
	}
	username := f.Get("username")
	if kind == PageLogin {
		p.Next = login.ReturnPath(s.prefix, s.fallback, f.Get("next"))
	}
	allowed, retry, err := s.allow(r, string(kind), s.limits.FormPerClient)
	if err == nil && allowed && kind == PageLogin {
		allowed, retry, err = s.allowUsername(r, username)
	}
	if kind == PageLogin && (err != nil || !allowed) {
		s.accounts.ReportLoginLimit(r.Context(), err)
	}
	if err != nil {
		s.refuse(w, r, p, account.ErrUnavailable)
		return
	}
	if !allowed {
		w.Header().Set("Retry-After", retryHeader(retry))
		p.Status, p.Message = http.StatusTooManyRequests, "Try again later"
		s.page(w, r, p)
		return
	}
	destination := s.accounts.BasePath() + "/login"
	switch kind {
	case PageLogin:
		err = s.accounts.SignInPassword(w, r, username, f.Get("password"))
		destination = p.Next
	case PageInvite:
		err = s.accounts.AcceptInvite(r.Context(), f.Get("token"), f.Get("password"))
	case PageReset:
		err = s.accounts.ResetPassword(r.Context(), f.Get("token"), f.Get("password"))
	case PageChange:
		user, _ := account.Current(r)
		err = s.accounts.ChangePassword(r.Context(), user, f.Get("old"), f.Get("password"))
		if err == nil {
			s.accounts.ClearSessionCookie(w)
		}
	case PageSend:
		err = s.accounts.Invite(r.Context(), username, f.Get("email"), role)
		if err == nil {
			p.Status, p.Message = http.StatusCreated, "Invitation sent."
			s.page(w, r, p)
			return
		}
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.refuse(w, r, p, err)
		return
	}
	http.Redirect(w, r, destination, http.StatusSeeOther)
}

// RequireLogin protects a browser route and makes account.Current available. A
// request without a valid session gets an error page from Config.Render
// with status 401, or 503 when storage fails.
func (s *Web) RequireLogin(next http.Handler) http.Handler { return s.Protect(s.require("", next)) }

// Require protects next with an exact action check. It rejects nil handlers
// and actions that no role grants. A signed-in user without the action gets 403.
func (s *Web) Require(action string, next http.Handler) (http.Handler, error) {
	if next == nil || action == "" || !s.accounts.HasRoles() || !s.accounts.HasAction(action) {
		return nil, errors.New("accounthttp: Require needs a handler and a configured action")
	}
	return s.Protect(s.require(action, next)), nil
}

func (s *Web) require(action string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, err := s.accounts.Authenticate(r)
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
		next.ServeHTTP(w, r.WithContext(account.WithUser(r.Context(), u)))
	})
}

type resetJob struct {
	ctx   context.Context
	email string
}

type resetQueue struct {
	mu     sync.Mutex
	jobs   chan resetJob
	done   chan struct{}
	closed bool
	abort  bool
	active context.CancelFunc
}

func (q *resetQueue) enqueue(ctx context.Context, email string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return false
	}
	select {
	case q.jobs <- resetJob{ctx: context.WithoutCancel(ctx), email: email}:
		return true
	default:
		return false
	}
}

func (s *Web) runResets() {
	q := s.resets
	defer close(q.done)
	for j := range q.jobs {
		q.mu.Lock()
		if q.abort {
			q.mu.Unlock()
			continue
		}
		work, cancel := context.WithTimeout(j.ctx, 20*time.Second)
		q.active = cancel
		q.mu.Unlock()
		err := s.accounts.RequestReset(work, j.email)
		cancel()
		q.mu.Lock()
		q.active = nil
		q.mu.Unlock()
		if err != nil && s.report != nil {
			s.report(err)
		}
	}
}

func (q *resetQueue) stop(abort bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.closed {
		q.closed = true
		close(q.jobs)
	}
	if abort {
		q.abort = true
		if q.active != nil {
			q.active()
		}
	}
}

// Shutdown stops accepting reset requests and waits for queued work to finish.
// If ctx expires, draining continues until completion or Close.
func (s *Web) Shutdown(ctx context.Context) error {
	if s.resets == nil {
		return nil
	}
	s.resets.stop(false)
	select {
	case <-s.resets.done:
		return nil
	case <-ctx.Done():
		select {
		case <-s.resets.done:
			return nil
		default:
			return ctx.Err()
		}
	}
}

// Close cancels any active reset, discards queued work and waits for the worker.
func (s *Web) Close() error {
	if s.resets != nil {
		s.resets.stop(true)
		<-s.resets.done
	}
	return nil
}
