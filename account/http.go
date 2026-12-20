package account

import (
	"cmp"
	"errors"
	"fmt"
	"html/template"
	"math"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/mr-karan/authkit/login"
)

// Page describes one response for Config.Render. Render must write Status
// and should show Message. Only Next comes from the request, and it has
// passed login.ReturnPath.
type Page struct {
	// Kind names the page. See the PageKind constants.
	Kind PageKind
	// Title is a short heading, such as "Sign in".
	Title string
	// Status is the HTTP status to write: 200 for a form, 201 or 202 after
	// a successful submission, 4xx or 503 after a refusal.
	Status int
	// Message is a short, generic text for any status other than 200.
	Message string
	// Next is the local path to return to after signing in. Post it back
	// from the login form in a field named next, and pass it to an OIDC
	// start route as ?next=. On an error page it is the refused GET path,
	// or Config.Fallback.
	Next string
	// Nonce is fresh for each page, for a Content-Security-Policy
	// script-src 'nonce-...' source. Render sets its own headers.
	Nonce string
	// BasePath is the configured route prefix, defaulting to "/auth".
	BasePath string
	// MinPasswordLength is the configured minimum rune length for new passwords.
	MinPasswordLength int
	// Link reports that the form needs the one-time token from the URL
	// fragment in a field named token. Move it with a nonce script and
	// remove the fragment from history, as DefaultRender does.
	Link bool
	// Passwords reports that password sign-in is enabled. Recovery reports
	// that a Mailer is configured for invitations and resets.
	Passwords, Recovery bool
}

// refusal maps an error from an account method to a status and a generic text.
func (s *Service) refusal(err error) (int, string) {
	switch {
	case errors.Is(err, ErrDenied):
		return http.StatusUnauthorized, "Credentials or link not accepted"
	case errors.Is(err, ErrPassword):
		return http.StatusBadRequest, fmt.Sprintf("Choose a different password with at least %d characters", s.minPasswordLength)
	default:
		return http.StatusServiceUnavailable, "Account service unavailable"
	}
}

func retryHeader(d time.Duration) string {
	secs := int(math.Ceil(d.Seconds()))
	return strconv.Itoa(max(1, secs))
}

// page fills the fields every page shares and hands it to the renderer.
func (s *Service) page(w http.ResponseWriter, r *http.Request, p Page) {
	p.Nonce, p.Passwords, p.Recovery = token(), s.passwords, s.mailer != nil
	p.BasePath, p.MinPasswordLength = s.basePath, s.minPasswordLength
	p.Link = p.Status == http.StatusOK && (p.Kind == PageInvite || p.Kind == PageReset)
	if p.Next == "" {
		p.Next = s.fallback
	}
	s.render(w, r, p)
}

func (s *Service) refuse(w http.ResponseWriter, r *http.Request, p Page, err error) {
	p.Status, p.Message = s.refusal(err)
	s.page(w, r, p)
}

// Protect guards a browser handler against cross-site requests. GET, HEAD
// and OPTIONS pass. Every other method needs exactly one Origin header equal
// to Config.Origin and must pass http.CrossOriginProtection, which refuses a
// cross-site or same-site Sec-Fetch-Site. Refused requests get 403. Protect
// also sets Cache-Control: no-store and Referrer-Policy: same-origin. The
// account routes, Require and RequireLogin already use it. Wrap your own
// state-changing handlers that rely on Authenticate in it, and keep GET
// handlers free of side effects.
func (s *Service) Protect(next http.Handler) http.Handler {
	return s.cop.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		next.ServeHTTP(w, r)
	}))
}

func (s *Service) enabledForms() map[PageKind]string {
	forms := map[PageKind]string{PageLogout: "Sign out"}
	if s.passwords || s.custom {
		forms[PageLogin] = "Sign in"
	}
	if s.passwords {
		forms[PageChange] = "Change password"
	}
	if s.mailer != nil {
		forms[PageForgot], forms[PageInvite], forms[PageReset] = "Forgot password", "Accept invitation", "Reset password"
	}
	return forms
}

func (s *Service) formHandler(kind PageKind, title string) http.Handler {
	h := http.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" || r.Method == "HEAD":
			next := ""
			if q, err := url.ParseQuery(r.URL.RawQuery); err == nil && len(q["next"]) == 1 {
				next = login.ReturnPath(s.prefix, s.fallback, q.Get("next"))
			}
			s.page(w, r, Page{Kind: kind, Title: title, Status: http.StatusOK, Next: next})
		case r.Method == "POST" && kind == PageLogout:
			if err := s.Logout(w, r); err != nil {
				s.refuse(w, r, Page{Kind: kind, Title: title}, err)
				return
			}
			http.Redirect(w, r, s.afterLogout, http.StatusSeeOther)
		case r.Method == "POST" && (kind != PageLogin || s.passwords):
			s.post(w, r, kind, title, "")
		case r.Method == "POST":
			http.NotFound(w, r)
		default:
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "Method not allowed", 405)
		}
	}))
	if kind == PageChange {
		h = s.RequireLogin(h)
	}
	return h
}

// Handler returns a Protect-wrapped http.Handler for one enabled account page
// kind, allowing applications to mount individual routes on any router.
// It panics if kind is unsupported or disabled by configuration.
func (s *Service) Handler(kind PageKind) http.Handler {
	title, ok := s.enabledForms()[kind]
	if !ok {
		panic("account: page kind not enabled")
	}
	h := s.formHandler(kind, title)
	if kind == PageChange {
		// formHandler already wraps PageChange in RequireLogin, which calls Protect.
		return h
	}
	return s.Protect(h)
}

// Routes serves the account pages and actions under Config.BasePath
// (default /auth/). Mount it at BasePath+"/" without stripping the prefix.
// GET and POST logout always work. Passwords adds login and change. A Mailer
// adds forgot, invite, and reset. With a custom Render, GET login is served
// even without Passwords, so one page can offer every sign-in method.
func (s *Service) Routes() http.Handler {
	mux := http.NewServeMux()
	for kind, title := range s.enabledForms() {
		mux.Handle(s.basePath+"/"+string(kind), s.formHandler(kind, title))
	}
	return s.Protect(mux)
}

// InviteHandler serves a protected invitation form at an application route.
// The caller fixes the role at registration. Only users explicitly granted
// "accounts.invite."+role may issue invitations for that role.
func (s *Service) InviteHandler(role string) http.Handler {
	if s.roles[role] == nil || s.mailer == nil {
		panic("account: invalid invitation configuration")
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

func (s *Service) post(w http.ResponseWriter, r *http.Request, kind PageKind, title, role string) {
	p := Page{Kind: kind, Title: title}
	f, ok := form(w, r)
	if !ok {
		p.Status, p.Message = http.StatusBadRequest, "Invalid form"
		s.page(w, r, p)
		return
	}
	if kind == PageForgot {
		allowed, _, err := s.allow(r, string(kind), s.limits.ForgotPerClient)
		if err != nil && s.report != nil {
			s.report(ErrUnavailable)
		} else if err == nil && allowed {
			s.RequestReset(f.Get("email"))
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
		allowed, retry, err = s.charge(r.Context(), "name:"+digest(s.origin+"\x00"+normalize(username)), s.limits.LoginPerUsername)
	}
	if err != nil {
		if kind == PageLogin {
			s.failed(r.Context(), Event{Method: "password", Reason: ReasonUnavailable}, ErrUnavailable)
		}
		s.refuse(w, r, p, ErrUnavailable)
		return
	}
	if !allowed {
		if kind == PageLogin {
			s.failed(r.Context(), Event{Method: "password", Reason: ReasonLimited}, ErrDenied)
		}
		w.Header().Set("Retry-After", retryHeader(retry))
		p.Status, p.Message = http.StatusTooManyRequests, "Try again later"
		s.page(w, r, p)
		return
	}
	destination := s.basePath + "/login"
	switch kind {
	case PageLogin:
		err = s.SignInPassword(w, r, username, f.Get("password"))
		destination = p.Next
	case PageInvite:
		err = s.AcceptInvite(r.Context(), f.Get("token"), f.Get("password"))
	case PageReset:
		err = s.ResetPassword(r.Context(), f.Get("token"), f.Get("password"))
	case PageChange:
		user, _ := Current(r)
		err = s.ChangePassword(r.Context(), user, f.Get("old"), f.Get("password"))
		if err == nil {
			s.setCookie(w, "")
		}
	case PageSend:
		err = s.Invite(r.Context(), username, f.Get("email"), role)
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

var page = template.Must(template.New("account").Parse(`<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.Title}}</title>
<main>
<h1>{{.Title}}</h1>
{{if eq .Kind "logout"}}
<form method="post" action="{{.BasePath}}/logout"><button>{{.Title}}</button></form>
{{else if and (eq .Kind "login") (not .Passwords)}}
<p>Password sign-in is not enabled.</p>
{{else}}
<form method="post">
{{if eq .Kind "login"}}<input type="hidden" name="next" value="{{.Next}}">{{end}}
{{if or (eq .Kind "login") (eq .Kind "send")}}
<p><label>Username <input required name="username" autocomplete="username"></label></p>
{{end}}
{{if or (eq .Kind "forgot") (eq .Kind "send")}}
<p><label>Email <input required type="email" name="email" autocomplete="email"></label></p>
{{else}}
{{if eq .Kind "change"}}<p><label>Current password <input required name="old" type="password" autocomplete="current-password"></label></p>{{end}}
{{if eq .Kind "login"}}
<p><label>Password <input required name="password" type="password" autocomplete="current-password"></label></p>
{{else}}
<p><label>New password (at least {{.MinPasswordLength}} characters) <input required name="password" type="password" autocomplete="new-password" minlength="{{.MinPasswordLength}}"></label></p>
{{end}}
{{end}}
{{if .Link}}
<input type="hidden" id="token" name="token">
<noscript>Enable JavaScript and reopen the email link.</noscript>
<script nonce="{{.Nonce}}">
document.getElementById("token").value = location.hash.slice(1);
history.replaceState(null, "", location.pathname);
</script>
{{end}}
<button>{{.Title}}</button>
</form>
{{if and (eq .Kind "login") .Recovery}}<p><a href="{{.BasePath}}/forgot">Forgot password?</a></p>{{end}}
{{end}}
</main></html>`))

// DefaultRender writes minimal CSP-protected HTML forms and plain-text error
// responses. Custom Config.Render functions may delegate unchanged page kinds
// to DefaultRender.
func DefaultRender(w http.ResponseWriter, _ *http.Request, p Page) {
	if p.Status != http.StatusOK {
		http.Error(w, p.Message, p.Status)
		return
	}
	p.BasePath = cmp.Or(p.BasePath, "/auth")
	p.MinPasswordLength = cmp.Or(p.MinPasswordLength, 15)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'nonce-"+p.Nonce+"'")
	_ = page.Execute(w, p)
}
