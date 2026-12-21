package accounthttp

import (
	"cmp"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strings"

	"github.com/mr-karan/authkit/account"
	"github.com/mr-karan/authkit/login"
)

// PageKind names a page passed to Config.Render.
type PageKind string

// Page kinds. Render a generic page for any kind not listed here.
const (
	PageLogin  PageKind = "login"  // sign-in form
	PageLogout PageKind = "logout" // sign-out form
	PageChange PageKind = "change" // change of the signed-in user's password
	PageForgot PageKind = "forgot" // request for a reset link
	PageInvite PageKind = "invite" // first password from an invitation link
	PageReset  PageKind = "reset"  // new password from a reset link
	PageSend   PageKind = "send"   // invitation form served by InviteHandler
	PageError  PageKind = "error"  // request refused by Require or RequireLogin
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

func (s *Web) refusal(err error) (int, string) {
	switch {
	case errors.Is(err, account.ErrDenied):
		return http.StatusUnauthorized, "Credentials or link not accepted"
	case errors.Is(err, account.ErrPassword):
		return http.StatusBadRequest, fmt.Sprintf("Choose a different password with at least %d characters", s.accounts.MinPasswordLength())
	default:
		return http.StatusServiceUnavailable, "Account service unavailable"
	}
}

func (s *Web) page(w http.ResponseWriter, r *http.Request, p Page) {
	var nonce [32]byte
	rand.Read(nonce[:])
	p.Nonce = base64.RawURLEncoding.EncodeToString(nonce[:])
	p.Passwords, p.Recovery = s.accounts.PasswordsEnabled(), s.accounts.RecoveryEnabled()
	p.BasePath, p.MinPasswordLength = s.accounts.BasePath(), s.accounts.MinPasswordLength()
	p.Link = p.Status == http.StatusOK && (p.Kind == PageInvite || p.Kind == PageReset)
	if p.Next == "" {
		p.Next = s.fallback
	}
	s.render(w, r, p)
}

func (s *Web) refuse(w http.ResponseWriter, r *http.Request, p Page, err error) {
	p.Status, p.Message = s.refusal(err)
	s.page(w, r, p)
}

var page = template.Must(template.New("account").Parse(`<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.Title}}</title>
<main>
<h1>{{.Title}}</h1>
{{if eq .Kind "logout"}}
{{if .Action}}<form method="post" action="{{.Action}}">{{else}}<form method="post">{{end}}<button>{{.Title}}</button></form>
{{else if and (eq .Kind "login") (not .Passwords)}}
<p>Password sign-in is not enabled.</p>
{{else}}
{{if .Action}}<form method="post" action="{{.Action}}">{{else}}<form method="post">{{end}}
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

type renderedPage struct {
	Page
	Action string
}

func formAction(r *http.Request, p Page) string {
	if r != nil && r.URL != nil {
		if path := r.URL.EscapedPath(); path != "" &&
			!strings.Contains(path, "?") &&
			login.ReturnPath("/", "", path) == path {
			return path
		}
	}
	if p.Kind == PageSend {
		return ""
	}
	return p.BasePath + "/" + string(p.Kind)
}

// DefaultRender writes minimal CSP-protected HTML forms and plain-text error
// responses. Custom Config.Render functions may delegate unchanged page kinds
// to DefaultRender.
func DefaultRender(w http.ResponseWriter, r *http.Request, p Page) {
	if p.Status != http.StatusOK {
		http.Error(w, p.Message, p.Status)
		return
	}
	p.BasePath = cmp.Or(p.BasePath, "/auth")
	p.MinPasswordLength = cmp.Or(p.MinPasswordLength, 15)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'nonce-"+p.Nonce+"'")
	_ = page.Execute(w, renderedPage{Page: p, Action: formAction(r, p)})
}
