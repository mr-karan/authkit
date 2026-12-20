package account

import (
	"errors"
	"html/template"
	"mime"
	"net/http"
	"net/url"
)

func failure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrDenied):
		http.Error(w, "Credentials or link not accepted", http.StatusUnauthorized)
	case errors.Is(err, ErrPassword):
		http.Error(w, "Choose a different password with at least 15 characters", http.StatusBadRequest)
	default:
		http.Error(w, "Account service unavailable", http.StatusServiceUnavailable)
	}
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
	return http.NewCrossOriginProtection().Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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

// Routes provides GET forms and POST actions under /auth/. Mount at /auth/
// without stripping the prefix. Logout works even in OIDC-only mode.
func (s *Service) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /auth/logout", func(w http.ResponseWriter, r *http.Request) {
		if err := s.Logout(w, r); err != nil {
			failure(w, err)
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	forms := map[string]string{}
	if s.passwords {
		forms["login"], forms["change"] = "Sign in", "Change password"
	}
	if s.mailer != nil {
		forms["forgot"], forms["invite"], forms["reset"] = "Forgot password", "Accept invitation", "Reset password"
	}
	for kind, title := range forms {
		h := http.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case "GET", "HEAD":
				render(w, kind, title)
			case "POST":
				s.post(w, r, kind, "")
			default:
				w.Header().Set("Allow", "GET, HEAD, POST")
				http.Error(w, "Method not allowed", 405)
			}
		}))
		if kind == "change" {
			h = s.RequireLogin(h)
		}
		mux.Handle("/auth/"+kind, h)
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
		switch r.Method {
		case "GET", "HEAD":
			render(w, "send", "Invite a "+role)
		case "POST":
			s.post(w, r, "send", role)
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

func (s *Service) post(w http.ResponseWriter, r *http.Request, kind, role string) {
	f, ok := form(w, r)
	if !ok {
		http.Error(w, "Invalid form", 400)
		return
	}
	if kind == "forgot" {
		if s.allow(r, kind, 10) {
			s.RequestReset(f.Get("email"))
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte("If an account is eligible, a reset link will be sent."))
		return
	}
	username := f.Get("username")
	if !s.allow(r, kind, 20) || (kind == "login" && !s.charge("name:"+digest(normalize(username)), 10)) {
		if kind == "login" {
			s.failed(r.Context(), Event{Method: "password", Reason: "limited"}, ErrDenied)
		}
		http.Error(w, "Try again later", 429)
		return
	}
	var err error
	destination := "/auth/login"
	switch kind {
	case "login":
		err = s.SignInPassword(w, r, username, f.Get("password"))
		destination = "/"
	case "invite":
		err = s.AcceptInvite(r.Context(), f.Get("token"), f.Get("password"))
	case "reset":
		err = s.ResetPassword(r.Context(), f.Get("token"), f.Get("password"))
	case "change":
		user, _ := Current(r)
		err = s.ChangePassword(r.Context(), user, f.Get("old"), f.Get("password"))
		if err == nil {
			s.setCookie(w, "")
		}
	case "send":
		err = s.Invite(r.Context(), username, f.Get("email"), role)
		if err == nil {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte("Invitation sent."))
			return
		}
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		failure(w, err)
		return
	}
	http.Redirect(w, r, destination, http.StatusSeeOther)
}

var page = template.Must(template.New("account").Parse(`<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{.Title}}</title>
<main>
<h1>{{.Title}}</h1>
<form method="post">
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
<p><label>New password (at least 15 characters) <input required name="password" type="password" autocomplete="new-password" minlength="15"></label></p>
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
{{if eq .Kind "login"}}<p><a href="/auth/forgot">Forgot password?</a></p>{{end}}
</main></html>`))

func render(w http.ResponseWriter, kind, title string) {
	nonce := token()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'nonce-"+nonce+"'")
	_ = page.Execute(w, struct {
		Kind, Title, Nonce string
		Link               bool
	}{kind, title, nonce, kind == "reset" || kind == "invite"})
}
