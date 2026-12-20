package account_test

import (
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/mr-karan/authkit/account"
	"github.com/mr-karan/authkit/store/memory"
)

func TestRender(t *testing.T) {
	ctx := t.Context()
	st := memory.NewAccounts()
	var pages []account.Page
	last := func() account.Page { return pages[len(pages)-1] }
	cfg := account.Config{
		Store: st, Origin: origin, CookieName: "test", Passwords: true, Mailer: make(inbox, 8),
		Roles:        map[string][]string{"member": {"view"}},
		ReturnPrefix: "/app", Fallback: "/app/home", AfterLogout: "/signed-out",
		Render: func(w http.ResponseWriter, r *http.Request, p account.Page) {
			pages = append(pages, p)
			w.WriteHeader(p.Status)
			fmt.Fprintf(w, "%s|%s|%s", p.Kind, p.Message, p.Next)
		},
	}
	s, err := account.New(cfg)
	check(t, err)
	t.Cleanup(s.Close)
	h := s.Routes()
	open := func(path string) account.Page {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", origin+path, nil))
		if w.Code != 200 || last().Status != 200 {
			t.Fatalf("GET %s: %d", path, w.Code)
		}
		return last()
	}

	p := open("/auth/login?next=" + url.QueryEscape("/app/reports?x=1"))
	if p.Kind != account.PageLogin || p.Next != "/app/reports?x=1" || !p.Passwords || !p.Recovery || p.Title == "" {
		t.Fatalf("login page %+v", p)
	}
	if p = open("/auth/login?next=//evil.example/app"); p.Next != "/app/home" {
		t.Fatalf("unsafe next shown: %q", p.Next)
	}
	if p = open("/auth/logout"); p.Kind != account.PageLogout {
		t.Fatalf("logout page %+v", p)
	}
	invite, again := open("/auth/invite"), open("/auth/invite")
	if !invite.Link || invite.Nonce == "" || invite.Nonce == again.Nonce {
		t.Fatalf("invite page %+v", invite)
	}

	password := rand.Text()
	_, err = s.CreateLocal(ctx, "alice", "alice@example.org", "member", password)
	check(t, err)
	loginReq := func(next, pass string, status int) *httptest.ResponseRecorder {
		t.Helper()
		return post(t, h, "/auth/login", url.Values{"username": {"alice"}, "password": {pass}, "next": {next}}, nil, status)
	}
	loginReq("/app/reports?x=1", "wrong-password-here", 401)
	if p = last(); p.Kind != "login" || p.Status != 401 || p.Message == "" || p.Next != "/app/reports?x=1" {
		t.Fatalf("failed login page %+v", p)
	}
	w := loginReq("/app/reports?x=1", password, 303)
	if loc := w.Header().Get("Location"); loc != "/app/reports?x=1" {
		t.Fatalf("redirected to %q", loc)
	}
	ck := w.Result().Cookies()[0]
	for _, next := range []string{"", "https://evil.example/app", "//evil.example/app", "/\\evil.example",
		"/app/../admin", "/other", "javascript:alert(1)", "/app\r\nX: y"} {
		if loc := loginReq(next, password, 303).Header().Get("Location"); loc != "/app/home" {
			t.Fatalf("next %q redirected to %q", next, loc)
		}
	}
	post(t, h, "/auth/login", url.Values{"username": {"a", "b"}}, nil, 400)
	if p = last(); p.Kind != "login" || p.Status != 400 {
		t.Fatalf("invalid form page %+v", p)
	}
	post(t, h, "/auth/forgot", url.Values{"email": {"nobody@example.org"}}, nil, 202)
	if p = last(); p.Kind != account.PageForgot || p.Status != 202 || p.Message == "" {
		t.Fatalf("forgot page %+v", p)
	}

	guard := s.Require("edit", http.NotFoundHandler())
	for _, c := range []struct {
		method string
		ck     *http.Cookie
		status int
		next   string
	}{{"GET", nil, 401, "/app/x?y=1"}, {"POST", nil, 401, "/app/home"}, {"GET", ck, 403, "/app/x?y=1"}} {
		r := httptest.NewRequest(c.method, origin+"/app/x?y=1", nil)
		r.Header.Set("Origin", origin)
		if c.ck != nil {
			r.AddCookie(c.ck)
		}
		w := httptest.NewRecorder()
		guard.ServeHTTP(w, r)
		if p = last(); w.Code != c.status || p.Kind != account.PageError || p.Status != c.status || p.Next != c.next {
			t.Fatalf("%s guard: %d %+v", c.method, w.Code, p)
		}
	}

	if loc := post(t, h, "/auth/logout", nil, ck, 303).Header().Get("Location"); loc != "/signed-out" {
		t.Fatalf("logout redirected to %q", loc)
	}

	cfg.Passwords, cfg.Mailer = false, nil
	off, err := account.New(cfg)
	check(t, err)
	h = off.Routes()
	if p = open("/auth/login"); p.Passwords || p.Recovery {
		t.Fatalf("login page without passwords %+v", p)
	}
	post(t, h, "/auth/login", url.Values{"username": {"alice"}, "password": {password}}, nil, 404)
}

func TestReturnConfig(t *testing.T) {
	st := memory.NewAccounts()
	for _, c := range []account.Config{
		{ReturnPrefix: "app"},
		{ReturnPrefix: "/app/../x"},
		{ReturnPrefix: "//evil.example"},
		{ReturnPrefix: "/app?x=1"},
		{ReturnPrefix: "/app", Fallback: "/other"},
		{Fallback: "https://evil.example/"},
		{AfterLogout: "https://evil.example/"},
		{AfterLogout: "//evil.example"},
	} {
		c.Store, c.Origin, c.CookieName, c.Roles = st, origin, "test", map[string][]string{"member": {}}
		if _, err := account.New(c); err == nil {
			t.Fatalf("accepted %q %q %q", c.ReturnPrefix, c.Fallback, c.AfterLogout)
		}
	}
}

func TestDefaultPages(t *testing.T) {
	s := local(t, memory.NewAccounts())
	h := s.Routes()
	body := func(path string) string {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", origin+path, nil))
		if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") {
			t.Fatalf("GET %s: %d", path, w.Code)
		}
		return w.Body.String()
	}
	loginPage := body("/auth/login?next=/reports%3Fa%3D1")
	if !strings.Contains(loginPage, `name="next" value="/reports?a=1"`) || strings.Contains(loginPage, "/auth/forgot") {
		t.Fatalf("login page:\n%s", loginPage)
	}
	if logout := body("/auth/logout"); !strings.Contains(logout, `<form method="post" action="/auth/logout">`) {
		t.Fatalf("logout page:\n%s", logout)
	}
}
