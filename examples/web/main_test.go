package main

import (
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/mr-karan/authkit/logintest"
)

func TestBrowserSignIn(t *testing.T) {
	idp := logintest.New(t)
	idp.Provider.Fallback = "/account"
	idp.Provider.ReturnPrefix = "/account"
	h, err := handler(t.Context(), idp.Config(), "me@example.org")
	if err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	do := func(method, target string, status int) string {
		t.Helper()
		req := httptest.NewRequest(method, target, nil)
		for _, ck := range jar.Cookies(req.URL) {
			req.AddCookie(ck)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != status {
			t.Fatalf("%s: got %d, want %d", req.URL.Path, w.Code, status)
		}
		jar.SetCookies(req.URL, w.Result().Cookies())
		return w.Header().Get("Location")
	}
	const base = "https://app.example"
	do(http.MethodGet, base+"/account", 303)
	signIn := func(email string, status int) string {
		location := do("GET", base+"/login", 303)
		callback := idp.Authorize(t, location, map[string]any{"email": email, "email_verified": true})
		return do("GET", callback, status)
	}
	signIn("other@example.org", 403)
	do("GET", base+"/account", 303)
	if signIn("me@example.org", 303) != "/account" {
		t.Fatal("wrong return path")
	}
	do("GET", base+"/account", 200)
	req := httptest.NewRequest("POST", base+"/logout", nil)
	req.Header.Set("Origin", "https://other.example")
	out := httptest.NewRecorder()
	h.ServeHTTP(out, req)
	if out.Code != 403 {
		t.Fatal("accepted cross-origin logout")
	}
	do("POST", base+"/logout", 303)
	do("GET", base+"/account", 303)
	u, _ := url.Parse(base)
	if len(jar.Cookies(u)) != 0 {
		t.Fatal("cookies survived logout")
	}
}
