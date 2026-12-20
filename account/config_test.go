package account

import (
	"net/http/httptest"
	"testing"
	"time"
)

func TestDevelopmentOrigins(t *testing.T) {
	db := database(t, false)
	roles := map[string][]string{"member": {}}
	for _, o := range []string{"http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080", "http://localhost"} {
		if _, err := New(Config{DB: db, Origin: o, CookieName: "app", Roles: roles}); err == nil {
			t.Fatalf("%s accepted without Development", o)
		}
		s, err := New(Config{DB: db, Origin: o, CookieName: "app", Roles: roles, Development: true})
		if err != nil {
			t.Fatalf("%s refused: %v", o, err)
		}
		if s.cookie != "dev-app" || s.secure {
			t.Fatalf("%s: cookie %q secure %v", o, s.cookie, s.secure)
		}
	}
	for _, o := range []string{"http://example.org", "http://127.0.0.2:8080", "http://localhost.example.org", "http://[::2]:8080", "http://LOCALHOST:8080", "http://localhost:80"} {
		if _, err := New(Config{DB: db, Origin: o, CookieName: "app", Roles: roles, Development: true}); err == nil {
			t.Fatalf("%s accepted", o)
		}
	}
}

func TestSessionLifetime(t *testing.T) {
	db := database(t, false)
	roles := map[string][]string{"member": {}}
	for _, bad := range []time.Duration{-time.Hour, time.Second, 31 * 24 * time.Hour} {
		if _, err := New(Config{DB: db, Origin: origin, CookieName: "app", Roles: roles, SessionLifetime: bad}); err == nil {
			t.Fatalf("lifetime %v accepted", bad)
		}
	}
	s, err := New(Config{DB: db, Origin: origin, CookieName: "app", Roles: roles, SessionLifetime: time.Hour})
	check(t, err)
	now := time.Now()
	s.now = func() time.Time { return now }
	check(t, s.ProvisionOIDC(t.Context(), "sam", "sam@example.org", "member", oidcID("s-1")))
	id, err := s.LookupID(t.Context(), "sam")
	check(t, err)
	w := httptest.NewRecorder()
	check(t, s.start(w, get(nil), credential{id: id, revision: 1}, &Event{}))
	ck := w.Result().Cookies()[0]
	if ck.MaxAge != 3600 {
		t.Fatalf("cookie MaxAge %d, want 3600", ck.MaxAge)
	}
	now = now.Add(59 * time.Minute)
	_, err = s.Authenticate(get(ck))
	check(t, err)
	now = now.Add(2 * time.Minute)
	if _, err := s.Authenticate(get(ck)); err != ErrDenied {
		t.Fatal("session outlived its lifetime")
	}

	def, err := New(Config{DB: db, Origin: origin, CookieName: "app", Roles: roles})
	check(t, err)
	w = httptest.NewRecorder()
	check(t, def.start(w, get(nil), credential{id: id, revision: 1}, &Event{}))
	if got := w.Result().Cookies()[0].MaxAge; got != 8*3600 {
		t.Fatalf("default MaxAge %d, want 8h", got)
	}
}
