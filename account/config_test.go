package account

import (
	"testing"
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
