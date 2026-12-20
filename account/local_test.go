package account

import (
	"crypto/rand"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

// local returns a password service without a mailer.
func local(t *testing.T, db *sql.DB) *Service {
	t.Helper()
	s, err := New(Config{DB: db, Origin: origin, CookieName: "test", Passwords: true,
		Roles: map[string][]string{"member": {"view"}, "admin": {"view", "edit"}}})
	check(t, err)
	t.Cleanup(s.Close)
	return s
}

func signIn(t *testing.T, h http.Handler, username, password string, status int) *http.Cookie {
	t.Helper()
	w := post(t, h, "/auth/login", url.Values{"username": {username}, "password": {password}}, nil, status)
	if status != http.StatusSeeOther {
		if len(w.Result().Cookies()) != 0 {
			t.Fatal("failed login set a cookie")
		}
		return nil
	}
	return w.Result().Cookies()[0]
}

func TestPasswordsWithoutMail(t *testing.T) {
	ctx := t.Context()
	db := database(t, false)
	s := local(t, db)
	h := s.Routes()
	first, second := rand.Text(), rand.Text()

	id, err := s.CreateLocal(ctx, " Alice ", "Alice@Example.org", "admin", first)
	check(t, err)
	if got, err := s.LookupID(ctx, "alice"); err != nil || got != id {
		t.Fatal("created account not found by its normalized name")
	}
	for _, c := range []struct {
		username, email, role, password string
		want                            error
	}{
		{"alice", "other@example.org", "admin", first, ErrConflict},
		{"bob", "alice@example.org", "admin", first, ErrConflict},
		{"bob", "bob@example.org", "admin", "short", ErrPassword},
		{"bob", "bob@example.org", "owner", first, ErrDenied},
		{"bob", "", "member", first, ErrDenied},
		{"bob@example.org", "bob@example.org", "member", first, ErrDenied},
	} {
		if _, err := s.CreateLocal(ctx, c.username, c.email, c.role, c.password); err != c.want {
			t.Fatalf("CreateLocal(%q, %q, %q) = %v, want %v", c.username, c.email, c.role, err, c.want)
		}
	}

	for _, path := range []string{"/auth/forgot", "/auth/invite", "/auth/reset"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", origin+path, nil))
		if w.Code != 404 {
			t.Fatalf("%s served without a mailer", path)
		}
	}
	signIn(t, h, "alice", second, 401)
	ck := signIn(t, h, "alice", first, 303)
	u, err := s.Authenticate(get(ck))
	check(t, err)
	if u.ID != id || u.Email != "alice@example.org" || !u.Can("edit") {
		t.Fatal("wrong user")
	}

	// An administrator sets a password. Every session ends.
	check(t, s.SetPassword(ctx, id, second))
	if _, err := s.Authenticate(get(ck)); err != ErrDenied {
		t.Fatal("session survived SetPassword")
	}
	signIn(t, h, "alice", first, 401)
	ck = signIn(t, h, "alice", second, 303)
	post(t, h, "/auth/change", url.Values{"old": {second}, "password": {first}}, ck, 303)
	ck = signIn(t, h, "alice", first, 303)

	check(t, s.ProvisionOIDC(ctx, "sam", "sam@example.org", "member", oidcID("s-1")))
	sam, err := s.LookupID(ctx, "sam")
	check(t, err)
	if s.SetPassword(ctx, sam, second) != ErrDenied || s.SetPassword(ctx, "missing", second) != ErrDenied ||
		s.SetPassword(ctx, id, "short") != ErrPassword {
		t.Fatal("SetPassword checks")
	}

	list, err := s.List(ctx)
	check(t, err)
	want := []Record{
		{ID: id, Username: "alice", Email: "alice@example.org", Role: "admin"},
		{ID: sam, Username: "sam", Email: "sam@example.org", Role: "member", Issuer: "https://idp.example", Subject: "s-1"},
	}
	if !slices.EqualFunc(list, want, func(a, b Record) bool { return fmt.Sprint(a) == fmt.Sprint(b) }) {
		t.Fatalf("List = %+v", list)
	}
	if strings.Contains(fmt.Sprintf("%+v %#v", list, list), "argon2") {
		t.Fatal("List exposed a password hash")
	}

	check(t, s.Delete(ctx, id))
	if _, err := s.Authenticate(get(ck)); err != ErrDenied {
		t.Fatal("session survived Delete")
	}
	if _, err := s.LookupID(ctx, "alice"); err != ErrDenied || s.Delete(ctx, id) != ErrDenied {
		t.Fatal("deleted account still present")
	}
	var sessions int
	check(t, db.QueryRow("SELECT COUNT(*) FROM authkit_sessions WHERE user_id=$1", id).Scan(&sessions))
	if sessions != 0 {
		t.Fatal("Delete left sessions behind")
	}
	// The name and address are free again.
	_, err = s.CreateLocal(ctx, "alice", "alice@example.org", "member", first)
	check(t, err)
}

func TestPasswordsSwitch(t *testing.T) {
	ctx := t.Context()
	db := database(t, false)
	roles := map[string][]string{"member": {}}
	if _, err := New(Config{DB: db, Origin: origin, CookieName: "app", Roles: roles, Mailer: make(inbox)}); err == nil {
		t.Fatal("Mailer accepted without Passwords")
	}
	on := local(t, db)
	password := rand.Text()
	_, err := on.CreateLocal(ctx, "alice", "alice@example.org", "member", password)
	check(t, err)
	ck := signIn(t, on.Routes(), "alice", password, 303)

	off, err := New(Config{DB: db, Origin: origin, CookieName: "test", Roles: roles})
	check(t, err)
	if _, err := off.Authenticate(get(ck)); err != ErrDenied {
		t.Fatal("local session accepted with passwords off")
	}
	w := httptest.NewRecorder()
	if err := off.SignInPassword(w, get(nil), "alice", password); err != ErrDenied {
		t.Fatal("password sign-in with passwords off")
	}
	for _, path := range []string{"/auth/login", "/auth/change"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", origin+path, strings.NewReader("username=alice"))
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		off.Routes().ServeHTTP(w, r)
		if w.Code != 404 {
			t.Fatalf("%s served with passwords off: %d", path, w.Code)
		}
	}
}

// Unknown, disabled and OIDC accounts take the same denial path and the same
// Argon2id work as a wrong password, so neither the result nor the timing
// tells them apart.
func TestPasswordDenialsMatch(t *testing.T) {
	ctx := t.Context()
	s := local(t, database(t, false))
	password := rand.Text()
	_, err := s.CreateLocal(ctx, "alice", "alice@example.org", "member", password)
	check(t, err)
	off, err := s.CreateLocal(ctx, "off", "off@example.org", "member", password)
	check(t, err)
	check(t, s.Disable(ctx, off))
	check(t, s.ProvisionOIDC(ctx, "sam", "sam@example.org", "member", oidcID("s-1")))

	attempt := func(username, pw string) time.Duration {
		best := time.Duration(1 << 62)
		for range 3 {
			start := time.Now()
			if err := s.SignInPassword(httptest.NewRecorder(), get(nil), username, pw); err != ErrDenied {
				t.Fatalf("%s: got %v, want ErrDenied", username, err)
			}
			best = min(best, time.Since(start))
		}
		return best
	}
	wrong := attempt("alice", rand.Text())
	for _, username := range []string{"nobody", "off", "sam"} {
		if d := attempt(username, password); d < wrong/3 {
			t.Fatalf("%s took %v, a wrong password took %v", username, d, wrong)
		}
	}
}
