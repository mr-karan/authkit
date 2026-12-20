package account

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mr-karan/authkit/login"
)

type recorder struct {
	mu     sync.Mutex
	events []Event
}

func (r *recorder) add(_ context.Context, e Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

// take returns the events since the last call as "kind/method/reason/username".
func (r *recorder) take(t *testing.T, now time.Time) []string {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, e := range r.events {
		if !e.Time.Equal(now) {
			t.Fatalf("%s at %v, want %v", e.Kind, e.Time, now)
		}
		out = append(out, strings.Join([]string{string(e.Kind), e.Method, string(e.Reason), e.Username}, "/"))
	}
	r.events = nil
	return out
}

func (r *recorder) expect(t *testing.T, now time.Time, want ...string) {
	t.Helper()
	if got := r.take(t, now); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("events\n got %q\nwant %q", got, want)
	}
}

func TestEvents(t *testing.T) {
	ctx := t.Context()
	box := make(inbox, 8)
	rec := &recorder{}
	var all []Event
	var secrets []string
	s, err := New(Config{DB: database(t, false), Origin: origin, CookieName: "test", Passwords: true, Mailer: box,
		Roles:   map[string][]string{"member": {"view"}, "admin": {"view", "edit"}},
		OnEvent: func(ctx context.Context, e Event) { all = append(all, e); rec.add(ctx, e) }})
	check(t, err)
	t.Cleanup(s.Close)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	s.now = func() time.Time { return now }
	h := s.Routes()
	password := func() string { p := rand.Text(); secrets = append(secrets, p); return p }
	cookie := func(c *http.Cookie) *http.Cookie { secrets = append(secrets, c.Value); return c }

	first := password()
	id, err := s.CreateLocal(ctx, "alice", "alice@example.org", "admin", first)
	check(t, err)
	rec.expect(t, now, "created//local/alice")

	signIn(t, h, "alice", password(), 401)
	signIn(t, h, "nobody", first, 401)
	ck := cookie(signIn(t, h, "alice", first, 303))
	rec.expect(t, now, "login_failed/password/credentials/alice", "login_failed/password/credentials/", "login/password//alice")
	if e := all[len(all)-1]; e.UserID != id || e.Role != "admin" {
		t.Fatalf("login event %+v", e)
	}

	check(t, s.SetRole(ctx, id, "member"))
	second := password()
	check(t, s.SetPassword(ctx, id, second))
	ck = cookie(signIn(t, h, "alice", second, 303))
	third := password()
	post(t, h, "/auth/change", url.Values{"old": {second}, "password": {third}}, ck, 303)
	box.read2(t, "Password changed", 2)
	ck = cookie(signIn(t, h, "alice", third, 303))
	post(t, h, "/auth/logout", nil, ck, 303)
	check(t, s.RevokeAll(ctx, id))
	check(t, s.Disable(ctx, id))
	check(t, s.Enable(ctx, id))
	rec.expect(t, now, "role_changed//admin/alice", "password_set//admin/alice", "login/password//alice",
		"password_set//change/alice", "login/password//alice", "logout///alice", "revoked///alice",
		"disabled///alice", "enabled///alice")

	check(t, s.Invite(ctx, "Pat", "person@example.org", "member"))
	raw := box.read(t, "Account invitation")
	secrets = append(secrets, raw)
	check(t, s.AcceptInvite(ctx, raw, password()))
	check(t, s.issueReset(ctx, "person@example.org"))
	raw = box.read(t, "Reset your password")
	secrets = append(secrets, raw)
	check(t, s.ResetPassword(ctx, raw, password()))
	box.read(t, "Password changed")
	rec.expect(t, now, "invited//invite/pat", "password_set//invite/pat", "password_set//reset/pat")

	check(t, s.ProvisionOIDC(ctx, "sam", "sam@example.org", "member", oidcID("s-1")))
	w := httptest.NewRecorder()
	check(t, s.SignInOIDC(w, get(nil), login.Identity{Issuer: "https://idp.example", Subject: "s-1"}))
	cookie(w.Result().Cookies()[0])
	if s.SignInOIDC(httptest.NewRecorder(), get(nil), login.Identity{Issuer: "https://idp.example", Subject: "s-9"}) != ErrDenied {
		t.Fatal("unknown subject admitted")
	}
	rec.expect(t, now, "created/oidc/provisioned/sam", "login/oidc//sam", "login_failed/oidc/not_provisioned/")
	if e := all[len(all)-1]; e.Issuer != "https://idp.example" || e.Subject != "s-9" {
		t.Fatalf("refused OIDC event %+v", e)
	}

	// Four earlier attempts count toward the limit of ten per username.
	for range 6 {
		signIn(t, h, "alice", "wrong-but-long-enough", 401)
	}
	rec.take(t, now)
	post(t, h, "/auth/login", url.Values{"username": {"alice"}, "password": {third}}, nil, 429)
	rec.expect(t, now, "login_failed/password/limited/")

	check(t, s.Delete(ctx, id))
	rec.expect(t, now, "deleted///alice")

	for _, e := range all {
		js, err := json.Marshal(e)
		check(t, err)
		dump := fmt.Sprintf("%+v %#v %s", e, e, js)
		for _, secret := range secrets {
			if strings.Contains(dump, secret) {
				t.Fatalf("event %s carries a secret", e.Kind)
			}
		}
		if strings.Contains(dump, "@example.org") {
			t.Fatalf("event %s carries an email address", e.Kind)
		}
	}
}

// read2 reads n messages with the same subject to any address.
func (i inbox) read2(t *testing.T, subject string, n int) {
	t.Helper()
	for range n {
		select {
		case m := <-i:
			if m.Subject != subject {
				t.Fatalf("got mail %q, want %q", m.Subject, subject)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("mail timeout")
		}
	}
}

// A sign-in that loses a race with RevokeAll, a password change or a
// disabled account reports that the account changed. A role that is no
// longer configured reports unknown_role. Neither sets a cookie.
func TestSignInRace(t *testing.T) {
	ctx := t.Context()
	s := local(t, database(t, false))
	id, err := s.CreateLocal(ctx, "alice", "alice@example.org", "member", rand.Text())
	check(t, err)
	check(t, s.RevokeAll(ctx, id))
	w := httptest.NewRecorder()
	e := Event{Method: "password", Reason: ReasonCredentials}
	if err := s.start(w, get(nil), credential{id: id, revision: 1}, &e); err != ErrDenied || e.Reason != ReasonChanged {
		t.Fatalf("stale revision: %v, reason %q", err, e.Reason)
	}
	_, err = s.db.Exec(`UPDATE authkit_users SET role='retired' WHERE id=$1`, id)
	check(t, err)
	e = Event{Method: "password", Reason: ReasonCredentials}
	if err := s.start(w, get(nil), credential{id: id, revision: 2}, &e); err != ErrDenied || e.Reason != ReasonUnknownRole {
		t.Fatalf("unknown role: %v, reason %q", err, e.Reason)
	}
	if len(w.Result().Cookies()) != 0 {
		t.Fatal("refused sign-in set a cookie")
	}
}
