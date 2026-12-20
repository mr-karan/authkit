package account

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mr-karan/authkit/attempt"
	"github.com/mr-karan/authkit/login"
	"github.com/mr-karan/authkit/loginhttp"
	"github.com/mr-karan/authkit/logintest"
)

var errRefused = errors.New("not in an allowed group")

const issuer = "https://idp.example"

func TestAdmitOIDC(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) { admission(t, database(t, false)) })
	t.Run("postgres", func(t *testing.T) { admission(t, database(t, true)) })
}

func admission(t *testing.T, db *sql.DB) {
	ctx := t.Context()
	rec := &recorder{}
	s, err := New(Config{DB: db, Origin: origin, CookieName: "test", Passwords: true,
		Roles: map[string][]string{"member": {"view"}, "admin": {"view", "edit"}}, OnEvent: rec.add})
	check(t, err)
	t.Cleanup(s.Close)
	now := time.Now()
	s.now = func() time.Time { return now }

	var next Admission
	var calls atomic.Int32
	signIn := s.AdmitOIDC(func(_ context.Context, id login.Identity) (Admission, error) {
		calls.Add(1)
		if id.Subject == "refused" {
			return Admission{}, errRefused
		}
		return next, nil
	})
	as := func(subject string) (*http.Cookie, error) {
		w := httptest.NewRecorder()
		err := signIn(w, get(nil), login.Identity{Issuer: issuer, Subject: subject})
		if cs := w.Result().Cookies(); err != nil && len(cs) != 0 {
			t.Fatalf("%s: failed sign-in set a cookie", subject)
		} else if err == nil {
			return cs[0], nil
		}
		return nil, err
	}
	user := func(ck *http.Cookie) User {
		t.Helper()
		u, err := s.Authenticate(get(ck))
		check(t, err)
		return u
	}

	// First sign-in creates the account with the app's choices.
	next = Admission{Username: " Sam ", Email: "Sam@Example.org", Role: "member", Groups: []string{"ops", "dev", "ops"}, Create: true}
	ck, err := as("s-1")
	check(t, err)
	u := user(ck)
	if u.Username != "sam" || u.Email != "sam@example.org" || u.Role != "member" || u.Issuer != issuer ||
		u.Subject != "s-1" || !slices.Equal(u.Groups, []string{"dev", "ops"}) || u.Can("edit") {
		t.Fatalf("created user %+v", u)
	}
	rec.expect(t, now, "created/oidc/oidc/sam", "login/oidc//sam")

	// Later sign-ins refresh role, email and groups. The username stays.
	next = Admission{Username: "other", Email: "sam@example.net", Role: "admin", Groups: []string{"sre"}, Create: true}
	ck, err = as("s-1")
	check(t, err)
	u = user(ck)
	if u.Username != "sam" || u.Email != "sam@example.net" || u.Role != "admin" || !slices.Equal(u.Groups, []string{"sre"}) {
		t.Fatalf("refreshed user %+v", u)
	}
	rec.expect(t, now, "role_changed/oidc/sign_in/sam", "login/oidc//sam")

	// An empty role keeps the stored one. Email and groups are replaced.
	next = Admission{}
	ck, err = as("s-1")
	check(t, err)
	if u = user(ck); u.Role != "admin" || u.Email != "" || u.Groups != nil {
		t.Fatalf("kept role %+v", u)
	}
	rec.take(t, now)

	// The hook refuses: its error comes back and nothing is stored.
	calls.Store(0)
	if _, err := as("refused"); !errors.Is(err, errRefused) || calls.Load() != 1 {
		t.Fatalf("refusal returned %v", err)
	}
	rec.expect(t, now, "login_failed/oidc/refused/")
	if _, err := s.LookupID(ctx, "refused"); err != ErrDenied {
		t.Fatal("refused identity stored")
	}

	// Without Create, only existing accounts are admitted.
	next = Admission{Username: "pat", Role: "member"}
	if _, err := as("s-2"); err != ErrDenied {
		t.Fatalf("unprovisioned identity: %v", err)
	}
	rec.expect(t, now, "login_failed/oidc/not_provisioned/")
	check(t, s.ProvisionOIDC(ctx, "pat", "", "member", oidcID("s-2")))
	next = Admission{Groups: []string{"ops"}}
	ck, err = as("s-2")
	check(t, err)
	if u = user(ck); u.Username != "pat" || !slices.Equal(u.Groups, []string{"ops"}) {
		t.Fatalf("provisioned user %+v", u)
	}
	rec.take(t, now)

	// Email equality never links accounts, and names stay unique.
	_, err = s.CreateLocal(ctx, "alice", "alice@example.org", "admin", rand.Text())
	check(t, err)
	rec.take(t, now)
	for _, a := range []Admission{
		{Username: "x1", Email: "alice@example.org", Role: "member", Create: true},
		{Username: "alice", Role: "member", Create: true},
	} {
		next = a
		if _, err := as("s-3"); err != ErrConflict {
			t.Fatalf("%+v: got %v, want ErrConflict", a, err)
		}
		rec.expect(t, now, "login_failed/oidc/conflict/")
	}
	next = Admission{Email: "alice@example.org"}
	if _, err := as("s-1"); err != ErrConflict {
		t.Fatalf("existing account took another account's email: %v", err)
	}
	rec.take(t, now)

	// OIDC accounts without email do not collide with each other.
	for _, sub := range []string{"s-4", "s-5"} {
		next = Admission{Username: "n" + sub, Role: "member", Create: true}
		_, err := as(sub)
		check(t, err)
	}
	rec.take(t, now)

	for _, a := range []Admission{
		{Username: "bad name", Role: "member", Create: true},
		{Username: "", Role: "member", Create: true},
		{Username: "ok", Role: "", Create: true},
		{Username: "ok", Role: "owner", Create: true},
		{Username: "ok", Role: "member", Email: "not-an-address", Create: true},
		{Username: "ok", Role: "member", Groups: []string{""}, Create: true},
		{Username: "ok", Role: "member", Groups: []string{strings.Repeat("g", 257)}, Create: true},
		{Username: "ok", Role: "member", Groups: []string{"bad\x00group"}, Create: true},
	} {
		next = a
		if _, err := as("s-6"); err != ErrDenied {
			t.Fatalf("%+v: got %v, want ErrDenied", a, err)
		}
		rec.expect(t, now, "login_failed/oidc/invalid_admission/")
	}
	next = Admission{Role: "owner"}
	if _, err := as("s-1"); err != ErrDenied {
		t.Fatal("unknown role accepted for an existing account")
	}
	rec.take(t, now)

	// A disabled account stays out, whatever the hook decides.
	sam, err := s.LookupID(ctx, "sam")
	check(t, err)
	check(t, s.Disable(ctx, sam))
	rec.take(t, now)
	next = Admission{Role: "admin", Create: true}
	if _, err := as("s-1"); err != ErrDenied {
		t.Fatal("disabled account admitted")
	}
	rec.expect(t, now, "login_failed/oidc/disabled/sam")

	// Two first sign-ins for one identity race. Both succeed with one account.
	next = Admission{Username: "racer", Role: "member", Create: true}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for range 2 {
		wg.Go(func() { _, err := as("s-7"); errs <- err })
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		check(t, err)
	}
	list, err := s.List(ctx)
	check(t, err)
	if n := len(slices.DeleteFunc(list, func(r Record) bool { return r.Subject != "s-7" })); n != 1 {
		t.Fatalf("%d accounts for one identity", n)
	}
}

func TestProvisionOIDCConflicts(t *testing.T) {
	ctx := t.Context()
	s := local(t, database(t, false))
	check(t, s.ProvisionOIDC(ctx, "sam", "", "member", oidcID("s-1")))
	check(t, s.ProvisionOIDC(ctx, "pat", "", "member", oidcID("s-2")))
	for _, c := range []struct {
		username, email, subject string
	}{{"sam", "", "s-3"}, {"other", "", "s-1"}} {
		if err := s.ProvisionOIDC(ctx, c.username, c.email, "member", oidcID(c.subject)); err != ErrConflict {
			t.Fatalf("%+v: got %v, want ErrConflict", c, err)
		}
	}
	if err := s.ProvisionOIDC(ctx, "x", "bad", "member", oidcID("s-4")); err != ErrDenied {
		t.Fatal("invalid email accepted")
	}
}

// Through the real callback, a refusing hook leaves only the expired login
// cookie and hands its own error to the failure handler.
func TestAdmitOIDCCallback(t *testing.T) {
	s := local(t, database(t, false))
	i := logintest.New(t)
	store, _ := attempt.NewMemory(4)
	c, err := login.New(t.Context(), i.Config(), store)
	check(t, err)
	var failure error
	start, finish, err := loginhttp.New(c).Handlers("test",
		s.AdmitOIDC(func(_ context.Context, id login.Identity) (Admission, error) {
			email, ok := id.VerifiedEmail()
			if !ok || !login.DomainIn(email, []string{"example.org"}) {
				return Admission{}, errRefused
			}
			return Admission{Username: strings.Split(email, "@")[0], Email: email, Role: "member", Create: true}, nil
		}),
		func(w http.ResponseWriter, r *http.Request, err error) { failure = err; http.Error(w, "refused", 403) })
	check(t, err)
	callback := func(email string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		start(w, get(nil))
		r := httptest.NewRequest("GET", i.Authorize(t, w.Header().Get("Location"),
			map[string]any{"sub": "p-" + email, "email": email, "email_verified": true}), nil)
		r.AddCookie(w.Result().Cookies()[0])
		w = httptest.NewRecorder()
		finish(w, r)
		return w
	}
	session := func(w *httptest.ResponseRecorder) bool {
		for _, ck := range w.Result().Cookies() {
			if ck.Name == s.cookie && ck.MaxAge > 0 {
				return true
			}
		}
		return false
	}
	w := callback("mallory@example.com")
	if w.Code != 403 || session(w) || !errors.Is(failure, errRefused) {
		t.Fatalf("refused callback: %d, session %v, failure %v", w.Code, session(w), failure)
	}
	w = callback("pat@example.org")
	if w.Code != 303 || !session(w) {
		t.Fatalf("admitted callback: %d", w.Code)
	}
}

// SignInOIDC stores no groups, so it clears a snapshot AdmitOIDC stored.
func TestSignInOIDCClearsGroups(t *testing.T) {
	s := local(t, database(t, false))
	check(t, s.ProvisionOIDC(t.Context(), "pat", "", "member", oidcID("s-1")))
	id := login.Identity{Issuer: issuer, Subject: "s-1"}
	groups := func(signIn loginhttp.SignIn) []string {
		t.Helper()
		w := httptest.NewRecorder()
		check(t, signIn(w, get(nil), id))
		u, err := s.Authenticate(get(w.Result().Cookies()[0]))
		check(t, err)
		return u.Groups
	}
	admit := s.AdmitOIDC(func(context.Context, login.Identity) (Admission, error) {
		return Admission{Groups: []string{"ops"}}, nil
	})
	if g := groups(admit); !slices.Equal(g, []string{"ops"}) {
		t.Fatalf("admitted groups %q", g)
	}
	if g := groups(s.SignInOIDC); g != nil {
		t.Fatalf("SignInOIDC kept groups %q", g)
	}
}
