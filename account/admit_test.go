package account_test

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mr-karan/authkit/account"
	"github.com/mr-karan/authkit/login"
	"github.com/mr-karan/authkit/loginhttp"
	"github.com/mr-karan/authkit/logintest"
	"github.com/mr-karan/authkit/store/memory"
)

var errRefused = errors.New("not in an allowed group")

const issuer = "https://idp.example"

func expectRefused(t *testing.T, err error, want account.Reason) {
	t.Helper()
	var re *account.RefusedError
	if !errors.Is(err, account.ErrDenied) || !errors.As(err, &re) || re.Reason != want || re.Error() != account.ErrDenied.Error() {
		t.Fatalf("got %v, want RefusedError{Reason: %q} with generic Error()", err, want)
	}
}

func TestAdmitOIDC(t *testing.T) {
	ctx := t.Context()
	rec := &recorder{}
	now := time.Now()
	s, err := account.New(account.Config{
		Store:      memory.NewAccounts(),
		Origin:     origin,
		CookieName: "test",
		Passwords:  true,
		Roles:      map[string][]string{"member": {"view"}, "admin": {"view", "edit"}},
		OnEvent:    rec.add,
		Now:        func() time.Time { return now },
	})
	check(t, err)

	var next account.Admission
	var calls atomic.Int32
	signIn := s.AdmitOIDC(func(_ context.Context, id login.Identity) (account.Admission, error) {
		calls.Add(1)
		if id.Subject == "refused" {
			return account.Admission{}, errRefused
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
	user := func(ck *http.Cookie) account.User {
		t.Helper()
		u, err := s.Authenticate(get(ck))
		check(t, err)
		return u
	}

	next = account.Admission{Username: " Sam ", Email: "Sam@Example.org", Role: "member", Groups: []string{"ops", "dev", "ops"}, Create: true}
	ck, err := as("s-1")
	check(t, err)
	u := user(ck)
	if u.Username != "sam" || u.Email != "sam@example.org" || u.Role != "member" || u.Issuer != issuer ||
		u.Subject != "s-1" || !slices.Equal(u.Groups, []string{"dev", "ops"}) || u.Can("edit") {
		t.Fatalf("created user %+v", u)
	}
	rec.expect(t, now, "created/oidc/oidc/sam", "login/oidc//sam")

	next = account.Admission{Username: "other", Email: "sam@example.net", Role: "admin", Groups: []string{"sre"}, Create: true}
	ck, err = as("s-1")
	check(t, err)
	u = user(ck)
	if u.Username != "sam" || u.Email != "sam@example.net" || u.Role != "admin" || !slices.Equal(u.Groups, []string{"sre"}) {
		t.Fatalf("refreshed user %+v", u)
	}
	rec.expect(t, now, "role_changed/oidc/sign_in/sam", "login/oidc//sam")

	next = account.Admission{}
	ck, err = as("s-1")
	check(t, err)
	if u = user(ck); u.Role != "admin" || u.Email != "" || u.Groups != nil {
		t.Fatalf("kept role %+v", u)
	}
	rec.take(t, now)

	calls.Store(0)
	if _, err := as("refused"); !errors.Is(err, errRefused) || calls.Load() != 1 {
		t.Fatalf("refusal returned %v", err)
	}
	var re *account.RefusedError
	if _, err := as("refused"); errors.As(err, &re) {
		t.Fatalf("custom admit error wrapped as RefusedError: %v", err)
	}
	rec.expect(t, now, "login_failed/oidc/refused/", "login_failed/oidc/refused/")
	if _, err := s.LookupID(ctx, "refused"); err != account.ErrDenied {
		t.Fatal("refused identity stored")
	}

	next = account.Admission{Username: "pat", Role: "member"}
	if _, err := as("s-2"); true {
		expectRefused(t, err, account.ReasonNotProvisioned)
	}
	rec.expect(t, now, "login_failed/oidc/not_provisioned/")
	check(t, s.ProvisionOIDC(ctx, "pat", "", "member", oidcID("s-2")))
	next = account.Admission{Groups: []string{"ops"}}
	ck, err = as("s-2")
	check(t, err)
	if u = user(ck); u.Username != "pat" || !slices.Equal(u.Groups, []string{"ops"}) {
		t.Fatalf("provisioned user %+v", u)
	}
	rec.take(t, now)

	_, err = s.CreateLocal(ctx, "alice", "alice@example.org", "admin", rand.Text())
	check(t, err)
	rec.take(t, now)
	for _, a := range []account.Admission{
		{Username: "x1", Email: "alice@example.org", Role: "member", Create: true},
		{Username: "alice", Role: "member", Create: true},
	} {
		next = a
		if _, err := as("s-3"); err != account.ErrConflict {
			t.Fatalf("%+v: got %v, want ErrConflict", a, err)
		}
		rec.expect(t, now, "login_failed/oidc/conflict/")
	}
	next = account.Admission{Email: "alice@example.org"}
	if _, err := as("s-1"); err != account.ErrConflict {
		t.Fatalf("existing account took another account's email: %v", err)
	}
	rec.take(t, now)

	for _, sub := range []string{"s-4", "s-5"} {
		next = account.Admission{Username: "n" + sub, Role: "member", Create: true}
		_, err := as(sub)
		check(t, err)
	}
	rec.take(t, now)

	for _, a := range []account.Admission{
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
		_, err := as("s-6")
		expectRefused(t, err, account.ReasonInvalidAdmission)
		rec.expect(t, now, "login_failed/oidc/invalid_admission/")
	}
	next = account.Admission{Role: "owner"}
	_, err = as("s-1")
	expectRefused(t, err, account.ReasonInvalidAdmission)
	rec.take(t, now)

	sam, err := s.LookupID(ctx, "sam")
	check(t, err)
	check(t, s.Disable(ctx, sam))
	rec.take(t, now)
	next = account.Admission{Role: "admin", Create: true}
	_, err = as("s-1")
	expectRefused(t, err, account.ReasonDisabled)
	rec.expect(t, now, "login_failed/oidc/disabled/sam")

	next = account.Admission{Username: "racer", Role: "member", Create: true}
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
	if n := len(slices.DeleteFunc(list, func(r account.Record) bool { return r.Subject != "s-7" })); n != 1 {
		t.Fatalf("%d accounts for one identity", n)
	}
}

func TestProvisionOIDCConflicts(t *testing.T) {
	ctx := t.Context()
	s := local(t, memory.NewAccounts())
	check(t, s.ProvisionOIDC(ctx, "sam", "", "member", oidcID("s-1")))
	check(t, s.ProvisionOIDC(ctx, "pat", "", "member", oidcID("s-2")))
	for _, c := range []struct {
		username, email, subject string
	}{{"sam", "", "s-3"}, {"other", "", "s-1"}} {
		if err := s.ProvisionOIDC(ctx, c.username, c.email, "member", oidcID(c.subject)); err != account.ErrConflict {
			t.Fatalf("%+v: got %v, want ErrConflict", c, err)
		}
	}
	if err := s.ProvisionOIDC(ctx, "x", "bad", "member", oidcID("s-4")); err != account.ErrDenied {
		t.Fatal("invalid email accepted")
	}
}

func TestAdmitOIDCCallback(t *testing.T) {
	s := local(t, memory.NewAccounts())
	i := logintest.New(t)
	attempts, err := memory.NewAttempts(4)
	check(t, err)
	cfg := i.Config()
	cfg.Store = attempts
	c, err := login.New(t.Context(), cfg)
	check(t, err)
	web, err := loginhttp.New(loginhttp.Config{Client: c})
	check(t, err)
	var failure error
	start, finish, err := web.Handlers("test",
		s.AdmitOIDC(func(_ context.Context, id login.Identity) (account.Admission, error) {
			email, ok := id.VerifiedEmail()
			if !ok || !login.DomainIn(email, []string{"example.org"}) {
				return account.Admission{}, errRefused
			}
			return account.Admission{Username: strings.Split(email, "@")[0], Email: email, Role: "member", Create: true}, nil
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
			if ck.Name == "__Host-test" && ck.MaxAge > 0 {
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

func TestSignInOIDCClearsGroups(t *testing.T) {
	s := local(t, memory.NewAccounts())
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
	admit := s.AdmitOIDC(func(context.Context, login.Identity) (account.Admission, error) {
		return account.Admission{Groups: []string{"ops"}}, nil
	})
	if g := groups(admit); !slices.Equal(g, []string{"ops"}) {
		t.Fatalf("admitted groups %q", g)
	}
	if g := groups(s.SignInOIDC); g != nil {
		t.Fatalf("SignInOIDC kept groups %q", g)
	}
}
