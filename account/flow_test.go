package account

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/mr-karan/authkit/attempt"
	"github.com/mr-karan/authkit/login"
	"github.com/mr-karan/authkit/loginhttp"
	"github.com/mr-karan/authkit/logintest"
	_ "modernc.org/sqlite"
)

const origin = "https://app.example"

type inbox chan Message

func (i inbox) Send(ctx context.Context, m Message) error {
	select {
	case i <- m:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (i inbox) read(t *testing.T, subject string) string {
	t.Helper()
	select {
	case m := <-i:
		if m.Subject != subject || m.To != "person@example.org" {
			t.Fatal("wrong mail")
		}
		if subject == "Password changed" {
			return ""
		}
		for _, field := range strings.Fields(m.Body) {
			if strings.HasPrefix(field, origin+"/auth/") {
				u, err := url.Parse(field)
				if err != nil || u.RawQuery != "" || len(u.Fragment) != 43 {
					t.Fatal("invalid link")
				}
				if strings.Contains(fmt.Sprintf("%+v %#v", m, m), u.Fragment) {
					t.Fatal("unredacted mail")
				}
				return u.Fragment
			}
		}
		t.Fatal("missing link")
	case <-time.After(5 * time.Second):
		t.Fatal("mail timeout")
	}
	return ""
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// database opens an isolated database with every migration applied.
func database(t *testing.T, postgres bool) *sql.DB {
	t.Helper()
	db := open(t, postgres)
	for _, step := range steps(postgres) {
		_, err := db.Exec(step)
		check(t, err)
	}
	return db
}

// open returns an isolated, empty database.
func open(t *testing.T, postgres bool) *sql.DB {
	t.Helper()
	var db *sql.DB
	if postgres {
		dsn := os.Getenv("AUTHKIT_TEST_POSTGRES")
		if dsn == "" {
			t.Skip("set AUTHKIT_TEST_POSTGRES to a disposable database")
		}
		cfg, err := pgx.ParseConfig(dsn)
		if err != nil {
			t.Fatal("test database configuration")
		}
		root := stdlib.OpenDB(*cfg)
		schema := fmt.Sprintf("accounts_%x", rand.Text())
		_, err = root.Exec("CREATE SCHEMA " + schema)
		check(t, err)
		t.Cleanup(func() { defer root.Close(); _, err := root.Exec("DROP SCHEMA " + schema + " CASCADE"); check(t, err) })
		isolated := cfg.Copy()
		isolated.RuntimeParams["search_path"] = schema
		db = stdlib.OpenDB(*isolated)
	} else {
		var err error
		db, err = sql.Open("sqlite", filepath.Join(t.TempDir(), "users.db")+"?_pragma=busy_timeout(5000)")
		check(t, err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func service(t *testing.T, db *sql.DB, mail Mailer) *Service {
	t.Helper()
	s, err := New(Config{DB: db, Origin: origin, CookieName: "test", Mailer: mail, Passwords: mail != nil,
		Roles: map[string][]string{"member": {"view"}, "admin": {"view", "edit", "accounts.invite.member"}}})
	check(t, err)
	t.Cleanup(s.Close)
	return s
}

func post(t *testing.T, h http.Handler, path string, f url.Values, ck *http.Cookie, status int) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("POST", origin+path, strings.NewReader(f.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", origin)
	if ck != nil {
		r.AddCookie(ck)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("%s got %d, want %d", path, w.Code, status)
	}
	return w
}

func get(ck *http.Cookie) *http.Request {
	r := httptest.NewRequest("GET", origin+"/", nil)
	if ck != nil {
		r.AddCookie(ck)
	}
	return r
}

func TestLifecycle(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) { exercise(t, database(t, false)) })
	t.Run("postgres", func(t *testing.T) { exercise(t, database(t, true)) })
}

func exercise(t *testing.T, db *sql.DB) {
	ctx := t.Context()
	box := make(inbox, 16)
	s := service(t, db, box)
	h := s.Routes()
	const email = "person@example.org"
	invite := func() string {
		check(t, s.Invite(ctx, "Alice", email, "admin"))
		return box.read(t, "Account invitation")
	}
	old := invite()
	raw := invite()
	first, second := rand.Text(), rand.Text()
	if s.AcceptInvite(ctx, old, first) != ErrDenied || s.ResetPassword(ctx, raw, first) != ErrDenied ||
		s.AcceptInvite(ctx, raw, "short") != ErrPassword {
		t.Fatal("failed link or password checks")
	}
	for _, path := range []string{"/auth/invite", "/auth/reset", "/auth/forgot", "/auth/login"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", origin+path, nil))
		if w.Code != 200 || w.Header().Get("Referrer-Policy") != "same-origin" || w.Header().Get("Content-Security-Policy") == "" || !strings.Contains(w.Body.String(), "</form>") {
			t.Fatal("missing form")
		}
	}
	post(t, h, "/auth/invite", url.Values{"token": {raw}, "password": {first}}, nil, 303)
	if s.AcceptInvite(ctx, raw, first) != ErrDenied || s.Invite(ctx, "Alice", email, "admin") != ErrDenied {
		t.Fatal("claimed account reinvited")
	}
	signIn := func(pass string, ck *http.Cookie, status int) *http.Cookie {
		w := post(t, h, "/auth/login", url.Values{"username": {"Alice"}, "password": {pass}}, ck, status)
		if status != 303 {
			if len(w.Result().Cookies()) != 0 {
				t.Fatal("failed login set cookie")
			}
			return nil
		}
		c := w.Result().Cookies()[0]
		if !c.Secure || !c.HttpOnly || c.Path != "/" || c.SameSite != http.SameSiteLaxMode || !strings.HasPrefix(c.Name, "__Host-") {
			t.Fatal("cookie flags")
		}
		return c
	}
	signIn(second, nil, 401)
	ck := signIn(first, nil, 303)
	replacement := signIn(first, ck, 303)
	denied := func(c *http.Cookie) {
		if _, err := s.Authenticate(get(c)); err != ErrDenied {
			t.Fatal("session still valid")
		}
	}
	denied(ck)
	u, err := s.Authenticate(get(replacement))
	check(t, err)
	if !u.Can("edit") || u.Can("unknown") {
		t.Fatal("permissions")
	}
	check(t, s.SetRole(ctx, u.ID, "member"))
	w := httptest.NewRecorder()
	s.InviteHandler("member").ServeHTTP(w, get(replacement))
	if w.Code != 403 {
		t.Fatal("stale privileges")
	}
	unknown := post(t, h, "/auth/forgot", url.Values{"email": {"unknown@example.org"}}, nil, 202)
	known := post(t, h, "/auth/forgot", url.Values{"email": {email}}, nil, 202)
	if known.Body.String() != unknown.Body.String() {
		t.Fatal("eligibility disclosed")
	}
	reset := box.read(t, "Reset your password")
	if s.AcceptInvite(ctx, reset, second) != ErrDenied {
		t.Fatal("wrong purpose")
	}
	check(t, s.issueReset(ctx, email))
	if len(box) != 0 {
		t.Fatal("cooldown ignored")
	}
	result := make(chan error, 2)
	for range 2 {
		go func() { result <- s.ResetPassword(ctx, reset, second) }()
	}
	a, b := <-result, <-result
	if !((a == nil && b == ErrDenied) || (b == nil && a == ErrDenied)) {
		t.Fatal("expected exactly one successful reset", a, b)
	}
	box.read(t, "Password changed")
	denied(replacement)
	signIn(first, nil, 401)
	ck = signIn(second, nil, 303)
	post(t, h, "/auth/change", url.Values{"old": {second}, "password": {first}}, ck, 303)
	box.read(t, "Password changed")
	denied(ck)
	ck = signIn(first, nil, 303)
	post(t, h, "/auth/logout", nil, ck, 303)
	denied(ck)
	ck = signIn(first, nil, 303)
	check(t, s.Disable(ctx, u.ID))
	denied(ck)
	signIn(first, nil, 401)
	check(t, s.Purge(ctx))
}

func TestOIDCAndRoles(t *testing.T) {
	box := make(inbox, 8)
	s := service(t, database(t, false), box)
	i := logintest.New(t)
	check(t, s.ProvisionOIDC(t.Context(), "admin", "admin@example.org", "admin", login.ExternalID{Issuer: i.Server.URL, Subject: "person-1"}))
	store, _ := attempt.NewMemory(4)
	c, err := login.New(t.Context(), i.Config(), store)
	check(t, err)
	start, finish, err := loginhttp.New(c).Handlers("test", s.SignInOIDC, func(w http.ResponseWriter, r *http.Request, e error) {
		status, text := refusal(e)
		http.Error(w, text, status)
	})
	check(t, err)
	loginAs := func(sub string, status int) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		start(w, get(nil))
		r := httptest.NewRequest("GET", i.Authorize(t, w.Header().Get("Location"), map[string]any{"sub": sub, "email": "admin@example.org", "email_verified": true}), nil)
		r.AddCookie(w.Result().Cookies()[0])
		w = httptest.NewRecorder()
		finish(w, r)
		if w.Code != status {
			t.Fatalf("callback %d", w.Code)
		}
		return w
	}
	loginAs("same-mailbox", 401)
	w := loginAs("person-1", 303)
	var ck *http.Cookie
	for _, v := range w.Result().Cookies() {
		if v.Name == s.cookie {
			ck = v
		}
	}
	u, err := s.Authenticate(get(ck))
	check(t, err)
	check(t, s.issueReset(t.Context(), "admin@example.org"))
	if len(box) != 0 {
		t.Fatal("OIDC account received a reset")
	}
	post(t, s.InviteHandler("member"), "/admin/invite", url.Values{"username": {"guest"}, "email": {"person@example.org"}, "role": {"admin"}}, ck, 201)
	box.read(t, "Account invitation")
	var role string
	check(t, s.db.QueryRow("SELECT role FROM authkit_users WHERE username='guest'").Scan(&role))
	if role != "member" {
		t.Fatal("client changed grant")
	}
	check(t, s.RevokeAll(t.Context(), u.ID))
	if _, err := s.Authenticate(get(ck)); err != ErrDenied {
		t.Fatal("session survived revocation")
	}
}

type failedSender struct{ inbox }

func (f failedSender) Send(_ context.Context, m Message) error {
	f.inbox <- m
	return errors.New("private relay text")
}

func TestFailures(t *testing.T) {
	db := database(t, false)
	box := make(inbox, 2)
	s := service(t, db, failedSender{box})
	if err := s.Invite(t.Context(), "user", "person@example.org", "member"); err != ErrDelivery {
		t.Fatal("unexpected error")
	}
	if s.AcceptInvite(t.Context(), box.read(t, "Account invitation"), rand.Text()) != ErrDenied {
		t.Fatal("failed delivery left active link")
	}
	for _, o := range []string{"", "https://other.example"} {
		r := httptest.NewRequest("POST", "/auth/logout", nil)
		if o != "" {
			r.Header.Set("Origin", o)
		}
		w := httptest.NewRecorder()
		s.Routes().ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatal("accepted foreign logout")
		}
	}
	noMail := service(t, db, nil)
	w := httptest.NewRecorder()
	noMail.Routes().ServeHTTP(w, httptest.NewRequest("GET", "/auth/login", nil))
	if w.Code != 404 {
		t.Fatal("password login still enabled")
	}
}

func TestExpirationAndDisable(t *testing.T) {
	db := database(t, false)
	box := make(inbox, 8)
	s := service(t, db, box)
	now := time.Now()
	s.now = func() time.Time { return now }
	ctx := t.Context()
	invite := func() string {
		check(t, s.Invite(ctx, "person", "person@example.org", "member"))
		return box.read(t, "Account invitation")
	}
	first := invite()
	id, err := s.LookupID(ctx, "Person")
	check(t, err)
	check(t, s.Disable(ctx, id))
	check(t, s.Enable(ctx, id))
	if s.AcceptInvite(ctx, first, rand.Text()) != ErrDenied {
		t.Fatal("invitation survived disable")
	}
	second := invite()
	now = now.Add(7 * 24 * time.Hour)
	if s.AcceptInvite(ctx, second, rand.Text()) != ErrDenied {
		t.Fatal("expired invitation accepted")
	}
	password := rand.Text()
	check(t, s.AcceptInvite(ctx, invite(), password))
	w := httptest.NewRecorder()
	check(t, s.SignInPassword(w, get(nil), "person", password))
	ck := w.Result().Cookies()[0]
	check(t, s.issueReset(ctx, "person@example.org"))
	raw := box.read(t, "Reset your password")
	now = now.Add(30 * time.Minute)
	if s.ResetPassword(ctx, raw, rand.Text()) != ErrDenied {
		t.Fatal("expired reset accepted")
	}
	_, err = s.Authenticate(get(ck))
	check(t, err)
	now = now.Add(8 * time.Hour)
	if _, err := s.Authenticate(get(ck)); err != ErrDenied {
		t.Fatal("expired session accepted")
	}
	check(t, s.Purge(ctx))
}

func TestFormGuards(t *testing.T) {
	db := database(t, false)
	for _, bad := range []string{"http://app.example", "https://app.example/extra", "https://user@app.example", "https://app.example?param=1"} {
		if _, err := New(Config{DB: db, CookieName: "app", Origin: bad, Roles: map[string][]string{"user": {}}, Development: true}); err == nil {
			t.Fatal("invalid public origin")
		}
	}
	box := make(inbox, 8)
	s := service(t, db, box)
	h := s.Routes()
	post(t, h, "/auth/login", url.Values{"username": {"x", "y"}}, nil, 400)
	post(t, h, "/auth/login?username=test", nil, nil, 400)
	post(t, h, "/auth/login", url.Values{"password": {strings.Repeat("a", 9000)}}, nil, 400)
	for range 10 {
		post(t, h, "/auth/forgot", url.Values{"email": {"nobody@example.org"}}, nil, 202)
	}
	post(t, h, "/auth/forgot", url.Values{"email": {"nobody@example.org"}}, nil, 202)
	if s.allow(get(nil), "forgot", 10) {
		t.Fatal("reset limit ignored")
	}
	if _, err := s.LookupID(t.Context(), "unknown"); err != ErrDenied {
		t.Fatal("unknown account")
	}
}

func oidcID(subject string) login.ExternalID {
	return login.ExternalID{Issuer: "https://idp.example", Subject: subject}
}
