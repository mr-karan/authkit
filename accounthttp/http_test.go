package accounthttp

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mr-karan/authkit/account"
	"github.com/mr-karan/authkit/ratelimit"
)

const origin = "https://app.example"

type formStore struct {
	account.AccountTx
	account.SessionStore
	users   map[string]account.StoredUser
	session account.Session
}

func (s *formStore) Tx(_ context.Context, fn func(account.AccountTx) error) error {
	return fn(s)
}

func (s *formStore) Get(_ context.Context, by account.Lookup) (account.StoredUser, error) {
	for _, u := range s.users {
		if by.ID == u.ID || by.Username == u.Username || by.Email == u.Email ||
			(by.LinkDigest != "" && by.LinkDigest == u.Link.Digest) {
			return u, nil
		}
	}
	return account.StoredUser{}, account.ErrNotFound
}

func (s *formStore) List(context.Context) ([]account.StoredUser, error) { return nil, nil }

func (s *formStore) Update(_ context.Context, u account.StoredUser) error {
	s.users[u.ID] = u
	return nil
}

func (s *formStore) Create(ctx context.Context, u account.StoredUser) error { return s.Update(ctx, u) }

func (s *formStore) CreateSession(_ context.Context, sess account.Session) error {
	s.session = sess
	return nil
}

func (s *formStore) GetSession(_ context.Context, digest string, now time.Time) (account.Session, error) {
	if digest == s.session.Digest && s.session.Expires.After(now) {
		return s.session, nil
	}
	return account.Session{}, account.ErrNotFound
}

type mailFunc func(context.Context, account.Message) error

func (f mailFunc) Send(ctx context.Context, m account.Message) error { return f(ctx, m) }

func accounts(t *testing.T, cfg account.Config) *account.Service {
	t.Helper()
	cfg.Store = &formStore{users: make(map[string]account.StoredUser)}
	cfg.Origin, cfg.CookieName = origin, "test"
	h, err := account.NewArgon2id(account.Argon2idConfig{Memory: 64, Iterations: 1})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Hasher = h
	s, err := account.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func web(t *testing.T, cfg Config) *Web {
	t.Helper()
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func submit(ctx context.Context, h http.Handler, path, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(ctx, "POST", origin+path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", origin)
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestConfigAndHandlers(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("accepted nil Accounts")
	}
	a := accounts(t, account.Config{})
	for _, cfg := range []Config{
		{ReturnPrefix: "//evil.example"}, {ReturnPrefix: "/app?x=1"},
		{ReturnPrefix: "/app", Fallback: "/apple"}, {AfterLogout: "https://evil.example/"},
		{Limits: RateLimits{Window: -time.Second}}, {Limits: RateLimits{FormPerClient: -1}},
		{Limits: RateLimits{LoginPerUsername: -1}}, {Limits: RateLimits{ForgotPerClient: -1}},
	} {
		cfg.Accounts = a
		if _, err := New(cfg); err == nil {
			t.Fatalf("accepted invalid config %+v", cfg)
		}
	}
	s := web(t, Config{Accounts: a})
	for _, kind := range []PageKind{"", "invalid", PageLogin, PageChange, PageInvite, PageReset, PageForgot, PageSend, PageError} {
		if h, err := s.Handler(kind); err == nil || h != nil {
			t.Fatalf("unsupported page %q returned a handler", kind)
		}
	}
	if _, err := s.Handler(PageLogout); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Require("view", http.NotFoundHandler()); err == nil {
		t.Fatal("accepted a permission without roles")
	}
	if _, err := s.InviteHandler("member"); err == nil {
		t.Fatal("accepted invitations without recovery")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	var closer io.Closer = s
	if err := closer.Close(); err != nil {
		t.Fatal(err)
	}

	custom := web(t, Config{Accounts: a, Render: DefaultRender})
	login, err := custom.Handler(PageLogin)
	if err != nil {
		t.Fatal(err)
	}
	if w := submit(t.Context(), login, "/login", "", nil); w.Code != 404 {
		t.Fatalf("password sign-in disabled, got %d", w.Code)
	}
}

func TestRoutesAndPermissions(t *testing.T) {
	a := accounts(t, account.Config{
		BasePath: "/console/auth", MinPasswordLength: 11, Passwords: true,
		Roles:  map[string][]string{"member": {"view"}, "admin": {"edit", "accounts.invite.member"}},
		Mailer: mailFunc(func(context.Context, account.Message) error { return nil }),
	})
	ctx := t.Context()
	if _, err := a.CreateLocal(ctx, "alice", "alice@example.org", "member", "synthetic-password"); err != nil {
		t.Fatal(err)
	}
	s := web(t, Config{Accounts: a, ReturnPrefix: "/app", Fallback: "/app/home"})
	h := s.Routes()
	for _, action := range []string{"", "veiw"} {
		if _, err := s.Require(action, http.NotFoundHandler()); err == nil {
			t.Fatalf("accepted invalid action %q", action)
		}
	}
	if _, err := s.Require("view", nil); err == nil {
		t.Fatal("accepted nil handler")
	}
	if _, err := s.InviteHandler("missing"); err == nil {
		t.Fatal("accepted unknown role")
	}
	invite, err := s.InviteHandler("member")
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []PageKind{PageLogin, PageLogout, PageChange, PageForgot, PageInvite, PageReset} {
		if _, err := s.Handler(kind); err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", origin+"/console/auth/"+string(kind), nil))
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "same-origin" {
			t.Fatalf("%s lacks browser protections", kind)
		}
		if kind == PageChange {
			if w.Code != 401 {
				t.Fatalf("change without session returned %d", w.Code)
			}
			continue
		}
		if w.Code != 200 {
			t.Fatalf("%s returned %d", kind, w.Code)
		}
		if kind == PageReset || kind == PageInvite {
			_, after, _ := strings.Cut(w.Header().Get("Content-Security-Policy"), "'nonce-")
			nonce, _, _ := strings.Cut(after, "'")
			body := w.Body.String()
			if nonce == "" || !strings.Contains(body, `nonce="`+nonce+`"`) || !strings.Contains(body, "history.replaceState") || !strings.Contains(body, `minlength="11"`) {
				t.Fatalf("%s missing CSP nonce, fragment cleanup or minimum length", kind)
			}
		}
		if kind == PageLogout && !strings.Contains(w.Body.String(), `action="/console/auth/logout"`) {
			t.Fatal("logout ignored BasePath")
		}
	}
	const path = "/console/auth/login"
	for _, body := range []string{"username=a&username=b", "value=" + strings.Repeat("x", 8192)} {
		if got := submit(ctx, h, path, body, nil).Code; got != 400 {
			t.Fatalf("invalid form got %d", got)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", origin+path, nil))
	if w.Code != 403 {
		t.Fatalf("missing origin got %d", w.Code)
	}
	w = submit(ctx, h, path, "username=alice&password=wrong", nil)
	if w.Code != 401 || strings.Contains(w.Body.String(), string(account.ReasonCredentials)) {
		t.Fatalf("unexpected refusal %d %q", w.Code, w.Body.String())
	}
	w = submit(ctx, h, path, "username=alice&password=synthetic-password&next=//evil.example", nil)
	if w.Code != 303 || w.Header().Get("Location") != "/app/home" || len(w.Result().Cookies()) != 1 {
		t.Fatalf("login got %d, destination %q", w.Code, w.Header().Get("Location"))
	}
	cookie := w.Result().Cookies()[0]
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, ok := account.Current(r)
		if !ok || u.Username != "alice" || !u.Can("view") {
			t.Error("missing account or grants")
		}
		w.WriteHeader(204)
	})
	view, err := s.Require("view", next)
	if err != nil {
		t.Fatal(err)
	}
	for _, check := range []struct {
		h    http.Handler
		want int
	}{{view, 204}, {s.RequireLogin(next), 204}, {invite, 403}} {
		r := httptest.NewRequest("GET", origin+"/app", nil)
		r.AddCookie(cookie)
		w = httptest.NewRecorder()
		check.h.ServeHTTP(w, r)
		if w.Code != check.want {
			t.Fatalf("got %d, want %d", w.Code, check.want)
		}
	}
	w = submit(ctx, h, "/console/auth/change", "old=synthetic-password&password=another-test-password", cookie)
	if w.Code != 303 || len(w.Result().Cookies()) != 1 || w.Result().Cookies()[0].MaxAge >= 0 {
		t.Fatal("password change failed to clear the browser cookie")
	}
}

func TestLimits(t *testing.T) {
	now := time.Now()
	clock := func() time.Time { return now }
	shared, err := ratelimit.NewMemory(ratelimit.MemoryConfig{Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		config      RateLimits
		independent bool
	}{{RateLimits{}, true}, {RateLimits{Limiter: shared}, false}, {RateLimits{UsernameLimiter: shared}, true}} {
		limits, err := resolveLimits(tc.config, clock)
		if err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Minute)
		if ok, _, err := limits.UsernameLimiter.Allow(t.Context(), "same", 1, limits.Window); err != nil || !ok {
			t.Fatal("could not charge username bucket")
		}
		if ok, _, err := limits.Limiter.Allow(t.Context(), "same", 1, limits.Window); err != nil || ok != tc.independent {
			t.Fatalf("independent = %v, want %v", ok, tc.independent)
		}
	}
	var last account.Event
	a := accounts(t, account.Config{Passwords: true, Now: clock, OnEvent: func(_ context.Context, e account.Event) { last = e }})
	h := web(t, Config{Accounts: a, Limits: RateLimits{
		ClientKey: func(*http.Request) string { return "" }, Window: 1500 * time.Millisecond, FormPerClient: 1, LoginPerUsername: 1,
	}}).Routes()
	for _, tc := range []struct {
		ip, name string
		want     int
	}{
		{"[2001:db8::1]:1234", "alice", 401}, {"[2001:db8::2]:5678", "bob", 429},
		{"[2001:db8:0:1::1]:1234", "ALICE", 429}, {"192.0.2.1:1234", "bob", 401},
	} {
		r := httptest.NewRequest("POST", origin+"/auth/login", strings.NewReader("username="+tc.name))
		r.RemoteAddr = tc.ip
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want || (w.Code == 429 && (w.Header().Get("Retry-After") != "2" || last.Reason != account.ReasonLimited)) {
			t.Fatalf("%s got %d, want %d with correct retry and event", tc.ip, w.Code, tc.want)
		}
	}
}

type traceKey struct{}

func TestShutdownDrainsWithRequestValues(t *testing.T) {
	ctx := t.Context()
	started := make(chan struct{})
	release := make(chan struct{})
	var got []string
	a := accounts(t, account.Config{Passwords: true, Mailer: mailFunc(func(ctx context.Context, m account.Message) error {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("reset job lacks a deadline")
		}
		if m.To == "first@example.org" {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		got = append(got, ctx.Value(traceKey{}).(string))
		return ctx.Err()
	})})
	var dropped atomic.Int32
	s := web(t, Config{Accounts: a, OnError: func(err error) {
		if err != account.ErrUnavailable {
			t.Errorf("unexpected reset error %v", err)
		}
		dropped.Add(1)
	}})
	if _, err := s.InviteHandler("member"); err == nil {
		t.Fatal("accepted invite handler without roles")
	}
	h := s.Routes()
	for _, name := range []string{"first", "second"} {
		if _, err := a.CreateLocal(ctx, name, name+"@example.org", "", "synthetic-password"); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"first", "second"} {
		req, cancel := context.WithCancel(context.WithValue(ctx, traceKey{}, name))
		w := submit(req, h, "/auth/forgot", "email="+name+"@example.org", nil)
		cancel()
		if w.Code != 202 {
			t.Fatalf("forgot returned %d", w.Code)
		}
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("mail never started")
	}
	expired, cancel := context.WithCancel(ctx)
	cancel()
	if err := s.Shutdown(expired); !errors.Is(err, context.Canceled) {
		t.Fatalf("shutdown returned %v", err)
	}
	if w := submit(ctx, h, "/auth/forgot", "email=third@example.org", nil); w.Code != 202 || dropped.Load() != 1 {
		t.Fatal("request after shutdown was not dropped with a generic response")
	}
	close(release)
	for range 2 {
		if err := s.Shutdown(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Join(got, ",") != "first,second" {
		t.Fatalf("drained trace IDs %v", got)
	}
}

func TestCloseWhileSubmitting(t *testing.T) {
	started := make(chan struct{})
	var calls atomic.Int32
	a := accounts(t, account.Config{Passwords: true, Mailer: mailFunc(func(ctx context.Context, _ account.Message) error {
		calls.Add(1)
		close(started)
		<-ctx.Done()
		return ctx.Err()
	})})
	ctx := t.Context()
	if _, err := a.CreateLocal(ctx, "test", "test@example.org", "", "synthetic-password"); err != nil {
		t.Fatal(err)
	}
	var dropped atomic.Int32
	s := web(t, Config{Accounts: a, Limits: RateLimits{ForgotPerClient: 100}, OnError: func(err error) {
		if err == account.ErrUnavailable {
			dropped.Add(1)
		}
	}})
	h := s.Routes()
	post := func() {
		w := submit(ctx, h, "/auth/forgot", "email=test@example.org", nil)
		if w.Code != 202 {
			t.Errorf("forgot got %d", w.Code)
		}
	}
	post()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("mail never started")
	}
	for range 65 {
		post()
	}
	if dropped.Load() != 1 {
		t.Fatalf("full queue dropped %d, want 1", dropped.Load())
	}
	var wg sync.WaitGroup
	for range 40 {
		wg.Go(post)
	}
	wg.Go(func() {
		if err := s.Shutdown(ctx); err != nil {
			t.Error(err)
		}
	})
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if calls.Load() != 1 || dropped.Load() != 41 {
		t.Fatal("Close did not stop dispatcher")
	}
}

func TestDefaultLoginFormActionWithNext(t *testing.T) {
	for _, tc := range []struct {
		name     string
		basePath string
		wantBase string
	}{
		{name: "default", basePath: "", wantBase: "/auth"},
		{name: "custom", basePath: "/accounts", wantBase: "/accounts"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := accounts(t, account.Config{
				BasePath:  tc.basePath,
				Passwords: true,
				Roles:     map[string][]string{"member": {"view"}, "admin": {"accounts.invite.member"}},
				Mailer:    mailFunc(func(context.Context, account.Message) error { return nil }),
			})
			ctx := t.Context()
			if _, err := a.CreateLocal(ctx, "alice", "alice@example.org", "member", "synthetic-password"); err != nil {
				t.Fatal(err)
			}
			if _, err := a.CreateLocal(ctx, "admin", "admin@example.org", "admin", "synthetic-admin-password"); err != nil {
				t.Fatal(err)
			}
			s := web(t, Config{Accounts: a})
			h := s.Routes()

			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", origin+tc.wantBase+"/login?next=/reports", nil))
			if w.Code != http.StatusOK {
				t.Fatalf("GET login got %d", w.Code)
			}
			body := w.Body.String()
			wantForm := `<form method="post" action="` + tc.wantBase + `/login">`
			if !strings.Contains(body, wantForm) {
				t.Fatalf("login form missing %q in %q", wantForm, body)
			}
			if !strings.Contains(body, `<input type="hidden" name="next" value="/reports">`) {
				t.Fatalf("login form missing hidden next field in %q", body)
			}

			w = submit(ctx, h, tc.wantBase+"/login", "username=alice&password=synthetic-password&next=/reports", nil)
			if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/reports" {
				t.Fatalf("POST login action got %d, location %q", w.Code, w.Header().Get("Location"))
			}

			w = submit(ctx, h, tc.wantBase+"/login", "username=admin&password=synthetic-admin-password", nil)
			if w.Code != http.StatusSeeOther || len(w.Result().Cookies()) != 1 {
				t.Fatalf("admin login got %d", w.Code)
			}
			invite, err := s.InviteHandler("member")
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest("GET", origin+"/admin/invite?tab=1", nil)
			req.AddCookie(w.Result().Cookies()[0])
			w = httptest.NewRecorder()
			invite.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("GET invite got %d", w.Code)
			}
			if !strings.Contains(w.Body.String(), `<form method="post" action="/admin/invite">`) {
				t.Fatalf("PageSend should post to mounted path, got %q", w.Body.String())
			}
			w = submit(ctx, invite, "/admin/invite", "username=bob&email=bob@example.org", req.Cookies()[0])
			if w.Code != http.StatusCreated {
				t.Fatalf("POST invite got %d", w.Code)
			}
		})
	}
}

func TestIndividuallyMountedHandlersPreserveAction(t *testing.T) {
	a := accounts(t, account.Config{
		Passwords: true,
		Roles:     map[string][]string{"member": {"view"}},
		Mailer:    mailFunc(func(context.Context, account.Message) error { return nil }),
	})
	ctx := t.Context()
	if _, err := a.CreateLocal(ctx, "alice", "alice@example.org", "member", "synthetic-password"); err != nil {
		t.Fatal(err)
	}
	s := web(t, Config{Accounts: a})

	cases := []struct {
		kind  PageKind
		mount string
		query string
		auth  bool
	}{
		{kind: PageLogin, mount: "/custom-login", query: "?next=/reports"},
		{kind: PageChange, mount: "/custom-change", auth: true},
		{kind: PageForgot, mount: "/custom-forgot", query: "?x=1"},
		{kind: PageInvite, mount: "/custom-invite"},
		{kind: PageReset, mount: "/custom-reset"},
		{kind: PageLogout, mount: "/custom-logout"},
	}
	mux := http.NewServeMux()
	for _, tc := range cases {
		h, err := s.Handler(tc.kind)
		if err != nil {
			t.Fatal(err)
		}
		mux.Handle(tc.mount, h)
	}

	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", origin+"/custom-login?next=/reports", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `<form method="post" action="/custom-login">`) {
		t.Fatalf("custom login GET got %d, body %q", w.Code, w.Body.String())
	}
	w = submit(ctx, mux, "/custom-login", "username=alice&password=synthetic-password&next=/reports", nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/reports" || len(w.Result().Cookies()) != 1 {
		t.Fatalf("custom login POST got %d, location %q", w.Code, w.Header().Get("Location"))
	}
	ck := w.Result().Cookies()[0]

	for _, tc := range cases[1:] {
		req := httptest.NewRequest("GET", origin+tc.mount+tc.query, nil)
		if tc.auth {
			req.AddCookie(ck)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		wantForm := `<form method="post" action="` + tc.mount + `">`
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), wantForm) {
			t.Fatalf("%s at %s got %d, missing %q in %q", tc.kind, tc.mount, w.Code, wantForm, w.Body.String())
		}
	}

	w = httptest.NewRecorder()
	DefaultRender(w, nil, Page{Kind: PageSend, Status: http.StatusOK})
	if !strings.Contains(w.Body.String(), `<form method="post">`) {
		t.Fatalf("nil-request PageSend should omit action, got %q", w.Body.String())
	}
	w = httptest.NewRecorder()
	DefaultRender(w, nil, Page{Kind: PageLogout, BasePath: "/auth", Status: http.StatusOK})
	if !strings.Contains(w.Body.String(), `<form method="post" action="/auth/logout">`) {
		t.Fatalf("nil-request PageLogout should fall back to /auth/logout, got %q", w.Body.String())
	}
}
