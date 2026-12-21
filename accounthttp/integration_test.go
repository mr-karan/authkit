package accounthttp_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mr-karan/authkit/account"
	"github.com/mr-karan/authkit/accounthttp"
	"github.com/mr-karan/authkit/login"
	"github.com/mr-karan/authkit/ratelimit"
)

const testOrigin = "https://app.example"

type memStore struct {
	mu       sync.Mutex
	users    map[string]account.StoredUser
	sessions map[string]account.Session
}

func newMemStore() *memStore {
	return &memStore{
		users:    make(map[string]account.StoredUser),
		sessions: make(map[string]account.Session),
	}
}

func cloneUser(u account.StoredUser) account.StoredUser {
	if len(u.Groups) == 0 {
		u.Groups = nil
	} else {
		u.Groups = slices.Clone(u.Groups)
	}
	return u
}

func lookupUser(users map[string]account.StoredUser, by account.Lookup) (account.StoredUser, error) {
	keys := 0
	if by.ID != "" {
		keys++
	}
	if by.Username != "" {
		keys++
	}
	if by.Email != "" {
		keys++
	}
	if by.Issuer != "" || by.Subject != "" {
		if by.Issuer == "" || by.Subject == "" {
			return account.StoredUser{}, errors.New("incomplete OIDC lookup")
		}
		keys++
	}
	if by.LinkDigest != "" {
		keys++
	}
	if keys != 1 {
		return account.StoredUser{}, errors.New("invalid lookup")
	}
	for _, u := range users {
		switch {
		case by.ID != "" && u.ID == by.ID:
			return cloneUser(u), nil
		case by.Username != "" && u.Username == by.Username:
			return cloneUser(u), nil
		case by.Email != "" && u.Email == by.Email:
			return cloneUser(u), nil
		case by.Issuer != "" && u.Issuer == by.Issuer && u.Subject == by.Subject:
			return cloneUser(u), nil
		case by.LinkDigest != "" && u.Link.Digest == by.LinkDigest:
			return cloneUser(u), nil
		}
	}
	return account.StoredUser{}, account.ErrNotFound
}

func (s *memStore) Get(ctx context.Context, by account.Lookup) (account.StoredUser, error) {
	if err := ctx.Err(); err != nil {
		return account.StoredUser{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return lookupUser(s.users, by)
}

func (s *memStore) List(ctx context.Context) ([]account.StoredUser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]account.StoredUser, 0, len(s.users))
	for _, u := range s.users {
		out = append(out, cloneUser(u))
	}
	slices.SortFunc(out, func(a, b account.StoredUser) int { return strings.Compare(a.Username, b.Username) })
	return out, nil
}

func (s *memStore) Tx(ctx context.Context, fn func(account.AccountTx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx := &memTx{
		users:    maps.Clone(s.users),
		sessions: maps.Clone(s.sessions),
	}
	defer func() { tx.done = true }()
	if err := fn(tx); err != nil {
		return err
	}
	s.users, s.sessions = tx.users, tx.sessions
	return nil
}

func (s *memStore) CreateSession(ctx context.Context, sess account.Session) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sessions[sess.Digest]; ok {
		return account.ErrConflict
	}
	s.sessions[sess.Digest] = sess
	return nil
}

func (s *memStore) GetSession(ctx context.Context, digest string, now time.Time) (account.Session, error) {
	if err := ctx.Err(); err != nil {
		return account.Session{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[digest]
	if !ok || !sess.Expires.After(now) {
		return account.Session{}, account.ErrNotFound
	}
	return sess, nil
}

func (s *memStore) DeleteSession(ctx context.Context, digest string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[digest]
	if !ok {
		return "", account.ErrNotFound
	}
	delete(s.sessions, digest)
	return sess.UserID, nil
}

func (s *memStore) DeleteUserSessions(ctx context.Context, userID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for d, sess := range s.sessions {
		if sess.UserID == userID {
			delete(s.sessions, d)
		}
	}
	return nil
}

func (s *memStore) PurgeSessions(ctx context.Context, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for d, sess := range s.sessions {
		if !sess.Expires.After(now) {
			delete(s.sessions, d)
		}
	}
	return nil
}

func (s *memStore) AuthenticateSession(ctx context.Context, digest string, now time.Time) (account.StoredUser, error) {
	if err := ctx.Err(); err != nil {
		return account.StoredUser{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[digest]
	if !ok || !sess.Expires.After(now) {
		return account.StoredUser{}, account.ErrNotFound
	}
	u, ok := s.users[sess.UserID]
	if !ok || u.Disabled || u.Revision != sess.Revision {
		return account.StoredUser{}, account.ErrNotFound
	}
	return cloneUser(u), nil
}

type memTx struct {
	users    map[string]account.StoredUser
	sessions map[string]account.Session
	done     bool
}

func (tx *memTx) check(ctx context.Context) error {
	if tx.done {
		return errors.New("tx closed")
	}
	return ctx.Err()
}

func (tx *memTx) conflict(u account.StoredUser) bool {
	for id, other := range tx.users {
		if id == u.ID {
			continue
		}
		if other.Username == u.Username ||
			(u.Email != "" && other.Email == u.Email) ||
			(u.Issuer != "" && other.Issuer == u.Issuer && other.Subject == u.Subject) ||
			(u.Link.Digest != "" && other.Link.Digest == u.Link.Digest) {
			return true
		}
	}
	return false
}

func (tx *memTx) Get(ctx context.Context, by account.Lookup) (account.StoredUser, error) {
	if err := tx.check(ctx); err != nil {
		return account.StoredUser{}, err
	}
	return lookupUser(tx.users, by)
}

func (tx *memTx) Create(ctx context.Context, u account.StoredUser) error {
	if err := tx.check(ctx); err != nil {
		return err
	}
	if _, exists := tx.users[u.ID]; exists || tx.conflict(u) {
		return account.ErrConflict
	}
	tx.users[u.ID] = cloneUser(u)
	return nil
}

func (tx *memTx) Update(ctx context.Context, u account.StoredUser) error {
	if err := tx.check(ctx); err != nil {
		return err
	}
	if _, exists := tx.users[u.ID]; !exists {
		return account.ErrNotFound
	}
	if tx.conflict(u) {
		return account.ErrConflict
	}
	tx.users[u.ID] = cloneUser(u)
	return nil
}

func (tx *memTx) Delete(ctx context.Context, id string) error {
	if err := tx.check(ctx); err != nil {
		return err
	}
	if _, exists := tx.users[id]; !exists {
		return account.ErrNotFound
	}
	delete(tx.users, id)
	return nil
}

func (tx *memTx) PurgeLinks(ctx context.Context, now time.Time) error {
	if err := tx.check(ctx); err != nil {
		return err
	}
	for id, u := range tx.users {
		if u.Link.Digest != "" && !u.Link.Expires.After(now) {
			u.Link = account.PendingLink{}
			tx.users[id] = u
		}
	}
	return nil
}

func (tx *memTx) CreateSession(ctx context.Context, sess account.Session) error {
	if err := tx.check(ctx); err != nil {
		return err
	}
	if _, exists := tx.sessions[sess.Digest]; exists {
		return account.ErrConflict
	}
	tx.sessions[sess.Digest] = sess
	return nil
}

func (tx *memTx) DeleteSession(ctx context.Context, digest string) (string, error) {
	if err := tx.check(ctx); err != nil {
		return "", err
	}
	sess, exists := tx.sessions[digest]
	if !exists {
		return "", account.ErrNotFound
	}
	delete(tx.sessions, digest)
	return sess.UserID, nil
}

func (tx *memTx) DeleteUserSessions(ctx context.Context, userID string) error {
	if err := tx.check(ctx); err != nil {
		return err
	}
	for d, sess := range tx.sessions {
		if sess.UserID == userID {
			delete(tx.sessions, d)
		}
	}
	return nil
}

func (tx *memTx) PurgeStaleSessions(ctx context.Context, now time.Time) error {
	if err := tx.check(ctx); err != nil {
		return err
	}
	for d, sess := range tx.sessions {
		u, ok := tx.users[sess.UserID]
		if !sess.Expires.After(now) || !ok || u.Revision != sess.Revision {
			delete(tx.sessions, d)
		}
	}
	return nil
}

type sendFunc func(context.Context, account.Message) error

func (f sendFunc) Send(ctx context.Context, m account.Message) error { return f(ctx, m) }

func newService(t *testing.T, cfg account.Config) *account.Service {
	t.Helper()
	if cfg.Store == nil {
		cfg.Store = newMemStore()
	}
	cfg.Origin, cfg.CookieName = testOrigin, "test"
	if cfg.Hasher == nil {
		h, err := account.NewArgon2id(account.Argon2idConfig{Memory: 64, Iterations: 1})
		if err != nil {
			t.Fatal(err)
		}
		cfg.Hasher = h
	}
	s, err := account.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newWeb(t *testing.T, cfg accounthttp.Config) *accounthttp.Web {
	t.Helper()
	w, err := accounthttp.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := w.Close(); err != nil {
			t.Error(err)
		}
	})
	return w
}

func postForm(ctx context.Context, h http.Handler, path string, remoteAddr string, form url.Values, ck *http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(ctx, "POST", testOrigin+path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", testOrigin)
	if remoteAddr != "" {
		r.RemoteAddr = remoteAddr
	}
	if ck != nil {
		r.AddCookie(ck)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestSeparateDefaultIPAndUsernameLimiters(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)
	svc := newService(t, account.Config{
		Passwords: true,
		Mailer:    sendFunc(func(context.Context, account.Message) error { return nil }),
		Now:       func() time.Time { return now },
	})
	// Default RateLimits{} creates independent in-memory limiters for IP and username.
	h := newWeb(t, accounthttp.Config{Accounts: svc}).Routes()

	// Flood 25 distinct usernames across distinct IPs (exceeds default FormPerClient of 20).
	for i := range 25 {
		ip := fmt.Sprintf("198.51.100.%d:1234", i+1)
		w := postForm(ctx, h, "/auth/login", ip, url.Values{
			"username": {fmt.Sprintf("flood-%d", i)},
			"password": {"wrong-password-here"},
		}, nil)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("flood %d got %d, want 401", i, w.Code)
		}
	}

	// A clean IP still gets its full default FormPerClient=20 quota across distinct usernames.
	const cleanIP = "203.0.113.5:5555"
	for i := range 20 {
		w := postForm(ctx, h, "/auth/login", cleanIP, url.Values{
			"username": {fmt.Sprintf("clean-user-%d", i)},
			"password": {"wrong-password-here"},
		}, nil)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("clean IP attempt %d got %d, want 401", i+1, w.Code)
		}
	}
	if w := postForm(ctx, h, "/auth/login", cleanIP, url.Values{
		"username": {"clean-user-20"},
		"password": {"wrong-password-here"},
	}, nil); w.Code != http.StatusTooManyRequests {
		t.Fatalf("clean IP attempt 21 got %d, want 429", w.Code)
	}

	// Exhausting one username (default LoginPerUsername=10) from one IP blocks other IPs
	// on that username while leaving the first IP free to try other usernames.
	const ipA, ipB = "203.0.113.10:1111", "203.0.113.11:2222"
	for i := range 10 {
		w := postForm(ctx, h, "/auth/login", ipA, url.Values{
			"username": {"target"},
			"password": {"wrong-password-here"},
		}, nil)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("target attempt %d got %d, want 401", i+1, w.Code)
		}
	}
	if w := postForm(ctx, h, "/auth/login", ipB, url.Values{
		"username": {"target"},
		"password": {"wrong-password-here"},
	}, nil); w.Code != http.StatusTooManyRequests {
		t.Fatalf("ipB on exhausted username got %d, want 429", w.Code)
	}
	if w := postForm(ctx, h, "/auth/login", ipA, url.Values{
		"username": {"other-user"},
		"password": {"wrong-password-here"},
	}, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("ipA on fresh username got %d, want 401", w.Code)
	}

	// Even when a bounded UsernameLimiter is completely saturated with throttled usernames,
	// a separate IP Limiter keeps non-login forms working for clean IPs.
	ipLim, err := ratelimit.NewMemory(ratelimit.MemoryConfig{MaxKeys: 64, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	userLim, err := ratelimit.NewMemory(ratelimit.MemoryConfig{MaxKeys: 64, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	hSmall := newWeb(t, accounthttp.Config{
		Accounts: svc,
		Limits: accounthttp.RateLimits{
			Limiter:          ipLim,
			UsernameLimiter:  userLim,
			FormPerClient:    5,
			LoginPerUsername: 1,
		},
	}).Routes()
	for i := range 200 {
		ip := fmt.Sprintf("192.0.2.%d:%d", (i%250)+1, 1000+i)
		postForm(ctx, hSmall, "/auth/login", ip, url.Values{
			"username": {fmt.Sprintf("sat-%d", i)},
			"password": {"wrong-password-here"},
		}, nil)
	}
	// Reset form uses only the IP Limiter and must still accept a clean IP.
	w := postForm(ctx, hSmall, "/auth/reset", "203.0.113.99:9999", url.Values{
		"token":    {"not-a-real-token"},
		"password": {"valid-synthetic-password"},
	}, nil)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("reset form after username saturation got %d, want 401", w.Code)
	}
}

func TestNonPanickingWiringErrors(t *testing.T) {
	mail := sendFunc(func(context.Context, account.Message) error { return nil })

	// Recovery enabled and roles configured, but no role grants accounts.invite.admin.
	withRoles := newService(t, account.Config{
		Passwords: true,
		Mailer:    mail,
		Roles:     map[string][]string{"member": {"view"}, "admin": {"view", "edit", "accounts.invite.member"}},
	})
	webRoles := newWeb(t, accounthttp.Config{Accounts: withRoles})

	if h, err := webRoles.InviteHandler("admin"); err == nil || h != nil {
		t.Fatalf("InviteHandler without invite grant returned (%v, %v), want error", h, err)
	}
	if h, err := webRoles.InviteHandler("member"); err != nil || h == nil {
		t.Fatalf("InviteHandler with invite grant returned (%v, %v), want handler", h, err)
	}
	for _, action := range []string{"", "edti", "veiw", "accounts.invite.admin"} {
		if h, err := webRoles.Require(action, http.NotFoundHandler()); err == nil || h != nil {
			t.Fatalf("Require(%q) returned (%v, %v), want error", action, h, err)
		}
	}
	if h, err := webRoles.Require("view", nil); err == nil || h != nil {
		t.Fatalf("Require(nil handler) returned (%v, %v), want error", h, err)
	}
	for _, kind := range []accounthttp.PageKind{"", "unknown", accounthttp.PageSend, accounthttp.PageError} {
		if h, err := webRoles.Handler(kind); err == nil || h != nil {
			t.Fatalf("Handler(%q) returned (%v, %v), want error", kind, h, err)
		}
	}

	// Recovery enabled with Roles: nil must reject Require and InviteHandler without panicking.
	noRoles := newService(t, account.Config{
		Passwords: true,
		Mailer:    mail,
		Roles:     nil,
	})
	webNoRoles := newWeb(t, accounthttp.Config{Accounts: noRoles})
	if h, err := webNoRoles.Require("view", http.NotFoundHandler()); err == nil || h != nil {
		t.Fatalf("Require with nil Roles returned (%v, %v), want error", h, err)
	}
	if h, err := webNoRoles.InviteHandler("member"); err == nil || h != nil {
		t.Fatalf("InviteHandler with nil Roles returned (%v, %v), want error", h, err)
	}

	// Passwords disabled with custom Render enables GET login and logout, rejects password/recovery pages.
	oidcOnly := newService(t, account.Config{Passwords: false})
	webOIDC := newWeb(t, accounthttp.Config{Accounts: oidcOnly, Render: accounthttp.DefaultRender})
	for _, kind := range []accounthttp.PageKind{accounthttp.PageLogin, accounthttp.PageLogout} {
		if h, err := webOIDC.Handler(kind); err != nil || h == nil {
			t.Fatalf("Handler(%q) returned (%v, %v), want handler", kind, h, err)
		}
	}
	for _, kind := range []accounthttp.PageKind{accounthttp.PageChange, accounthttp.PageForgot, accounthttp.PageInvite, accounthttp.PageReset} {
		if h, err := webOIDC.Handler(kind); err == nil || h != nil {
			t.Fatalf("Handler(%q) with passwords disabled returned (%v, %v), want error", kind, h, err)
		}
	}
}

type reqTraceKey struct{}
type reqTenantKey struct{}

func TestShutdownDeadlineAndEndToEndResetDrain(t *testing.T) {
	ctx := t.Context()
	started := make(chan struct{})
	release := make(chan struct{})

	var mu sync.Mutex
	var traces []string
	tokens := make(map[string]string)

	extractToken := func(body string) string {
		for _, f := range strings.Fields(body) {
			if _, tok, ok := strings.Cut(f, "/auth/reset#"); ok {
				return tok
			}
		}
		return ""
	}

	svc := newService(t, account.Config{
		Passwords: true,
		Mailer: sendFunc(func(mctx context.Context, m account.Message) error {
			if m.Subject == "Password changed" {
				return nil
			}
			trace, _ := mctx.Value(reqTraceKey{}).(string)
			tenant, _ := mctx.Value(reqTenantKey{}).(string)
			tok := extractToken(m.Body)
			mu.Lock()
			traces = append(traces, trace+":"+tenant)
			tokens[m.To] = tok
			mu.Unlock()

			switch m.To {
			case "u1@example.org":
				close(started)
				select {
				case <-release:
					return nil
				case <-mctx.Done():
					return mctx.Err()
				}
			case "u2@example.org":
				return errors.New("smtp relay refused")
			default:
				return nil
			}
		}),
	})

	for _, name := range []string{"u1", "u2", "u3"} {
		if _, err := svc.CreateLocal(ctx, name, name+"@example.org", "", "initial-synthetic-password"); err != nil {
			t.Fatal(err)
		}
	}

	var errMu sync.Mutex
	var reported []error
	web := newWeb(t, accounthttp.Config{
		Accounts: svc,
		OnError: func(err error) {
			errMu.Lock()
			reported = append(reported, err)
			errMu.Unlock()
		},
	})
	h := web.Routes()

	for i, name := range []string{"u1", "u2", "u3"} {
		reqCtx := context.WithValue(ctx, reqTraceKey{}, fmt.Sprintf("tr-%d", i+1))
		reqCtx = context.WithValue(reqCtx, reqTenantKey{}, "acme")
		reqCtx, cancel := context.WithCancel(reqCtx)
		w := postForm(reqCtx, h, "/auth/forgot", "198.51.100.10:1234", url.Values{
			"email": {name + "@example.org"},
		}, nil)
		cancel()
		if w.Code != http.StatusAccepted {
			t.Fatalf("forgot %s got %d, want 202", name, w.Code)
		}
	}

	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("first reset mail never started")
	}

	// Short deadline expires while u1 is still in flight; draining continues in the background.
	shortCtx, cancelShort := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancelShort()
	if err := web.Shutdown(shortCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown(short) = %v, want context.DeadlineExceeded", err)
	}

	close(release)
	if err := web.Shutdown(ctx); err != nil {
		t.Fatalf("final Shutdown failed: %v", err)
	}

	mu.Lock()
	gotTraces := slices.Clone(traces)
	gotTokens := maps.Clone(tokens)
	mu.Unlock()

	wantTraces := []string{"tr-1:acme", "tr-2:acme", "tr-3:acme"}
	if !slices.Equal(gotTraces, wantTraces) {
		t.Fatalf("drained context values = %v, want %v", gotTraces, wantTraces)
	}

	errMu.Lock()
	gotErrs := slices.Clone(reported)
	errMu.Unlock()
	if len(gotErrs) != 1 || !errors.Is(gotErrs[0], account.ErrDelivery) {
		t.Fatalf("OnError reports = %v, want single ErrDelivery", gotErrs)
	}

	// u1 and u3 tokens are redeemable via POST /auth/reset; u2's failed delivery cleared its link.
	for _, tc := range []struct {
		email  string
		status int
	}{
		{"u1@example.org", http.StatusSeeOther},
		{"u2@example.org", http.StatusUnauthorized},
		{"u3@example.org", http.StatusSeeOther},
	} {
		tok := gotTokens[tc.email]
		if len(tok) != 43 {
			t.Fatalf("%s captured token len = %d, want 43", tc.email, len(tok))
		}
		w := postForm(ctx, h, "/auth/reset", "198.51.100.20:1234", url.Values{
			"token":    {tok},
			"password": {"updated-synthetic-password"},
		}, nil)
		if w.Code != tc.status {
			t.Fatalf("reset %s got %d, want %d", tc.email, w.Code, tc.status)
		}
	}
}

func TestOptionalNilRolesIntegration(t *testing.T) {
	ctx := t.Context()
	var notices []account.Message
	svc := newService(t, account.Config{
		Passwords: true,
		Roles:     nil,
		Mailer: sendFunc(func(_ context.Context, m account.Message) error {
			notices = append(notices, m)
			return nil
		}),
	})
	web := newWeb(t, accounthttp.Config{Accounts: svc, AfterLogout: "/bye"})
	h := web.Routes()

	const pw1, pw2 = "first-synthetic-password", "second-synthetic-password"
	if _, err := svc.CreateLocal(ctx, "alice", "alice@example.org", "", pw1); err != nil {
		t.Fatal(err)
	}
	w := postForm(ctx, h, "/auth/login", "198.51.100.1:1234", url.Values{
		"username": {"alice"},
		"password": {pw1},
	}, nil)
	if w.Code != http.StatusSeeOther || len(w.Result().Cookies()) != 1 {
		t.Fatalf("login got %d", w.Code)
	}
	localCookie := w.Result().Cookies()[0]

	admit := svc.AdmitOIDC(func(context.Context, login.Identity) (account.Admission, error) {
		return account.Admission{Username: "sam", Role: "", Create: true}, nil
	})
	ow := httptest.NewRecorder()
	if err := admit(ow, httptest.NewRequest("GET", testOrigin+"/", nil), login.Identity{Issuer: "https://idp.example", Subject: "s-1"}); err != nil {
		t.Fatal(err)
	}
	oidcCookie := ow.Result().Cookies()[0]

	guard := web.RequireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, ok := account.Current(r)
		if !ok || u.Role != "" || u.Can("view") {
			t.Errorf("RequireLogin user: ok=%v user=%+v", ok, u)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, ck := range []*http.Cookie{localCookie, oidcCookie} {
		req := httptest.NewRequest("GET", testOrigin+"/app", nil)
		req.AddCookie(ck)
		rec := httptest.NewRecorder()
		guard.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("RequireLogin got %d, want 204", rec.Code)
		}
	}

	// Change password sends synchronous MailPasswordChanged and clears cookie.
	w = postForm(ctx, h, "/auth/change", "198.51.100.1:1234", url.Values{
		"old":      {pw1},
		"password": {pw2},
	}, localCookie)
	if w.Code != http.StatusSeeOther || len(notices) != 1 || notices[0].Subject != "Password changed" {
		t.Fatalf("change password: code=%d notices=%d", w.Code, len(notices))
	}

	// Logout redirects to AfterLogout.
	w = postForm(ctx, h, "/auth/logout", "198.51.100.1:1234", nil, oidcCookie)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/bye" {
		t.Fatalf("logout: code=%d location=%q", w.Code, w.Header().Get("Location"))
	}
}
