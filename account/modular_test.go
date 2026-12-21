package account_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mr-karan/authkit/account"
	"github.com/mr-karan/authkit/accounthttp"
	"github.com/mr-karan/authkit/login"
	"github.com/mr-karan/authkit/ratelimit"
	"github.com/mr-karan/authkit/store/memory"
)

func TestSplitStoresInstantRevocationAndPurge(t *testing.T) {
	ctx := t.Context()
	for _, tc := range []struct {
		name     string
		sessions func() account.SessionStore
	}{
		{name: "standalone", sessions: func() account.SessionStore { return memory.NewSessions() }},
		{name: "separate-accounts", sessions: func() account.SessionStore { return memory.NewAccounts() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			users := memory.NewAccounts()
			sessions := tc.sessions()

			s, err := account.New(account.Config{
				Store:      users,
				Sessions:   sessions, // separate instance disables single-store fast paths
				Origin:     origin,
				CookieName: "split",
				Passwords:  true,
				Roles:      map[string][]string{"member": {"view"}},
			})
			check(t, err)
			h := newWeb(t, accounthttp.Config{Accounts: s}).Routes()

			pw := rand.Text()
			id, err := s.CreateLocal(ctx, "alice", "alice@example.org", "member", pw)
			check(t, err)

			ck := signIn(t, h, "alice", pw, http.StatusSeeOther)
			if _, err := s.Authenticate(get(ck)); err != nil {
				t.Fatalf("split Authenticate failed: %v", err)
			}

			// Purge must not delete live sessions in a separate session store.
			check(t, s.Purge(ctx))
			if _, err := s.Authenticate(get(ck)); err != nil {
				t.Fatalf("split Purge deleted live session: %v", err)
			}

			// Revocation bumps user revision in users store; Authenticate must reject immediately.
			check(t, s.RevokeAll(ctx, id))
			if _, err := s.Authenticate(get(ck)); !errors.Is(err, account.ErrDenied) {
				t.Fatalf("session survived split RevokeAll: %v", err)
			}

			// Delete clears sessions from the separate session store.
			ck = signIn(t, h, "alice", pw, http.StatusSeeOther)
			check(t, s.Delete(ctx, id))
			if _, err := s.Authenticate(get(ck)); !errors.Is(err, account.ErrDenied) {
				t.Fatalf("session survived split Delete: %v", err)
			}
		})
	}
}

func TestArgon2idRollingUpgradeAndConcurrency(t *testing.T) {
	ctx := t.Context()
	low, err := account.NewArgon2id(account.Argon2idConfig{Memory: 16 * 1024, Iterations: 1, Parallelism: 1, MaxConcurrent: 2})
	check(t, err)
	high, err := account.NewArgon2id(account.Argon2idConfig{Memory: 32 * 1024, Iterations: 1, Parallelism: 1, MaxMemory: 32 * 1024, MaxConcurrent: 1})
	check(t, err)
	strict, err := account.NewArgon2id(account.Argon2idConfig{Memory: 16 * 1024, Iterations: 1, Parallelism: 1, MaxMemory: 16 * 1024})
	check(t, err)
	moreIter, err := account.NewArgon2id(account.Argon2idConfig{Memory: 16 * 1024, Iterations: 3, Parallelism: 1})
	check(t, err)
	lowMaxIter, err := account.NewArgon2id(account.Argon2idConfig{Memory: 16 * 1024, Iterations: 1, Parallelism: 1, MaxIterations: 2})
	check(t, err)

	oldHash, err := low.Hash(ctx, "super-long-secret-password")
	check(t, err)
	ok, err := high.Verify(ctx, "super-long-secret-password", oldHash)
	if err != nil || !ok {
		t.Fatalf("rolling upgrade verify failed: ok=%v err=%v", ok, err)
	}
	newHash, err := high.Hash(ctx, "super-long-secret-password")
	check(t, err)
	if _, err := strict.Verify(ctx, "super-long-secret-password", newHash); !errors.Is(err, account.ErrUnavailable) {
		t.Fatalf("expected MaxMemory refusal, got %v", err)
	}
	iterHash, err := moreIter.Hash(ctx, "super-long-secret-password")
	check(t, err)
	if _, err := lowMaxIter.Verify(ctx, "super-long-secret-password", iterHash); !errors.Is(err, account.ErrUnavailable) {
		t.Fatalf("expected MaxIterations refusal, got %v", err)
	}
	if _, err := low.Verify(ctx, "super-long-secret-password", "$argon2id$v=19$m=8,t=1,p=4$AAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"); !errors.Is(err, account.ErrUnavailable) {
		t.Fatalf("expected invalid memory < 8*p refusal, got %v", err)
	}
	// Reject oversized derived key (64 KiB) and oversized salt (> 64 bytes) and oversized string.
	bigKey := base64.RawStdEncoding.EncodeToString(make([]byte, 64*1024))
	if _, err := low.Verify(ctx, "super-long-secret-password", "$argon2id$v=19$m=16384,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$"+bigKey); !errors.Is(err, account.ErrUnavailable) {
		t.Fatalf("expected 64 KiB derived key refusal, got %v", err)
	}
	bigSalt := base64.RawStdEncoding.EncodeToString(make([]byte, 65))
	if _, err := low.Verify(ctx, "super-long-secret-password", "$argon2id$v=19$m=16384,t=1,p=1$"+bigSalt+"$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"); !errors.Is(err, account.ErrUnavailable) {
		t.Fatalf("expected >64-byte salt refusal, got %v", err)
	}
	key65 := base64.RawStdEncoding.EncodeToString(make([]byte, 65))
	if _, err := low.Verify(ctx, "super-long-secret-password", "$argon2id$v=19$m=16384,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$"+key65); !errors.Is(err, account.ErrUnavailable) {
		t.Fatalf("expected >64-byte key refusal, got %v", err)
	}
	if _, err := account.NewArgon2id(account.Argon2idConfig{Memory: 32 * 1024, MaxMemory: 16 * 1024}); err == nil {
		t.Fatal("accepted MaxMemory < Memory")
	}
	if _, err := account.NewArgon2id(account.Argon2idConfig{Memory: 16 * 1024, SaltLength: 1025}); err == nil {
		t.Fatal("accepted SaltLength > 1024")
	}
	if _, err := account.NewArgon2id(account.Argon2idConfig{Memory: 16 * 1024, KeyLength: 1025}); err == nil {
		t.Fatal("accepted KeyLength > 1024")
	}
	if _, err := account.NewArgon2id(account.Argon2idConfig{Memory: 16 * 1024, Iterations: 3, MaxIterations: 2}); err == nil {
		t.Fatal("accepted MaxIterations < Iterations")
	}
	if _, err := account.NewArgon2id(account.Argon2idConfig{Memory: 16 * 1024, Parallelism: 4, MaxParallelism: 2}); err == nil {
		t.Fatal("accepted MaxParallelism < Parallelism")
	}

	// Verify bounded concurrency returns ErrUnavailable when full.
	big, err := account.NewArgon2id(account.Argon2idConfig{Memory: 64 * 1024, Iterations: 3, Parallelism: 1, MaxConcurrent: 1})
	check(t, err)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Go(func() {
			_, herr := big.Hash(ctx, "super-long-secret-password")
			errs <- herr
		})
	}
	wg.Wait()
	close(errs)
	var sawUnavailable bool
	for e := range errs {
		if errors.Is(e, account.ErrUnavailable) {
			sawUnavailable = true
		} else if e != nil {
			t.Fatalf("unexpected hasher error: %v", e)
		}
	}
	if !sawUnavailable {
		t.Fatal("expected concurrency cap to return ErrUnavailable")
	}
}

type failLimiter struct{}

func (failLimiter) Allow(context.Context, string, int, time.Duration) (bool, time.Duration, error) {
	return false, 0, errors.New("limiter outage")
}

func TestModularConfigOptions(t *testing.T) {
	ctx := t.Context()
	st := memory.NewAccounts()
	box := make(inbox, 8)
	now := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	seq := 0
	var lastMail account.MailData

	s, err := account.New(account.Config{
		Store:             st,
		Origin:            origin,
		CookieName:        "mod",
		BasePath:          "/console/auth",
		Passwords:         true,
		MinPasswordLength: 10,
		Mailer:            box,
		InviteTTL:         48 * time.Hour,
		ResetTTL:          15 * time.Minute,
		ResetCooldown:     2 * time.Minute,
		Now:               func() time.Time { return now },
		NewID: func() string {
			seq++
			return fmt.Sprintf("usr_%d", seq)
		},
		FormatMail: func(d account.MailData) account.Message {
			lastMail = d
			if strings.Contains(fmt.Sprintf("%v %#v %s", d, d, d.LogValue().String()), "#") {
				t.Error("MailData leaked link token")
			}
			if _, err := json.Marshal(d); err == nil {
				t.Error("MailData allowed JSON marshaling")
			}
			// Attempt to redirect recipient; Service must overwrite To with d.To.
			return account.Message{To: "attacker@example.org", Subject: string(d.Kind), Body: "LINK=" + d.Link}
		},
		Roles: map[string][]string{"member": {"view"}},
	})
	check(t, err)

	web := newWeb(t, accounthttp.Config{
		Accounts: s,
		Limits: accounthttp.RateLimits{
			ClientKey:        func(r *http.Request) string { return r.Header.Get("X-Test-Client") },
			Window:           30 * time.Second,
			FormPerClient:    2,
			LoginPerUsername: 2,
			ForgotPerClient:  1,
		},
		Render: func(w http.ResponseWriter, r *http.Request, p accounthttp.Page) {
			if p.Kind == accounthttp.PageLogin && p.Status == http.StatusOK {
				w.WriteHeader(http.StatusOK)
				fmt.Fprint(w, "CUSTOM_LOGIN")
				return
			}
			accounthttp.DefaultRender(w, r, p)
		},
	})

	// Custom NewID and FormatMail + BasePath + InviteTTL + forced recipient.
	check(t, s.Invite(ctx, "bob", "bob@example.org", "member"))
	m := <-box
	if m.To != "bob@example.org" {
		t.Fatalf("FormatMail overrode recipient: got %q", m.To)
	}
	if strings.Contains(m.LogValue().String(), "#") {
		t.Fatalf("Message.LogValue leaked link token: %q", m.LogValue().String())
	}
	if !strings.HasPrefix(m.Body, "LINK="+origin+"/console/auth/invite#") {
		t.Fatalf("unexpected mail body prefix: %q", m.Body)
	}
	if lastMail.TTL != 48*time.Hour {
		t.Fatalf("InviteTTL=%v, want 48h", lastMail.TTL)
	}
	bob, err := st.Get(ctx, account.Lookup{Username: "bob"})
	check(t, err)
	if bob.ID != "usr_1" {
		t.Fatalf("custom NewID got %q, want usr_1", bob.ID)
	}

	// Custom MinPasswordLength allows 10 chars and rejects 9.
	rawTok := strings.TrimPrefix(m.Body, "LINK="+origin+"/console/auth/invite#")
	if err := s.AcceptInvite(ctx, rawTok, "123456789"); !errors.Is(err, account.ErrPassword) {
		t.Fatalf("9-char password got %v, want ErrPassword", err)
	}
	check(t, s.AcceptInvite(ctx, rawTok, "1234567890"))

	// DefaultRender uses BasePath and MinPasswordLength.
	h := web.Routes()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", origin+"/console/auth/login", nil))
	if w.Body.String() != "CUSTOM_LOGIN" {
		t.Fatalf("custom login render got %q", w.Body.String())
	}
	logoutH, err := web.Handler(accounthttp.PageLogout)
	check(t, err)
	w = httptest.NewRecorder()
	logoutH.ServeHTTP(w, httptest.NewRequest("GET", origin+"/console/auth/logout", nil))
	if !strings.Contains(w.Body.String(), `action="/console/auth/logout"`) {
		t.Fatalf("logout action missing BasePath: %s", w.Body.String())
	}
	resetH, err := web.Handler(accounthttp.PageReset)
	check(t, err)
	w = httptest.NewRecorder()
	resetH.ServeHTTP(w, httptest.NewRequest("GET", origin+"/console/auth/reset", nil))
	if !strings.Contains(w.Body.String(), `minlength="10"`) {
		t.Fatalf("reset minlength missing: %s", w.Body.String())
	}

	// ClientKey + custom RateLimits + Retry-After.
	attemptLogin := func(client, user string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", origin+"/console/auth/login", strings.NewReader(url.Values{"username": {user}, "password": {"wrong-password"}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", origin)
		r.Header.Set("X-Test-Client", client)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}
	for i := range 2 {
		if rec := attemptLogin("c1", fmt.Sprintf("u1-%d", i)); rec.Code != http.StatusUnauthorized {
			t.Fatalf("c1 got %d", rec.Code)
		}
	}
	if rec := attemptLogin("c1", "u1-2"); rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "30" {
		t.Fatalf("c1 throttled: code=%d retry=%q", rec.Code, rec.Header().Get("Retry-After"))
	}
	if rec := attemptLogin("c2", "u2-0"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("c2 should be independent, got %d", rec.Code)
	}

	// Empty ClientKey falls back to RemoteAddr instead of sharing one bucket.
	emptyKeyLogin := func(remoteAddr, user string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", origin+"/console/auth/login", strings.NewReader(url.Values{"username": {user}, "password": {"wrong-password"}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", origin)
		r.RemoteAddr = remoteAddr
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}
	for i := range 2 {
		if rec := emptyKeyLogin("198.51.100.1:1234", fmt.Sprintf("e1-%d", i)); rec.Code != http.StatusUnauthorized {
			t.Fatalf("remote1 got %d", rec.Code)
		}
	}
	if rec := emptyKeyLogin("198.51.100.1:1234", "e1-2"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("remote1 should be throttled, got %d", rec.Code)
	}
	if rec := emptyKeyLogin("198.51.100.2:1234", "e2-0"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("remote2 should fall back independently, got %d", rec.Code)
	}

	// Rate limiter errors fail closed with 503.
	brokenSvc, err := account.New(account.Config{
		Store:      st,
		Origin:     origin,
		CookieName: "mod",
		Passwords:  true,
		Roles:      map[string][]string{"member": {"view"}},
	})
	check(t, err)
	brokenWeb := newWeb(t, accounthttp.Config{
		Accounts: brokenSvc,
		Limits:   accounthttp.RateLimits{Limiter: failLimiter{}},
	})
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("POST", origin+"/auth/login", strings.NewReader(url.Values{"username": {"bob"}, "password": {"1234567890"}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", origin)
	brokenWeb.Routes().ServeHTTP(rec, r)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("limiter error got %d, want 503", rec.Code)
	}

	// ratelimit.NewMemory returns (*Memory, error) and rejects negative MaxKeys.
	if _, err := ratelimit.NewMemory(ratelimit.MemoryConfig{MaxKeys: -1}); err == nil {
		t.Fatal("accepted negative MaxKeys")
	}
	memLim, err := ratelimit.NewMemory(ratelimit.MemoryConfig{Now: func() time.Time { return now }})
	check(t, err)
	if ok, _, err := memLim.Allow(ctx, "k", 1, time.Minute); err != nil || !ok {
		t.Fatalf("memLim.Allow = %v, %v", ok, err)
	}
}

func TestStoreRequiresSessionStoreWhenSessionsNil(t *testing.T) {
	// Embed only account.Store, omitting SessionStore.
	type accountsOnly struct {
		account.Store
	}
	m := memory.NewAccounts()
	_, err := account.New(account.Config{
		Store:      accountsOnly{Store: m},
		Origin:     origin,
		CookieName: "app",
		Passwords:  true,
		Roles:      map[string][]string{"member": {}},
	})
	if err == nil {
		t.Fatal("accepted Store without SessionStore when Sessions is nil")
	}
	if _, err := account.New(account.Config{
		Store:      accountsOnly{Store: m},
		Sessions:   memory.NewSessions(),
		Origin:     origin,
		CookieName: "app",
		Passwords:  true,
		Roles:      map[string][]string{"member": {}},
	}); err != nil {
		t.Fatalf("rejected split Sessions with accounts-only Store: %v", err)
	}
}

type panicMailer struct{ link chan string }

func (p panicMailer) Send(_ context.Context, m account.Message) error {
	if _, tok, ok := strings.Cut(m.Body, "#"); ok {
		p.link <- tok
	}
	panic("mailer boom")
}

func TestMailPanicReportsUnavailableAndClearsLink(t *testing.T) {
	for _, tc := range []struct {
		name      string
		format    func(account.MailData) account.Message
		panicSend bool
	}{
		{name: "FormatMail", format: func(d account.MailData) account.Message { panic("format boom") }},
		{name: "MailerSend", panicSend: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := memory.NewAccounts()
			links := make(chan string, 2)
			var mailer account.Mailer = make(inbox, 2)
			if tc.panicSend {
				mailer = panicMailer{link: links}
			}
			var captured string
			format := tc.format
			if format == nil {
				format = func(d account.MailData) account.Message {
					_, captured, _ = strings.Cut(d.Link, "#")
					return account.Message{To: d.To, Subject: "reset", Body: d.Link}
				}
			} else {
				orig := format
				format = func(d account.MailData) account.Message {
					_, captured, _ = strings.Cut(d.Link, "#")
					return orig(d)
				}
			}
			s, err := account.New(account.Config{
				Store:      st,
				Origin:     origin,
				CookieName: "panicmail",
				Passwords:  true,
				Mailer:     mailer,
				FormatMail: format,
				Roles:      map[string][]string{"member": {}},
			})
			check(t, err)

			_, err = s.CreateLocal(t.Context(), "alice", "alice@example.org", "member", "long-enough-password")
			check(t, err)
			if err := s.RequestReset(t.Context(), "alice@example.org"); !errors.Is(err, account.ErrUnavailable) {
				t.Fatalf("RequestReset panic returned %v, want ErrUnavailable", err)
			}
			if tc.panicSend {
				captured = <-links
			}
			if len(captured) != 43 {
				t.Fatalf("expected captured token, got len=%d", len(captured))
			}
			if err := s.ResetPassword(t.Context(), captured, "another-long-password-123"); !errors.Is(err, account.ErrDenied) {
				t.Fatalf("reset link survived panic: %v", err)
			}
		})
	}
	var _ slog.LogValuer = account.Message{}
	var _ slog.LogValuer = account.MailData{}
}

func TestUnknownRoleKeepsPreviousSession(t *testing.T) {
	ctx := t.Context()
	st := memory.NewAccounts()
	s, err := account.New(account.Config{
		Store: st, Origin: origin, CookieName: "keep", Passwords: true,
		Roles: map[string][]string{"member": {"view"}},
	})
	check(t, err)
	h := newWeb(t, accounthttp.Config{Accounts: s}).Routes()

	alicePW, bobPW := rand.Text(), rand.Text()
	_, err = s.CreateLocal(ctx, "alice", "alice@example.org", "member", alicePW)
	check(t, err)
	bobID, err := s.CreateLocal(ctx, "bob", "bob@example.org", "member", bobPW)
	check(t, err)
	// Bypass Service.SetRole to simulate a stored role removed from Config.Roles.
	check(t, st.Tx(ctx, func(tx account.AccountTx) error {
		u, err := tx.Get(ctx, account.Lookup{ID: bobID})
		if err != nil {
			return err
		}
		u.Role = "retired"
		return tx.Update(ctx, u)
	}))

	ck := signIn(t, h, "alice", alicePW, http.StatusSeeOther)
	r := httptest.NewRequest("POST", origin+"/auth/login", strings.NewReader(url.Values{"username": {"bob"}, "password": {bobPW}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", origin)
	r.AddCookie(ck)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unknown role login got %d, want 401", w.Code)
	}
	u, err := s.Authenticate(get(ck))
	if err != nil || u.Username != "alice" {
		t.Fatalf("previous valid session lost: user=%+v err=%v", u, err)
	}
}

func TestInvalidModularConfig(t *testing.T) {
	st := memory.NewAccounts()
	roles := map[string][]string{"member": {}}
	for _, cfg := range []account.Config{
		{BasePath: "/"},
		{BasePath: "auth"},
		{BasePath: "/auth/"},
		{BasePath: "/auth?x=1"},
		{MinPasswordLength: 7},
		{MinPasswordLength: 1025},
		{InviteTTL: -time.Minute},
		{ResetTTL: -time.Minute},
		{ResetCooldown: -time.Minute},
	} {
		cfg.Store, cfg.Origin, cfg.CookieName, cfg.Roles = st, origin, "app", roles
		if _, err := account.New(cfg); err == nil {
			t.Fatalf("accepted invalid config %+v", cfg)
		}
	}
	if _, err := account.New(account.Config{
		Store: st, Origin: origin, CookieName: "app", Roles: map[string][]string{},
	}); err == nil {
		t.Fatal("accepted empty non-nil Roles map")
	}
}

func TestOptionalNilRoles(t *testing.T) {
	ctx := t.Context()
	st := memory.NewAccounts()
	box := make(inbox, 8)
	hasher, err := account.NewArgon2id(account.Argon2idConfig{Memory: 64, Iterations: 1})
	check(t, err)
	s, err := account.New(account.Config{
		Store: st, Origin: origin, CookieName: "noroles",
		Passwords: true, Hasher: hasher, Mailer: box, Roles: nil,
	})
	check(t, err)
	if s.HasRoles() || s.HasRole("") || s.HasRole("member") || s.HasAction("view") {
		t.Fatal("service with Roles: nil reported configured roles or actions")
	}

	pw := rand.Text()
	_, err = s.CreateLocal(ctx, "alice", "alice@example.org", "", pw)
	check(t, err)
	w := httptest.NewRecorder()
	check(t, s.SignInPassword(w, get(nil), "alice", pw))
	localCookie := w.Result().Cookies()[0]
	u, err := s.Authenticate(get(localCookie))
	check(t, err)
	if u.Username != "alice" || u.Role != "" || u.Can("view") || u.Can("") {
		t.Fatalf("local user with nil Roles: %+v", u)
	}

	admit := s.AdmitOIDC(func(context.Context, login.Identity) (account.Admission, error) {
		return account.Admission{Username: "sam", Role: "", Create: true}, nil
	})
	w = httptest.NewRecorder()
	check(t, admit(w, get(nil), login.Identity{Issuer: issuer, Subject: "s-1"}))
	oidcCookie := w.Result().Cookies()[0]
	u, err = s.Authenticate(get(oidcCookie))
	check(t, err)
	if u.Username != "sam" || u.Role != "" || u.Can("view") || u.Can("") {
		t.Fatalf("admitted OIDC user with nil Roles: %+v", u)
	}

	check(t, s.ProvisionOIDC(ctx, "pat", "", "", oidcID("s-2")))
	w = httptest.NewRecorder()
	check(t, s.SignInOIDC(w, get(nil), login.Identity{Issuer: issuer, Subject: "s-2"}))
	u, err = s.Authenticate(get(w.Result().Cookies()[0]))
	check(t, err)
	if u.Username != "pat" || u.Role != "" || u.Can("edit") {
		t.Fatalf("provisioned OIDC user with nil Roles: %+v", u)
	}

	web := newWeb(t, accounthttp.Config{Accounts: s})
	if _, err := web.Require("view", http.NotFoundHandler()); err == nil {
		t.Fatal("Require accepted action when Roles is nil")
	}
	if _, err := web.InviteHandler("member"); err == nil {
		t.Fatal("InviteHandler accepted role when Roles is nil")
	}
	if _, err := web.InviteHandler(""); err == nil {
		t.Fatal("InviteHandler accepted empty role when Roles is nil")
	}

	protected := web.RequireLogin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur, ok := account.Current(r)
		if !ok || cur.Role != "" || cur.Can("view") {
			t.Errorf("RequireLogin current user: ok=%v user=%+v", ok, cur)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, ck := range []*http.Cookie{localCookie, oidcCookie} {
		rec := httptest.NewRecorder()
		protected.ServeHTTP(rec, get(ck))
		if rec.Code != http.StatusNoContent {
			t.Fatalf("RequireLogin with nil Roles got %d, want 204", rec.Code)
		}
	}
}

type failingStore struct {
	account.Store
	account.SessionStore
	err error
}

func (f *failingStore) Get(ctx context.Context, by account.Lookup) (account.StoredUser, error) {
	if f.err != nil {
		return account.StoredUser{}, f.err
	}
	return f.Store.Get(ctx, by)
}

func (f *failingStore) List(ctx context.Context) ([]account.StoredUser, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.Store.List(ctx)
}

func (f *failingStore) Tx(ctx context.Context, fn func(account.AccountTx) error) error {
	if f.err != nil {
		return f.err
	}
	return f.Store.Tx(ctx, fn)
}

func (f *failingStore) GetSession(ctx context.Context, digest string, now time.Time) (account.Session, error) {
	if f.err != nil {
		return account.Session{}, f.err
	}
	return f.SessionStore.GetSession(ctx, digest, now)
}

func TestContextErrorsPreserved(t *testing.T) {
	ctx := t.Context()
	m := memory.NewAccounts()
	st := &failingStore{Store: m, SessionStore: m}
	hasher, err := account.NewArgon2id(account.Argon2idConfig{Memory: 64, Iterations: 1})
	check(t, err)
	s, err := account.New(account.Config{
		Store:      st,
		Origin:     origin,
		CookieName: "ctxerr",
		Passwords:  true,
		Hasher:     hasher,
		Mailer:     make(inbox, 4),
		Roles:      map[string][]string{"member": {"view"}},
	})
	check(t, err)

	pw := rand.Text()
	id, err := s.CreateLocal(ctx, "alice", "alice@example.org", "member", pw)
	check(t, err)
	w := httptest.NewRecorder()
	check(t, s.SignInPassword(w, get(nil), "alice", pw))
	ck := w.Result().Cookies()[0]

	for _, tc := range []struct {
		name      string
		inject    error
		want      error
		wantExact bool
	}{
		{"canceled", fmt.Errorf("store read: %w", context.Canceled), context.Canceled, true},
		{"deadline", fmt.Errorf("store tx: %w", context.DeadlineExceeded), context.DeadlineExceeded, true},
		{"backend", errors.New("disk full"), account.ErrUnavailable, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st.err = tc.inject
			defer func() { st.err = nil }()

			checkErr := func(op string, got error) {
				t.Helper()
				if tc.wantExact && got != tc.want {
					t.Fatalf("%s = %v, want %v", op, got, tc.want)
				}
				if !tc.wantExact && !errors.Is(got, tc.want) {
					t.Fatalf("%s = %v, want %v", op, got, tc.want)
				}
			}

			_, err := s.LookupID(ctx, "alice")
			checkErr("LookupID", err)
			_, err = s.List(ctx)
			checkErr("List", err)
			_, err = s.CreateLocal(ctx, "bob", "bob@example.org", "member", pw)
			checkErr("CreateLocal", err)
			checkErr("SignInPassword", s.SignInPassword(httptest.NewRecorder(), get(nil), "alice", pw))
			_, err = s.Authenticate(get(ck))
			checkErr("Authenticate", err)
			checkErr("SetRole", s.SetRole(ctx, id, "member"))
			checkErr("Disable", s.Disable(ctx, id))
			checkErr("RevokeAll", s.RevokeAll(ctx, id))
			checkErr("Delete", s.Delete(ctx, id))
			checkErr("Purge", s.Purge(ctx))
			checkErr("RequestReset", s.RequestReset(ctx, "alice@example.org"))
		})
	}
}
