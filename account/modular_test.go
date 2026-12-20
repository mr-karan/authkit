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
			t.Cleanup(s.Close)

			pw := rand.Text()
			id, err := s.CreateLocal(ctx, "alice", "alice@example.org", "member", pw)
			check(t, err)

			ck := signIn(t, s.Routes(), "alice", pw, http.StatusSeeOther)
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
			ck = signIn(t, s.Routes(), "alice", pw, http.StatusSeeOther)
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
		Limits: account.RateLimits{
			ClientKey:        func(r *http.Request) string { return r.Header.Get("X-Test-Client") },
			Window:           30 * time.Second,
			FormPerClient:    2,
			LoginPerUsername: 2,
			ForgotPerClient:  1,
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
		Render: func(w http.ResponseWriter, r *http.Request, p account.Page) {
			if p.Kind == account.PageLogin && p.Status == http.StatusOK {
				w.WriteHeader(http.StatusOK)
				fmt.Fprint(w, "CUSTOM_LOGIN")
				return
			}
			account.DefaultRender(w, r, p)
		},
		Roles: map[string][]string{"member": {"view"}},
	})
	check(t, err)
	t.Cleanup(s.Close)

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
	bob, err := st.GetByUsername(ctx, "bob")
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
	h := s.Routes()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", origin+"/console/auth/login", nil))
	if w.Body.String() != "CUSTOM_LOGIN" {
		t.Fatalf("custom login render got %q", w.Body.String())
	}
	w = httptest.NewRecorder()
	s.Handler(account.PageLogout).ServeHTTP(w, httptest.NewRequest("GET", origin+"/console/auth/logout", nil))
	if !strings.Contains(w.Body.String(), `action="/console/auth/logout"`) {
		t.Fatalf("logout action missing BasePath: %s", w.Body.String())
	}
	w = httptest.NewRecorder()
	s.Handler(account.PageReset).ServeHTTP(w, httptest.NewRequest("GET", origin+"/console/auth/reset", nil))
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
	broken, err := account.New(account.Config{
		Store:      st,
		Origin:     origin,
		CookieName: "mod",
		Passwords:  true,
		Limits:     account.RateLimits{Limiter: failLimiter{}},
		Roles:      map[string][]string{"member": {"view"}},
	})
	check(t, err)
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("POST", origin+"/auth/login", strings.NewReader(url.Values{"username": {"bob"}, "password": {"1234567890"}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", origin)
	broken.Routes().ServeHTTP(rec, r)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("limiter error got %d, want 503", rec.Code)
	}
}

func TestMailerRequiresLinkStoreOnStore(t *testing.T) {
	// Embed only account.Store and account.SessionStore, omitting LinkStore.
	type noLinks struct {
		account.Store
		account.SessionStore
	}
	m := memory.NewAccounts()
	_, err := account.New(account.Config{
		Store:      noLinks{Store: m, SessionStore: m},
		Origin:     origin,
		CookieName: "app",
		Passwords:  true,
		Mailer:     make(inbox, 1),
		Roles:      map[string][]string{"member": {}},
	})
	if err == nil {
		t.Fatal("accepted Mailer when Store does not implement LinkStore")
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
			errs := make(chan error, 2)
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
				OnError:    func(e error) { errs <- e },
				Roles:      map[string][]string{"member": {}},
			})
			check(t, err)
			t.Cleanup(s.Close)

			_, err = s.CreateLocal(t.Context(), "alice", "alice@example.org", "member", "long-enough-password")
			check(t, err)
			s.RequestReset("alice@example.org")
			select {
			case got := <-errs:
				if !errors.Is(got, account.ErrUnavailable) {
					t.Fatalf("worker panic reported %v, want ErrUnavailable", got)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for panic report")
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
	t.Cleanup(s.Close)

	alicePW, bobPW := rand.Text(), rand.Text()
	_, err = s.CreateLocal(ctx, "alice", "alice@example.org", "member", alicePW)
	check(t, err)
	bobID, err := s.CreateLocal(ctx, "bob", "bob@example.org", "member", bobPW)
	check(t, err)
	// Bypass Service.SetRole to simulate a stored role removed from Config.Roles.
	_, err = st.SetRole(ctx, bobID, "retired")
	check(t, err)

	ck := signIn(t, s.Routes(), "alice", alicePW, http.StatusSeeOther)
	r := httptest.NewRequest("POST", origin+"/auth/login", strings.NewReader(url.Values{"username": {"bob"}, "password": {bobPW}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", origin)
	r.AddCookie(ck)
	w := httptest.NewRecorder()
	s.Routes().ServeHTTP(w, r)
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
		{Limits: account.RateLimits{Window: -time.Second}},
	} {
		cfg.Store, cfg.Origin, cfg.CookieName, cfg.Roles = st, origin, "app", roles
		if _, err := account.New(cfg); err == nil {
			t.Fatalf("accepted invalid config %+v", cfg)
		}
	}
}
