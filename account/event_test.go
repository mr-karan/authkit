package account_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mr-karan/authkit/account"
	"github.com/mr-karan/authkit/accounthttp"
	"github.com/mr-karan/authkit/login"
	"github.com/mr-karan/authkit/ratelimit"
	"github.com/mr-karan/authkit/store/memory"
)

type recorder struct {
	mu     sync.Mutex
	events []account.Event
}

func (r *recorder) add(_ context.Context, e account.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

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
	var all []account.Event
	var secrets []string
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	s, err := account.New(account.Config{
		Store:      memory.NewAccounts(),
		Origin:     origin,
		CookieName: "test",
		Passwords:  true,
		Mailer:     box,
		Roles:      map[string][]string{"member": {"view"}, "admin": {"view", "edit"}},
		OnEvent:    func(ctx context.Context, e account.Event) { all = append(all, e); rec.add(ctx, e) },
		Now:        func() time.Time { return now },
	})
	check(t, err)
	web := newWeb(t, accounthttp.Config{Accounts: s})
	h := web.Routes()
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
	check(t, s.RequestReset(ctx, "person@example.org"))
	raw = box.read(t, "Reset your password")
	secrets = append(secrets, raw)
	check(t, s.ResetPassword(ctx, raw, password()))
	box.read(t, "Password changed")
	rec.expect(t, now, "invited//invite/pat", "password_set//invite/pat", "password_set//reset/pat")

	check(t, s.ProvisionOIDC(ctx, "sam", "sam@example.org", "member", oidcID("s-1")))
	w := httptest.NewRecorder()
	check(t, s.SignInOIDC(w, get(nil), login.Identity{Issuer: "https://idp.example", Subject: "s-1"}))
	cookie(w.Result().Cookies()[0])
	expectRefused(t, s.SignInOIDC(httptest.NewRecorder(), get(nil), login.Identity{Issuer: "https://idp.example", Subject: "s-9"}), account.ReasonNotProvisioned)
	rec.expect(t, now, "created/oidc/provisioned/sam", "login/oidc//sam", "login_failed/oidc/not_provisioned/")
	if e := all[len(all)-1]; e.Issuer != "https://idp.example" || e.Subject != "s-9" {
		t.Fatalf("refused OIDC event %+v", e)
	}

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

type blockingHasher struct {
	inner    account.PasswordHasher
	onVerify func(context.Context) (bool, error, bool)
}

func (b *blockingHasher) Hash(ctx context.Context, password string) (string, error) {
	return b.inner.Hash(ctx, password)
}

func (b *blockingHasher) Verify(ctx context.Context, password, encoded string) (bool, error) {
	if b.onVerify != nil {
		if ok, err, handled := b.onVerify(ctx); handled {
			return ok, err
		}
	}
	return b.inner.Verify(ctx, password, encoded)
}

type cancelStore struct {
	*memory.Accounts
	onTx  func(context.Context) error
	onGet func(context.Context, account.Lookup)
}

func (c *cancelStore) Get(ctx context.Context, by account.Lookup) (account.StoredUser, error) {
	if c.onGet != nil {
		c.onGet(ctx, by)
	}
	return c.Accounts.Get(ctx, by)
}

func (c *cancelStore) Tx(ctx context.Context, fn func(account.AccountTx) error) error {
	if c.onTx != nil {
		if err := c.onTx(ctx); err != nil {
			return err
		}
	}
	return c.Accounts.Tx(ctx, fn)
}

type countingLimiter struct {
	inner   ratelimit.Limiter
	allowed atomic.Int64
	denied  atomic.Int64
	errored atomic.Int64
}

func (l *countingLimiter) Allow(ctx context.Context, key string, limit int, window time.Duration) (bool, time.Duration, error) {
	ok, retry, err := l.inner.Allow(ctx, key, limit, window)
	switch {
	case err != nil:
		l.errored.Add(1)
	case ok:
		l.allowed.Add(1)
	default:
		l.denied.Add(1)
	}
	return ok, retry, err
}

func TestLoginFailedContextEndedReportsUnavailable(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	fastHasher, err := account.NewArgon2id(account.Argon2idConfig{Memory: 64, Iterations: 1})
	check(t, err)
	pw := "synthetic-valid-password"

	newSvc := func(t *testing.T, st account.Store, sessions account.SessionStore, hasher account.PasswordHasher) (*account.Service, *recorder) {
		t.Helper()
		rec := &recorder{}
		svc, err := account.New(account.Config{
			Store:      st,
			Sessions:   sessions,
			Origin:     origin,
			CookieName: "test",
			Passwords:  true,
			Hasher:     hasher,
			Roles:      map[string][]string{"member": {"view"}},
			OnEvent:    rec.add,
			Now:        func() time.Time { return now },
		})
		check(t, err)
		return svc, rec
	}

	t.Run("password_hash_wait_canceled_and_deadline", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
		}{
			{name: "canceled", err: context.Canceled},
			{name: "deadline_exceeded", err: context.DeadlineExceeded},
		} {
			t.Run(tc.name, func(t *testing.T) {
				st := memory.NewAccounts()
				bh := &blockingHasher{
					inner: fastHasher,
					onVerify: func(context.Context) (bool, error, bool) {
						return false, tc.err, true
					},
				}
				svc, rec := newSvc(t, st, nil, bh)
				_, err := svc.CreateLocal(t.Context(), "alice", "alice@example.org", "member", pw)
				check(t, err)
				rec.take(t, now)

				err = svc.SignInPassword(httptest.NewRecorder(), get(nil), "alice", pw)
				if !errors.Is(err, tc.err) || errors.Is(err, account.ErrDenied) {
					t.Fatalf("SignInPassword err = %v, want %v (not ErrDenied)", err, tc.err)
				}
				rec.expect(t, now, "login_failed/password/unavailable/")
			})
		}

		t.Run("real_argon2id_canceled", func(t *testing.T) {
			st := memory.NewAccounts()
			realHasher, err := account.NewArgon2id(account.Argon2idConfig{Memory: 64, Iterations: 1, MaxConcurrent: 1, MaxQueue: 2})
			check(t, err)
			svc, rec := newSvc(t, st, nil, realHasher)
			_, err = svc.CreateLocal(t.Context(), "alice", "alice@example.org", "member", pw)
			check(t, err)
			rec.take(t, now)

			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			req := get(nil).WithContext(ctx)
			err = svc.SignInPassword(httptest.NewRecorder(), req, "alice", pw)
			if !errors.Is(err, context.Canceled) || errors.Is(err, account.ErrDenied) {
				t.Fatalf("SignInPassword real hasher err = %v, want context.Canceled", err)
			}
			rec.expect(t, now, "login_failed/password/unavailable/")
		})
	})

	t.Run("password_tx_canceled_after_verify", func(t *testing.T) {
		base := memory.NewAccounts()
		st := &cancelStore{Accounts: base}
		svc, rec := newSvc(t, st, nil, fastHasher)
		_, err := svc.CreateLocal(t.Context(), "alice", "alice@example.org", "member", pw)
		check(t, err)
		rec.take(t, now)

		st.onTx = func(context.Context) error { return context.Canceled }
		err = svc.SignInPassword(httptest.NewRecorder(), get(nil), "alice", pw)
		if !errors.Is(err, context.Canceled) || errors.Is(err, account.ErrDenied) {
			t.Fatalf("SignInPassword tx cancel err = %v, want context.Canceled", err)
		}
		rec.expect(t, now, "login_failed/password/unavailable/alice")
	})

	t.Run("http_login_midflight_cancel_and_precanceled", func(t *testing.T) {
		base := memory.NewAccounts()
		started := make(chan struct{})
		bh := &blockingHasher{
			inner: fastHasher,
			onVerify: func(ctx context.Context) (bool, error, bool) {
				select {
				case <-started:
				default:
					close(started)
				}
				<-ctx.Done()
				return false, ctx.Err(), true
			},
		}
		svc, rec := newSvc(t, base, nil, bh)
		_, err := svc.CreateLocal(t.Context(), "alice", "alice@example.org", "member", pw)
		check(t, err)
		rec.take(t, now)

		memLim, err := ratelimit.NewMemory(ratelimit.MemoryConfig{Now: func() time.Time { return now }})
		check(t, err)
		lim := &countingLimiter{inner: memLim}
		web := newWeb(t, accounthttp.Config{
			Accounts: svc,
			Limits: accounthttp.RateLimits{
				Limiter:          lim,
				UsernameLimiter:  lim,
				FormPerClient:    2,
				LoginPerUsername: 2,
			},
		})
		h := web.Routes()

		// Mid-flight cancel while waiting in Verify.
		midCtx, cancelMid := context.WithCancel(t.Context())
		req := httptest.NewRequestWithContext(midCtx, "POST", origin+"/auth/login",
			strings.NewReader(url.Values{"username": {"alice"}, "password": {pw}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		done := make(chan struct{})
		go func() {
			defer close(done)
			h.ServeHTTP(w, req)
		}()
		<-started
		cancelMid()
		<-done
		if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "Account service unavailable") {
			t.Fatalf("mid-flight cancel HTTP got %d %q, want 503 Account service unavailable", w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "Credentials") {
			t.Fatalf("mid-flight cancel leaked credentials message: %q", w.Body.String())
		}
		rec.expect(t, now, "login_failed/password/unavailable/")
		if got := lim.allowed.Load(); got != 2 {
			t.Fatalf("mid-flight cancel limiter allowed = %d, want 2 (form + username counted before verify)", got)
		}

		// Pre-canceled request before Allow must not increment the limiter.
		preCtx, cancelPre := context.WithCancel(t.Context())
		cancelPre()
		preReq := httptest.NewRequestWithContext(preCtx, "POST", origin+"/auth/login",
			strings.NewReader(url.Values{"username": {"alice"}, "password": {pw}}.Encode()))
		preReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		preReq.Header.Set("Origin", origin)
		preW := httptest.NewRecorder()
		h.ServeHTTP(preW, preReq)
		if preW.Code != http.StatusServiceUnavailable || !strings.Contains(preW.Body.String(), "Account service unavailable") {
			t.Fatalf("pre-canceled HTTP got %d %q, want 503 Account service unavailable", preW.Code, preW.Body.String())
		}
		rec.expect(t, now, "login_failed/password/unavailable/")
		if lim.allowed.Load() != 2 || lim.errored.Load() != 1 {
			t.Fatalf("pre-canceled limiter counts allowed=%d errored=%d, want allowed=2 errored=1", lim.allowed.Load(), lim.errored.Load())
		}

		// Remaining live slot (1 left out of 2) must still succeed.
		bh.onVerify = nil
		post(t, h, "/auth/login", url.Values{"username": {"alice"}, "password": {pw}}, nil, http.StatusSeeOther)
		rec.expect(t, now, "login/password//alice")
	})

	t.Run("sso_tx_canceled_and_deadline", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
		}{
			{name: "canceled", err: context.Canceled},
			{name: "deadline_exceeded", err: context.DeadlineExceeded},
		} {
			t.Run(tc.name, func(t *testing.T) {
				base := memory.NewAccounts()
				st := &cancelStore{Accounts: base}
				svc, rec := newSvc(t, st, nil, fastHasher)
				check(t, svc.ProvisionOIDC(t.Context(), "sam", "sam@example.org", "member", oidcID("s-1")))
				rec.take(t, now)

				st.onTx = func(context.Context) error { return tc.err }
				id := login.Identity{Issuer: "https://idp.example", Subject: "s-1"}

				err := svc.SignInOIDC(httptest.NewRecorder(), get(nil), id)
				if !errors.Is(err, tc.err) || errors.Is(err, account.ErrDenied) {
					t.Fatalf("SignInOIDC err = %v, want %v (not ErrDenied)", err, tc.err)
				}
				rec.expect(t, now, "login_failed/oidc/unavailable/")

				admit := svc.AdmitOIDC(func(context.Context, login.Identity) (account.Admission, error) {
					return account.Admission{Username: "sam", Email: "sam@example.org", Role: "member"}, nil
				})
				err = admit(httptest.NewRecorder(), get(nil), id)
				if !errors.Is(err, tc.err) || errors.Is(err, account.ErrDenied) {
					t.Fatalf("AdmitOIDC err = %v, want %v (not ErrDenied)", err, tc.err)
				}
				rec.expect(t, now, "login_failed/oidc/unavailable/")
			})
		}
	})

	t.Run("non_regressions", func(t *testing.T) {
		base := memory.NewAccounts()
		st := &cancelStore{Accounts: base}
		svc, rec := newSvc(t, st, nil, fastHasher)
		web := newWeb(t, accounthttp.Config{Accounts: svc})
		h := web.Routes()

		aliceID, err := svc.CreateLocal(t.Context(), "alice", "alice@example.org", "member", pw)
		check(t, err)
		check(t, svc.ProvisionOIDC(t.Context(), "sam", "sam@example.org", "member", oidcID("s-1")))
		rec.take(t, now)

		// Wrong password via HTTP and direct call.
		w := post(t, h, "/auth/login", url.Values{"username": {"alice"}, "password": {"wrong-password"}}, nil, http.StatusUnauthorized)
		if !strings.Contains(w.Body.String(), "Credentials or link not accepted") {
			t.Fatalf("wrong password body = %q", w.Body.String())
		}
		rec.expect(t, now, "login_failed/password/credentials/alice")
		expectRefused(t, svc.SignInPassword(httptest.NewRecorder(), get(nil), "alice", "wrong-password"), account.ReasonCredentials)
		rec.expect(t, now, "login_failed/password/credentials/alice")

		// Disabled accounts on password and SSO.
		check(t, svc.Disable(t.Context(), aliceID))
		samID, err := svc.LookupID(t.Context(), "sam")
		check(t, err)
		check(t, svc.Disable(t.Context(), samID))
		rec.take(t, now)

		post(t, h, "/auth/login", url.Values{"username": {"alice"}, "password": {pw}}, nil, http.StatusUnauthorized)
		rec.expect(t, now, "login_failed/password/credentials/")
		ssoID := login.Identity{Issuer: "https://idp.example", Subject: "s-1"}
		expectRefused(t, svc.SignInOIDC(httptest.NewRecorder(), get(nil), ssoID), account.ReasonDisabled)
		rec.expect(t, now, "login_failed/oidc/disabled/sam")
		admit := svc.AdmitOIDC(func(context.Context, login.Identity) (account.Admission, error) {
			return account.Admission{Username: "sam", Email: "sam@example.org", Role: "member"}, nil
		})
		expectRefused(t, admit(httptest.NewRecorder(), get(nil), ssoID), account.ReasonDisabled)
		rec.expect(t, now, "login_failed/oidc/disabled/sam")

		// Changed account on password (revision bumped between verify and start).
		check(t, svc.Enable(t.Context(), aliceID))
		rec.take(t, now)
		st.onTx = func(ctx context.Context) error {
			st.onTx = nil
			return base.Tx(ctx, func(tx account.AccountTx) error {
				u, err := tx.Get(ctx, account.Lookup{ID: aliceID})
				if err != nil {
					return err
				}
				u.Revision++
				return tx.Update(ctx, u)
			})
		}
		expectRefused(t, svc.SignInPassword(httptest.NewRecorder(), get(nil), "alice", pw), account.ReasonCredentials)
		rec.expect(t, now, "login_failed/password/changed/alice")

		// Changed account on SSO (split-store revision bumped before recheck).
		splitBase := memory.NewAccounts()
		splitSt := &cancelStore{Accounts: splitBase}
		splitSvc, splitRec := newSvc(t, splitSt, memory.NewSessions(), fastHasher)
		check(t, splitSvc.ProvisionOIDC(t.Context(), "sam", "sam@example.org", "member", oidcID("s-1")))
		splitSamID, err := splitSvc.LookupID(t.Context(), "sam")
		check(t, err)
		splitRec.take(t, now)
		splitSt.onGet = func(ctx context.Context, by account.Lookup) {
			if by.ID != splitSamID {
				return
			}
			splitSt.onGet = nil
			_ = splitBase.Tx(ctx, func(tx account.AccountTx) error {
				u, err := tx.Get(ctx, account.Lookup{ID: splitSamID})
				if err != nil {
					return err
				}
				u.Revision++
				return tx.Update(ctx, u)
			})
		}
		expectRefused(t, splitSvc.SignInOIDC(httptest.NewRecorder(), get(nil), ssoID), account.ReasonChanged)
		splitRec.expect(t, now, "login_failed/oidc/changed/sam")
	})
}
