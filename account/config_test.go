package account

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mr-karan/authkit/login"
)

type stubStore struct {
	users       map[string]StoredUser
	sessions    map[string]Session
	beforeTx    func()
	commitErr   error
	authReads   int
	noSessionTx bool
}

func newStub() *stubStore {
	return &stubStore{users: map[string]StoredUser{}, sessions: map[string]Session{}}
}

func (s *stubStore) Tx(ctx context.Context, fn func(AccountTx) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.beforeTx != nil {
		before := s.beforeTx
		s.beforeTx = nil
		before()
	}
	tx := &stubStore{users: maps.Clone(s.users), sessions: maps.Clone(s.sessions)}
	var accountTx AccountTx = tx
	if s.noSessionTx {
		accountTx = struct{ AccountTx }{tx}
	}
	if err := fn(accountTx); err != nil {
		return err
	}
	if s.commitErr != nil {
		err := s.commitErr
		s.commitErr = nil
		return err
	}
	s.users, s.sessions = tx.users, tx.sessions
	return nil
}

func (s *stubStore) Get(ctx context.Context, by Lookup) (StoredUser, error) {
	if err := ctx.Err(); err != nil {
		return StoredUser{}, err
	}
	for _, u := range s.users {
		if by.ID == u.ID || by.Username == u.Username || (by.Email != "" && by.Email == u.Email) ||
			(by.Issuer != "" && by.Issuer == u.Issuer && by.Subject == u.Subject) ||
			(by.LinkDigest != "" && by.LinkDigest == u.Link.Digest) {
			return u, nil
		}
	}
	return StoredUser{}, ErrNotFound
}

func (s *stubStore) Create(_ context.Context, u StoredUser) error {
	for _, existing := range s.users {
		if existing.Username == u.Username || (u.Email != "" && existing.Email == u.Email) {
			return ErrConflict
		}
	}
	s.users[u.ID] = u
	return nil
}

func (s *stubStore) Update(_ context.Context, u StoredUser) error {
	s.users[u.ID] = u
	return nil
}

func (s *stubStore) List(context.Context) ([]StoredUser, error) { return nil, nil }

func (s *stubStore) Delete(_ context.Context, id string) error {
	for _, sess := range s.sessions {
		if sess.UserID == id {
			return errors.New("session still references account")
		}
	}
	delete(s.users, id)
	return nil
}

func (s *stubStore) PurgeLinks(_ context.Context, now time.Time) error {
	for id, u := range s.users {
		if !u.Link.Expires.After(now) {
			u.Link = PendingLink{}
			s.users[id] = u
		}
	}
	return nil
}

func (s *stubStore) CreateSession(_ context.Context, sess Session) error {
	s.sessions[sess.Digest] = sess
	return nil
}

func (s *stubStore) GetSession(_ context.Context, digest string, now time.Time) (Session, error) {
	sess, ok := s.sessions[digest]
	if !ok || !sess.Expires.After(now) {
		return Session{}, ErrNotFound
	}
	return sess, nil
}

func (s *stubStore) DeleteSession(_ context.Context, digest string) (string, error) {
	sess, ok := s.sessions[digest]
	if !ok {
		return "", ErrNotFound
	}
	delete(s.sessions, digest)
	return sess.UserID, nil
}

func (s *stubStore) DeleteUserSessions(_ context.Context, userID string) error {
	for d, sess := range s.sessions {
		if sess.UserID == userID {
			delete(s.sessions, d)
		}
	}
	return nil
}

func (s *stubStore) PurgeSessions(context.Context, time.Time) error { return nil }

func (s *stubStore) PurgeStaleSessions(_ context.Context, now time.Time) error {
	for key, sess := range s.sessions {
		if !sess.Expires.After(now) || s.users[sess.UserID].Revision != sess.Revision {
			delete(s.sessions, key)
		}
	}
	return nil
}

func (s *stubStore) AuthenticateSession(ctx context.Context, key string, now time.Time) (StoredUser, error) {
	s.authReads++
	sess, err := s.GetSession(ctx, key, now)
	if err != nil {
		return StoredUser{}, err
	}
	u, err := s.Get(ctx, Lookup{ID: sess.UserID})
	if err != nil {
		return StoredUser{}, err
	}
	if u.Disabled || u.Revision != sess.Revision {
		return StoredUser{}, ErrNotFound
	}
	return u, nil
}

func TestDevelopmentOrigins(t *testing.T) {
	st := newStub()
	roles := map[string][]string{"member": {}}
	for _, o := range []string{"http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080", "http://localhost"} {
		if _, err := New(Config{Store: st, Origin: o, CookieName: "app", Roles: roles}); err == nil {
			t.Fatalf("%s accepted without Development", o)
		}
		s, err := New(Config{Store: st, Origin: o, CookieName: "app", Roles: roles, Development: true})
		if err != nil {
			t.Fatalf("%s refused: %v", o, err)
		}
		if s.cookie != "dev-app" || s.secure {
			t.Fatalf("%s: cookie %q secure %v", o, s.cookie, s.secure)
		}
	}
	for _, o := range []string{"http://example.org", "http://127.0.0.2:8080", "http://localhost.example.org", "http://[::2]:8080", "http://LOCALHOST:8080", "http://localhost:80"} {
		if _, err := New(Config{Store: st, Origin: o, CookieName: "app", Roles: roles, Development: true}); err == nil {
			t.Fatalf("%s accepted", o)
		}
	}
}

func TestSessionLifetime(t *testing.T) {
	const origin = "https://app.example"
	st := newStub()
	roles := map[string][]string{"member": {}}
	for _, bad := range []time.Duration{-time.Hour, time.Second, 31 * 24 * time.Hour} {
		if _, err := New(Config{Store: st, Origin: origin, CookieName: "app", Roles: roles, SessionLifetime: bad}); err == nil {
			t.Fatalf("lifetime %v accepted", bad)
		}
	}
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	s, err := New(Config{Store: st, Origin: origin, CookieName: "app", Roles: roles, SessionLifetime: time.Hour, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ProvisionOIDC(t.Context(), "sam", "sam@example.org", "member", login.ExternalID{Issuer: "https://idp.example", Subject: "s-1"}); err != nil {
		t.Fatal(err)
	}
	id := login.Identity{Issuer: "https://idp.example", Subject: "s-1"}
	req := httptest.NewRequest("GET", origin+"/", nil)
	w := httptest.NewRecorder()
	if err := s.SignInOIDC(w, req, id); err != nil {
		t.Fatal(err)
	}
	ck := w.Result().Cookies()[0]
	if ck.MaxAge != 3600 {
		t.Fatalf("cookie MaxAge %d, want 3600", ck.MaxAge)
	}
	req.AddCookie(ck)
	now = now.Add(59 * time.Minute)
	if _, err := s.Authenticate(req); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	if _, err := s.Authenticate(req); err != ErrDenied {
		t.Fatal("session outlived its lifetime")
	}

	def, err := New(Config{Store: st, Origin: origin, CookieName: "app", Roles: roles})
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	if err := def.SignInOIDC(w, httptest.NewRequest("GET", origin+"/", nil), id); err != nil {
		t.Fatal(err)
	}
	if got := w.Result().Cookies()[0].MaxAge; got != 8*3600 {
		t.Fatalf("default MaxAge %d, want 8h", got)
	}
}

func TestOIDCPreservesConcurrentRoleChange(t *testing.T) {
	const origin = "https://app.example"
	roles := map[string][]string{"admin": {"all"}, "member": {"view"}}
	id := login.Identity{Issuer: "https://idp.example", Subject: "s-1"}

	for _, tc := range []struct {
		name string
		run  func(*Service, *httptest.ResponseRecorder) error
	}{
		{
			name: "SignInOIDC",
			run: func(s *Service, w *httptest.ResponseRecorder) error {
				return s.SignInOIDC(w, httptest.NewRequest("GET", origin+"/", nil), id)
			},
		},
		{
			name: "AdmitOIDCEmptyRole",
			run: func(s *Service, w *httptest.ResponseRecorder) error {
				hook := s.AdmitOIDC(func(context.Context, login.Identity) (Admission, error) {
					return Admission{Email: "bob@example.org", Groups: []string{"ops"}}, nil
				})
				return hook(w, httptest.NewRequest("GET", origin+"/", nil), id)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			st := newStub()
			s, err := New(Config{Store: st, Origin: origin, CookieName: "test", Roles: roles})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.ProvisionOIDC(ctx, "bob", "bob@example.org", "admin", id.ExternalID()); err != nil {
				t.Fatal(err)
			}
			uid, err := s.LookupID(ctx, "bob")
			if err != nil {
				t.Fatal(err)
			}
			// Simulate a role change just before sign-in acquires the account.
			st.beforeTx = func() {
				if err := s.SetRole(ctx, uid, "member"); err != nil {
					t.Error(err)
				}
			}
			w := httptest.NewRecorder()
			if err := tc.run(s, w); err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest("GET", origin+"/", nil)
			req.AddCookie(w.Result().Cookies()[0])
			u, err := s.Authenticate(req)
			if err != nil {
				t.Fatal(err)
			}
			if u.Role != "member" {
				t.Fatalf("concurrent role change lost: got %q, want member", u.Role)
			}
		})
	}
}

func TestRefusedErrorChangedAndUnknownRole(t *testing.T) {
	const origin = "https://app.example"
	ctx := t.Context()
	roles := map[string][]string{"member": {"view"}}
	id := login.Identity{Issuer: "https://idp.example", Subject: "s-1"}

	var events []Event
	st := newStub()
	s, err := New(Config{
		Store:      st,
		Origin:     origin,
		CookieName: "test",
		Passwords:  true,
		Roles:      roles,
		OnEvent:    func(_ context.Context, e Event) { events = append(events, e) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ProvisionOIDC(ctx, "bob", "", "member", id.ExternalID()); err != nil {
		t.Fatal(err)
	}
	st.commitErr = ErrNotFound
	err = s.SignInOIDC(httptest.NewRecorder(), httptest.NewRequest("GET", origin+"/", nil), id)
	var re *RefusedError
	if !errors.Is(err, ErrDenied) || !errors.As(err, &re) || re.Reason != ReasonChanged || re.Error() != ErrDenied.Error() {
		t.Fatalf("SignInOIDC race got %v, want RefusedError{Reason: %q} with generic Error()", err, ReasonChanged)
	}

	uid, err := s.CreateLocal(ctx, "alice", "alice@example.org", "member", "long-enough-password-1")
	if err != nil {
		t.Fatal(err)
	}
	st.beforeTx = func() {
		if err := s.RevokeAll(ctx, uid); err != nil {
			t.Error(err)
		}
	}
	err = s.SignInPassword(httptest.NewRecorder(), httptest.NewRequest("POST", origin+"/", nil), "alice", "long-enough-password-1")
	if !errors.As(err, &re) || re.Reason != ReasonCredentials || events[len(events)-1].Reason != ReasonChanged {
		t.Fatalf("revocation during verification got %v, events %v", err, events)
	}
	u := st.users[uid]
	u.Role = "retired"
	st.users[uid] = u
	events = nil
	err = s.SignInPassword(httptest.NewRecorder(), httptest.NewRequest("GET", origin+"/", nil), "alice", "long-enough-password-1")
	re = nil
	if !errors.Is(err, ErrDenied) || !errors.As(err, &re) || re.Reason != ReasonCredentials || re.Error() != ErrDenied.Error() {
		t.Fatalf("SignInPassword unknown role got %v, want RefusedError{Reason: %q} with generic Error()", err, ReasonCredentials)
	}
	if len(events) != 1 || events[0].Kind != EventLoginFailed || events[0].Reason != ReasonUnknownRole {
		t.Fatalf("SignInPassword unknown role events = %+v, want single %s/%s", events, EventLoginFailed, ReasonUnknownRole)
	}
	var nilErr *RefusedError
	if nilErr.Error() != ErrDenied.Error() || !errors.Is(nilErr, ErrDenied) {
		t.Fatalf("nil RefusedError got Error()=%q Is(ErrDenied)=%v", nilErr.Error(), errors.Is(nilErr, ErrDenied))
	}
}

func TestOptionalRolesAndSessionCapabilities(t *testing.T) {
	const origin = "https://app.example"
	ctx := t.Context()
	for _, mode := range []string{"combined", "fallback", "explicit", "split"} {
		t.Run(mode, func(t *testing.T) {
			st := newStub()
			sessions := st
			cfg := Config{Store: st, Origin: origin, CookieName: "test"}
			switch mode {
			case "fallback":
				st.noSessionTx = true
			case "explicit":
				cfg.Sessions = st
			case "split":
				sessions = newStub()
				cfg.Sessions = sessions
			}
			s, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if s.HasRoles() || s.HasRole("member") || s.HasAction("read") {
				t.Fatal("unexpected grants")
			}
			id := login.Identity{Issuer: "https://idp.example", Subject: "s-1"}
			hook := s.AdmitOIDC(func(context.Context, login.Identity) (Admission, error) {
				return Admission{Username: "sam", Create: true, Groups: []string{"private-group"}, Email: "sam@example.org"}, nil
			})
			w := httptest.NewRecorder()
			r := httptest.NewRequest("GET", origin+"/", nil)
			if err := hook(w, r, id); err != nil {
				t.Fatal(err)
			}
			r.AddCookie(w.Result().Cookies()[0])
			u, err := s.Authenticate(r)
			if err != nil || u.Role != "" || u.Can("read") || len(sessions.sessions) != 1 {
				t.Fatalf("nil roles: %v, role %q", err, u.Role)
			}
			if value := u.LogValue().String(); strings.Contains(value, u.Email) || strings.Contains(value, u.Groups[0]) {
				t.Fatal("user log value contains email or groups")
			}
			if (st.authReads == 1) != (cfg.Sessions == nil) {
				t.Fatal("wrong authentication path")
			}
			if err := s.SetRole(ctx, u.ID, "bad role"); !errors.Is(err, ErrDenied) {
				t.Fatal("accepted malformed role")
			}
			if err := s.SetRole(ctx, u.ID, "external"); err != nil {
				t.Fatal(err)
			}
			if err := s.RevokeAll(ctx, u.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Authenticate(r); !errors.Is(err, ErrDenied) {
				t.Fatal("revoked session accepted")
			}
			if err := s.Purge(ctx); err != nil {
				t.Fatal(err)
			}
			if (len(sessions.sessions) == 0) != (mode == "combined") {
				t.Fatal("wrong purge path")
			}
		})
	}
}

func TestAtomicSessionRollback(t *testing.T) {
	const origin = "https://app.example"
	st := newStub()
	var events []Event
	s, err := New(Config{Store: st, Origin: origin, CookieName: "test", Roles: map[string][]string{"member": {}},
		OnEvent: func(_ context.Context, e Event) { events = append(events, e) },
	})
	if err != nil {
		t.Fatal(err)
	}
	id := login.Identity{Issuer: "https://idp.example", Subject: "s-1"}
	var admissions int
	hook := s.AdmitOIDC(func(context.Context, login.Identity) (Admission, error) {
		admissions++
		return Admission{Username: "sam", Role: "member", Create: true, Groups: []string{"ops"}}, nil
	})
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", origin+"/", nil)
	st.commitErr = errors.New("commit failed")
	if err := hook(w, r, id); err != ErrUnavailable || len(w.Result().Cookies()) != 0 || len(events) != 1 || events[0].Kind != EventLoginFailed {
		t.Fatal("failed commit leaked a cookie or success event")
	}
	// A creation conflict retries the whole transaction exactly once.
	st.commitErr, events = ErrConflict, nil
	w = httptest.NewRecorder()
	if err := hook(w, r, id); err != nil {
		t.Fatal(err)
	}
	if admissions != 2 || len(events) != 2 || events[0].Kind != EventCreated || events[1].Kind != EventLogin {
		t.Fatalf("got %d admissions and events %v", admissions, events)
	}
	collision := login.Identity{Issuer: id.Issuer, Subject: "s-3"}
	if err := hook(httptest.NewRecorder(), r, collision); err != ErrConflict || events[len(events)-1].Reason != ReasonConflict {
		t.Fatalf("username collision got %v, events %v", err, events)
	}
	r.AddCookie(w.Result().Cookies()[0])
	u, err := s.Authenticate(r)
	if err != nil {
		t.Fatal(err)
	}

	other := login.Identity{Issuer: id.Issuer, Subject: "s-2"}
	st.users["other"] = StoredUser{ID: "other", Username: "other", Role: "retired", Issuer: other.Issuer, Subject: other.Subject, Groups: []string{"old"}}
	var re *RefusedError
	err = s.SignInOIDC(httptest.NewRecorder(), r, other)
	if !errors.As(err, &re) || re.Reason != ReasonUnknownRole || len(st.users["other"].Groups) != 1 {
		t.Fatal("unknown role changed the account")
	}
	st.commitErr = errors.New("application foreign key")
	if err := s.Delete(t.Context(), u.ID); err != ErrUnavailable {
		t.Fatalf("delete got %v", err)
	}
	if _, err := s.Authenticate(r); err != nil {
		t.Fatalf("session lost after rollback: %v", err)
	}
	if err := s.Delete(t.Context(), u.ID); err != nil || len(st.sessions) != 0 {
		t.Fatalf("delete failed: %v", err)
	}
}

type changingSessions struct {
	*stubStore
	afterCreate func()
}

func (s changingSessions) CreateSession(ctx context.Context, sess Session) error {
	if err := s.stubStore.CreateSession(ctx, sess); err != nil {
		return err
	}
	s.afterCreate()
	return nil
}

func TestSplitSessionRechecksAfterWrite(t *testing.T) {
	st, sessions := newStub(), newStub()
	id := login.Identity{Issuer: "https://idp.example", Subject: "s-1"}
	st.users["sam"] = StoredUser{ID: "sam", Username: "sam", Revision: 1, Issuer: id.Issuer, Subject: id.Subject}
	s, err := New(Config{Store: st, Origin: "https://app.example", CookieName: "test",
		Sessions: changingSessions{sessions, func() {
			u := st.users["sam"]
			u.Revision++
			st.users[u.ID] = u
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	err = s.SignInOIDC(w, httptest.NewRequest("GET", "/", nil), id)
	var re *RefusedError
	if !errors.As(err, &re) || re.Reason != ReasonChanged || len(w.Result().Cookies()) != 0 || len(sessions.sessions) != 0 {
		t.Fatal("stale session survived split-store revocation")
	}
}

type testMailer func(context.Context, Message) error

func (send testMailer) Send(ctx context.Context, m Message) error { return send(ctx, m) }

func TestLinkLifecycleAndDelivery(t *testing.T) {
	ctx := t.Context()
	st := newStub()
	now := time.Now()
	hasher, err := NewArgon2id(Argon2idConfig{Memory: 64, Iterations: 1})
	if err != nil {
		t.Fatal(err)
	}
	var raw string
	var reported error
	var onSend func(context.Context) error
	s, err := New(Config{
		Store: st, Origin: "https://app.example", CookieName: "test", Passwords: true, Hasher: hasher,
		Now:     func() time.Time { return now },
		OnError: func(err error) { reported = err },
		FormatMail: func(d MailData) Message {
			_, raw, _ = strings.Cut(d.Link, "#")
			return Message{To: "invalid@example.org"}
		},
		Mailer: testMailer(func(ctx context.Context, m Message) error {
			if m.To != "sam@example.org" {
				t.Error("formatter redirected mail")
			}
			if onSend != nil {
				return onSend(ctx)
			}
			return nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	const password = "synthetic-password"
	invite := func() error { return s.Invite(ctx, "Sam", "SAM@example.org", "") }
	if err := invite(); err != nil {
		t.Fatal(err)
	}
	id, err := s.LookupID(ctx, "sam")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetRole(ctx, id, "member"); err != ErrDenied {
		t.Fatal("changed pending role")
	}
	if err := s.RequestReset(ctx, "sam@example.org"); err != nil {
		t.Fatal(err)
	}
	if err := s.ResetPassword(ctx, raw, password); err != ErrDenied {
		t.Fatal("reset accepted invitation")
	}
	first := raw
	st.beforeTx = func() {
		if err := invite(); err != nil {
			t.Error(err)
		}
	}
	if err := s.AcceptInvite(ctx, first, password); err != ErrDenied {
		t.Fatal("accepted rotated invite")
	}
	if err := s.AcceptInvite(ctx, raw, password); err != nil {
		t.Fatal(err)
	}
	if err := s.AcceptInvite(ctx, raw, password); err != ErrDenied {
		t.Fatal("invite replay")
	}
	if err := invite(); err != ErrDenied {
		t.Fatal("invited over active user")
	}
	if err := s.RequestReset(ctx, "sam@example.org"); err != nil {
		t.Fatal(err)
	}
	reset := raw
	if err := s.RequestReset(ctx, "sam@example.org"); err != nil || reset != raw {
		t.Fatal("cooldown failed")
	}
	onSend = func(context.Context) error { return errors.New("transport details") }
	if err := s.ResetPassword(ctx, reset, password); err != nil || reported != ErrDelivery {
		t.Fatalf("notice error: %v, report: %v", err, reported)
	}
	if u := st.users[id]; u.Link != (PendingLink{}) || u.Revision != 3 {
		t.Fatal("reset state not committed")
	}
	now = now.Add(time.Hour)
	onSend = func(context.Context) error { panic("mailer failed") }
	if err := s.RequestReset(ctx, "sam@example.org"); err != ErrUnavailable || st.users[id].Link.Digest != "" {
		t.Fatal("panic left a reset link")
	}
	now = now.Add(time.Hour)
	work, cancel := context.WithCancel(ctx)
	defer cancel()
	onSend = func(ctx context.Context) error { cancel(); return ctx.Err() }
	if err := s.RequestReset(work, "sam@example.org"); err != context.Canceled || st.users[id].Link.Digest != "" {
		t.Fatal("cancellation left a reset link")
	}
	now = now.Add(time.Hour)
	onSend = func(context.Context) error {
		onSend = nil
		now = now.Add(time.Hour)
		if err := s.RequestReset(ctx, "sam@example.org"); err != nil {
			t.Error(err)
		}
		return errors.New("late failure")
	}
	if err := s.RequestReset(ctx, "sam@example.org"); err != ErrDelivery {
		t.Fatal(err)
	}
	if err := s.ResetPassword(ctx, raw, password); err != nil {
		t.Fatalf("newer link cleared: %v", err)
	}
}

type failedHasher struct {
	PasswordHasher
	err error
}

func (h failedHasher) Hash(context.Context, string) (string, error) { return "", h.err }

func TestContextErrors(t *testing.T) {
	st := newStub()
	cfg := Config{Store: st, Origin: "https://app.example", CookieName: "test", Passwords: true}
	cause := errors.New("hasher init")
	cfg.Hasher = failedHasher{err: cause}
	if _, err := New(cfg); !errors.Is(err, ErrUnavailable) || !errors.Is(err, cause) {
		t.Fatalf("lost init error: %v", err)
	}
	cfg.Hasher = nil
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []error{context.Canceled, context.DeadlineExceeded} {
		if got := mapStoreError(fmt.Errorf("wrapped: %w", want)); got != want {
			t.Fatalf("mapped %v to %v", want, got)
		}
		ctx, cancel := context.WithCancel(t.Context())
		if want == context.DeadlineExceeded {
			cancel()
			ctx, cancel = context.WithDeadline(t.Context(), time.Time{})
		}
		cancel()
		_, err := s.CreateLocal(ctx, "test", "test@example.org", "", "synthetic-password")
		if err != want {
			t.Fatalf("hash got %v, want %v", err, want)
		}
		r := httptest.NewRequestWithContext(ctx, "GET", "/", nil)
		for _, err := range []error{s.SignInPassword(httptest.NewRecorder(), r, "test", "synthetic-password"), s.Delete(ctx, "id"), s.Purge(ctx)} {
			if err != want {
				t.Fatalf("got %v, want %v", err, want)
			}
		}
	}
}
