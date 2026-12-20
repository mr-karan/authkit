package account

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mr-karan/authkit/login"
)

type stubStore struct {
	users    map[string]StoredUser
	sessions map[string]Session
}

func newStub() *stubStore {
	return &stubStore{users: map[string]StoredUser{}, sessions: map[string]Session{}}
}

func (s *stubStore) Create(_ context.Context, u StoredUser) error {
	s.users[u.ID] = u
	return nil
}
func (s *stubStore) GetByID(_ context.Context, id string) (StoredUser, error) {
	u, ok := s.users[id]
	if !ok {
		return StoredUser{}, ErrNotFound
	}
	return u, nil
}
func (s *stubStore) GetByUsername(_ context.Context, username string) (StoredUser, error) {
	for _, u := range s.users {
		if u.Username == username {
			return u, nil
		}
	}
	return StoredUser{}, ErrNotFound
}
func (s *stubStore) GetByOIDC(_ context.Context, issuer, subject string) (StoredUser, error) {
	for _, u := range s.users {
		if u.Issuer == issuer && u.Subject == subject {
			return u, nil
		}
	}
	return StoredUser{}, ErrNotFound
}
func (s *stubStore) List(context.Context) ([]StoredUser, error) { return nil, nil }
func (s *stubStore) UpdateOIDC(_ context.Context, id string, upd OIDCUpdate) (int64, error) {
	u, ok := s.users[id]
	if !ok {
		return 0, ErrNotFound
	}
	if upd.SetEmail {
		u.Email = upd.Email
	}
	if upd.Role != "" {
		u.Role = upd.Role
	}
	u.Groups = upd.Groups
	s.users[id] = u
	return u.Revision, nil
}
func (s *stubStore) SetRole(_ context.Context, id, role string) (string, error) {
	u, ok := s.users[id]
	if !ok {
		return "", ErrNotFound
	}
	u.Role = role
	s.users[id] = u
	return u.Username, nil
}
func (s *stubStore) SetDisabled(_ context.Context, id string, disabled bool) (string, error) {
	u, ok := s.users[id]
	if !ok {
		return "", ErrNotFound
	}
	u.Disabled = disabled
	if disabled {
		u.Revision++
	}
	s.users[id] = u
	return u.Username, nil
}
func (s *stubStore) BumpRevision(_ context.Context, id string) (string, error) {
	u, ok := s.users[id]
	if !ok {
		return "", ErrNotFound
	}
	u.Revision++
	s.users[id] = u
	return u.Username, nil
}
func (s *stubStore) SetPassword(_ context.Context, id, hash string, expect int64) (string, string, error) {
	u, ok := s.users[id]
	if !ok {
		return "", "", ErrNotFound
	}
	if expect > 0 && u.Revision != expect {
		return "", "", ErrNotFound
	}
	u.PasswordHash = hash
	u.Revision++
	s.users[id] = u
	return u.Username, u.Email, nil
}
func (s *stubStore) Delete(_ context.Context, id string) (string, error) {
	u, ok := s.users[id]
	if !ok {
		return "", ErrNotFound
	}
	delete(s.users, id)
	return u.Username, nil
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
	id, err := s.LookupID(t.Context(), "sam")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", origin+"/", nil)
	w := httptest.NewRecorder()
	if err := s.start(w, req, credential{id: id, revision: 1}, &Event{}); err != nil {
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
	if err := def.start(w, httptest.NewRequest("GET", origin+"/", nil), credential{id: id, revision: 1}, &Event{}); err != nil {
		t.Fatal(err)
	}
	if got := w.Result().Cookies()[0].MaxAge; got != 8*3600 {
		t.Fatalf("default MaxAge %d, want 8h", got)
	}
}

func TestSignInRace(t *testing.T) {
	const origin = "https://app.example"
	ctx := t.Context()
	st := newStub()
	s, err := New(Config{Store: st, Origin: origin, CookieName: "test", Passwords: true, Roles: map[string][]string{"member": {"view"}}})
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.CreateLocal(ctx, "alice", "alice@example.org", "member", "long-enough-password-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeAll(ctx, id); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	e := Event{Method: "password", Reason: ReasonCredentials}
	if err := s.start(w, httptest.NewRequest("GET", origin+"/", nil), credential{id: id, revision: 1}, &e); err != ErrDenied || e.Reason != ReasonChanged {
		t.Fatalf("stale revision: %v, reason %q", err, e.Reason)
	}
	u := st.users[id]
	u.Role = "retired"
	st.users[id] = u
	e = Event{Method: "password", Reason: ReasonCredentials}
	if err := s.start(w, httptest.NewRequest("GET", origin+"/", nil), credential{id: id, revision: 2}, &e); err != ErrDenied || e.Reason != ReasonUnknownRole {
		t.Fatalf("unknown role: %v, reason %q", err, e.Reason)
	}
	if len(w.Result().Cookies()) != 0 {
		t.Fatal("refused sign-in set a cookie")
	}
}

type roleRaceStore struct {
	*stubStore
	onGetByOIDC func(ctx context.Context, id string)
}

func (r *roleRaceStore) GetByOIDC(ctx context.Context, issuer, subject string) (StoredUser, error) {
	u, err := r.stubStore.GetByOIDC(ctx, issuer, subject)
	if err == nil && r.onGetByOIDC != nil {
		r.onGetByOIDC(ctx, u.ID)
	}
	return u, err
}

func (r *roleRaceStore) AuthenticateSession(ctx context.Context, digest string, now time.Time) (StoredUser, error) {
	sess, err := r.GetSession(ctx, digest, now)
	if err != nil {
		return StoredUser{}, err
	}
	u, err := r.GetByID(ctx, sess.UserID)
	if err != nil || u.Disabled || u.Revision != sess.Revision {
		return StoredUser{}, ErrNotFound
	}
	return u, nil
}

func (r *roleRaceStore) StartSession(ctx context.Context, s Session, replaceDigest string, allowRole func(string) bool) (StoredUser, error) {
	u, err := r.GetByID(ctx, s.UserID)
	if err != nil || u.Disabled || u.Revision != s.Revision {
		return StoredUser{}, ErrNotFound
	}
	if allowRole != nil && !allowRole(u.Role) {
		return StoredUser{}, ErrDenied
	}
	if err := r.CreateSession(ctx, s); err != nil {
		return StoredUser{}, err
	}
	if replaceDigest != "" && replaceDigest != s.Digest {
		_, _ = r.DeleteSession(ctx, replaceDigest)
	}
	return u, nil
}

func (r *roleRaceStore) PurgeStaleSessions(ctx context.Context, now time.Time) error {
	return r.PurgeSessions(ctx, now)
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
			st := &roleRaceStore{stubStore: newStub()}
			s, err := New(Config{Store: st, Origin: origin, CookieName: "test", Roles: roles})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.ProvisionOIDC(ctx, "bob", "bob@example.org", "admin", id.ExternalID()); err != nil {
				t.Fatal(err)
			}
			// Simulate an admin demoting bob between GetByOIDC and UpdateOIDC.
			st.onGetByOIDC = func(ctx context.Context, uid string) {
				if _, err := st.SetRole(ctx, uid, "member"); err != nil {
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

func TestSameStoreKeepsAtomicFastPath(t *testing.T) {
	const origin = "https://app.example"
	st := &roleRaceStore{stubStore: newStub()}
	s, err := New(Config{
		Store: st, Sessions: st, Origin: origin, CookieName: "test",
		Roles: map[string][]string{"member": {"view"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if s.atomic == nil {
		t.Fatal("passing identical Store and Sessions disabled AtomicSessionStore")
	}

	// Comparable wrapper struct carrying an interface holding a slice must not panic.
	type wrapStore struct {
		*stubStore
		meta any
	}
	w1 := wrapStore{stubStore: newStub(), meta: []int{1}}
	w2 := wrapStore{stubStore: newStub(), meta: []int{1}}
	if sameStore(w1, w2) {
		t.Fatal("expected distinct non-comparable wrappers not to match")
	}
}

func TestRefusedErrorChangedAndUnknownRole(t *testing.T) {
	const origin = "https://app.example"
	ctx := t.Context()
	roles := map[string][]string{"member": {"view"}}
	id := login.Identity{Issuer: "https://idp.example", Subject: "s-1"}

	var events []Event
	st := &roleRaceStore{stubStore: newStub()}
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
	st.onGetByOIDC = func(ctx context.Context, uid string) {
		_, _ = st.SetDisabled(ctx, uid, true)
	}
	err = s.SignInOIDC(httptest.NewRecorder(), httptest.NewRequest("GET", origin+"/", nil), id)
	var re *RefusedError
	if !errors.Is(err, ErrDenied) || !errors.As(err, &re) || re.Reason != ReasonChanged || re.Error() != ErrDenied.Error() {
		t.Fatalf("SignInOIDC race got %v, want RefusedError{Reason: %q} with generic Error()", err, ReasonChanged)
	}

	// Unknown role via SignInPassword collapses the returned error to
	// ReasonCredentials with generic text while OnEvent keeps ReasonUnknownRole.
	uid, err := s.CreateLocal(ctx, "alice", "alice@example.org", "member", "long-enough-password-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetRole(ctx, uid, "retired"); err != nil {
		t.Fatal(err)
	}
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
