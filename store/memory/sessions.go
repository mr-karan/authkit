package memory

import (
	"context"
	"sync"
	"time"

	"github.com/mr-karan/authkit/account"
)

// Sessions is a standalone, concurrency-safe in-memory account.SessionStore.
// It has no user table, starts no goroutines, and loses state on restart.
type Sessions struct{ sessionStore }

var _ account.SessionStore = (*Sessions)(nil)

// NewSessions creates an empty in-memory session store.
func NewSessions() *Sessions {
	return &Sessions{newSessionStore()}
}

// Accounts shares this lock with its session store so both tables can
// participate in the same transaction.
type sessionStore struct {
	mu             sync.Mutex
	sessions       map[string]account.Session
	sessionsByUser map[string]map[string]struct{}
}

func newSessionStore() sessionStore {
	return sessionStore{
		sessions:       make(map[string]account.Session),
		sessionsByUser: make(map[string]map[string]struct{}),
	}
}

func (s *sessionStore) insertSession(sess account.Session) error {
	if _, exists := s.sessions[sess.Digest]; exists {
		return account.ErrConflict
	}
	s.sessions[sess.Digest] = sess
	if s.sessionsByUser[sess.UserID] == nil {
		s.sessionsByUser[sess.UserID] = make(map[string]struct{})
	}
	s.sessionsByUser[sess.UserID][sess.Digest] = struct{}{}
	return nil
}

func (s *sessionStore) removeSession(sess account.Session) {
	delete(s.sessions, sess.Digest)
	digests := s.sessionsByUser[sess.UserID]
	delete(digests, sess.Digest)
	if len(digests) == 0 {
		delete(s.sessionsByUser, sess.UserID)
	}
}

func (s *sessionStore) CreateSession(ctx context.Context, sess account.Session) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.insertSession(sess)
}

func (s *sessionStore) liveSession(digest string, now time.Time) (account.Session, error) {
	sess, ok := s.sessions[digest]
	if !ok || !sess.Expires.After(now) {
		return account.Session{}, account.ErrNotFound
	}
	return sess, nil
}

func (s *sessionStore) GetSession(ctx context.Context, digest string, now time.Time) (account.Session, error) {
	if err := ctx.Err(); err != nil {
		return account.Session{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.liveSession(digest, now)
}

func (s *sessionStore) DeleteSession(ctx context.Context, digest string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[digest]
	if !ok {
		return "", account.ErrNotFound
	}
	s.removeSession(sess)
	return sess.UserID, nil
}

func (s *sessionStore) DeleteUserSessions(ctx context.Context, userID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for digest := range s.sessionsByUser[userID] {
		s.removeSession(s.sessions[digest])
	}
	return nil
}

// PurgeSessions removes only sessions whose expiry is at or before now.
func (s *sessionStore) PurgeSessions(ctx context.Context, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sess := range s.sessions {
		if !sess.Expires.After(now) {
			s.removeSession(sess)
		}
	}
	return nil
}
