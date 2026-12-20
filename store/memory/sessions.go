package memory

import (
	"context"
	"sync"
	"time"

	"github.com/mr-karan/authkit/account"
)

// Sessions is a standalone, concurrency-safe in-memory account.SessionStore.
// It has no user table, starts no goroutines, and loses state on restart.
// Pair it with any account.Store to exercise split-store revocation and
// expiry-only PurgeSessions.
type Sessions struct {
	mu       sync.Mutex
	sessions map[string]account.Session
}

var _ account.SessionStore = (*Sessions)(nil)

// NewSessions creates an empty in-memory session store.
func NewSessions() *Sessions {
	return &Sessions{sessions: make(map[string]account.Session)}
}

func (s *Sessions) CreateSession(ctx context.Context, sess account.Session) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.sessions[sess.Digest]; exists {
		return account.ErrConflict
	}
	s.sessions[sess.Digest] = sess
	return nil
}

func (s *Sessions) GetSession(ctx context.Context, digest string, now time.Time) (account.Session, error) {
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

func (s *Sessions) DeleteSession(ctx context.Context, digest string) (string, error) {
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

func (s *Sessions) DeleteUserSessions(ctx context.Context, userID string) error {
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

// PurgeSessions removes only sessions whose expiry is at or before now.
func (s *Sessions) PurgeSessions(ctx context.Context, now time.Time) error {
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
