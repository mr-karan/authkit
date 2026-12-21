package memory

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/mr-karan/authkit/login"
)

var (
	_ login.AttemptStore = (*Attempts)(nil)

	errCapacity  = errors.New("memory: capacity must be positive")
	errCollision = errors.New("memory: key already exists")
	errExpiry    = errors.New("memory: expiration must be in the future")
)

// Attempts is a bounded single-process login.AttemptStore. It starts no
// goroutines. Pending logins are lost on restart.
type Attempts struct {
	mu       sync.Mutex
	rows     map[[32]byte]login.Attempt
	capacity int
}

// NewAttempts creates an empty in-memory attempt store.
func NewAttempts(capacity int) (*Attempts, error) {
	if capacity <= 0 {
		return nil, errCapacity
	}
	return &Attempts{capacity: capacity, rows: make(map[[32]byte]login.Attempt)}, nil
}

// Put purges expired records and inserts a new attempt.
func (m *Attempts) Put(ctx context.Context, key [32]byte, a login.Attempt, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if !a.Expires.After(now) {
		return errExpiry
	}
	for k, v := range m.rows {
		if !v.Expires.After(now) {
			delete(m.rows, k)
		}
	}
	if _, ok := m.rows[key]; ok {
		return errCollision
	}
	if len(m.rows) >= m.capacity {
		return login.ErrFull
	}
	m.rows[key] = a
	return nil
}

// Take deletes the given key and returns a live attempt at most once.
func (m *Attempts) Take(ctx context.Context, key [32]byte, now time.Time) (login.Attempt, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return login.Attempt{}, false, err
	}
	a, ok := m.rows[key]
	delete(m.rows, key)
	if !ok || !a.Expires.After(now) {
		return login.Attempt{}, false, nil
	}
	return a, true, nil
}
