// Package attempt stores short-lived pending OIDC logins. It never stores
// authenticated sessions. Use a shared SQL store across replicas.
package attempt

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/mr-karan/authkit/login"
)

var (
	errCapacity  = errors.New("attempt: capacity must be positive")
	errCollision = errors.New("attempt: key already exists")
	errExpiry    = errors.New("attempt: expiration must be in the future")
)

// Memory is a bounded single-process store. It starts no goroutines.
type Memory struct {
	mu       sync.Mutex
	rows     map[[32]byte]login.Attempt
	capacity int
}

// NewMemory creates an empty store. Pending logins are lost on restart.
func NewMemory(capacity int) (*Memory, error) {
	if capacity <= 0 {
		return nil, errCapacity
	}
	return &Memory{capacity: capacity, rows: make(map[[32]byte]login.Attempt)}, nil
}

// Put purges expired records and inserts a new attempt.
func (m *Memory) Put(ctx context.Context, key [32]byte, a login.Attempt, now time.Time) error {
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
func (m *Memory) Take(ctx context.Context, key [32]byte, now time.Time) (login.Attempt, bool, error) {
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
