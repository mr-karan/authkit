// Package ratelimit provides a small rate-limiting interface and an in-memory
// fixed-window default used by account and loginhttp.
package ratelimit

import (
	"cmp"
	"context"
	"errors"
	"sync"
	"time"
)

// Limiter decides whether a request identified by key may proceed within limit
// requests per window. On a non-nil error callers must fail closed.
type Limiter interface {
	Allow(ctx context.Context, key string, limit int, window time.Duration) (allowed bool, retryAfter time.Duration, err error)
}

// MemoryConfig configures the in-memory fixed-window Limiter.
type MemoryConfig struct {
	// MaxKeys bounds tracked keys. Values <= 0 default to 8192.
	MaxKeys int
	// Now returns the current time. Nil defaults to time.Now.
	Now func() time.Time
}

type entry struct {
	count int
	reset time.Time
}

// Memory is a concurrency-safe, per-process fixed-window Limiter.
// It starts no goroutines.
type Memory struct {
	mu      sync.Mutex
	maxKeys int
	now     func() time.Time
	entries map[string]entry
}

// NewMemory creates an empty fixed-window Limiter.
func NewMemory(cfg MemoryConfig) *Memory {
	maxKeys := cmp.Or(cfg.MaxKeys, 8192)
	if maxKeys < 1 {
		maxKeys = 8192
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Memory{
		maxKeys: maxKeys,
		now:     now,
		entries: make(map[string]entry),
	}
}

// Allow checks and increments the counter for key within the given window.
// When denied, retryAfter is positive.
func (m *Memory) Allow(ctx context.Context, key string, limit int, window time.Duration) (bool, time.Duration, error) {
	if err := ctx.Err(); err != nil {
		return false, 0, err
	}
	if limit < 1 || window <= 0 {
		return false, 0, errors.New("ratelimit: limit and window must be positive")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	e, ok := m.entries[key]
	if ok && !now.Before(e.reset) {
		delete(m.entries, key)
		ok = false
	}
	if !ok {
		if len(m.entries) >= m.maxKeys {
			var soonest time.Duration
			for k, v := range m.entries {
				if !now.Before(v.reset) {
					delete(m.entries, k)
					continue
				}
				rem := v.reset.Sub(now)
				if soonest == 0 || rem < soonest {
					soonest = rem
				}
			}
			if len(m.entries) >= m.maxKeys {
				return false, max(soonest, time.Millisecond), nil
			}
		}
		m.entries[key] = entry{count: 1, reset: now.Add(window)}
		return true, 0, nil
	}
	if e.count >= limit {
		return false, max(e.reset.Sub(now), time.Millisecond), nil
	}
	e.count++
	m.entries[key] = e
	return true, 0, nil
}
