// Package ratelimit provides a small rate-limiting interface and an in-memory
// fixed-window default used by account and loginhttp.
package ratelimit

import (
	"cmp"
	"container/heap"
	"context"
	"errors"
	"hash/maphash"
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
	// MaxKeys bounds tracked keys. It is rounded up to a multiple of 64 and
	// split evenly across shards. Zero defaults to 8192. Negative values are
	// rejected.
	MaxKeys int
	// Now returns the current time. Nil defaults to time.Now.
	Now func() time.Time
}

const (
	numShards      = 64
	defaultMaxKeys = 8192
	// purgeBudget caps the expired entries one Allow call reclaims.
	purgeBudget = 4
)

var errInvalid = errors.New("ratelimit: limit and window must be positive")

// Memory is a concurrency-safe, per-process fixed-window Limiter. It starts no
// goroutines.
//
// Keys are spread over 64 independently locked shards by a hash seeded per
// Memory, so a client cannot aim keys at one shard. When a shard is full, a new
// key replaces the oldest key that has not reached its limit. A key that has
// reached its limit is never replaced before its window ends. A shard holding
// only such keys denies new keys until one expires.
type Memory struct {
	now         func() time.Time
	seed        maphash.Seed
	maxPerShard int
	shards      [numShards]shard
}

// NewMemory creates an empty fixed-window Limiter.
func NewMemory(cfg MemoryConfig) (*Memory, error) {
	if cfg.MaxKeys < 0 {
		return nil, errors.New("ratelimit: MaxKeys must not be negative")
	}
	m := &Memory{
		now:         cfg.Now,
		seed:        maphash.MakeSeed(),
		maxPerShard: (cmp.Or(cfg.MaxKeys, defaultMaxKeys)-1)/numShards + 1,
	}
	if m.now == nil {
		m.now = time.Now
	}
	for i := range m.shards {
		m.shards[i].entries = make(map[string]*entry)
	}
	return m, nil
}

// Allow checks and increments the counter for key within the given window.
// When denied, retryAfter is positive.
func (m *Memory) Allow(ctx context.Context, key string, limit int, window time.Duration) (bool, time.Duration, error) {
	if err := ctx.Err(); err != nil {
		return false, 0, err
	}
	if limit < 1 || window <= 0 {
		return false, 0, errInvalid
	}
	now := m.now()
	s := &m.shards[maphash.String(m.seed, key)%numShards]
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purge(now)

	e := s.entries[key]
	if e != nil && !now.Before(e.reset) {
		s.remove(e)
		e = nil
	}
	if e == nil {
		if len(s.entries) < m.maxPerShard {
			e = new(entry)
		} else if e = s.active.head; e != nil {
			s.remove(e)
		} else {
			// Every key here is throttled and, as purge found none expired, live.
			return false, max(s.throttled[0].reset.Sub(now), time.Millisecond), nil
		}
		*e = entry{key: key, reset: now.Add(window), heapIndex: -1}
		s.entries[key] = e
		s.active.pushBack(e)
	}
	if e.count >= limit {
		s.throttle(e)
		return false, max(e.reset.Sub(now), time.Millisecond), nil
	}
	e.count++
	if e.count >= limit {
		s.throttle(e)
	}
	return true, 0, nil
}

// entry is one key's window. It sits in exactly one of its shard's active list
// or throttled heap.
type entry struct {
	key        string
	count      int
	reset      time.Time
	prev, next *entry
	heapIndex  int // position in the throttled heap, -1 while active
}

type shard struct {
	mu      sync.Mutex
	entries map[string]*entry
	// active holds keys below their limit, oldest first. These are the only
	// entries evicted for room.
	active list
	// throttled holds keys that reached their limit, soonest reset first.
	throttled resetHeap
}

// purge reclaims expired entries from the front of both orders.
func (s *shard) purge(now time.Time) {
	for range purgeBudget {
		switch {
		case len(s.throttled) > 0 && !now.Before(s.throttled[0].reset):
			s.remove(s.throttled[0])
		case s.active.head != nil && !now.Before(s.active.head.reset):
			s.remove(s.active.head)
		default:
			return
		}
	}
}

func (s *shard) remove(e *entry) {
	delete(s.entries, e.key)
	if e.heapIndex >= 0 {
		heap.Remove(&s.throttled, e.heapIndex)
	} else {
		s.active.remove(e)
	}
}

func (s *shard) throttle(e *entry) {
	if e.heapIndex >= 0 {
		return
	}
	s.active.remove(e)
	heap.Push(&s.throttled, e)
}

type list struct{ head, tail *entry }

func (l *list) pushBack(e *entry) {
	e.prev, e.next = l.tail, nil
	if l.tail != nil {
		l.tail.next = e
	} else {
		l.head = e
	}
	l.tail = e
}

func (l *list) remove(e *entry) {
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		l.head = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		l.tail = e.prev
	}
	e.prev, e.next = nil, nil
}

// resetHeap is a min-heap of entries by reset time for container/heap.
type resetHeap []*entry

func (h resetHeap) Len() int           { return len(h) }
func (h resetHeap) Less(i, j int) bool { return h[i].reset.Before(h[j].reset) }

func (h resetHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].heapIndex, h[j].heapIndex = i, j
}

func (h *resetHeap) Push(x any) {
	e := x.(*entry)
	e.heapIndex = len(*h)
	*h = append(*h, e)
}

func (h *resetHeap) Pop() any {
	old := *h
	e := old[len(old)-1]
	old[len(old)-1] = nil
	*h = old[:len(old)-1]
	return e
}
