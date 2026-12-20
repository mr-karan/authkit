package loginhttp

import (
	"math"
	"sync"
	"time"

	"github.com/mr-karan/authkit/ratelimit"
)

// bucket is a token bucket shared by every client of one Web.
type bucket struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func (b *bucket) take(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tokens = min(b.burst, b.tokens+now.Sub(b.last).Seconds()*b.rate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// WithStartLimit returns a copy of web whose Begin starts at most perSecond
// sign-ins on average, with bursts of up to burst, across all clients and
// providers. A start over the limit fails with a login.Failure of kind
// login.Limited and reason rate_limited, and writes no attempt. The handler
// pair also sets Retry-After before calling the failure handler. The limit is
// per process: use WithRateLimiter or a distributed edge limiter for several
// replicas. It panics unless perSecond is positive and finite and burst is at
// least 1.
func (web *Web) WithStartLimit(perSecond float64, burst int) *Web {
	if !(perSecond > 0) || math.IsInf(perSecond, 1) || burst < 1 {
		panic("loginhttp: invalid start limit")
	}
	return &Web{
		client: web.client,
		clock:  web.clock,
		starts: &bucket{rate: perSecond, burst: float64(burst), tokens: float64(burst), last: web.now()},
	}
}

// WithRateLimiter returns a copy of web that gates Begin through limiter,
// allowing at most limit starts per window across all clients and providers.
// A start over the limit fails with login.Limited and reason rate_limited
// (and Retry-After on Handlers). A limiter error fails closed with
// login.Unavailable and reason rate_limit_unavailable.
// It panics unless limiter is non-nil, limit is at least 1, and window is
// positive.
func (web *Web) WithRateLimiter(limiter ratelimit.Limiter, limit int, window time.Duration) *Web {
	if limiter == nil || limit < 1 || window <= 0 {
		panic("loginhttp: invalid rate limiter")
	}
	return &Web{
		client:  web.client,
		clock:   web.clock,
		limiter: limiter,
		limit:   limit,
		window:  window,
	}
}
