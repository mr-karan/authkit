package accounthttp

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mr-karan/authkit/ratelimit"
)

// RateLimits bounds form submissions over a fixed window. With no limiters
// configured, client and username buckets use independent in-memory stores.
type RateLimits struct {
	// Limiter counts form submissions per client. Nil uses ratelimit.NewMemory.
	Limiter ratelimit.Limiter
	// UsernameLimiter counts password attempts per normalized username.
	// If omitted, a supplied Limiter is shared for both checks.
	UsernameLimiter ratelimit.Limiter
	// ClientKey defaults to RemoteAddr with IPv6 grouped by /64. An empty
	// result also uses that default.
	ClientKey        func(*http.Request) string
	Window           time.Duration // default one minute
	FormPerClient    int           // default 20 per form
	LoginPerUsername int           // default 10
	ForgotPerClient  int           // default 10
}

func resolveLimits(l RateLimits, now func() time.Time) (RateLimits, error) {
	l.Window = cmp.Or(l.Window, time.Minute)
	l.FormPerClient = cmp.Or(l.FormPerClient, 20)
	l.LoginPerUsername = cmp.Or(l.LoginPerUsername, 10)
	l.ForgotPerClient = cmp.Or(l.ForgotPerClient, 10)
	if l.Window <= 0 || l.FormPerClient < 1 || l.LoginPerUsername < 1 || l.ForgotPerClient < 1 {
		return RateLimits{}, errors.New("accounthttp: invalid rate limits")
	}
	if l.UsernameLimiter == nil {
		l.UsernameLimiter = l.Limiter
	}
	var err error
	if l.Limiter == nil {
		l.Limiter, err = ratelimit.NewMemory(ratelimit.MemoryConfig{Now: now})
		if err != nil {
			return RateLimits{}, err
		}
	}
	if l.UsernameLimiter == nil {
		l.UsernameLimiter, err = ratelimit.NewMemory(ratelimit.MemoryConfig{Now: now})
		if err != nil {
			return RateLimits{}, err
		}
	}
	return l, nil
}

func retryHeader(d time.Duration) string {
	secs := int(math.Ceil(d.Seconds()))
	return strconv.Itoa(max(1, secs))
}

func defaultClientKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		host = ip.Mask(net.CIDRMask(64, 128)).String()
	}
	return host
}

func (s *Web) allow(r *http.Request, bucket string, limit int) (bool, time.Duration, error) {
	var key string
	if s.limits.ClientKey != nil {
		key = s.limits.ClientKey(r)
	}
	if key == "" {
		key = defaultClientKey(r)
	}
	return s.limits.Limiter.Allow(r.Context(), bucket+":"+key, limit, s.limits.Window)
}

func (s *Web) allowUsername(r *http.Request, username string) (bool, time.Duration, error) {
	name := strings.ToLower(strings.TrimSpace(username))
	sum := sha256.Sum256([]byte(s.accounts.Origin() + "\x00" + name))
	key := "name:" + base64.RawURLEncoding.EncodeToString(sum[:])
	return s.limits.UsernameLimiter.Allow(r.Context(), key, s.limits.LoginPerUsername, s.limits.Window)
}
