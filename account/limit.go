package account

import (
	"net"
	"net/http"
	"sync"
	"time"
)

// The per-process backstop never trusts forwarding headers. Apply distributed
// limits at the edge when multiple replicas or a proxy share a client address.
type limiter struct {
	mu     sync.Mutex
	window time.Time
	counts map[string]int
}

func (s *Service) allow(r *http.Request, bucket string, limit int) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		host = ip.Mask(net.CIDRMask(64, 128)).String()
	}
	return s.charge(bucket+":"+host, limit)
}

func (s *Service) charge(key string, limit int) bool {
	l := &s.limits
	l.mu.Lock()
	defer l.mu.Unlock()
	now := s.now()
	if !now.Before(l.window) {
		l.counts = make(map[string]int)
		l.window = now.Add(time.Minute)
	}
	count, known := l.counts[key]
	if !known && len(l.counts) >= 8192 || count >= limit {
		return false
	}
	l.counts[key]++
	return true
}
