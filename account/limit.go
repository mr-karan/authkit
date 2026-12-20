package account

import (
	"context"
	"net"
	"net/http"
	"time"
)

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

func (s *Service) allow(r *http.Request, bucket string, limit int) (bool, time.Duration, error) {
	key := s.clientKey(r)
	if key == "" {
		key = defaultClientKey(r)
	}
	return s.charge(r.Context(), bucket+":"+key, limit)
}

func (s *Service) charge(ctx context.Context, key string, limit int) (bool, time.Duration, error) {
	return s.limiter.Allow(ctx, key, limit, s.limits.Window)
}
