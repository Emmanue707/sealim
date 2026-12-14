package api

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type WriteLimiter struct {
	mu      sync.Mutex
	buckets map[string]*tokenBucket
	rate    float64
	burst   float64
}

type tokenBucket struct {
	tokens float64
	last   time.Time
}

// NewWriteLimiter limits authenticated write requests per minute for each client IP.
func NewWriteLimiter(perMinute int) *WriteLimiter {
	if perMinute < 1 {
		perMinute = 1
	}
	rate := float64(perMinute) / 60.0
	return &WriteLimiter{
		buckets: make(map[string]*tokenBucket),
		rate:    rate,
		burst:   float64(perMinute),
	}
}

func (l *WriteLimiter) allow(key string) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[key]
	if !ok {
		l.buckets[key] = &tokenBucket{tokens: l.burst - 1, last: now}
		return true
	}
	elapsed := now.Sub(b.last).Seconds()
	b.tokens += elapsed * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func withWriteRateLimit(next http.Handler, limiter *WriteLimiter, trustedProxy bool) http.Handler {
	if limiter == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isWriteRoute(r) {
			next.ServeHTTP(w, r)
			return
		}
		ip := clientIP(r, trustedProxy)
		if !limiter.allow(ip) {
			writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isWriteRoute(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	path := r.URL.Path
	if path == "/v1/documents" {
		return true
	}
	return strings.HasPrefix(path, "/v1/documents/") &&
		(strings.HasSuffix(path, "/revoke") || strings.HasSuffix(path, "/supersede"))
}

func clientIP(r *http.Request, trustedProxy bool) string {
	if trustedProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			return strings.TrimSpace(parts[0])
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
