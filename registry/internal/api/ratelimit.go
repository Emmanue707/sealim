package api

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	bucketMaxEntries  = 10_000
	bucketIdleTimeout = 10 * time.Minute
	bucketSweepEvery  = 64
)

type WriteLimiter struct {
	mu         sync.Mutex
	buckets    map[string]*tokenBucket
	rate       float64
	burst      float64
	allowCount uint64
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

	l.allowCount++
	if l.allowCount%bucketSweepEvery == 0 || len(l.buckets) >= bucketMaxEntries {
		l.sweepStaleLocked(now)
	}

	b, ok := l.buckets[key]
	if !ok {
		l.sweepStaleLocked(now)
		l.evictForCapLocked(now)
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

func (l *WriteLimiter) sweepStaleLocked(now time.Time) {
	for k, b := range l.buckets {
		if now.Sub(b.last) > bucketIdleTimeout {
			delete(l.buckets, k)
		}
	}
}

func (l *WriteLimiter) evictForCapLocked(now time.Time) {
	if len(l.buckets) < bucketMaxEntries {
		return
	}
	l.sweepStaleLocked(now)
	if len(l.buckets) < bucketMaxEntries {
		return
	}
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, b := range l.buckets {
		if first || b.last.Before(oldestTime) {
			oldestKey = k
			oldestTime = b.last
			first = false
		}
	}
	if oldestKey != "" {
		delete(l.buckets, oldestKey)
	}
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
		if real := strings.TrimSpace(r.Header.Get("X-Real-IP")); real != "" {
			return real
		}
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				if ip := strings.TrimSpace(parts[i]); ip != "" {
					return ip
				}
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
