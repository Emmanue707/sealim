package api

import (
	"fmt"
	"net/http/httptest"
	"testing"
	"time"
)

func TestClientIPTrustedProxyXRealIP(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("X-Real-IP", " 198.51.100.2 ")
	req.Header.Set("X-Forwarded-For", "203.0.113.10, 10.0.0.1")
	req.RemoteAddr = "10.0.0.1:1234"
	if got := clientIP(req, true); got != "198.51.100.2" {
		t.Fatalf("X-Real-IP: got %q", got)
	}
}

func TestClientIPTrustedProxyRightmostXFF(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.10, 10.0.0.1")
	req.RemoteAddr = "10.0.0.1:1234"
	if got := clientIP(req, true); got != "10.0.0.1" {
		t.Fatalf("rightmost XFF: got %q", got)
	}
}

func TestWriteLimiterEvictsStaleBuckets(t *testing.T) {
	l := NewWriteLimiter(60)
	stale := time.Now().Add(-11 * time.Minute)
	for i := 0; i < 5; i++ {
		key := fmt.Sprintf("stale-%d", i)
		l.buckets[key] = &tokenBucket{tokens: 1, last: stale}
	}
	if !l.allow("fresh") {
		t.Fatal("allow fresh")
	}
	for i := 0; i < 5; i++ {
		key := fmt.Sprintf("stale-%d", i)
		if _, ok := l.buckets[key]; ok {
			t.Fatalf("stale bucket %q remains", key)
		}
	}
}

func TestWriteLimiterEnforcesBucketCap(t *testing.T) {
	l := NewWriteLimiter(60)
	for i := 0; i < bucketMaxEntries+50; i++ {
		l.allow(fmt.Sprintf("client-%d", i))
	}
	if n := len(l.buckets); n > bucketMaxEntries {
		t.Fatalf("bucket count %d exceeds cap %d", n, bucketMaxEntries)
	}
}
