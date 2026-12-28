package api_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Emmanue707/sealim/registry/internal/api"
)

func TestTrustedProxyClientIP(t *testing.T) {
	limiter := api.NewWriteLimiter(1)
	h := api.WrapRateLimit(limiter, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req1 := httptest.NewRequest(http.MethodPost, "/v1/documents", nil)
	req1.RemoteAddr = "10.0.0.1:1234"
	req1.Header.Set("X-Forwarded-For", "203.0.113.10, 10.0.0.1")
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("first %d", rec1.Code)
	}

	req2 := httptest.NewRequest(http.MethodPost, "/v1/documents", nil)
	req2.RemoteAddr = "10.0.0.2:1234"
	req2.Header.Set("X-Forwarded-For", "203.0.113.11, 198.51.100.5")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("second client %d", rec2.Code)
	}

	req3 := httptest.NewRequest(http.MethodPost, "/v1/documents", nil)
	req3.RemoteAddr = "10.0.0.1:1234"
	req3.Header.Set("X-Forwarded-For", "203.0.113.10, 10.0.0.1")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusTooManyRequests {
		t.Fatalf("replay same forwarded client want 429 got %d", rec3.Code)
	}
}
