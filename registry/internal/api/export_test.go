package api

import "net/http"

func WrapRateLimit(l *WriteLimiter, trusted bool, next http.Handler) http.Handler {
	return withWriteRateLimit(next, l, trusted)
}
