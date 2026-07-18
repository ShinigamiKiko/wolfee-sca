package httphandler

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRateLimiterAllowsBurstThenBlocks(t *testing.T) {
	rl := newRateLimiter(60)
	key := "1.2.3.4"
	allowed := 0
	for i := 0; i < 80; i++ {
		if rl.allow(key) {
			allowed++
		}
	}
	if allowed < 60 || allowed > 65 {
		t.Fatalf("expected ~60 allowed (burst), got %d", allowed)
	}
}

func TestRateLimiterPerKeyIsolation(t *testing.T) {
	rl := newRateLimiter(5)
	for i := 0; i < 5; i++ {
		if !rl.allow("A") {
			t.Fatalf("key A should allow first 5")
		}
	}
	if rl.allow("A") {
		t.Fatalf("key A should be blocked after burst")
	}
	if !rl.allow("B") {
		t.Fatalf("key B must not be affected by key A")
	}
}

func TestRateLimiterNilIsPassthrough(t *testing.T) {
	var rl *rateLimiter
	called := false
	h := rl.wrap(func(w http.ResponseWriter, r *http.Request) { called = true })
	h(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	if !called {
		t.Fatalf("nil limiter must pass through to the next handler")
	}
}

func TestRateLimiterWrapReturns429(t *testing.T) {
	rl := newRateLimiter(5)
	h := rl.wrap(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	var last int
	for i := 0; i < 10; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
		req.RemoteAddr = "9.9.9.9:1234"
		h(rec, req)
		last = rec.Code
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after exhausting budget, got %d", last)
	}
}
