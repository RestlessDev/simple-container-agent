// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
)

func TestRate_AllowsBurstThenRejects429WithRetryAfter(t *testing.T) {
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	h := rateLimitMW(&RateLimit{RPS: 100, Burst: 200, MaxTracked: 10000}, clk)(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
	)
	for i := 0; i < 200; i++ {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest("GET", "/", nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("request %d: got %d, want 200", i+1, rr.Code)
		}
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/", nil))
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("request 201: got %d, want 429", rr.Code)
	}
	if code := errorCode(t, rr.Body.Bytes()); code != "rate_limited" {
		t.Fatalf("code: got %q, want rate_limited", code)
	}
	if ra := rr.Header().Get("Retry-After"); ra == "" || ra == "0" {
		t.Fatalf("Retry-After: got %q, want a positive integer", ra)
	}
}

func TestRate_RefillsWithFakeClock(t *testing.T) {
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	h := rateLimitMW(&RateLimit{RPS: 100, Burst: 200, MaxTracked: 10000}, clk)(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
	)
	for i := 0; i < 200; i++ {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest("GET", "/", nil))
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/", nil))
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("before refill: got %d, want 429", rr.Code)
	}
	clk.Advance(time.Second)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", "/", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("after refill: got %d, want 200", rr.Code)
	}
}

func TestRate_PerRemoteIP(t *testing.T) {
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	h := rateLimitMW(&RateLimit{RPS: 100, Burst: 2, MaxTracked: 10000}, clk)(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }),
	)
	reqA := httptest.NewRequest("GET", "/", nil)
	reqA.RemoteAddr = "198.51.100.1:1234"
	reqB := httptest.NewRequest("GET", "/", nil)
	reqB.RemoteAddr = "198.51.100.2:1234"
	for i := 0; i < 2; i++ {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, reqA)
		if rr.Code != http.StatusOK {
			t.Fatalf("A request %d: got %d, want 200", i+1, rr.Code)
		}
	}
	// A is exhausted, B is untouched.
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, reqA)
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("A request 3: got %d, want 429", rr.Code)
	}
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqB)
	if rr.Code != http.StatusOK {
		t.Fatalf("B request 1: got %d, want 200", rr.Code)
	}
}

func TestRate_TrackedMapBounded(t *testing.T) {
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	lim := newRateLimiter(&RateLimit{RPS: 100, Burst: 200, MaxTracked: 10000}, clk)
	for i := 0; i < 10050; i++ {
		lim.allow(fmt.Sprintf("10.0.0.%d", i))
		clk.Advance(time.Millisecond)
	}
	lim.mu.Lock()
	size := len(lim.buckets)
	_, first := lim.buckets["10.0.0.0"]
	_, kept := lim.buckets["10.0.0.50"]
	_, last := lim.buckets["10.0.0.10049"]
	lim.mu.Unlock()
	if size > 10000 {
		t.Fatalf("tracked: got %d, want <= 10000", size)
	}
	if first {
		t.Fatalf("oldest IP 10.0.0.0 must be evicted")
	}
	if !kept || !last {
		t.Fatalf("newest IPs must be kept (10.0.0.50=%v, 10.0.0.10049=%v)", kept, last)
	}
}
