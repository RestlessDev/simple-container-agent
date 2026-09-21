// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"math"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
)

// RateLimit configures the per-remote-IP token bucket (guide §7.5).
// Defaults are generous: 100 rps, burst 200, 10000 tracked IPs. In
// WireGuard mode every client shares one tunnel IP, so this is a coarse
// safety net, not the main control.
type RateLimit struct {
	RPS        float64
	Burst      int
	MaxTracked int
}

// DefaultRateLimit is the guide §7.5 default configuration.
var DefaultRateLimit = &RateLimit{RPS: 100, Burst: 200, MaxTracked: 10000}

// rateLimiter is a token bucket per remote IP.
type rateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*tokenBucket
	rps     float64
	burst   float64
	max     int
	clk     sys.Clock
}

type tokenBucket struct {
	tokens float64
	last   time.Time
}

func newRateLimiter(rl *RateLimit, clk sys.Clock) *rateLimiter {
	return &rateLimiter{
		buckets: make(map[string]*tokenBucket),
		rps:     rl.RPS,
		burst:   float64(rl.Burst),
		max:     rl.MaxTracked,
		clk:     clk,
	}
}

// allow consumes one token for ip. When it returns false, retryAfter is
// the number of seconds to wait for a token (at least 1).
func (l *rateLimiter) allow(ip string) (ok bool, retryAfter int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clk.Now()
	b, found := l.buckets[ip]
	if !found {
		if len(l.buckets) >= l.max {
			l.evictOldest()
		}
		b = &tokenBucket{tokens: l.burst, last: now}
		l.buckets[ip] = b
	}
	elapsed := now.Sub(b.last).Seconds()
	b.tokens = math.Min(l.burst, b.tokens+elapsed*l.rps)
	b.last = now
	if b.tokens < 1 {
		retryAfter = int(math.Ceil((1 - b.tokens) / l.rps))
		if retryAfter < 1 {
			retryAfter = 1
		}
		return false, retryAfter
	}
	b.tokens--
	return true, 0
}

// evictOldest drops the bucket that has not been touched for the longest,
// keeping the tracked map bounded.
func (l *rateLimiter) evictOldest() {
	var oldestIP string
	var oldest time.Time
	first := true
	for ip, b := range l.buckets {
		if first || b.last.Before(oldest) {
			oldestIP, oldest, first = ip, b.last, false
		}
	}
	delete(l.buckets, oldestIP)
}

// rateLimitMW rejects floods cheaply, before signature: per remote IP
// only, with the injected clock.
func rateLimitMW(rl *RateLimit, clk sys.Clock) Middleware {
	lim := newRateLimiter(rl, clk)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ok, retryAfter := lim.allow(remoteIP(r.RemoteAddr))
			if !ok {
				w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
				WriteError(w, r, apierr.NewCode(apierr.RateLimited, "rate limited"))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// remoteIP strips the port from r.RemoteAddr ("ip:port" -> "ip").
func remoteIP(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}
