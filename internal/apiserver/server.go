// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/internal/ops"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Readiness reports whether the agent may serve non-exempt endpoints.
// reason is for logs only, never sent to the client.
type Readiness interface {
	Ready() (ok bool, reason string)
}

// Options configures the server.
type Options struct {
	Ready Readiness // nil = always ready (tests); task 38 wires the real one
	Cert  tls.Certificate
	// GetCert returns the certificate for a new connection, so a rotated
	// one is served without a restart; nil always serves Cert.
	GetCert         func() tls.Certificate
	Keys            *sign.KeySet
	Logger          *slog.Logger
	Clock           sys.Clock
	Version         string
	Rnd             io.Reader        // request ids; nil = crypto/rand.Reader
	Nonces          *sign.NonceCache // replay protection; nil = disabled (tests)
	SignatureWindow time.Duration    // timestamp skew; 0 = sign.DefaultWindow (60s)
	MaxBodyBytes    int64            // request body limit; 0 = 1 MiB
	Idem            IdemStore        // idempotency store; nil = disabled (tests)
	Audit           AuditSink        // audit sink; nil = disabled (tests)
	RateLimit       *RateLimit       // per-IP rate limit; nil = guide §7.5 defaults
	Ops             *ops.Service     // operations endpoint backing; nil = 404
}

// Middleware wraps a handler. The chain order is documented in use.
type Middleware func(http.Handler) http.Handler

// Server is the agent's API server. It is safe to register routes before
// serving; the middleware chain is a slice so later tasks can insert into
// it.
type Server struct {
	mux    *http.ServeMux
	mws    []Middleware
	opts   Options
	routes []string

	mu  sync.Mutex
	srv *http.Server // set by Serve; used by Shutdown
}

// New builds a Server. The middleware chain is
// recover → requestID → sizeLimit → rateLimit → signature → role →
// audit → idempotency; the ready gate is applied per-route (it needs the
// route's ServeWhenNotReady flag), inside the mux. Audit wraps outside
// idempotency so replays are audited with the replayed status; rateLimit
// sits before signature so floods are rejected cheaply.
func New(o Options) *Server {
	if o.Logger == nil {
		o.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if o.Clock == nil {
		o.Clock = sys.RealClock{}
	}
	if o.Rnd == nil {
		o.Rnd = rand.Reader
	}
	if o.MaxBodyBytes == 0 {
		o.MaxBodyBytes = apitypes.MaxBodyBytes
	}
	if o.RateLimit == nil {
		o.RateLimit = DefaultRateLimit
	}
	s := &Server{
		mux:  http.NewServeMux(),
		opts: o,
	}
	s.use(recoverMW(o.Logger))
	s.use(requestIDMW(o.Rnd))
	s.use(sizeLimitMW(o.MaxBodyBytes))
	s.use(rateLimitMW(o.RateLimit, o.Clock))
	s.use(signatureMW(o.Keys, o.Nonces, o.Clock, o.SignatureWindow, o.Logger))
	s.use(roleMW())
	if o.Audit != nil {
		s.use(auditMW(o.Audit, o.Clock))
	}
	if o.Idem != nil {
		s.use(idempotencyMiddleware(o.Idem, o.Clock))
	}
	// The catch-all 404 handler is behind the same middleware chain, so
	// an unsigned probe of an unknown path gets 401, not a
	// route-existence oracle.
	s.mux.Handle("/", s.wrapRoute(&route{pattern: "/", handler: http.HandlerFunc(notFoundJSON)}))
	// Operations endpoint (guide §9.3): read-only, so the default role
	// for GET applies.
	s.HandleFunc("GET /v1/operations/{id}", s.handleGetOperation)
	return s
}

// use appends middleware to the chain. See New for the documented order.
func (s *Server) use(mw ...Middleware) {
	s.mws = append(s.mws, mw...)
}

// Handle registers a route with per-route options.
func (s *Server) Handle(pattern string, h http.Handler, opts ...RouteOption) {
	rt := &route{pattern: pattern, handler: h}
	for _, o := range opts {
		o(rt)
	}
	if rt.role == 0 {
		// Default role: read-only for GET/HEAD, admin otherwise
		// (enforced in task 10).
		if len(pattern) >= 4 && (pattern[:4] == "GET " || pattern[:4] == "HEAD") {
			rt.role = sign.RoleReadOnly
		} else {
			rt.role = sign.RoleAdmin
		}
	}
	s.routes = append(s.routes, pattern)
	s.mux.Handle(pattern, s.wrapRoute(rt))
}

// HandleFunc registers a handler function.
func (s *Server) HandleFunc(pattern string, h http.HandlerFunc, opts ...RouteOption) {
	s.Handle(pattern, h, opts...)
}

// Routes returns the registered route patterns (excluding the "/"
// catch-all).
func (s *Server) Routes() []string {
	return append([]string(nil), s.routes...)
}

// Handler returns the middleware-wrapped mux for httptest and for Serve.
func (s *Server) Handler() http.Handler {
	h := http.Handler(&muxWrapper{mux: s.mux})
	for i := len(s.mws) - 1; i >= 0; i-- {
		h = s.mws[i](h)
	}
	return h
}

// wrapRoute applies the per-route ready gate and the write deadline.
func (s *Server) wrapRoute(rt *route) http.Handler {
	inner := rt.handler
	// Ordinary handlers get a 30s write deadline; Streaming() routes
	// (SSE/log follow) skip it because the deadline would kill the
	// stream.
	var h http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !rt.streaming {
			_ = http.NewResponseController(w).SetWriteDeadline(s.opts.Clock.Now().Add(30 * time.Second))
		}
		inner.ServeHTTP(w, r)
	})
	if rt.role == sign.RoleAdmin {
		h = adminGate(h)
	}
	if s.opts.Ready != nil {
		h = readyGate(s.opts.Ready, rt.exempt)(h)
	}
	return h
}

// handleHealth is the stub health endpoint (guide §10.2 shape; the full
// body is task 26).
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	WriteJSON(w, http.StatusOK, apitypes.Health{
		Status:          "ok",
		Checks:          map[string]apitypes.HealthCheck{},
		DegradedReasons: []string{},
	})
}

// notFoundJSON is the catch-all 404 handler.
func notFoundJSON(w http.ResponseWriter, r *http.Request) {
	WriteError(w, r, apierr.NewCode(apierr.NotFound, "not found"))
}

// readyGate returns the 503 not_ready gate middleware for one route.
func readyGate(ready Readiness, exempt bool) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !exempt {
				if ok, reason := ready.Ready(); !ok {
					_ = reason // logs only, never sent to the client
					WriteError(w, r, apierr.NewCode(apierr.NotReady, "agent is not ready"))
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// recoverMW turns handler panics into 500 internal errors and logs them.
func recoverMW(logger *slog.Logger) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r = r.WithContext(WithLogger(r.Context(), logger))
			defer func() {
				if rec := recover(); rec != nil {
					logger.Error("panic in handler", "panic", rec, "path", r.URL.Path)
					WriteError(w, r, apierr.NewCode(apierr.Internal, "internal error"))
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

// requestIDMW sets X-Request-Id (16 random bytes, hex) and stores it in
// the context so WriteError can log it.
func requestIDMW(rnd io.Reader) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b := make([]byte, 16)
			if _, err := io.ReadFull(rnd, b); err != nil {
				// Unreachable with crypto/rand.Reader; keep a stable id.
				b = make([]byte, 16)
			}
			id := hex.EncodeToString(b)
			w.Header().Set("X-Request-Id", id)
			r = r.WithContext(WithRequestID(r.Context(), id))
			next.ServeHTTP(w, r)
		})
	}
}

// Serve serves TLS on ln until ctx is cancelled, then shuts down
// gracefully (in-flight requests finish) and returns nil.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := s.newHTTPServer()
	s.mu.Lock()
	s.srv = srv
	s.mu.Unlock()
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ServeTLS(ln, "", "")
	}()
	select {
	case err := <-errCh:
		if err == http.ErrServerClosed {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			_ = srv.Close()
			return err
		}
		err := <-errCh
		if err == http.ErrServerClosed {
			return nil
		}
		return err
	}
}

// Shutdown gracefully stops the server, waiting up to ctx's deadline
// for in-flight requests (task 38: the app shuts down with 30 s). It
// is safe to call before Serve (no-op) or after Serve returned.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	srv := s.srv
	s.mu.Unlock()
	if srv == nil {
		return nil
	}
	return srv.Shutdown(ctx)
}

// newHTTPServer builds the underlying http.Server. WriteTimeout stays 0:
// it would kill SSE/log streams; ordinary handlers get their deadline in
// wrapRoute instead.
func (s *Server) newHTTPServer() *http.Server {
	return &http.Server{
		Handler:           s.Handler(),
		TLSConfig:         s.TLSConfig(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		WriteTimeout:      0,
	}
}
