// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"net/http"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/crypto/sign"
)

// route is one registered route with its options.
type route struct {
	pattern   string
	handler   http.Handler
	role      sign.Role // enforced in task 10
	exempt    bool      // ServeWhenNotReady
	streaming bool      // Streaming
}

// RouteOption configures a route at registration time.
type RouteOption func(*route)

// RequireRole sets the minimum role for the route. The default is
// RoleReadOnly for GET/HEAD and RoleAdmin otherwise; enforcement lands in
// task 10.
func RequireRole(r sign.Role) RouteOption {
	return func(rt *route) { rt.role = r }
}

// ServeWhenNotReady exempts a route from the 503 not_ready gate. Only
// GET /v1/agent/health and GET /v1/agent/info use it.
func ServeWhenNotReady() RouteOption {
	return func(rt *route) { rt.exempt = true }
}

// Streaming disables the per-request write deadline for SSE/log follow.
func Streaming() RouteOption {
	return func(rt *route) { rt.streaming = true }
}

// muxWrapper rewrites the ServeMux's plain-text 405 into the JSON
// 404 not_found body (the guide has no 405 and no method_not_allowed
// code), dropping the Allow header so there is no method oracle.
type muxWrapper struct {
	mux *http.ServeMux
}

func (m *muxWrapper) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rw := &statusRecorder{ResponseWriter: w}
	m.mux.ServeHTTP(rw, r)
	if rw.status == http.StatusMethodNotAllowed {
		WriteError(w, r, apierr.NewCode(apierr.NotFound, "not found"))
	}
}

// statusRecorder captures the status code and swallows the body of a 405
// so the wrapper can replace it. Non-405 responses pass through
// untouched.
type statusRecorder struct {
	http.ResponseWriter
	status  int
	discard bool
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	if code == http.StatusMethodNotAllowed {
		r.discard = true
		return
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.discard {
		return len(b), nil
	}
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
