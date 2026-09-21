// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"net/http"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/crypto/sign"
)

// roleMW enforces the method half of the role check (guide §7.3): a
// read-only key may only call GET/HEAD. The route half (RequireRole
// admin-only routes) is enforced per-route in wrapRoute, before the ready
// gateholiday.
func roleMW() Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p, ok := PrincipalFrom(r.Context())
			if !ok {
				WriteError(w, r, apierr.NewCode(apierr.Forbidden, "forbidden"))
				return
			}
			if !p.Role.Allows(r.Method) {
				WriteError(w, r, apierr.NewCode(apierr.Forbidden, "forbidden"))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// adminGate is the per-route half of the role check: routes registered
// with RequireRole(RoleAdmin) need an admin key even for GET (today
// GET /v1/agent/logs). It runs after the global role middleware and
// before the ready gate.
func adminGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := PrincipalFrom(r.Context())
		if !ok || p.Role != sign.RoleAdmin {
			WriteError(w, r, apierr.NewCode(apierr.Forbidden, "forbidden"))
			return
		}
		next.ServeHTTP(w, r)
	})
}
