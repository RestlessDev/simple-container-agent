// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"net/http"
)

// sizeLimitMW bounds the request body to max bytes. Reading beyond the
// limit yields *http.MaxBytesError, which the signature middleware maps
// to 413 payload_too_large.
func sizeLimitMW(max int64) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, max)
			next.ServeHTTP(w, r)
		})
	}
}
