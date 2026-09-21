// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
)

// signatureMW verifies the four X-SCA-* headers of every request (guide
// §7.2–§7.4) before anything else runs: there are no unauthenticated
// endpoints in v1, not even health or info. On success the body is
// restored (the signature covers the exact bytes) and the Principal is
// stored in the context. On failure the response is 401 unauthorized with
// details.reason from exactly {"signature", "stale", "replayed"}.
func signatureMW(keys *sign.KeySet, nonces *sign.NonceCache, clk sys.Clock, window time.Duration, logger *slog.Logger) Middleware {
	v := &sign.Verifier{Keys: keys, Clock: clk, Nonces: nonces, Window: window}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				var maxErr *http.MaxBytesError
				if errors.As(err, &maxErr) {
					WriteError(w, r, apierr.NewCode(apierr.PayloadTooLarge, "body too large"))
				} else {
					WriteError(w, r, apierr.NewCode(apierr.InvalidBody, "invalid body"))
				}
				return
			}
			pk, err := v.Verify(r, body)
			if err != nil {
				var ve *sign.VerifyError
				if errors.As(err, &ve) {
					reason := reasonFor(ve.Kind)
					logger.Warn("request authentication failed",
						"request_id", RequestID(r.Context()),
						"remote", r.RemoteAddr,
						"reason", reason,
					)
					WriteError(w, r, apierr.NewCode(apierr.Unauthorized, "authentication failed").WithDetails("reason", reason))
				} else {
					WriteError(w, r, apierr.NewCode(apierr.Internal, "internal error"))
				}
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			r = r.WithContext(withBody(r.Context(), body))
			r = r.WithContext(WithPrincipal(r.Context(), Principal{KeyID: pk.ID, Role: pk.Role}))
			next.ServeHTTP(w, r)
		})
	}
}

// reasonFor maps a verification failure to the coarse reason exposed to
// the client. Missing, Malformed, UnknownKey and BadSignature all map to
// "signature": the client must not learn whether a key id exists or which
// header was wrong.
func reasonFor(k sign.ErrKind) string {
	switch k {
	case sign.ErrStale:
		return apierr.ReasonStale
	case sign.ErrReplayed:
		return apierr.ReasonReplayed
	default:
		return apierr.ReasonSignature
	}
}
