// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
)

// idemRetention is how long a stored idempotency response is honored
// (guide §9.2: 24 hours).
const idemRetention = 24 * time.Hour

// idemResponseCap bounds the stored response body (guide §9.2: responses
// larger than 1 MiB are executed but not cached).
const idemResponseCap = 1 << 20

// IdemStore is the idempotency table surface the middleware needs,
// implemented by *state.Store.
type IdemStore interface {
	IdempotencyGet(ctx context.Context, key string) (state.IdemRecord, bool, error)
	IdempotencyPut(ctx context.Context, r state.IdemRecord) error
	IdempotencyPrune(ctx context.Context, olderThan time.Time) (int, error)
}

var idemKeyPattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)

// validIdemKey reports whether key matches the guide §9.2 shape: 1-128
// chars of [A-Za-z0-9_.:-].
func validIdemKey(key string) bool { return idemKeyPattern.MatchString(key) }

// storedResponse is the JSON blob kept in the idempotency table: the
// status, the headers that matter for a faithful replay (Content-Type,
// Location), and the body.
type storedResponse struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    []byte            `json:"body"`
}

// idempotencyMiddleware implements guide §9.2 for mutating requests that
// carry an Idempotency-Key. Keys are scoped to the calling CP key id, so
// two principals may reuse the same string. The middleware runs after
// role (unauthenticated callers cannot probe keys) and before the
// handler; the audit middleware wraps outside it so replays are audited
// with the replayed status.
func idempotencyMiddleware(st IdemStore, clk sys.Clock) Middleware {
	inflight := &inflightMap{}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !isMutating(r.Method) {
				next.ServeHTTP(w, r)
				return
			}
			vals, present := r.Header["Idempotency-Key"]
			if !present {
				next.ServeHTTP(w, r)
				return
			}
			key := ""
			if len(vals) > 0 {
				key = vals[0]
			}
			if !validIdemKey(key) {
				WriteError(w, r, apierr.NewCode(apierr.InvalidIdempotencyKey, "invalid idempotency key"))
				return
			}
			p, ok := PrincipalFrom(r.Context())
			if !ok {
				// Unreachable: roleMW already rejected the request.
				next.ServeHTTP(w, r)
				return
			}
			scoped := p.KeyID + "|" + key
			if !inflight.tryAcquire(scoped) {
				// Same key while the first request is in flight.
				w.Header().Set("Retry-After", "1")
				WriteError(w, r, apierr.NewCode(apierr.Conflict, "conflict"))
				return
			}
			defer inflight.release(scoped)

			hash := requestHash(r.Method, r.URL.EscapedPath(), r.URL.RawQuery, bodyFrom(r.Context()))
			rec, found, err := st.IdempotencyGet(r.Context(), scoped)
			if err != nil {
				WriteError(w, r, apierr.NewCode(apierr.Internal, "internal error"))
				return
			}
			if found && clk.Now().Sub(rec.CreatedAt) <= idemRetention {
				if rec.RequestHash != hash {
					WriteError(w, r, apierr.NewCode(apierr.IdempotencyKeyReused, "idempotency key reused"))
					return
				}
				replayStored(w, rec)
				return
			}

			recw := &idemRecorder{ResponseWriter: w}
			next.ServeHTTP(recw, r)
			if recw.status == 0 {
				recw.status = http.StatusOK
			}
			// 5xx and 429 are not stored (the retry executes again);
			// responses over the cap pass through uncached.
			if recw.status < 500 && recw.status != http.StatusTooManyRequests && !recw.capped {
				resp, err := json.Marshal(storedResponse{
					Status:  recw.status,
					Headers: storedHeaders(recw.Header()),
					Body:    recw.body,
				})
				if err == nil {
					_ = st.IdempotencyPut(r.Context(), state.IdemRecord{
						Key:         scoped,
						Method:      r.Method,
						Path:        r.URL.Path,
						RequestHash: hash,
						Status:      recw.status,
						Response:    resp,
					})
				}
			}
		})
	}
}

// requestHash is the identity of one request for idempotency purposes:
// sha256 over METHOD \n path \n canonical query \n hex(sha256(body)),
// reusing the sign package's canonical query so ordering is identical to
// the signature (guide §7.2).
func requestHash(method, escapedPath, rawQuery string, body []byte) string {
	sum := sha256.Sum256(body)
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s\n%s\n%s\n%x",
		strings.ToUpper(method), escapedPath, sign.CanonicalQuery(rawQuery), sum)
	return hex.EncodeToString(h.Sum(nil))
}

// replayStored writes the stored response with Idempotent-Replayed: true.
func replayStored(w http.ResponseWriter, rec state.IdemRecord) {
	var sr storedResponse
	if err := json.Unmarshal(rec.Response, &sr); err != nil {
		// Corrupt record: fail closed rather than replay garbage.
		WriteError(w, nil, apierr.NewCode(apierr.Internal, "internal error"))
		return
	}
	for k, v := range sr.Headers {
		w.Header().Set(k, v)
	}
	w.Header().Set("Idempotent-Replayed", "true")
	w.WriteHeader(sr.Status)
	_, _ = w.Write(sr.Body)
}

// storedHeaders keeps only the headers a faithful replay needs.
func storedHeaders(h http.Header) map[string]string {
	out := make(map[string]string)
	for _, k := range []string{"Content-Type", "Location"} {
		if v := h.Get(k); v != "" {
			out[k] = v
		}
	}
	return out
}

// idemRecorder captures status and up to idemResponseCap bytes of body
// while passing everything through to the real writer. It implements
// http.Flusher so streaming routes are not broken (they never carry
// idempotency keys anyway).
type idemRecorder struct {
	http.ResponseWriter
	status int
	body   []byte
	capped bool
}

func (r *idemRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *idemRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	if !r.capped {
		remaining := idemResponseCap - len(r.body)
		if len(b) > remaining {
			r.body = append(r.body, b[:remaining]...)
			r.capped = true
		} else {
			r.body = append(r.body, b...)
		}
	}
	return r.ResponseWriter.Write(b)
}

func (r *idemRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// inflightMap tracks keys whose first request is still executing, so a
// concurrent retry gets 409 conflict with Retry-After: 1 (guide §9.2).
type inflightMap struct {
	mu sync.Mutex
	m  map[string]bool
}

func (f *inflightMap) tryAcquire(k string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.m[k] {
		return false
	}
	if f.m == nil {
		f.m = make(map[string]bool)
	}
	f.m[k] = true
	return true
}

func (f *inflightMap) release(k string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.m, k)
}

// isMutating reports whether the method can carry an idempotency key
// (guide §9.2: POST, PUT, PATCH, DELETE).
func isMutating(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}
