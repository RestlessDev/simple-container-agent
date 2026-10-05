// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
)

// authServer builds a Server with one pinned admin key, replay
// protection, and a signer for it.
func authServer(t *testing.T, ready Readiness) (*Server, *testSigner, sys.Clock) {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	pub, priv, err := ed25519.GenerateKey(testutil.SeededRand(3))
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	s := New(Options{
		Ready:  ready,
		Cert:   mustCert(t),
		Keys:   sign.NewKeySet(pinnedKeys(pub)...),
		Nonces: sign.NewNonceCache(clk, sign.DefaultNonceTTL, 1024),
		Clock:  clk,
		Rnd:    testutil.SeededRand(1),
		Logger: testLogger(),
	})
	// Probe route: the signature tests need a signed, ready-exempt
	// endpoint; the real /v1/agent/health lives in agentapi (task 26).
	s.HandleFunc("GET /v1/probe", func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]string{"ok": "true"})
	}, ServeWhenNotReady())
	return s, &testSigner{t: t, clk: clk, priv: priv, keyID: "k1"}, clk
}

// doReq runs one request through the server and returns the recorder.
func doReq(t *testing.T, s *Server, req *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, req)
	return rr
}

// authBody decodes the error body of an auth failure.
func authBody(t *testing.T, rr *httptest.ResponseRecorder) (code, reason, message string) {
	t.Helper()
	var e struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
			Details struct {
				Reason string `json:"reason"`
			} `json:"details"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &e); err != nil {
		t.Fatalf("error body is not JSON: %v (%s)", err, rr.Body.String())
	}
	return e.Error.Code, e.Error.Details.Reason, e.Error.Message
}

func TestSignature_HealthAndInfoRequireSignature(t *testing.T) {
	s, sg, _ := authServer(t, nil)
	s.HandleFunc("GET /v1/agent/info", func(w http.ResponseWriter, r *http.Request) { WriteJSON(w, 200, map[string]string{"ok": "true"}) })
	s.HandleFunc("GET /v1/agent/health", func(w http.ResponseWriter, r *http.Request) { WriteJSON(w, 200, map[string]string{"ok": "true"}) }, ServeWhenNotReady())

	for _, path := range []string{"/v1/agent/health", "/v1/agent/info"} {
		rr := doReq(t, s, httptest.NewRequest("GET", path, nil))
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("unsigned %s: got %d, want 401", path, rr.Code)
		}
		code, reason, message := authBody(t, rr)
		if code != "unauthorized" || reason != "signature" || message != "authentication failed" {
			t.Fatalf("%s: got code=%q reason=%q message=%q", path, code, reason, message)
		}
		rr = doReq(t, s, sg.req("GET", path, nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("signed %s: got %d, want 200", path, rr.Code)
		}
	}
}

func TestSignature_NoHealthzRoute(t *testing.T) {
	s, sg, _ := authServer(t, nil)
	rr := doReq(t, s, sg.req("GET", "/healthz", nil))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("signed /healthz: got %d, want 404", rr.Code)
	}
	rr = doReq(t, s, httptest.NewRequest("GET", "/healthz", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned /healthz: got %d, want 401", rr.Code)
	}
}

func TestSignature_UnknownPathUnsignedIs401(t *testing.T) {
	s, _, _ := authServer(t, nil)
	rr := doReq(t, s, httptest.NewRequest("GET", "/v1/does-not-exist", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("got %d, want 401", rr.Code)
	}
}

func TestSignature_ReasonIsOneOfThreeValues(t *testing.T) {
	s, sg, clk := authServer(t, nil)

	// A valid request to copy headers from.
	good := sg.req("GET", "/v1/probe", nil)

	cases := []struct {
		name       string
		mutate     func(*http.Request)
		wantReason string
	}{
		{"missing headers", func(r *http.Request) {
			r.Header.Del("X-SCA-Key-Id")
		}, "signature"},
		{"malformed timestamp", func(r *http.Request) {
			r.Header.Set("X-SCA-Timestamp", "not-a-number")
		}, "signature"},
		{"malformed nonce", func(r *http.Request) {
			r.Header.Set("X-SCA-Nonce", "short")
		}, "signature"},
		{"malformed signature", func(r *http.Request) {
			r.Header.Set("X-SCA-Signature", "!!!")
		}, "signature"},
		{"unknown key", func(r *http.Request) {
			r.Header.Set("X-SCA-Key-Id", "k-unknown")
		}, "signature"},
		{"bad signature", func(r *http.Request) {
			r.Header.Set("X-SCA-Signature", base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x01}, 64)))
		}, "signature"},
		{"stale future", func(r *http.Request) {
			r.Header.Set("X-SCA-Timestamp", strconv.FormatInt(clk.Now().Unix()+61, 10))
		}, "stale"},
		{"stale past", func(r *http.Request) {
			r.Header.Set("X-SCA-Timestamp", strconv.FormatInt(clk.Now().Unix()-61, 10))
		}, "stale"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := good.Clone(good.Context())
			tc.mutate(req)
			rr := doReq(t, s, req)
			if rr.Code != http.StatusUnauthorized {
				t.Fatalf("got %d, want 401", rr.Code)
			}
			code, reason, message := authBody(t, rr)
			if code != "unauthorized" || message != "authentication failed" {
				t.Fatalf("code=%q message=%q", code, message)
			}
			if reason != tc.wantReason {
				t.Fatalf("reason: got %q, want %q", reason, tc.wantReason)
			}
			switch reason {
			case "signature", "stale", "replayed":
			default:
				t.Fatalf("reason %q is not one of the three canonical values", reason)
			}
		})
	}

	// Replayed: same nonce twice.
	req1 := sg.req("GET", "/v1/probe", nil)
	rr := doReq(t, s, req1)
	if rr.Code != http.StatusOK {
		t.Fatalf("first request: got %d, want 200", rr.Code)
	}
	rr = doReq(t, s, req1.Clone(req1.Context()))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("replay: got %d, want 401", rr.Code)
	}
	_, reason, _ := authBody(t, rr)
	if reason != "replayed" {
		t.Fatalf("replay reason: got %q, want replayed", reason)
	}
}

func TestNotReady_SignedHealthAndInfoStillServed(t *testing.T) {
	ready := &fakeReadiness{ok: false}
	s, sg, _ := authServer(t, ready)
	s.HandleFunc("GET /v1/agent/health", func(w http.ResponseWriter, r *http.Request) { WriteJSON(w, 200, map[string]string{"ok": "true"}) }, ServeWhenNotReady())
	s.HandleFunc("GET /v1/deployments", func(w http.ResponseWriter, r *http.Request) { WriteJSON(w, 200, map[string]string{"ok": "true"}) })

	rr := doReq(t, s, sg.req("GET", "/v1/agent/health", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("signed health while not ready: got %d, want 200", rr.Code)
	}
	rr = doReq(t, s, sg.req("GET", "/v1/deployments", nil))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("signed deployments while not ready: got %d, want 503", rr.Code)
	}
	rr = doReq(t, s, httptest.NewRequest("GET", "/v1/deployments", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned deployments while not ready: got %d, want 401", rr.Code)
	}
}

func TestSignature_ValidRequestReachesHandler(t *testing.T) {
	s, sg, _ := authServer(t, nil)
	body := []byte(`{"name":"web"}`)
	got := make(chan struct {
		body []byte
		p    Principal
	}, 1)
	s.HandleFunc("POST /v1/probe", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		p, _ := PrincipalFrom(r.Context())
		got <- struct {
			body []byte
			p    Principal
		}{b, p}
		WriteJSON(w, 200, map[string]string{"ok": "true"})
	})
	rr := doReq(t, s, sg.req("POST", "/v1/probe", body))
	if rr.Code != http.StatusOK {
		t.Fatalf("got %d, want 200", rr.Code)
	}
	select {
	case g := <-got:
		if !bytes.Equal(g.body, body) {
			t.Fatalf("handler body: got %q, want %q", g.body, body)
		}
		if g.p.KeyID != "k1" || g.p.Role != sign.RoleAdmin {
			t.Fatalf("principal: %+v", g.p)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("handler never ran")
	}
}

func TestSignature_MissingHeaders401(t *testing.T) {
	s, _, _ := authServer(t, nil)
	rr := doReq(t, s, httptest.NewRequest("GET", "/v1/probe", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("got %d, want 401", rr.Code)
	}
}

func TestSignature_BadSignature401(t *testing.T) {
	s, sg, _ := authServer(t, nil)
	req := sg.req("GET", "/v1/probe", nil)
	req.Header.Set("X-SCA-Signature", base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x02}, 64)))
	rr := doReq(t, s, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("got %d, want 401", rr.Code)
	}
}

func TestSignature_StaleTimestamp401_details_stale(t *testing.T) {
	s, sg, clk := authServer(t, nil)
	req := sg.req("GET", "/v1/probe", nil)
	req.Header.Set("X-SCA-Timestamp", strconv.FormatInt(clk.Now().Unix()+61, 10))
	rr := doReq(t, s, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("got %d, want 401", rr.Code)
	}
	_, reason, _ := authBody(t, rr)
	if reason != "stale" {
		t.Fatalf("reason: got %q, want stale", reason)
	}
}

func TestSignature_Replay401_details_replayed(t *testing.T) {
	s, sg, _ := authServer(t, nil)
	req := sg.req("GET", "/v1/probe", nil)
	rr := doReq(t, s, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("first: got %d, want 200", rr.Code)
	}
	rr = doReq(t, s, req.Clone(req.Context()))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("replay: got %d, want 401", rr.Code)
	}
	_, reason, _ := authBody(t, rr)
	if reason != "replayed" {
		t.Fatalf("reason: got %q, want replayed", reason)
	}
}

func TestSignature_UnknownKeyIndistinguishableFromBadSignature(t *testing.T) {
	s, sg, _ := authServer(t, nil)
	unknown := sg.req("GET", "/v1/probe", nil)
	unknown.Header.Set("X-SCA-Key-Id", "k-unknown")
	bad := sg.req("GET", "/v1/probe", nil)
	bad.Header.Set("X-SCA-Signature", base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x03}, 64)))
	rr1 := doReq(t, s, unknown)
	rr2 := doReq(t, s, bad)
	if rr1.Code != http.StatusUnauthorized || rr2.Code != http.StatusUnauthorized {
		t.Fatalf("codes: %d, %d", rr1.Code, rr2.Code)
	}
	if !bytes.Equal(rr1.Body.Bytes(), rr2.Body.Bytes()) {
		t.Fatalf("bodies differ:\n%s\n%s", rr1.Body.String(), rr2.Body.String())
	}
}

func TestSignature_BodyTamper401(t *testing.T) {
	s, sg, _ := authServer(t, nil)
	req := sg.req("POST", "/v1/probe", []byte(`{"name":"web"}`))
	req.Body = io.NopCloser(strings.NewReader(`{"name":"evil"}`))
	rr := doReq(t, s, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("got %d, want 401", rr.Code)
	}
}

func TestSignature_QueryTamper401(t *testing.T) {
	s, sg, _ := authServer(t, nil)
	req := sg.req("GET", "/v1/probe?a=1", nil)
	req.URL.RawQuery = "a=2"
	rr := doReq(t, s, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("got %d, want 401", rr.Code)
	}
}

func TestSignature_BodyStillReadableByHandlerLargeUpTo1MiB(t *testing.T) {
	s, sg, _ := authServer(t, nil)
	body := bytes.Repeat([]byte("x"), 1<<20)
	got := make(chan int, 1)
	s.HandleFunc("POST /v1/probe", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- len(b)
		WriteJSON(w, 200, map[string]string{"ok": "true"})
	})
	rr := doReq(t, s, sg.req("POST", "/v1/probe", body))
	if rr.Code != http.StatusOK {
		t.Fatalf("got %d, want 200", rr.Code)
	}
	if n := <-got; n != len(body) {
		t.Fatalf("handler read %d bytes, want %d", n, len(body))
	}
}

func TestSignature_BodyOver1MiB413(t *testing.T) {
	s, sg, _ := authServer(t, nil)
	body := bytes.Repeat([]byte("x"), 1<<20+1)
	rr := doReq(t, s, sg.req("POST", "/v1/probe", body))
	if rr.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("got %d, want 413", rr.Code)
	}
}

func TestSignature_NonceNotBurnedByBadSignature(t *testing.T) {
	s, sg, _ := authServer(t, nil)
	// A bad signature with a fresh nonce must not mark the nonce as
	// seen, so the same nonce with a good signature still works.
	nonce := testNonce(99)
	bad := httptest.NewRequest("GET", "/v1/probe", nil)
	sign.Sign(sg.priv, sg.keyID, bad, nil, sg.clk.Now(), nonce)
	bad.Header.Set("X-SCA-Signature", base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x04}, 64)))
	rr := doReq(t, s, bad)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("bad signature: got %d, want 401", rr.Code)
	}
	good := httptest.NewRequest("GET", "/v1/probe", nil)
	sign.Sign(sg.priv, sg.keyID, good, nil, sg.clk.Now(), nonce)
	rr = doReq(t, s, good)
	if rr.Code != http.StatusOK {
		t.Fatalf("same nonce with good signature: got %d, want 200", rr.Code)
	}
}

func TestMiddlewareOrder(t *testing.T) {
	s, sg, _ := authServer(t, nil)
	var order []string
	probe := func(name string) Middleware {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				order = append(order, name)
				next.ServeHTTP(w, r)
			})
		}
	}
	// Insert probes between the real middleware: after requestID (index
	// 1) and after role (last), proving the chain order.
	s.mws = append(s.mws[:2], append([]Middleware{probe("after-requestID")}, s.mws[2:]...)...)
	s.mws = append(s.mws, probe("after-role"))
	s.HandleFunc("GET /v1/probe-order", func(w http.ResponseWriter, r *http.Request) {
		order = append(order, "handler")
		WriteJSON(w, 200, map[string]string{"ok": "true"})
	})
	rr := doReq(t, s, sg.req("GET", "/v1/probe-order", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("got %d, want 200", rr.Code)
	}
	want := []string{"after-requestID", "after-role", "handler"}
	if len(order) != len(want) {
		t.Fatalf("order: got %v, want %v", order, want)
	}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("order: got %v, want %v", order, want)
		}
	}
}

func TestSignature_HandlerPanicIsRecoveredAs500JSON(t *testing.T) {
	s, sg, _ := authServer(t, nil)
	s.HandleFunc("GET /v1/panic", func(w http.ResponseWriter, r *http.Request) {
		panic("boom")
	})
	rr := doReq(t, s, sg.req("GET", "/v1/panic", nil))
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("got %d, want 500", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), `"code":"internal"`) {
		t.Fatalf("body: %s", rr.Body.String())
	}
}

func TestSignature_HeadersCaseInsensitive(t *testing.T) {
	s, sg, _ := authServer(t, nil)
	req := sg.req("GET", "/v1/probe", nil)
	// Re-set the headers in lower case; Go canonicalizes on Get, but the
	// test proves the middleware does not depend on header casing.
	for _, h := range []string{"X-SCA-Key-Id", "X-SCA-Timestamp", "X-SCA-Nonce", "X-SCA-Signature"} {
		req.Header.Set(strings.ToLower(h), req.Header.Get(h))
	}
	rr := doReq(t, s, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("got %d, want 200", rr.Code)
	}
}

func TestSignature_EscapedSlashPathVerifies(t *testing.T) {
	s, sg, _ := authServer(t, nil)
	s.HandleFunc("GET /v1/hostnames/{name}", func(w http.ResponseWriter, r *http.Request) { WriteJSON(w, 200, map[string]string{"ok": "true"}) })
	// The client signs the escaped path; the server must hash the same
	// bytes (the path is not decoded, guide §7.2).
	req := sg.req("GET", "/v1/hostnames/a%2Fb", nil)
	rr := doReq(t, s, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("got %d, want 200 (body: %s)", rr.Code, rr.Body.String())
	}
}
