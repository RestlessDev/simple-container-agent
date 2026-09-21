// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
	"github.com/RestlessDev/simple-container-agent/code/internal/testutil"
)

// idemServer builds a Server with an idempotency store and a signed
// request helper.
func idemServer(t *testing.T, st IdemStore) (*Server, *testSigner, *sys.FakeClock) {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	pub, priv, err := ed25519.GenerateKey(testutil.SeededRand(3))
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	s := New(Options{
		Cert:   mustCert(t),
		Keys:   sign.NewKeySet(pinnedKeys(pub)...),
		Clock:  clk,
		Rnd:    testutil.SeededRand(1),
		Logger: testLogger(),
		Idem:   st,
	})
	sg := &testSigner{t: t, clk: clk, priv: priv, keyID: "k1"}
	return s, sg, clk
}

// countingHandler returns a handler that increments count and answers
// with status (500/429/400 map to the canonical error bodies).
func countingHandler(count *int, status int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		*count++
		switch status {
		case http.StatusInternalServerError:
			WriteError(w, r, apierr.NewCode(apierr.Internal, "boom"))
		case http.StatusTooManyRequests:
			WriteError(w, r, apierr.NewCode(apierr.RateLimited, "slow down"))
		case http.StatusBadRequest:
			WriteError(w, r, apierr.NewCode(apierr.InvalidRequest, "bad"))
		default:
			WriteJSON(w, status, map[string]string{"id": "thing-1"})
		}
	}
}

func TestIdem_FirstRequestExecutesAndStores(t *testing.T) {
	s, sg, _ := idemServer(t, testutil.TempStore(t))
	count := 0
	s.HandleFunc("POST /v1/things", countingHandler(&count, http.StatusCreated))
	req := sg.req("POST", "/v1/things", []byte(`{"name":"x"}`))
	req.Header.Set("Idempotency-Key", "create-thing-1")
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("status: got %d, want 201", rr.Code)
	}
	if count != 1 {
		t.Fatalf("handler calls: got %d, want 1", count)
	}
	if rr.Header().Get("Idempotent-Replayed") != "" {
		t.Fatalf("first request must not be marked replayed")
	}
}

func TestIdem_RetryReplaysStoredResponse(t *testing.T) {
	s, sg, _ := idemServer(t, testutil.TempStore(t))
	count := 0
	s.HandleFunc("POST /v1/things", countingHandler(&count, http.StatusCreated))
	body := []byte(`{"name":"x"}`)
	for i := 0; i < 2; i++ {
		req := sg.req("POST", "/v1/things", body)
		req.Header.Set("Idempotency-Key", "create-thing-1")
		rr := httptest.NewRecorder()
		s.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusCreated {
			t.Fatalf("attempt %d status: got %d, want 201", i+1, rr.Code)
		}
		if i == 1 && rr.Header().Get("Idempotent-Replayed") != "true" {
			t.Fatalf("retry must be marked Idempotent-Replayed: true")
		}
	}
	if count != 1 {
		t.Fatalf("handler calls: got %d, want 1", count)
	}
}

func TestIdem_ReplayIncludesLocationAndContentType(t *testing.T) {
	s, sg, _ := idemServer(t, testutil.TempStore(t))
	count := 0
	s.HandleFunc("POST /v1/things", func(w http.ResponseWriter, r *http.Request) {
		count++
		w.Header().Set("Location", "/v1/things/thing-1")
		WriteJSON(w, http.StatusCreated, map[string]string{"id": "thing-1"})
	})
	body := []byte(`{"name":"x"}`)
	for i := 0; i < 2; i++ {
		req := sg.req("POST", "/v1/things", body)
		req.Header.Set("Idempotency-Key", "create-thing-1")
		rr := httptest.NewRecorder()
		s.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusCreated {
			t.Fatalf("attempt %d status: got %d, want 201", i+1, rr.Code)
		}
		if rr.Header().Get("Location") != "/v1/things/thing-1" {
			t.Fatalf("attempt %d Location: got %q", i+1, rr.Header().Get("Location"))
		}
		if !strings.HasPrefix(rr.Header().Get("Content-Type"), "application/json") {
			t.Fatalf("attempt %d Content-Type: got %q", i+1, rr.Header().Get("Content-Type"))
		}
	}
}

func TestIdem_ReplayedResponseKeepsOriginalStatus202(t *testing.T) {
	s, sg, _ := idemServer(t, testutil.TempStore(t))
	count := 0
	s.HandleFunc("POST /v1/things", countingHandler(&count, http.StatusAccepted))
	body := []byte(`{"name":"x"}`)
	for i := 0; i < 2; i++ {
		req := sg.req("POST", "/v1/things", body)
		req.Header.Set("Idempotency-Key", "create-thing-1")
		rr := httptest.NewRecorder()
		s.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusAccepted {
			t.Fatalf("attempt %d status: got %d, want 202", i+1, rr.Code)
		}
	}
	if count != 1 {
		t.Fatalf("handler calls: got %d, want 1", count)
	}
}

func TestIdem_SameKeyDifferentBody409(t *testing.T) {
	s, sg, _ := idemServer(t, testutil.TempStore(t))
	count := 0
	s.HandleFunc("POST /v1/things", countingHandler(&count, http.StatusCreated))
	req := sg.req("POST", "/v1/things", []byte(`{"name":"x"}`))
	req.Header.Set("Idempotency-Key", "create-thing-1")
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("first status: got %d, want 201", rr.Code)
	}
	req = sg.req("POST", "/v1/things", []byte(`{"name":"y"}`))
	req.Header.Set("Idempotency-Key", "create-thing-1")
	rr = httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusConflict {
		t.Fatalf("retry status: got %d, want 409", rr.Code)
	}
	if code := errorCode(t, rr.Body.Bytes()); code != "idempotency_key_reused" {
		t.Fatalf("code: got %q, want idempotency_key_reused", code)
	}
	if count != 1 {
		t.Fatalf("handler calls: got %d, want 1", count)
	}
}

func TestIdem_SameKeyDifferentPath409(t *testing.T) {
	s, sg, _ := idemServer(t, testutil.TempStore(t))
	count := 0
	s.HandleFunc("POST /v1/things", countingHandler(&count, http.StatusCreated))
	s.HandleFunc("POST /v1/other", countingHandler(&count, http.StatusCreated))
	req := sg.req("POST", "/v1/things", []byte(`{"name":"x"}`))
	req.Header.Set("Idempotency-Key", "create-thing-1")
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("first status: got %d, want 201", rr.Code)
	}
	req = sg.req("POST", "/v1/other", []byte(`{"name":"x"}`))
	req.Header.Set("Idempotency-Key", "create-thing-1")
	rr = httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusConflict {
		t.Fatalf("retry status: got %d, want 409", rr.Code)
	}
	if code := errorCode(t, rr.Body.Bytes()); code != "idempotency_key_reused" {
		t.Fatalf("code: got %q, want idempotency_key_reused", code)
	}
}

func TestIdem_SameKeyDifferentQuery409(t *testing.T) {
	s, sg, _ := idemServer(t, testutil.TempStore(t))
	count := 0
	s.HandleFunc("POST /v1/things", countingHandler(&count, http.StatusCreated))
	req := sg.req("POST", "/v1/things?wait=true", []byte(`{"name":"x"}`))
	req.Header.Set("Idempotency-Key", "create-thing-1")
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("first status: got %d, want 201", rr.Code)
	}
	req = sg.req("POST", "/v1/things?wait=false", []byte(`{"name":"x"}`))
	req.Header.Set("Idempotency-Key", "create-thing-1")
	rr = httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusConflict {
		t.Fatalf("retry status: got %d, want 409", rr.Code)
	}
	if code := errorCode(t, rr.Body.Bytes()); code != "idempotency_key_reused" {
		t.Fatalf("code: got %q, want idempotency_key_reused", code)
	}
}

func TestIdem_ConcurrentSameKeyOnlyOneExecutes(t *testing.T) {
	s, sg, _ := idemServer(t, testutil.TempStore(t))
	count := 0
	started := make(chan struct{})
	release := make(chan struct{})
	s.HandleFunc("POST /v1/things", func(w http.ResponseWriter, r *http.Request) {
		count++
		close(started)
		<-release
		WriteJSON(w, http.StatusCreated, map[string]string{"id": "thing-1"})
	})
	body := []byte(`{"name":"x"}`)
	first := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		req := sg.req("POST", "/v1/things", body)
		req.Header.Set("Idempotency-Key", "create-thing-1")
		rr := httptest.NewRecorder()
		s.Handler().ServeHTTP(rr, req)
		first <- rr
	}()
	<-started
	req := sg.req("POST", "/v1/things", body)
	req.Header.Set("Idempotency-Key", "create-thing-1")
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusConflict {
		t.Fatalf("concurrent status: got %d, want 409", rr.Code)
	}
	if code := errorCode(t, rr.Body.Bytes()); code != "conflict" {
		t.Fatalf("code: got %q, want conflict", code)
	}
	if rr.Header().Get("Retry-After") != "1" {
		t.Fatalf("Retry-After: got %q, want 1", rr.Header().Get("Retry-After"))
	}
	close(release)
	firstRR := <-first
	if firstRR.Code != http.StatusCreated {
		t.Fatalf("first status: got %d, want 201", firstRR.Code)
	}
	if count != 1 {
		t.Fatalf("handler calls: got %d, want 1", count)
	}
}

func TestIdem_InvalidKeyFormat400(t *testing.T) {
	s, sg, _ := idemServer(t, testutil.TempStore(t))
	count := 0
	s.HandleFunc("POST /v1/things", countingHandler(&count, http.StatusCreated))
	bad := []string{
		"",                       // present but empty
		strings.Repeat("a", 129), // too long
		"has space",
		"has/slash",
		"ünïcode",
	}
	for _, key := range bad {
		req := sg.req("POST", "/v1/things", []byte(`{"name":"x"}`))
		req.Header.Set("Idempotency-Key", key)
		rr := httptest.NewRecorder()
		s.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("key %q: got %d, want 400", key, rr.Code)
		}
		if code := errorCode(t, rr.Body.Bytes()); code != "invalid_idempotency_key" {
			t.Fatalf("key %q: code %q, want invalid_idempotency_key", key, code)
		}
	}
	if count != 0 {
		t.Fatalf("handler calls: got %d, want 0", count)
	}
}

func TestIdem_AppliesToPOSTPUTPATCHDELETE(t *testing.T) {
	s, sg, _ := idemServer(t, testutil.TempStore(t))
	count := 0
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		s.HandleFunc(m+" /v1/things", countingHandler(&count, http.StatusOK))
	}
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		body := []byte(`{"name":"x"}`)
		for i := 0; i < 2; i++ {
			req := sg.req(m, "/v1/things", body)
			req.Header.Set("Idempotency-Key", "key-"+m)
			rr := httptest.NewRecorder()
			s.Handler().ServeHTTP(rr, req)
			if rr.Code != http.StatusOK {
				t.Fatalf("%s attempt %d: got %d, want 200", m, i+1, rr.Code)
			}
		}
	}
	if count != 4 {
		t.Fatalf("handler calls: got %d, want 4 (one per method)", count)
	}
}

func TestIdem_IgnoredForGETAndWithoutHeader(t *testing.T) {
	s, sg, _ := idemServer(t, testutil.TempStore(t))
	count := 0
	s.HandleFunc("GET /v1/things", countingHandler(&count, http.StatusOK))
	s.HandleFunc("POST /v1/things", countingHandler(&count, http.StatusCreated))
	// GET with a key: no idempotency behavior.
	for i := 0; i < 2; i++ {
		req := sg.req("GET", "/v1/things", nil)
		req.Header.Set("Idempotency-Key", "get-key")
		rr := httptest.NewRecorder()
		s.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET attempt %d: got %d, want 200", i+1, rr.Code)
		}
		if rr.Header().Get("Idempotent-Replayed") != "" {
			t.Fatalf("GET must never be replayed")
		}
	}
	// POST without a header: executed normally.
	for i := 0; i < 2; i++ {
		rr := httptest.NewRecorder()
		s.Handler().ServeHTTP(rr, sg.req("POST", "/v1/things", []byte(`{"name":"x"}`)))
		if rr.Code != http.StatusCreated {
			t.Fatalf("POST attempt %d: got %d, want 201", i+1, rr.Code)
		}
	}
	if count != 4 {
		t.Fatalf("handler calls: got %d, want 4", count)
	}
}

func TestIdem_5xxNotStored(t *testing.T) {
	s, sg, _ := idemServer(t, testutil.TempStore(t))
	count := 0
	s.HandleFunc("POST /v1/things", countingHandler(&count, http.StatusInternalServerError))
	body := []byte(`{"name":"x"}`)
	for i := 0; i < 2; i++ {
		req := sg.req("POST", "/v1/things", body)
		req.Header.Set("Idempotency-Key", "create-thing-1")
		rr := httptest.NewRecorder()
		s.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusInternalServerError {
			t.Fatalf("attempt %d: got %d, want 500", i+1, rr.Code)
		}
	}
	if count != 2 {
		t.Fatalf("handler calls: got %d, want 2 (5xx not stored)", count)
	}
}

func TestIdem_429NotStored(t *testing.T) {
	s, sg, _ := idemServer(t, testutil.TempStore(t))
	count := 0
	s.HandleFunc("POST /v1/things", countingHandler(&count, http.StatusTooManyRequests))
	body := []byte(`{"name":"x"}`)
	for i := 0; i < 2; i++ {
		req := sg.req("POST", "/v1/things", body)
		req.Header.Set("Idempotency-Key", "create-thing-1")
		rr := httptest.NewRecorder()
		s.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusTooManyRequests {
			t.Fatalf("attempt %d: got %d, want 429", i+1, rr.Code)
		}
	}
	if count != 2 {
		t.Fatalf("handler calls: got %d, want 2 (429 not stored)", count)
	}
}

func TestIdem_4xxStored(t *testing.T) {
	s, sg, _ := idemServer(t, testutil.TempStore(t))
	count := 0
	s.HandleFunc("POST /v1/things", countingHandler(&count, http.StatusBadRequest))
	body := []byte(`{"name":"x"}`)
	for i := 0; i < 2; i++ {
		req := sg.req("POST", "/v1/things", body)
		req.Header.Set("Idempotency-Key", "create-thing-1")
		rr := httptest.NewRecorder()
		s.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("attempt %d: got %d, want 400", i+1, rr.Code)
		}
	}
	if count != 1 {
		t.Fatalf("handler calls: got %d, want 1 (4xx stored)", count)
	}
}

func TestIdem_ResponseOverCapPassesThroughUncached(t *testing.T) {
	s, sg, _ := idemServer(t, testutil.TempStore(t))
	count := 0
	s.HandleFunc("POST /v1/things", func(w http.ResponseWriter, r *http.Request) {
		count++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("x"), 2<<20))
	})
	body := []byte(`{"name":"x"}`)
	for i := 0; i < 2; i++ {
		req := sg.req("POST", "/v1/things", body)
		req.Header.Set("Idempotency-Key", "create-thing-1")
		rr := httptest.NewRecorder()
		s.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("attempt %d: got %d, want 200", i+1, rr.Code)
		}
	}
	if count != 2 {
		t.Fatalf("handler calls: got %d, want 2 (over-cap not cached)", count)
	}
}

func TestIdem_KeyScopedToPrincipal(t *testing.T) {
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	pub1, priv1, err := ed25519.GenerateKey(testutil.SeededRand(3))
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pub2, priv2, err := ed25519.GenerateKey(testutil.SeededRand(4))
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	s := New(Options{
		Cert:   mustCert(t),
		Keys:   sign.NewKeySet(pinnedKeys(pub1, pub2)...),
		Clock:  clk,
		Rnd:    testutil.SeededRand(1),
		Logger: testLogger(),
		Idem:   testutil.TempStore(t),
	})
	sg1 := &testSigner{t: t, clk: clk, priv: priv1, keyID: "k1"}
	sg2 := &testSigner{t: t, clk: clk, priv: priv2, keyID: "k2"}
	count := 0
	s.HandleFunc("POST /v1/things", countingHandler(&count, http.StatusCreated))
	body := []byte(`{"name":"x"}`)
	for _, sg := range []*testSigner{sg1, sg2} {
		req := sg.req("POST", "/v1/things", body)
		req.Header.Set("Idempotency-Key", "shared-key")
		rr := httptest.NewRecorder()
		s.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusCreated {
			t.Fatalf("status: got %d, want 201", rr.Code)
		}
	}
	if count != 2 {
		t.Fatalf("handler calls: got %d, want 2 (keys scoped per principal)", count)
	}
}

func TestIdem_PruneAfter24h(t *testing.T) {
	s, sg, clk := idemServer(t, testutil.TempStore(t))
	count := 0
	s.HandleFunc("POST /v1/things", countingHandler(&count, http.StatusCreated))
	body := []byte(`{"name":"x"}`)
	req := sg.req("POST", "/v1/things", body)
	req.Header.Set("Idempotency-Key", "create-thing-1")
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("first status: got %d, want 201", rr.Code)
	}
	clk.Advance(24*time.Hour + time.Second)
	req = sg.req("POST", "/v1/things", body)
	req.Header.Set("Idempotency-Key", "create-thing-1")
	rr = httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("retry after 24h: got %d, want 201", rr.Code)
	}
	if count != 2 {
		t.Fatalf("handler calls: got %d, want 2 (expired key executes again)", count)
	}
}

func TestIdem_StoreErrorIs500(t *testing.T) {
	s, sg, _ := idemServer(t, &failingIdemStore{})
	count := 0
	s.HandleFunc("POST /v1/things", countingHandler(&count, http.StatusCreated))
	req := sg.req("POST", "/v1/things", []byte(`{"name":"x"}`))
	req.Header.Set("Idempotency-Key", "create-thing-1")
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("status: got %d, want 500", rr.Code)
	}
	if code := errorCode(t, rr.Body.Bytes()); code != "internal" {
		t.Fatalf("code: got %q, want internal", code)
	}
}

// failingIdemStore fails every read, simulating a broken store.
type failingIdemStore struct{}

func (failingIdemStore) IdempotencyGet(ctx context.Context, key string) (state.IdemRecord, bool, error) {
	return state.IdemRecord{}, false, errStore
}

func (failingIdemStore) IdempotencyPut(ctx context.Context, r state.IdemRecord) error {
	return errStore
}

func (failingIdemStore) IdempotencyPrune(ctx context.Context, olderThan time.Time) (int, error) {
	return 0, errStore
}

var errStore = apierr.NewCode(apierr.Internal, "store down")
