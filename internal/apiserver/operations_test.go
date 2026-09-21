// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/code/internal/ops"
	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
	"github.com/RestlessDev/simple-container-agent/code/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// decodeBody unmarshals a JSON response body.
func decodeBody(b []byte, v any) error {
	return json.Unmarshal(b, v)
}

// opsServer builds a Server backed by an ops.Service on a fake clock.
func opsServer(t *testing.T) (*Server, *testSigner, *ops.Service) {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	st, err := state.Open(context.Background(), filepath.Join(t.TempDir(), "state.db"), clk)
	if err != nil {
		t.Fatalf("state.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	svc := &ops.Service{Store: st, Clock: clk, Rand: testutil.SeededRand(1)}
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
		Ops:    svc,
	})
	sg := &testSigner{t: t, clk: clk, priv: priv, keyID: "k1"}
	return s, sg, svc
}

func TestOperationsEndpoint_200And404(t *testing.T) {
	s, sg, svc := opsServer(t)
	op, err := svc.Start(context.Background(), "app-1", apitypes.OpDeploymentCreate, "admit")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, sg.req("GET", "/v1/operations/"+op.ID, nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200", rr.Code)
	}
	var got apitypes.Operation
	if err := decodeBody(rr.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.ID != op.ID || got.Kind != apitypes.OpDeploymentCreate {
		t.Fatalf("operation: got %+v", got)
	}
	// Unknown id.
	rr = httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, sg.req("GET", "/v1/operations/op_000000000000000000000000", nil))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("unknown id: got %d, want 404", rr.Code)
	}
	if code := errorCode(t, rr.Body.Bytes()); code != "not_found" {
		t.Fatalf("unknown id code: got %q, want not_found", code)
	}
	// Malformed id.
	rr = httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, sg.req("GET", "/v1/operations/not-an-op", nil))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("malformed id: got %d, want 404", rr.Code)
	}
}

func TestOperationsEndpoint_ReadOnlyKeyAllowed(t *testing.T) {
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	st, err := state.Open(context.Background(), filepath.Join(t.TempDir(), "state.db"), clk)
	if err != nil {
		t.Fatalf("state.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	svc := &ops.Service{Store: st, Clock: clk, Rand: testutil.SeededRand(1)}
	op, err := svc.Start(context.Background(), "app-1", apitypes.OpDeploymentCreate, "admit")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(testutil.SeededRand(3))
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	s := New(Options{
		Cert:   mustCert(t),
		Keys:   sign.NewKeySet(sign.PinnedKey{ID: "k1", Pub: pub, Role: sign.RoleReadOnly}),
		Clock:  clk,
		Rnd:    testutil.SeededRand(1),
		Logger: testLogger(),
		Ops:    svc,
	})
	sg := &testSigner{t: t, clk: clk, priv: priv, keyID: "k1"}
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, sg.req("GET", "/v1/operations/"+op.ID, nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("read-only key: got %d, want 200", rr.Code)
	}
}

func TestOperationsEndpoint_RequiresSignature(t *testing.T) {
	s, _, _ := opsServer(t)
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, httptest.NewRequest("GET", "/v1/operations/op_000000000000000000000000", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned: got %d, want 401", rr.Code)
	}
}

func TestOperationInProgress_Is409WithOperationID(t *testing.T) {
	s, sg, svc := opsServer(t)
	op, err := svc.Start(context.Background(), "app-1", apitypes.OpDeploymentStop, "stop")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	s.HandleFunc("POST /v1/deployments/{id}/stop", func(w http.ResponseWriter, r *http.Request) {
		depID := r.PathValue("id")
		opID, ok, err := svc.InFlight(r.Context(), depID)
		if err != nil {
			WriteError(w, r, err)
			return
		}
		if ok {
			writeInProgress(w, opID)
			return
		}
		WriteJSON(w, http.StatusOK, map[string]string{"ok": "true"})
	})
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, sg.req("POST", "/v1/deployments/app-1/stop", nil))
	if rr.Code != http.StatusConflict {
		t.Fatalf("status: got %d, want 409", rr.Code)
	}
	if code := errorCode(t, rr.Body.Bytes()); code != "operation_in_progress" {
		t.Fatalf("code: got %q, want operation_in_progress", code)
	}
	var body map[string]any
	if err := decodeBody(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	errObj, _ := body["error"].(map[string]any)
	details, _ := errObj["details"].(map[string]any)
	if details["operation_id"] != op.ID {
		t.Fatalf("details.operation_id: got %v, want %s", details["operation_id"], op.ID)
	}
}

func TestOperationInProgress_ReadsAreNotBlocked(t *testing.T) {
	s, sg, svc := opsServer(t)
	if _, err := svc.Start(context.Background(), "app-1", apitypes.OpDeploymentStop, "stop"); err != nil {
		t.Fatalf("Start: %v", err)
	}
	s.HandleFunc("GET /v1/deployments/{id}", func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]string{"id": r.PathValue("id")})
	})
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, sg.req("GET", "/v1/deployments/app-1", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET while op in flight: got %d, want 200", rr.Code)
	}
}
