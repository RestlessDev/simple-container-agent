// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
	"github.com/RestlessDev/simple-container-agent/code/internal/testutil"
)

// roleServer builds a Server with one admin key and one read-only key.
func roleServer(t *testing.T) (*Server, *testSigner, *testSigner) {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	adminPub, adminPriv, err := ed25519.GenerateKey(testutil.SeededRand(3))
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	roPub, roPriv, err := ed25519.GenerateKey(testutil.SeededRand(4))
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	s := New(Options{
		Cert: mustCert(t),
		Keys: sign.NewKeySet(
			sign.PinnedKey{ID: "admin", Pub: adminPub, Role: sign.RoleAdmin},
			sign.PinnedKey{ID: "ro", Pub: roPub, Role: sign.RoleReadOnly},
		),
		Clock:  clk,
		Rnd:    testutil.SeededRand(1),
		Logger: testLogger(),
	})
	return s,
		&testSigner{t: t, clk: clk, priv: adminPriv, keyID: "admin"},
		&testSigner{t: t, clk: clk, priv: roPriv, keyID: "ro"}
}

func TestRole_ReadOnlyCanGetButNotPost(t *testing.T) {
	s, admin, ro := roleServer(t)
	ok := func(w http.ResponseWriter, r *http.Request) { WriteJSON(w, 200, map[string]string{"ok": "true"}) }
	s.HandleFunc("GET /v1/probe", ok)
	s.HandleFunc("POST /v1/probe", ok)

	rr := doReq(t, s, ro.req("GET", "/v1/probe", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("read-only GET: got %d, want 200", rr.Code)
	}
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		rr = doReq(t, s, ro.req(method, "/v1/probe", nil))
		if rr.Code != http.StatusForbidden {
			t.Fatalf("read-only %s: got %d, want 403", method, rr.Code)
		}
		code, _, _ := authBody(t, rr)
		if code != "forbidden" {
			t.Fatalf("read-only %s code: got %q, want forbidden", method, code)
		}
	}
	// Admin can POST.
	rr = doReq(t, s, admin.req("POST", "/v1/probe", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("admin POST: got %d, want 200", rr.Code)
	}
}

func TestRole_ReadOnlyCanHead(t *testing.T) {
	s, _, ro := roleServer(t)
	s.HandleFunc("GET /v1/probe", func(w http.ResponseWriter, r *http.Request) { WriteJSON(w, 200, map[string]string{"ok": "true"}) })
	rr := doReq(t, s, ro.req("HEAD", "/v1/probe", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("read-only HEAD: got %d, want 200", rr.Code)
	}
}

func TestRole_AdminOnlyRouteRejectsReadOnlyGET(t *testing.T) {
	s, admin, ro := roleServer(t)
	s.HandleFunc("GET /v1/agent/logs", func(w http.ResponseWriter, r *http.Request) { WriteJSON(w, 200, map[string]string{"ok": "true"}) }, RequireRole(sign.RoleAdmin))

	rr := doReq(t, s, ro.req("GET", "/v1/agent/logs", nil))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("read-only GET on admin route: got %d, want 403", rr.Code)
	}
	rr = doReq(t, s, admin.req("GET", "/v1/agent/logs", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("admin GET on admin route: got %d, want 200", rr.Code)
	}
}

func TestRole_ForbiddenIsAfterAuth(t *testing.T) {
	s, _, _ := roleServer(t)
	s.HandleFunc("GET /v1/agent/logs", func(w http.ResponseWriter, r *http.Request) { WriteJSON(w, 200, map[string]string{"ok": "true"}) }, RequireRole(sign.RoleAdmin))
	// A bad signature on an admin-only route is 401, never 403.
	req := httptest.NewRequest("GET", "/v1/agent/logs", nil)
	req.Header.Set("X-SCA-Key-Id", "admin")
	req.Header.Set("X-SCA-Timestamp", "1136239445")
	req.Header.Set("X-SCA-Nonce", "n000000000000001")
	req.Header.Set("X-SCA-Signature", "AAAA")
	rr := doReq(t, s, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("got %d, want 401", rr.Code)
	}
}
