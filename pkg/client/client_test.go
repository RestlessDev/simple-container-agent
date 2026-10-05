// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func TestNew_RequiresBaseURL(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Fatal("expected error for empty BaseURL")
	}
}

func TestNew_RejectsBadPin(t *testing.T) {
	for _, pin := range []string{"sha256:zz", "md5:abcd", "sha256:abcd"} {
		_, err := New(Options{BaseURL: "https://x", AgentSPKIPin: pin})
		if err == nil {
			t.Fatalf("expected error for pin %q", pin)
		}
	}
}

func TestNew_AcceptsGoodPin(t *testing.T) {
	_, err := New(Options{BaseURL: "https://x", AgentSPKIPin: "sha256:" + strings.Repeat("ab", 32)})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestSigning_Headers verifies every request carries the four X-SCA-*
// headers and that the signature verifies against the canonical request.
func TestSigning_Headers(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	clk := testutil.SeededRand(1)
	now := time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC)
	var gotHeaders http.Header
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaders = r.Header.Clone()
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	c, err := New(Options{
		BaseURL: srv.URL,
		SignKey: priv,
		KeyID:   "k1",
		Clock:   func() time.Time { return now },
		Rand:    clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	body := apitypes.DeploymentRequest{DeploymentID: "d1"}
	if _, err := c.CreateDeployment(context.Background(), body); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"X-SCA-Key-Id", "X-SCA-Timestamp", "X-SCA-Nonce", "X-SCA-Signature"} {
		if gotHeaders.Get(h) == "" {
			t.Fatalf("missing header %s", h)
		}
	}
	if gotHeaders.Get("X-SCA-Key-Id") != "k1" {
		t.Fatalf("key id = %q, want k1", gotHeaders.Get("X-SCA-Key-Id"))
	}
	// Verify the signature over the canonical request.
	canon := sign.CanonicalRequest("POST", "/v1/deployments", "", now.Unix(), gotHeaders.Get("X-SCA-Nonce"), gotBody)
	if !ed25519.Verify(pub, canon, mustDecodeSig(t, gotHeaders.Get("X-SCA-Signature"))) {
		t.Fatal("signature does not verify")
	}
}

func mustDecodeSig(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestPin_Mismatch verifies the client refuses a server whose SPKI does
// not match the pin.
func TestPin_Mismatch(t *testing.T) {
	cert, _ := testutil.GenCert(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{*cert}}
	srv.StartTLS()
	defer srv.Close()

	// A wrong pin (all zeros).
	c, err := New(Options{
		BaseURL:      srv.URL,
		AgentSPKIPin: "sha256:" + strings.Repeat("00", 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.AgentInfo(context.Background())
	if err == nil {
		t.Fatal("expected SPKI mismatch error")
	}
	if !strings.Contains(err.Error(), "SPKI") {
		t.Fatalf("error %q does not mention SPKI", err)
	}
}

// TestPin_Match verifies the client connects when the pin matches.
func TestPin_Match(t *testing.T) {
	cert, _ := testutil.GenCert(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{*cert}}
	srv.StartTLS()
	defer srv.Close()
	spki := spkiOf(t, cert)
	c, err := New(Options{BaseURL: srv.URL, AgentSPKIPin: "sha256:" + spki})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.AgentInfo(context.Background()); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestAPIError verifies a non-2xx response is decoded into an *APIError.
func TestAPIError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(404)
		_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"no such deployment"}}`))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	_, err := c.GetDeployment(context.Background(), "nope")
	if err == nil {
		t.Fatal("expected error")
	}
	var ae *APIError
	if !errors.As(err, &ae) {
		t.Fatalf("error is %T, want *APIError", err)
	}
	if ae.StatusCode != 404 || ae.Code != "not_found" {
		t.Fatalf("got %+v", ae)
	}
	if !IsAPIError(err, "not_found") {
		t.Fatal("IsAPIError should match not_found")
	}
	if IsAPIError(err, "conflict") {
		t.Fatal("IsAPIError should not match conflict")
	}
}

// TestAPIError_MalformedBody verifies a non-JSON error body still yields
// a typed *APIError.
func TestAPIError_MalformedBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		_, _ = w.Write([]byte("boom"))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	_, err := c.GetDeployment(context.Background(), "x")
	var ae *APIError
	if !errors.As(err, &ae) {
		t.Fatalf("error is %T, want *APIError", err)
	}
	if ae.Code != "internal" {
		t.Fatalf("code = %q, want internal", ae.Code)
	}
}

// TestIdempotencyKey verifies the X-SCA-Idempotency-Key header is sent.
func TestIdempotencyKey(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("X-SCA-Idempotency-Key")
		w.WriteHeader(200)
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	_, _ = c.CreateDeployment(context.Background(), apitypes.DeploymentRequest{}, WithIdempotencyKey("abc"))
	if got != "abc" {
		t.Fatalf("idempotency key = %q, want abc", got)
	}
}

// TestRouteTable verifies every entry names a real method on *Client.
func TestRouteTable(t *testing.T) {
	typ := reflect.TypeOf(&Client{})
	for route, method := range RouteTable {
		if _, ok := typ.MethodByName(method); !ok {
			t.Errorf("RouteTable %s names %q which is not a *Client method", route, method)
		}
	}
}
