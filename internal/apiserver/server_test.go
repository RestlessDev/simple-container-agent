// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
)

// fakeReadiness is a scriptable Readiness.
type fakeReadiness struct {
	ok     bool
	reason string
}

func (f *fakeReadiness) Ready() (bool, string) { return f.ok, f.reason }

// testServer builds a Server with a test cert and key setholiday, and
// starts a real TLS server on 127.0.0.1:0.
func testServer(t *testing.T, ready Readiness, keys ...ed25519.PublicKey) (*Server, *httptest.Server) {
	t.Helper()
	cert, _ := testutil.GenCert(t)
	s := New(Options{
		Ready:  ready,
		Cert:   *cert,
		Keys:   sign.NewKeySet(pinnedKeys(keys...)...),
		Clock:  sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC)),
		Rnd:    testutil.SeededRand(1),
		Logger: testLogger(),
	})
	// Probe route: the TLS/signature tests need a signed, ready-exempt
	// endpoint; the real /v1/agent/health lives in agentapi (task 26).
	s.HandleFunc("GET /v1/probe", func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]string{"ok": "true"})
	}, ServeWhenNotReady())
	srv := httptest.NewUnstartedServer(s.Handler())
	srv.TLS = s.TLSConfig()
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return s, srv
}

func pinnedKeys(pubs ...ed25519.PublicKey) []sign.PinnedKey {
	out := make([]sign.PinnedKey, 0, len(pubs))
	for i, p := range pubs {
		out = append(out, sign.PinnedKey{ID: fmt.Sprintf("k%d", i+1), Pub: p, Role: sign.RoleAdmin})
	}
	return out
}

// testNonce returns a unique nonce valid under the sign package's
// pattern (16-64 chars of [A-Za-z0-9_-]).
func testNonce(n int) string {
	return fmt.Sprintf("n%015d", n)
}

// testSigner signs requests with one pinned key. Each call uses a fresh
// nonce so consecutive requests are not replays.
type testSigner struct {
	t     *testing.T
	clk   sys.Clock
	priv  ed25519.PrivateKey
	keyID string
	n     int
}

func (s *testSigner) req(method, path string, body []byte) *http.Request {
	s.t.Helper()
	s.n++
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	sign.Sign(s.priv, s.keyID, req, body, s.clk.Now(), testNonce(s.n))
	return req
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// clientCert returns a self-signed Ed25519 client certificate.
func clientCert(t *testing.T) (tls.Certificate, ed25519.PublicKey) {
	t.Helper()
	cert, _ := testutil.GenCert(t)
	return *cert, cert.Leaf.PublicKey.(ed25519.PublicKey)
}

// expiredClientCert returns a self-signed Ed25519 client certificate that
// is already expired.
func expiredClientCert(t *testing.T) tls.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(testutil.SeededRand(7))
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "expired-client"},
		NotBefore:             now.Add(-48 * time.Hour),
		NotAfter:              now.Add(-24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(testutil.SeededRand(8), tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}
}

// tlsClient dials addr with the given client certificate. The server
// certificate is self-signed, so normal verification is skipped.
func tlsClient(t *testing.T, addr string, cert tls.Certificate) (*tls.Conn, error) {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{
		MinVersion: tls.VersionTLS13,
		// #nosec G402 -- the server cert is self-signed by design (no
		// PKI, guide §7.1); the server pins the client instead.
		InsecureSkipVerify: true,
		Certificates:       []tls.Certificate{cert},
	})
	if err != nil {
		return nil, err
	}
	if err := conn.Handshake(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// doSignedTLSRequest performs one signed HTTP/1.1 request over a fresh
// TLS connection and returns the response. The request is signed with the
// client certificate's private key under keyID. The TLS 1.3
// client-certificate subtlety means handshake errors can surface on the
// first read/write, so this returns any error from dial, handshake,
// write, or read.
func doSignedTLSRequest(t *testing.T, addr string, cert tls.Certificate, keyID string, clk sys.Clock, method, path string, body []byte) (*http.Response, error) {
	t.Helper()
	conn, err := tlsClient(t, addr, cert)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	req, err := http.NewRequest(method, "https://"+addr+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	priv, ok := cert.PrivateKey.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("client cert key is not Ed25519")
	}
	sign.Sign(priv, keyID, req, body, clk.Now(), testNonce(1))
	if err := req.Write(conn); err != nil {
		return nil, err
	}
	return http.ReadResponse(bufio.NewReader(conn), req)
}

func TestServer_RejectsClientWithoutCertificate(t *testing.T) {
	_, srv := testServer(t, nil)
	// No client certificate at all.
	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{
		MinVersion: tls.VersionTLS13,
		// #nosec G402 -- test client, server cert is self-signed.
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	// The handshake may succeed; the failure appears on the first
	// read/write. Never assert on the Dial error alone.
	if err := conn.Handshake(); err != nil {
		return // rejected during handshake is fine
	}
	if _, err := conn.Write([]byte("GET /v1/probe HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
		return // rejected on write is fine
	}
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatalf("expected an error on read without a client certificate")
	}
}

func TestServer_RejectsUnpinnedClientKey(t *testing.T) {
	_, srv := testServer(t, nil)
	cert, _ := clientCert(t) // key not in the set
	conn, err := tlsClient(t, srv.Listener.Addr().String(), cert)
	if err != nil {
		return // rejected during handshake is fine
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte("GET /v1/probe HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
		return
	}
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatalf("expected an error for an unpinned client key")
	}
}

func TestServer_AcceptsPinnedClientKey(t *testing.T) {
	cert, pub := clientCert(t)
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	_, srv := testServer(t, nil, pub)
	resp, err := doSignedTLSRequest(t, srv.Listener.Addr().String(), cert, "k1", clk, "GET", "/v1/probe", nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status: got %d, want 200", resp.StatusCode)
	}
	var body map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode probe: %v", err)
	}
	if body["ok"] != "true" {
		t.Fatalf("probe body: %+v", body)
	}
}

func TestServer_RejectsTLS12(t *testing.T) {
	cert, pub := clientCert(t)
	_, srv := testServer(t, nil, pub)
	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{
		MaxVersion: tls.VersionTLS12,
		// #nosec G402 -- test client, server cert is self-signed.
		InsecureSkipVerify: true,
		Certificates:       []tls.Certificate{cert},
	})
	if err == nil {
		_ = conn.Close()
		t.Fatalf("TLS 1.2 handshake must fail")
	}
}

func TestServer_KeySetReplaceTakesEffectWithoutRestart(t *testing.T) {
	certA, pubA := clientCert(t)
	certB, pubB := clientCert(t)
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	s, srv := testServer(t, nil, pubA)

	// certA works.
	resp, err := doSignedTLSRequest(t, srv.Listener.Addr().String(), certA, "k1", clk, "GET", "/v1/probe", nil)
	if err != nil {
		t.Fatalf("certA request: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("certA status: %d", resp.StatusCode)
	}

	// Add pubB: a new connection with certB now works.
	s.opts.Keys.Replace(pinnedKeys(pubA, pubB))
	resp, err = doSignedTLSRequest(t, srv.Listener.Addr().String(), certB, "k2", clk, "GET", "/v1/probe", nil)
	if err != nil {
		t.Fatalf("certB request after replace: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("certB status after replace: %d", resp.StatusCode)
	}

	// Remove pubB: a NEW connection with certB fails; the existing
	// connection (certA) is unaffected.
	s.opts.Keys.Replace(pinnedKeys(pubA))
	conn, err := tlsClient(t, srv.Listener.Addr().String(), certB)
	if err == nil {
		// Handshake may succeed; the failure appears on first read/write.
		_, werr := conn.Write([]byte("GET /v1/probe HTTP/1.1\r\nHost: x\r\n\r\n"))
		_, rerr := conn.Read(make([]byte, 1))
		_ = conn.Close()
		if werr == nil && rerr == nil {
			t.Fatalf("certB still accepted after removal")
		}
	}
	resp, err = doSignedTLSRequest(t, srv.Listener.Addr().String(), certA, "k1", clk, "GET", "/v1/probe", nil)
	if err != nil {
		t.Fatalf("existing certA connection failed after replace: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("existing certA status: %d", resp.StatusCode)
	}
}

func TestServer_ClientCertExpiryIgnored(t *testing.T) {
	cert := expiredClientCert(t)
	pub := cert.Leaf.PublicKey.(ed25519.PublicKey)
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	_, srv := testServer(t, nil, pub)
	resp, err := doSignedTLSRequest(t, srv.Listener.Addr().String(), cert, "k1", clk, "GET", "/v1/probe", nil)
	if err != nil {
		t.Fatalf("expired cert request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expired but pinned cert must be accepted, got %d", resp.StatusCode)
	}
}

func TestNotReady_Returns503JSONForEveryRouteExceptHealthAndInfo(t *testing.T) {
	ready := &fakeReadiness{ok: false, reason: "firewall not applied"}
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	pub, priv, err := ed25519.GenerateKey(testutil.SeededRand(3))
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	s := New(Options{
		Ready:  ready,
		Cert:   mustCert(t),
		Keys:   sign.NewKeySet(pinnedKeys(pub)...),
		Clock:  clk,
		Rnd:    testutil.SeededRand(1),
		Logger: testLogger(),
	})
	sg := &testSigner{t: t, clk: clk, priv: priv, keyID: "k1"}
	ok := func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]string{"ok": "true"})
	}
	s.HandleFunc("GET /v1/agent/info", ok, ServeWhenNotReady())
	s.HandleFunc("GET /v1/agent/health", ok, ServeWhenNotReady())
	s.HandleFunc("GET /v1/probe-a", ok, ServeWhenNotReady())
	s.HandleFunc("GET /v1/probe-b", ok)
	s.HandleFunc("POST /v1/probe-c", ok)

	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, sg.req("GET", "/v1/probe-b", nil))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("probe-b: got %d, want 503", rr.Code)
	}
	if code := errorCode(t, rr.Body.Bytes()); code != "not_ready" {
		t.Fatalf("probe-b code: got %q, want not_ready", code)
	}

	rr = httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, sg.req("POST", "/v1/probe-c", nil))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("probe-c: got %d, want 503", rr.Code)
	}

	for _, path := range []string{"/v1/agent/health", "/v1/agent/info", "/v1/probe-a"} {
		rr = httptest.NewRecorder()
		s.Handler().ServeHTTP(rr, sg.req("GET", path, nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("%s: got %d, want 200", path, rr.Code)
		}
	}
}

func TestNotReady_FlipsWithoutRestart(t *testing.T) {
	ready := &fakeReadiness{ok: false}
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	pub, priv, err := ed25519.GenerateKey(testutil.SeededRand(3))
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	s := New(Options{
		Ready:  ready,
		Cert:   mustCert(t),
		Keys:   sign.NewKeySet(pinnedKeys(pub)...),
		Clock:  clk,
		Rnd:    testutil.SeededRand(1),
		Logger: testLogger(),
	})
	sg := &testSigner{t: t, clk: clk, priv: priv, keyID: "k1"}
	s.HandleFunc("GET /v1/probe", func(w http.ResponseWriter, r *http.Request) { WriteJSON(w, 200, map[string]string{"ok": "true"}) })

	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, sg.req("GET", "/v1/probe", nil))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("not ready: got %d, want 503", rr.Code)
	}
	ready.ok = true
	rr = httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, sg.req("GET", "/v1/probe", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("ready: got %d, want 200", rr.Code)
	}
}

func TestNotReady_ReasonNotLeakedToClient(t *testing.T) {
	ready := &fakeReadiness{ok: false, reason: "firewall not applied"}
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	pub, priv, err := ed25519.GenerateKey(testutil.SeededRand(3))
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	s := New(Options{
		Ready:  ready,
		Cert:   mustCert(t),
		Keys:   sign.NewKeySet(pinnedKeys(pub)...),
		Clock:  clk,
		Rnd:    testutil.SeededRand(1),
		Logger: testLogger(),
	})
	sg := &testSigner{t: t, clk: clk, priv: priv, keyID: "k1"}
	s.HandleFunc("GET /v1/probe", func(w http.ResponseWriter, r *http.Request) { WriteJSON(w, 200, map[string]string{"ok": "true"}) })
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, sg.req("GET", "/v1/probe", nil))
	if strings.Contains(rr.Body.String(), "firewall") {
		t.Fatalf("reason leaked to client: %s", rr.Body.String())
	}
}

// TestNotReady_DoesNotHideAuthFailures: the readiness gate sits after
// signature and role, so an unsigned request to a non-exempt route while
// not ready gets 401, not 503.
func TestNotReady_DoesNotHideAuthFailures(t *testing.T) {
	ready := &fakeReadiness{ok: false}
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	pub, priv, err := ed25519.GenerateKey(testutil.SeededRand(3))
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	s := New(Options{
		Ready:  ready,
		Cert:   mustCert(t),
		Keys:   sign.NewKeySet(pinnedKeys(pub)...),
		Clock:  clk,
		Rnd:    testutil.SeededRand(1),
		Logger: testLogger(),
	})
	sg := &testSigner{t: t, clk: clk, priv: priv, keyID: "k1"}
	s.HandleFunc("GET /v1/probe", func(w http.ResponseWriter, r *http.Request) { WriteJSON(w, 200, map[string]string{"ok": "true"}) })

	// Unsigned while not ready: 401, not 503.
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, httptest.NewRequest("GET", "/v1/probe", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned while not ready: got %d, want 401", rr.Code)
	}
	// Signed while not ready: 503.
	rr = httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, sg.req("GET", "/v1/probe", nil))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("signed while not ready: got %d, want 503", rr.Code)
	}
}

func TestNoUnauthenticatedRoutes(t *testing.T) {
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
	})
	sg := &testSigner{t: t, clk: clk, priv: priv, keyID: "k1"}
	s.HandleFunc("GET /v1/deployments", func(w http.ResponseWriter, r *http.Request) {})
	for _, route := range s.Routes() {
		path := route
		if i := strings.IndexByte(route, ' '); i >= 0 {
			path = route[i+1:]
		}
		if !strings.HasPrefix(path, "/v1/") {
			t.Fatalf("route %q is not under /v1", route)
		}
	}
	// No /healthz, no public path: unknown paths hit the JSON 404
	// catch-all, which is behind the same middleware chain. Unsigned, it
	// is 401 (no route-existence oracle); signed, it is 404.
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, httptest.NewRequest("GET", "/healthz", nil))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned /healthz: got %d, want 401", rr.Code)
	}
	rr = httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, sg.req("GET", "/healthz", nil))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("signed /healthz: got %d, want 404", rr.Code)
	}
	if code := errorCode(t, rr.Body.Bytes()); code != "not_found" {
		t.Fatalf("/healthz code: got %q, want not_found", code)
	}
}

func TestRouter_MethodNotAllowedIsJSON(t *testing.T) {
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
	})
	sg := &testSigner{t: t, clk: clk, priv: priv, keyID: "k1"}
	ok := func(w http.ResponseWriter, r *http.Request) { WriteJSON(w, 200, map[string]string{"ok": "true"}) }
	s.HandleFunc("GET /v1/probe", ok)
	s.HandleFunc("POST /v1/probe", ok)

	// Wrong method on a known path: fails closed as 404 not_found (the
	// guide has no 405).
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, sg.req("PUT", "/v1/probe", nil))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("got %d, want 404", rr.Code)
	}
	if code := errorCode(t, rr.Body.Bytes()); code != "not_found" {
		t.Fatalf("code: got %q, want not_found", code)
	}
	if rr.Header().Get("Allow") != "" {
		t.Fatalf("Allow header must be dropped (no method oracle)")
	}
}

func TestRouter_UnknownPathIs404JSON(t *testing.T) {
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
	})
	sg := &testSigner{t: t, clk: clk, priv: priv, keyID: "k1"}
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, sg.req("GET", "/v1/nope", nil))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("got %d, want 404", rr.Code)
	}
	if code := errorCode(t, rr.Body.Bytes()); code != "not_found" {
		t.Fatalf("code: got %q, want not_found", code)
	}
}

func TestServe_GracefulShutdown(t *testing.T) {
	cert, pub := clientCert(t)
	s := New(Options{
		Cert:   mustCert(t),
		Keys:   sign.NewKeySet(pinnedKeys(pub)...),
		Clock:  sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC)),
		Rnd:    testutil.SeededRand(1),
		Logger: testLogger(),
	})
	release := make(chan struct{})
	started := make(chan struct{})
	s.HandleFunc("GET /v1/slow", func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		WriteJSON(w, 200, map[string]string{"ok": "true"})
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	t.Cleanup(cancel)

	addr := ln.Addr().String()

	// Start a request that blocks in the handler.
	reqDone := make(chan error, 1)
	go func() {
		conn, err := tlsClient(t, addr, cert)
		if err != nil {
			reqDone <- err
			return
		}
		defer func() { _ = conn.Close() }()
		req, err := http.NewRequest("GET", "https://"+addr+"/v1/slow", nil)
		if err != nil {
			reqDone <- err
			return
		}
		priv := cert.PrivateKey.(ed25519.PrivateKey)
		sign.Sign(priv, "k1", req, nil, s.opts.Clock.Now(), testNonce(1))
		if err := req.Write(conn); err != nil {
			reqDone <- err
			return
		}
		_, err = io.ReadAll(conn)
		reqDone <- err
	}()

	// Wait until the request is inside the handler, then cancel: Serve
	// must wait for the in-flight request.
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatalf("request never reached the handler")
	}
	cancel()
	select {
	case <-done:
		t.Fatalf("Serve returned before the in-flight request finished")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-reqDone:
		if err != nil {
			t.Fatalf("in-flight request failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("in-flight request did not finish")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("Serve did not return after graceful shutdown")
	}
}

func TestServer_TimeoutsConfigured(t *testing.T) {
	s := New(Options{
		Cert:   mustCert(t),
		Keys:   sign.NewKeySet(),
		Clock:  sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC)),
		Rnd:    testutil.SeededRand(1),
		Logger: testLogger(),
	})
	srv := s.newHTTPServer()
	if srv.ReadHeaderTimeout != 10*time.Second {
		t.Fatalf("ReadHeaderTimeout: got %v, want 10s", srv.ReadHeaderTimeout)
	}
	if srv.IdleTimeout != 120*time.Second {
		t.Fatalf("IdleTimeout: got %v, want 120s", srv.IdleTimeout)
	}
	if srv.MaxHeaderBytes != 64<<10 {
		t.Fatalf("MaxHeaderBytes: got %d, want %d", srv.MaxHeaderBytes, 64<<10)
	}
	if srv.WriteTimeout != 0 {
		t.Fatalf("WriteTimeout: got %v, want 0", srv.WriteTimeout)
	}
}

func errorCode(t *testing.T, body []byte) string {
	t.Helper()
	var e struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &e); err != nil {
		t.Fatalf("error body is not JSON: %v (%s)", err, body)
	}
	return e.Error.Code
}

func mustCert(t *testing.T) tls.Certificate {
	t.Helper()
	cert, _ := testutil.GenCert(t)
	return *cert
}
