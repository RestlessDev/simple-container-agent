// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
	"github.com/RestlessDev/simple-container-agent/code/internal/testutil"
)

// auditServer builds a Server with an audit sink and a signed request
// helper.
func auditServer(t *testing.T, sink AuditSink) (*Server, *testSigner, *sys.FakeClock) {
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
		Audit:  sink,
	})
	sg := &testSigner{t: t, clk: clk, priv: priv, keyID: "k1"}
	return s, sg, clk
}

func okHandler(w http.ResponseWriter, r *http.Request) {
	WriteJSON(w, http.StatusOK, map[string]string{"ok": "true"})
}

func readAuditLines(t *testing.T, path string) []map[string]any {
	t.Helper()
	// #nosec G304 -- path is the test's own temp audit log.
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var out []map[string]any
	for _, line := range splitLines(string(b)) {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("audit line %q: %v", line, err)
		}
		out = append(out, m)
	}
	return out
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

func TestAudit_WritesLineForPOSTNotForGET(t *testing.T) {
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	path := filepath.Join(t.TempDir(), "audit.log")
	sink, err := NewFileAuditSink(path, 1<<20, 3, clk)
	if err != nil {
		t.Fatalf("NewFileAuditSink: %v", err)
	}
	s, sg, _ := auditServer(t, sink)
	s.HandleFunc("POST /v1/things", okHandler)
	s.HandleFunc("GET /v1/things", okHandler)
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, sg.req("POST", "/v1/things", []byte(`{"name":"x"}`)))
	if rr.Code != http.StatusOK {
		t.Fatalf("POST status: got %d, want 200", rr.Code)
	}
	rr = httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, sg.req("GET", "/v1/things", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("GET status: got %d, want 200", rr.Code)
	}
	lines := readAuditLines(t, path)
	if len(lines) != 1 {
		t.Fatalf("audit lines: got %d, want 1 (GET is not audited)", len(lines))
	}
	if lines[0]["method"] != "POST" {
		t.Fatalf("method: got %v, want POST", lines[0]["method"])
	}
}

func TestAudit_ContainsNoBodyOrHeaders(t *testing.T) {
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	path := filepath.Join(t.TempDir(), "audit.log")
	sink, err := NewFileAuditSink(path, 1<<20, 3, clk)
	if err != nil {
		t.Fatalf("NewFileAuditSink: %v", err)
	}
	s, sg, _ := auditServer(t, sink)
	s.HandleFunc("POST /v1/things", okHandler)
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, sg.req("POST", "/v1/things", []byte(`{"name":"x"}`)))
	lines := readAuditLines(t, path)
	if len(lines) != 1 {
		t.Fatalf("audit lines: got %d, want 1", len(lines))
	}
	want := []string{"ts", "request_id", "key_id", "method", "path", "deployment", "status", "duration_ms", "remote"}
	if len(lines[0]) != len(want) {
		t.Fatalf("keys: got %d (%v), want exactly %v", len(lines[0]), keysOf(lines[0]), want)
	}
	for _, k := range want {
		if _, ok := lines[0][k]; !ok {
			t.Fatalf("missing key %q in %v", k, keysOf(lines[0]))
		}
	}
	if _, ok := lines[0]["body"]; ok {
		t.Fatalf("audit line must not contain the body")
	}
	if _, ok := lines[0]["headers"]; ok {
		t.Fatalf("audit line must not contain headers")
	}
	if lines[0]["key_id"] != "k1" {
		t.Fatalf("key_id: got %v, want k1", lines[0]["key_id"])
	}
	if lines[0]["status"] != float64(200) {
		t.Fatalf("status: got %v, want 200", lines[0]["status"])
	}
}

func keysOf(m map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestAudit_DeploymentFromPathValue(t *testing.T) {
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	path := filepath.Join(t.TempDir(), "audit.log")
	sink, err := NewFileAuditSink(path, 1<<20, 3, clk)
	if err != nil {
		t.Fatalf("NewFileAuditSink: %v", err)
	}
	s, sg, _ := auditServer(t, sink)
	s.HandleFunc("POST /v1/deployments/{id}/stop", okHandler)
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, sg.req("POST", "/v1/deployments/app-1/stop", nil))
	lines := readAuditLines(t, path)
	if len(lines) != 1 {
		t.Fatalf("audit lines: got %d, want 1", len(lines))
	}
	if lines[0]["deployment"] != "app-1" {
		t.Fatalf("deployment: got %v, want app-1", lines[0]["deployment"])
	}
}

func TestAudit_FileMode0600AndAppendOnly(t *testing.T) {
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	path := filepath.Join(t.TempDir(), "audit.log")
	sink, err := NewFileAuditSink(path, 1<<20, 3, clk)
	if err != nil {
		t.Fatalf("NewFileAuditSink: %v", err)
	}
	e := AuditEntry{TS: clk.Now(), RequestID: "r1", KeyID: "k1", Method: "POST", Path: "/v1/things", Status: 200, DurationMS: 1, Remote: "10.0.0.1"}
	if err := sink.Write(e); err != nil {
		t.Fatalf("Write 1: %v", err)
	}
	if err := sink.Write(e); err != nil {
		t.Fatalf("Write 2: %v", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode: got %o, want 600", fi.Mode().Perm())
	}
	lines := readAuditLines(t, path)
	if len(lines) != 2 {
		t.Fatalf("lines: got %d, want 2 (append-only)", len(lines))
	}
}

func TestAudit_RotatesAtMaxBytes(t *testing.T) {
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	path := filepath.Join(t.TempDir(), "audit.log")
	sink, err := NewFileAuditSink(path, 100, 3, clk)
	if err != nil {
		t.Fatalf("NewFileAuditSink: %v", err)
	}
	e := AuditEntry{TS: clk.Now(), RequestID: "r1", KeyID: "k1", Method: "POST", Path: "/v1/things", Status: 200, DurationMS: 1, Remote: "10.0.0.1"}
	for i := 0; i < 6; i++ {
		if err := sink.Write(e); err != nil {
			t.Fatalf("Write %d: %v", i+1, err)
		}
	}
	for _, n := range []string{"", ".1", ".2", ".3"} {
		if _, err := os.Stat(path + n); err != nil {
			t.Fatalf("expected %s to exist: %v", path+n, err)
		}
	}
	if _, err := os.Stat(path + ".4"); err == nil {
		t.Fatalf("audit.log.4 must not exist (keep=3)")
	}
}

func TestAudit_SinkErrorDoesNotFailRequest(t *testing.T) {
	s, sg, _ := auditServer(t, failingSink{})
	s.HandleFunc("POST /v1/things", okHandler)
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, sg.req("POST", "/v1/things", []byte(`{"name":"x"}`)))
	if rr.Code != http.StatusOK {
		t.Fatalf("status: got %d, want 200 despite sink error", rr.Code)
	}
}

// failingSink always fails, like a full disk.
type failingSink struct{}

func (failingSink) Write(AuditEntry) error { return errors.New("disk full") }
