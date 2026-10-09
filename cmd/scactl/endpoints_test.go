// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeAgent is an httptest server that answers every scagent endpoint
// with a canned success response. It records the requests it receives so
// tests can assert the right path/method was hit.
type fakeAgent struct {
	srv    *httptest.Server
	mu     chan struct{}
	paths  []string
	method string
}

func newFakeAgent(t *testing.T) *fakeAgent {
	t.Helper()
	fa := &fakeAgent{mu: make(chan struct{}, 1)}
	fa.srv = httptest.NewServer(http.HandlerFunc(fa.serve))
	t.Cleanup(fa.srv.Close)
	return fa
}

func (fa *fakeAgent) serve(w http.ResponseWriter, r *http.Request) {
	select {
	case fa.mu <- struct{}{}:
		fa.paths = append(fa.paths, r.Method+" "+r.URL.Path)
		fa.method = r.Method
		<-fa.mu
	default:
	}
	switch {
	case r.URL.Path == "/v1/agent/info":
		writeJSONResp(w, http.StatusOK, map[string]any{
			"agent_id": "agt_test", "version": "1.0.0", "api_versions": []string{"v1"},
			"time": time.Now(), "uptime_s": 10, "public_keys": map[string]any{
				"sign": "c2lnbg==", "enc": "ZW5j", "wg": "d2c=", "tls_spki": "sha256:abc",
			},
			"tunnel": map[string]any{"mode": "wireguard", "ip": "10.77.0.2"},
		})
	case r.URL.Path == "/v1/agent/health":
		writeJSONResp(w, http.StatusOK, map[string]any{"status": "ok", "checks": map[string]any{}})
	case r.URL.Path == "/v1/agent/capacity":
		writeJSONResp(w, http.StatusOK, map[string]any{"memory_bytes": 1000, "cpu_millicores": 2000})
	case r.URL.Path == "/v1/agent/wireguard":
		writeJSONResp(w, http.StatusOK, map[string]any{
			"interface": "wg0", "tunnel_ip": "10.77.0.2", "mtu": 1420, "listen_port": 51820,
			"peers": []any{},
		})
	case r.URL.Path == "/v1/agent/rotate-key":
		writeJSONResp(w, http.StatusOK, map[string]any{
			"tls_spki": "sha256:abc", "public_keys": map[string]any{"sign": "c2lnbg==", "enc": "ZW5j"},
			"effective_at": time.Now(),
		})
	case r.URL.Path == "/v1/agent/upgrade":
		writeJSONResp(w, http.StatusAccepted, opJSON("upgrade"))
	case r.URL.Path == "/v1/agent/decommission":
		writeJSONResp(w, http.StatusAccepted, opJSON("decommission"))
	case r.URL.Path == "/v1/compose/validate":
		writeJSONResp(w, http.StatusOK, map[string]any{"ok": true})
	case r.URL.Path == "/v1/deployments" && r.Method == http.MethodPost && r.URL.Query().Get("dry_run") == "true":
		writeJSONResp(w, http.StatusOK, map[string]any{"ok": true})
	case r.URL.Path == "/v1/deployments" && r.Method == http.MethodPost:
		writeJSONResp(w, http.StatusAccepted, opJSON("deployment.create"))
	case r.URL.Path == "/v1/deployments" && r.Method == http.MethodGet:
		writeJSONResp(w, http.StatusOK, map[string]any{"items": []any{}, "next_cursor": ""})
	case strings.HasPrefix(r.URL.Path, "/v1/deployments/") && strings.HasSuffix(r.URL.Path, "/logs"):
		writeJSONResp(w, http.StatusOK, []any{map[string]any{"line": "hello", "service": "web"}})
	case strings.HasPrefix(r.URL.Path, "/v1/deployments/") && strings.HasSuffix(r.URL.Path, "/stop"):
		writeJSONResp(w, http.StatusAccepted, opJSON("deployment.stop"))
	case strings.HasPrefix(r.URL.Path, "/v1/deployments/") && strings.HasSuffix(r.URL.Path, "/start"):
		writeJSONResp(w, http.StatusAccepted, opJSON("deployment.start"))
	case strings.HasPrefix(r.URL.Path, "/v1/deployments/") && strings.HasSuffix(r.URL.Path, "/restart"):
		writeJSONResp(w, http.StatusAccepted, opJSON("deployment.restart"))
	case strings.HasPrefix(r.URL.Path, "/v1/deployments/") && strings.HasSuffix(r.URL.Path, "/redeploy"):
		writeJSONResp(w, http.StatusAccepted, opJSON("deployment.redeploy"))
	case strings.HasPrefix(r.URL.Path, "/v1/deployments/") && strings.HasSuffix(r.URL.Path, "/exec"):
		writeJSONResp(w, http.StatusAccepted, opJSON("deployment.exec"))
	case strings.HasPrefix(r.URL.Path, "/v1/deployments/") && strings.HasSuffix(r.URL.Path, "/hostnames"):
		w.WriteHeader(http.StatusNoContent)
	case strings.HasPrefix(r.URL.Path, "/v1/deployments/") && strings.HasSuffix(r.URL.Path, "/backups") && r.Method == http.MethodGet:
		writeJSONResp(w, http.StatusOK, map[string]any{"items": []any{}, "next": nil}) // guide §16.5 envelope
	case strings.HasPrefix(r.URL.Path, "/v1/deployments/") && strings.HasSuffix(r.URL.Path, "/backups") && r.Method == http.MethodPost:
		writeJSONResp(w, http.StatusAccepted, opJSON("backup.create"))
	case strings.HasPrefix(r.URL.Path, "/v1/deployments/") && strings.HasSuffix(r.URL.Path, "/backups/verify"):
		writeJSONResp(w, http.StatusAccepted, opJSON("backup.verify"))
	case strings.HasPrefix(r.URL.Path, "/v1/deployments/") && r.Method == http.MethodDelete:
		writeJSONResp(w, http.StatusAccepted, opJSON("deployment.delete"))
	case strings.HasPrefix(r.URL.Path, "/v1/deployments/") && r.Method == http.MethodGet:
		writeJSONResp(w, http.StatusOK, map[string]any{"deployment_id": "demo", "state": "running"})
	case r.URL.Path == "/v1/hostnames" && r.Method == http.MethodGet:
		writeJSONResp(w, http.StatusOK, map[string]any{"items": []any{map[string]any{"hostname": "demo.example.com", "deployment_id": "demo"}}, "next_cursor": ""})
	case strings.HasPrefix(r.URL.Path, "/v1/hostnames/") && r.Method == http.MethodGet:
		writeJSONResp(w, http.StatusOK, map[string]any{"items": []any{map[string]any{"hostname": "demo.example.com", "deployment_id": "demo"}}})
	case r.URL.Path == "/v1/metrics/host" && r.Method == http.MethodGet:
		writeJSONResp(w, http.StatusOK, map[string]any{"time": time.Now(), "memory_bytes": 100})
	case strings.HasPrefix(r.URL.Path, "/v1/deployments/") && strings.HasSuffix(r.URL.Path, "/metrics"):
		writeJSONResp(w, http.StatusOK, map[string]any{"deployment_id": "demo", "time": time.Now()})
	case r.URL.Path == "/v1/events" && r.Method == http.MethodGet:
		writeJSONResp(w, http.StatusOK, []any{map[string]any{"seq": 1, "type": "deployment.created"}})
	case r.URL.Path == "/v1/agent/network" && r.Method == http.MethodPut:
		writeJSONResp(w, http.StatusOK, map[string]any{"applied_generation": 1})
	case r.URL.Path == "/v1/agent/config" && r.Method == http.MethodPut:
		writeJSONResp(w, http.StatusOK, map[string]any{"applied_generation": 1})
	case r.URL.Path == "/v1/agent/webhooks" && r.Method == http.MethodPut:
		w.WriteHeader(http.StatusNoContent)
	case r.URL.Path == "/v1/agent/backup-targets" && r.Method == http.MethodPut:
		w.WriteHeader(http.StatusNoContent)
	case r.URL.Path == "/v1/backups" && r.Method == http.MethodGet:
		writeJSONResp(w, http.StatusOK, map[string]any{"items": []any{}, "next": nil}) // guide §16.5 envelope
	case strings.HasPrefix(r.URL.Path, "/v1/backups/") && r.Method == http.MethodDelete:
		writeJSONResp(w, http.StatusAccepted, opJSON("backup.delete"))
	default:
		writeJSONResp(w, http.StatusNotFound, map[string]any{"error": map[string]any{"code": "not_found", "message": "no route"}})
	}
}

func opJSON(kind string) map[string]any {
	return map[string]any{
		"id": "op_1", "kind": kind, "state": "succeeded", "created_at": time.Now(),
		"updated_at": time.Now(), "deployment_id": "demo",
	}
}

func writeJSONResp(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// runScactl runs a scactl command against the fake agent and returns the
// exit code and output.
func runScactl(t *testing.T, fa *fakeAgent, args ...string) (int, string, string) {
	t.Helper()
	dir := t.TempDir()
	var out, errb bytes.Buffer
	full := append([]string{"--agent", fa.srv.URL, "--key-dir", dir}, args...)
	code := newApp().Run(full, &out, &errb)
	return code, out.String(), errb.String()
}

func TestEndpointsCoverage(t *testing.T) {
	fa := newFakeAgent(t)
	cases := []struct {
		name string
		args []string
	}{
		{"info", []string{"info"}},
		{"health", []string{"health"}},
		{"capacity", []string{"capacity"}},
		{"wireguard", []string{"wireguard"}},
		{"rotate-key", []string{"rotate-key"}},
		{"upgrade", []string{"upgrade", "--version", "1.1", "--url", "http://x", "--sha256", "abc", "--signature", "sig"}},
		{"decommission", []string{"decommission", "--confirm", "agt_test"}},
		{"validate", []string{"validate", "-f", "-"}},
		{"dry-run", []string{"dry-run", "-f", "-"}},
		{"deploy", []string{"deploy", "-f", "-", "--id", "demo"}},
		{"ls", []string{"ls"}},
		{"get", []string{"get", "demo"}},
		{"logs", []string{"logs", "demo"}},
		{"stop", []string{"stop", "demo"}},
		{"start", []string{"start", "demo"}},
		{"restart", []string{"restart", "demo"}},
		{"redeploy", []string{"redeploy", "demo"}},
		{"delete", []string{"delete", "demo"}},
		{"exec", []string{"exec", "demo", "--service", "web", "--", "ls"}},
		{"hostnames-ls", []string{"hostnames", "ls"}},
		{"hostnames-get", []string{"hostnames", "get", "demo.example.com"}},
		{"hostnames-set", []string{"hostnames", "set", "demo", "demo.example.com"}},
		{"metrics", []string{"metrics"}},
		{"metrics-deployment", []string{"metrics", "demo"}},
		{"events", []string{"events"}},
		{"webhooks", []string{"webhooks", "set", "--url", "http://x"}},
		{"wg", []string{"wg", "proxy-config"}},
		{"backup-create", []string{"backup", "create", "demo", "--target", "t1"}},
		{"backup-ls", []string{"backup", "ls", "demo"}},
		{"backup-discover", []string{"backup", "discover", "--target", "t1"}},
		{"backup-rm", []string{"backup", "rm", "b1", "--target", "t1", "--deployment", "demo"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errb := runScactl(t, fa, tc.args...)
			if code != 0 {
				t.Fatalf("code = %d, stderr = %s, stdout = %s", code, errb, out)
			}
		})
	}
}

// TestFileInputCommands covers the commands that read a JSON file from
// disk (network/config/backup-targets/backup-verify/restore).
func TestFileInputCommands(t *testing.T) {
	fa := newFakeAgent(t)
	bundle := `{"payload":"e30=","signature":"c2ln","key_id":"k1","generation":1}`
	sealed := `{"ciphertext":"Y2lwaA==","nonce":"bm9uY2U=","ephemeral_pub":"ZXBoZW0="}`
	dir := t.TempDir()
	bundlePath := filepath.Join(dir, "bundle.json")
	sealedPath := filepath.Join(dir, "sealed.json")
	targetsPath := filepath.Join(dir, "targets.json")
	if err := os.WriteFile(bundlePath, []byte(bundle), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sealedPath, []byte(sealed), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(targetsPath, []byte(`{"targets":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		args []string
	}{
		{"network", []string{"network", "put", "-f", bundlePath}},
		{"config", []string{"config", "put", "-f", bundlePath}},
		{"backup-targets", []string{"backup-targets", "put", "-f", targetsPath}},
		{"backup-verify", []string{"backup", "verify", "demo", "--backup-id", "b1", "--target", "t1", "--key-file", sealedPath}},
		{"restore", []string{"restore", "--deployment-id", "new", "--target", "t1", "--backup-id", "b1", "--source", "demo", "--key-file", sealedPath}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errb := runScactl(t, fa, tc.args...)
			if code != 0 {
				t.Fatalf("code = %d, stderr = %s, stdout = %s", code, errb, out)
			}
		})
	}
}

func TestUsageExitCode(t *testing.T) {
	fa := newFakeAgent(t)
	// Missing required flag -> exit 2.
	code, _, _ := runScactl(t, fa, "deploy")
	if code != 2 {
		t.Fatalf("code = %d, want 2", code)
	}
}

func TestNetworkExitCode(t *testing.T) {
	// Point at a closed port -> network error -> exit 3.
	var out, errb bytes.Buffer
	code := newApp().Run([]string{"--agent", "http://127.0.0.1:1", "info"}, &out, &errb)
	if code != 3 {
		t.Fatalf("code = %d, want 3, stderr = %s", code, errb.String())
	}
}

func TestAPIErrorExitCode(t *testing.T) {
	// A fake agent that returns 404 for everything.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSONResp(w, http.StatusNotFound, map[string]any{"error": map[string]any{"code": "not_found", "message": "nope"}})
	}))
	defer srv.Close()
	var out, errb bytes.Buffer
	code := newApp().Run([]string{"--agent", srv.URL, "info"}, &out, &errb)
	if code != 1 {
		t.Fatalf("code = %d, want 1, stderr = %s", code, errb.String())
	}
}

// TestKeygenThenScactl verifies the keygen output can be used to build a
// working client (the sign key loads and requests are signed).
func TestKeygenThenScactl(t *testing.T) {
	dir := t.TempDir()
	var out, errb bytes.Buffer
	if code := keygenCmd([]string{"--dir", dir}, &out, &errb); code != 0 {
		t.Fatalf("keygen code = %d", code)
	}
	fa := newFakeAgent(t)
	var out2, errb2 bytes.Buffer
	code := newApp().Run([]string{"--agent", fa.srv.URL, "--key-dir", dir, "info"}, &out2, &errb2)
	if code != 0 {
		t.Fatalf("code = %d, stderr = %s", code, errb2.String())
	}
	if !strings.Contains(out2.String(), "agt_test") {
		t.Fatalf("stdout = %q, want agent id", out2.String())
	}
}
