// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
	"github.com/RestlessDev/simple-container-agent/pkg/cpkit"
)

// freeAddr returns a local address nothing listens on.
func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().String()
}

// insecureClient accepts the server's self-signed certificate.
func insecureClient() *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
}

// run runs a fakecp command line.
func run(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = newApp().Run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

// The server that `serve` starts issues codes, takes the registration of
// an agent that uses one, and shows the agent in `agents`.
func TestServe(t *testing.T) {
	for name, separateAdmin := range map[string]bool{"one listener": false, "admin listener": true} {
		t.Run(name, func(t *testing.T) {
			dir, addr := t.TempDir(), freeAddr(t)
			admin := "https://" + addr
			args := []string{"serve", "--listen", addr, "--data-dir", dir, "--data-path", "", "--api-sources", "192.0.2.0/24, ,198.51.100.0/24"}
			if separateAdmin {
				a := freeAddr(t)
				admin = "http://" + a
				args = append(args, "--admin-listen", a, "--public-url", "https://192.0.2.1:8443")
			}
			// Runs until the test binary exits: the command has no way to stop.
			go newApp().Run(args, io.Discard, io.Discard)
			deadline := time.Now().Add(10 * time.Second)
			for {
				code, _, errOut := run("agents", "--url", admin)
				if code == 0 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("the server did not start: %s", errOut)
				}
				time.Sleep(20 * time.Millisecond)
			}

			code, out, errOut := run("code", "--data-dir", dir, "--url", "https://"+addr)
			if code != 0 {
				t.Fatal(errOut)
			}
			setup, err := apitypes.DecodeSetupCode(strings.TrimPrefix(strings.Split(out, "\n")[0], "code: "))
			if err != nil {
				t.Fatal(err)
			}
			cert, pin, err := selfSignedServerCert(filepath.Join(dir, "keys"), nil)
			if err != nil || !strings.HasPrefix(pin, "sha256:") || len(cert.Certificate) != 1 {
				t.Fatalf("the server certificate does not load again: %v", err)
			}
			client := insecureClient()
			register := func(machine string) (int, apitypes.RegisterResponse) {
				t.Helper()
				body, _ := json.Marshal(apitypes.RegisterRequest{
					Token: setup.Token,
					Agent: apitypes.RegisterAgent{Version: "1.0.0", MachineID: machine},
					PublicKeys: apitypes.PublicKeys{
						Sign: base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
						Enc:  base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
						WG:   base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
					},
				})
				resp, err := client.Post("https://"+addr+cpkit.RegisterPath, "application/json", bytes.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = resp.Body.Close() }()
				var out apitypes.RegisterResponse
				_ = json.NewDecoder(resp.Body).Decode(&out)
				return resp.StatusCode, out
			}
			status, reg := register("m1")
			if status != http.StatusOK || reg.FleetConfig.DataPath != "direct" || len(reg.FleetConfig.APISources) != 2 {
				t.Fatalf("register = %d, %+v", status, reg)
			}
			// Asking again is a retry; another machine cannot use the code.
			if status, again := register("m1"); status != http.StatusOK || again.AgentID != reg.AgentID {
				t.Errorf("retry = %d, agent %q, want %q", status, again.AgentID, reg.AgentID)
			}
			if status, _ := register("m2"); status != http.StatusUnauthorized {
				t.Errorf("a used code = %d, want 401", status)
			}
			if code, out, _ := run("agents", "--url", admin); code != 0 || !strings.Contains(out, reg.AgentID) || !strings.Contains(out, "m1") {
				t.Errorf("agents = %d, %s", code, out)
			}
			for path, want := range map[string]int{
				"/api/agents/" + reg.AgentID + "/heartbeat": http.StatusUnauthorized,
				"/api/agents/" + reg.AgentID + "/config":    http.StatusUnauthorized,
				"/api/agents/" + reg.AgentID + "/other":     http.StatusNotFound,
			} {
				method := http.MethodPost
				if strings.HasSuffix(path, "/config") {
					method = http.MethodGet
				}
				req, _ := http.NewRequest(method, "https://"+addr+path, strings.NewReader("{}"))
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != want {
					t.Errorf("unsigned %s = %d, want %d", path, resp.StatusCode, want)
				}
			}
		})
	}
}

func TestServe_Failures(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Close() }()
	if code, _, errOut := run("serve", "--data-dir", t.TempDir(), "--listen", busy.Addr().String()); code != 1 || !strings.Contains(errOut, "in use") {
		t.Errorf("a busy port = %d, %s", code, errOut)
	}
	if code, _, _ := run("serve", "--no-such-flag"); code != 2 {
		t.Errorf("bad flag = %d", code)
	}
	for file, content := range map[string]string{
		"keys/cp-sign.key":   "x",
		"keys/cp-client.crt": "x",
		"keys/server.crt":    "x",
		"agents.json":        "[",
		"codes.json":         "[",
	} {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "keys"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, _, errOut := run("serve", "--data-dir", dir, "--listen", busy.Addr().String()); code != 1 || strings.Contains(errOut, "in use") {
			t.Errorf("a broken %s = %d, %s", file, code, errOut)
		}
	}
	// A path that is a file cannot hold the data.
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := run("serve", "--data-dir", file); code != 1 {
		t.Errorf("serve with a file as data directory = %d", code)
	}
	if code, _, _ := run("code", "--data-dir", file); code != 1 {
		t.Errorf("code with a file as data directory = %d", code)
	}
	if code, _, _ := run("code", "--no-such-flag"); code != 2 {
		t.Errorf("code with a bad flag = %d", code)
	}
}

// The control plane keeps its identity across restarts.
func TestLoadOrCreateCPKeys_SameKeysAgain(t *testing.T) {
	dir := t.TempDir()
	first, err := loadOrCreateCPKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	second, err := loadOrCreateCPKeys(dir)
	if err != nil {
		t.Fatal(err)
	}
	if first.keyID != second.keyID || first.spki != second.spki || first.clientID != second.clientID {
		t.Errorf("identity changed: %s/%s, then %s/%s", first.keyID, first.spki, second.keyID, second.spki)
	}
}

func TestFileSetupCodes(t *testing.T) {
	now := time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "sub", "codes.json")
	codes, err := newFileSetupCodes(path, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	code, exp, err := codes.Issue(ctx, cpkit.IssueOptions{BaseURL: "https://cp.example.com", MinVersion: "0.2.0"})
	if err != nil || !exp.Equal(now.Add(cpkit.DefaultSetupCodeTTL)) {
		t.Fatalf("Issue: %v, expires %v", err, exp)
	}
	setup, err := apitypes.DecodeSetupCode(code)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); strings.Contains(string(b), setup.Token) {
		t.Error("the file holds the token itself")
	}
	if _, err := codes.Consume(ctx, "other"); err != cpkit.ErrBadToken {
		t.Errorf("an unknown token: %v", err)
	}
	now = now.Add(cpkit.DefaultSetupCodeTTL + time.Second)
	if _, err := codes.Consume(ctx, setup.Token); err != cpkit.ErrBadToken {
		t.Errorf("an expired token: %v", err)
	}
	now = now.Add(-time.Minute)
	if o, err := codes.Consume(ctx, setup.Token); err != nil || o.MinVersion != "0.2.0" {
		t.Errorf("Consume = %+v, %v", o, err)
	}
	if err := os.WriteFile(path, []byte("["), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := codes.Consume(ctx, setup.Token); err == nil || err == cpkit.ErrBadToken {
		t.Errorf("a broken file: %v", err)
	}
}

func TestAgents_Failures(t *testing.T) {
	status, body := http.StatusOK, "["
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()
	if code, _, _ := run("agents", "--url", srv.URL); code != 1 {
		t.Errorf("a broken answer = %d", code)
	}
	status = http.StatusTeapot
	if code, _, errOut := run("agents", "--url", srv.URL); code != 1 || !strings.Contains(errOut, "418") {
		t.Errorf("a refusal = %d, %s", code, errOut)
	}
	if code, _, _ := run("agents", "--url", "http://127.0.0.1:1"); code != 1 {
		t.Errorf("no server = %d", code)
	}
	if code, _, _ := run("agents", "--no-such-flag"); code != 2 {
		t.Errorf("a bad flag = %d", code)
	}
	status, body = http.StatusOK, `{"items":[{"agent_id":"agt_1","last_seen":"2026-09-21T00:00:00Z"}]}`
	if code, out, _ := run("agents", "--url", srv.URL); code != 0 || !strings.Contains(out, "2026-09-21T00:00:00Z") {
		t.Errorf("agents = %d, %s", code, out)
	}
}

func TestAdmin_Refusals(t *testing.T) {
	s, srv := newTestServer(t)
	id, _ := registerAgent(t, s, srv)
	agent := "/admin/agents/" + id
	for _, c := range []struct {
		method, path, body string
		want               int
	}{
		{"GET", "/admin/codes", "", 405},
		{"POST", "/admin/agents", "", 405},
		{"DELETE", "/admin/agents", "", 204},
		{"GET", "/admin/agents/", "", 400},
		{"GET", "/admin/agents/nobody", "", 404},
		{"POST", agent, "", 405},
		{"GET", agent + "/other", "", 404},
		{"DELETE", agent + "/config", "", 405},
		{"PUT", agent + "/config", "[", 400},
		{"POST", agent + "/events", "", 405},
		{"GET", agent + "/events", "", 200},
		{"GET", agent + "/webhook", "", 405},
		{"POST", agent + "/webhook", "[", 400},
		{"POST", agent + "/webhook", `{"events":[]}`, 502}, // no webhook URL
		{"GET", "/api/agents/webhook", "", 405},
		{"POST", "/api/agents/webhook", "{}", 401},
	} {
		req, err := http.NewRequest(c.method, srv.URL+c.path, strings.NewReader(c.body))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != c.want {
			t.Errorf("%s %s = %d, want %d", c.method, c.path, resp.StatusCode, c.want)
		}
	}
}

func TestDeliverWebhook_Failures(t *testing.T) {
	s, srv := newTestServer(t)
	id, _ := registerAgent(t, s, srv)
	refuse := httptest.NewServer(http.NotFoundHandler())
	defer refuse.Close()
	if err := s.deliverWebhook("nobody", nil); err == nil {
		t.Error("an unknown agent: no error")
	}
	for _, url := range []string{"http://bad host", "http://127.0.0.1:1", refuse.URL} {
		rec, _, _ := s.store.Get(context.Background(), id)
		rec.Labels = map[string]string{"webhook_url": url}
		if err := s.store.Put(context.Background(), rec); err != nil {
			t.Fatal(err)
		}
		if err := s.deliverWebhook(id, nil); err == nil {
			t.Errorf("%s: no error", url)
		}
	}
}

// An agent's signed batch is stored and shown by the admin API.
func TestWebhook_StoresEvents(t *testing.T) {
	s, srv := newTestServer(t)
	id, key := registerAgent(t, s, srv)
	body := []byte(`{"agent_id":"` + id + `","events":[{"seq":1,"type":"service.died"}]}`)
	for signer, want := range map[string]int{id: http.StatusNoContent, "nobody": http.StatusUnauthorized} {
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/api/agents/webhook", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		signRequest(req, body, signer, key)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("signed by %s = %d, want %d", signer, resp.StatusCode, want)
		}
	}
	resp, err := http.Get(srv.URL + "/admin/agents/" + id + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if b, _ := io.ReadAll(resp.Body); strings.Count(string(b), "service.died") != 1 {
		t.Errorf("events = %s", b)
	}
}

func TestStore_UnknownAgent(t *testing.T) {
	s := newMemStore()
	ctx := context.Background()
	if err := s.RecordHeartbeat(ctx, "nobody", apitypes.Heartbeat{}); err != nil || len(s.list()) != 0 {
		t.Errorf("heartbeat of an unknown agent: %v, %d agents", err, len(s.list()))
	}
	a := newAllocStore()
	if err := a.Set(ctx, "a", "10.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if addr, ok, _ := a.Get(ctx, "a"); !ok || addr != "10.0.0.1" {
		t.Errorf("Get = %s, %v", addr, ok)
	}
	if all, _ := a.All(ctx); len(all) != 1 {
		t.Errorf("All = %v", all)
	}
	if err := a.Release(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := a.Get(ctx, "a"); ok {
		t.Error("the address was not released")
	}
	if _, err := openStore(t.TempDir()); err == nil {
		t.Error("a directory as the store: no error")
	}
	if got := hostPort("no-port"); got != "no-port" {
		t.Errorf("hostPort = %s", got)
	}
	if n := len(randomNonce()); n != base64.RawURLEncoding.EncodedLen(32) {
		t.Errorf("nonce of %d characters", n)
	}
}
