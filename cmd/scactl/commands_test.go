// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/seal"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// request is one call the agent received.
type request struct {
	line string // method, path and query
	body string
}

// agentAnswering records requests and answers them all the same way.
func agentAnswering(t *testing.T, status int, body string) (url string, reqs *[]request) {
	t.Helper()
	reqs = new([]request)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		*reqs = append(*reqs, request{r.Method + " " + r.URL.RequestURI(), string(b)})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, reqs
}

func scactl(args ...string) (code int, stdout, stderr string) {
	var out, errb bytes.Buffer
	code = newApp().Run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func write(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// agentCommands is one valid call of every command that talks to an agent,
// with the request it makes.
func agentCommands(t *testing.T) map[string][]string {
	t.Helper()
	compose, object := write(t, "services: {}"), write(t, "{}")
	return map[string][]string{
		"GET /v1/agent/info":                                {"info"},
		"GET /v1/agent/health":                              {"health"},
		"GET /v1/agent/capacity":                            {"capacity"},
		"GET /v1/agent/wireguard":                           {"wireguard"},
		"POST /v1/agent/rotate-key":                         {"rotate-key"},
		"POST /v1/agent/upgrade":                            {"upgrade", "--version", "v1", "--url", "u", "--sha256", "h", "--signature", "s"},
		"GET /v1/agent/host-restart":                        {"host-restart"},
		"PUT /v1/agent/host-restart":                        {"host-restart", "--at", "2026-12-26T03:00:00Z"},
		"POST /v1/agent/decommission":                       {"decommission", "--confirm", "agt"},
		"POST /v1/deployments":                              {"deploy", "-f", compose, "--id", "app"},
		"POST /v1/compose/validate":                         {"validate", "-f", compose},
		"POST /v1/deployments?dry_run=true":                 {"dry-run", "-f", compose},
		"GET /v1/deployments":                               {"ls"},
		"GET /v1/deployments/app":                           {"get", "app"},
		"GET /v1/deployments/app/logs?service=db":           {"logs", "app", "--service", "db"},
		"POST /v1/deployments/app/stop?service=db":          {"stop", "app", "--service", "db"},
		"POST /v1/deployments/app/start?service=db":         {"start", "--service", "db", "app"},
		"POST /v1/deployments/app/restart?service=db":       {"restart", "app", "--service", "db"},
		"POST /v1/deployments/app/redeploy":                 {"redeploy", "app"},
		"DELETE /v1/deployments/app?purge_volumes=false":    {"delete", "app", "--keep-volumes"},
		"POST /v1/deployments/app/exec":                     {"exec", "app", "--service", "web", "--", "ls", "-la"},
		"GET /v1/hostnames":                                 {"hostnames", "ls"},
		"GET /v1/hostnames/a.example.com":                   {"hostnames", "get", "a.example.com"},
		"PUT /v1/deployments/app/hostnames":                 {"hostnames", "set", "app", "a.example.com"},
		"GET /v1/metrics/host":                              {"metrics"},
		"GET /v1/deployments/app/metrics":                   {"metrics", "app"},
		"GET /v1/events":                                    {"events"},
		"PUT /v1/agent/network":                             {"network", "put", "-f", object},
		"PUT /v1/agent/config":                              {"config", "put", "-f", object},
		"PUT /v1/agent/webhooks":                            {"webhooks", "set", "--url", "https://cp", "--events", "a, b,"},
		"GET /v1/agent/info ":                               {"wg", "proxy-config"},
		"POST /v1/deployments/app/backups":                  {"backup", "create", "app", "--target", "s3"},
		"GET /v1/deployments/app/backups":                   {"backup", "ls", "app"},
		"GET /v1/backups?prefix=p&target=s3":                {"backup", "discover", "--target", "s3", "--prefix", "p"},
		"DELETE /v1/backups/b1?deployment_id=app&target=s3": {"backup", "rm", "--target", "s3", "b1", "--deployment", "app"},
		"POST /v1/deployments/app/backups/verify":           {"backup", "verify", "app", "--backup-id", "b1", "--target", "s3", "--key-file", object},
		"POST /v1/deployments ":                             {"restore", "--deployment-id", "new", "--target", "s3", "--backup-id", "b1", "--source", "app", "--key-file", object},
		"PUT /v1/agent/backup-targets":                      {"backup-targets", "put", "-f", object},
	}
}

// Every command reaches its endpoint with the flags before or after the
// subcommand, and reports a refusal, a dead agent and a missing --agent
// with the documented exit codes.
func TestCommands_RequestsAndErrors(t *testing.T) {
	const refusal = `{"error":{"code":"some_code","message":"no way"}}`
	for want, args := range agentCommands(t) {
		t.Run(strings.Join(args[:min(2, len(args))], " "), func(t *testing.T) {
			url, reqs := agentAnswering(t, http.StatusConflict, refusal)
			end := len(args)
			if i := slices.Index(args, "--"); i >= 0 {
				end = i
			}
			after := slices.Concat(args[:end], []string{"--agent", url}, args[end:])
			for _, full := range [][]string{append([]string{"--agent", url}, args...), after} {
				*reqs = nil
				code, _, stderr := scactl(full...)
				if code != exitAPI || !strings.Contains(stderr, "some_code (409): no way") {
					t.Errorf("%q = %d, %q; want exit 1 and the agent's error", full, code, stderr)
				}
				if len(*reqs) == 0 || !strings.HasPrefix((*reqs)[0].line, strings.TrimSpace(want)) {
					t.Errorf("%q sent %+v, want %s", full, *reqs, want)
				}
			}
			if code, _, stderr := scactl(append([]string{"--agent", "http://127.0.0.1:1"}, args...)...); code != exitNetwork {
				t.Errorf("no agent there = %d, %q; want %d", code, stderr, exitNetwork)
			}
			if code, _, stderr := scactl(args...); code != exitAPI || !strings.Contains(stderr, "--agent is required") {
				t.Errorf("no --agent = %d, %q", code, stderr)
			}
			if code, _, _ := scactl(append(slices.Clone(args[:1]), "--nope")...); code != exitUsage {
				t.Errorf("unknown flag = %d, want %d", code, exitUsage)
			}
		})
	}
}

func TestCommands_Usage(t *testing.T) {
	compose := write(t, "services: {}")
	for _, line := range []string{
		"keygen", "keygen --nope", "upgrade --version v1", "host-restart --at tomorrow", "decommission",
		"deploy", "deploy --nope", "validate", "dry-run", "ls --nope", "get", "get a b", "logs", "stop", "redeploy", "delete",
		"exec", "exec app", "exec --nope", "exec -- ls",
		"hostnames", "hostnames nope", "hostnames ls --nope", "hostnames get", "hostnames get --nope", "hostnames set", "hostnames set --nope",
		"network", "network put", "network put --nope", "config", "config put", "config put --nope",
		"webhooks", "webhooks set", "webhooks set --nope", "wg", "wg nope",
		"backup", "backup nope", "backup create", "backup create --nope", "backup create app --target t --recipient nokey",
		"backup ls", "backup ls --nope", "backup discover", "backup discover --nope", "backup rm b1", "backup rm --nope",
		"backup verify app", "backup verify --nope", "restore", "restore --nope",
		"backup-targets", "backup-targets put", "backup-targets put --nope",
		"deploy --id app --memory lots -f " + compose, "deploy --id app --cpus many -f " + compose,
	} {
		if code, _, stderr := scactl(append([]string{"--agent", "http://127.0.0.1:1"}, strings.Fields(line)...)...); code != exitUsage || stderr == "" {
			t.Errorf("scactl %s = %d, %q; want exit %d and a message", line, code, stderr, exitUsage)
		}
	}
	url, _ := agentAnswering(t, http.StatusOK, "{}")
	if code, _, _ := scactl("--agent", url, "ls", "-o", "yaml"); code != exitUsage {
		t.Errorf("ls -o yaml = %d", code)
	}
	key := write(t, "{}")
	if code, _, _ := scactl("restore", "--deployment-id", "n", "--target", "t", "--backup-id", "b", "--source", "s", "--key-file", key, "--memory", "lots"); code != exitUsage {
		t.Errorf("restore --memory lots = %d", code)
	}
}

func TestCommands_UnreadableFiles(t *testing.T) {
	missing, broken := filepath.Join(t.TempDir(), "missing"), write(t, "{")
	for _, file := range []string{missing, broken} {
		for _, line := range []string{
			"network put -f", "config put -f", "backup-targets put -f",
			"backup verify app --backup-id b --target t --key-file",
			"restore --deployment-id n --target t --backup-id b --source s --key-file",
		} {
			if code, _, stderr := scactl(append(strings.Fields(line), file)...); code != 1 || strings.Contains(stderr, "--agent") {
				t.Errorf("scactl %s %s = %d, %q", line, file, code, stderr)
			}
		}
	}
	for _, line := range []string{"deploy --id app -f", "validate -f", "dry-run -f"} {
		if code, _, stderr := scactl(append(strings.Fields(line), missing)...); code != 1 || !strings.Contains(stderr, "read compose") {
			t.Errorf("scactl %s = %d, %q", line, code, stderr)
		}
	}
}

func TestReadsStdin(t *testing.T) {
	url, reqs := agentAnswering(t, http.StatusOK, "{}")
	stdin := os.Stdin
	t.Cleanup(func() { os.Stdin = stdin })
	for _, cmd := range []string{"network", "backup-targets"} {
		for content, want := range map[string]int{`{}`: 0, `{`: 1} {
			f, err := os.Open(write(t, content))
			if err != nil {
				t.Fatal(err)
			}
			os.Stdin = f
			if code, _, stderr := scactl(cmd, "put", "-f", "-", "--agent", url); code != want {
				t.Errorf("%s from stdin %q = %d, %q; want %d", cmd, content, code, stderr, want)
			}
			_ = f.Close()
		}
	}
	if len(*reqs) != 2 {
		t.Errorf("requests = %+v, want only the valid files", *reqs)
	}
}

func TestDeploy_Spec(t *testing.T) {
	pub, priv, err := seal.GenerateKeyPair(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	url, reqs := agentAnswering(t, http.StatusOK, `{"public_keys":{"enc":"`+base64.StdEncoding.EncodeToString(pub)+`"}}`)
	args := []string{"deploy", "--agent", url, "-f", write(t, "services: {}"), "--id", "app",
		"--env", "A=1", "--env", "B=x=y", "--label", "team=x", "--hostname", "a.example.com", "--memory", "1.5g", "--cpus", "0.5"}
	if code, _, stderr := scactl(append(args, "--secret", "PASSWORD=@"+write(t, "hunter2"))...); code != 0 {
		t.Fatalf("deploy = %d, %q", code, stderr)
	}
	sent := (*reqs)[len(*reqs)-1].body
	if strings.Contains(sent, "hunter2") {
		t.Error("the secret was sent in the clear")
	}
	var spec apitypes.DeploymentRequest
	if err := json.Unmarshal([]byte(sent), &spec); err != nil {
		t.Fatal(err)
	}
	if spec.Env["A"] != "1" || spec.Env["B"] != "x=y" || spec.Labels["team"] != "x" || !slices.Equal(spec.Hostnames, []string{"a.example.com"}) {
		t.Errorf("spec = %s", sent)
	}
	if r := spec.Resources; r == nil || *r.MemoryBytes != 3<<29 || *r.CPUMillicores != 500 {
		t.Errorf("resources = %+v", r)
	}
	if spec.EnvSecret == nil {
		t.Fatal("no env_secret")
	}
	// The agent opens it with the same binding.
	plain, err := seal.Open(priv, spec.EnvSecret.Sealed, seal.AADEnvSecret("app"))
	if err != nil || string(plain) != `{"PASSWORD":"hunter2"}` {
		t.Errorf("secret = %q, %v", plain, err)
	}
	for _, s := range []string{"PASSWORD", "PASSWORD=plain", "PASSWORD=@/does/not/exist"} {
		if code, _, _ := scactl(append(args, "--secret", s)...); code != 1 {
			t.Errorf("--secret %s = %d, want 1", s, code)
		}
	}
	for _, body := range []string{`{"public_keys":{"enc":"%"}}`, `{"public_keys":{"enc":"AAAA"}}`} {
		bad, _ := agentAnswering(t, http.StatusOK, body)
		if code, _, _ := scactl("deploy", "--agent", bad, "--id", "app", "-f", args[4], "--secret", "P=@"+args[4]); code != 1 {
			t.Errorf("agent key %s: exit %d, want 1", body, code)
		}
	}
	if code, _, _ := scactl("deploy", "--id", "app", "-f", args[4], "--secret", "P=@"+args[4]); code != 1 {
		t.Errorf("--secret without --agent = %d, want 1", code)
	}
}

func TestRestore_Overrides(t *testing.T) {
	url, reqs := agentAnswering(t, http.StatusOK, "{}")
	code, _, stderr := scactl("restore", "--agent", url, "--deployment-id", "new", "--target", "s3", "--backup-id", "b1", "--source", "old",
		"--key-file", write(t, "{}"), "--hostname", "h", "--env", "A=1", "--memory", "512m")
	if code != 0 {
		t.Fatalf("restore = %d, %q", code, stderr)
	}
	var spec apitypes.DeploymentRequest
	if err := json.Unmarshal([]byte((*reqs)[0].body), &spec); err != nil {
		t.Fatal(err)
	}
	o := spec.Overrides
	if o == nil || o.Env["A"] != "1" || !slices.Equal(o.Hostnames, []string{"h"}) || *o.Resources.MemoryBytes != 512<<20 {
		t.Errorf("overrides = %+v", o)
	}
}

func TestBackupCreate_Recipients(t *testing.T) {
	url, reqs := agentAnswering(t, http.StatusOK, "{}")
	if code, _, stderr := scactl("backup", "create", "app", "--target", "s3", "--recipient", "k1=AA==", "--agent", url); code != 0 {
		t.Fatalf("backup create = %d, %q", code, stderr)
	}
	if !strings.Contains((*reqs)[0].body, `"kid":"k1"`) || !strings.Contains((*reqs)[0].body, `"pub":"AA=="`) {
		t.Errorf("request = %s", (*reqs)[0].body)
	}
}

func TestLs_Table(t *testing.T) {
	url, _ := agentAnswering(t, http.StatusOK,
		`{"items":[{"deployment_id":"app","state":"running","revision":3,"services":{"web":"running"},"hostnames":["a","b"]}]}`)
	code, out, _ := scactl("ls", "-o", "table", "--agent", url)
	want := "ID   STATE    REV  SERVICES     HOSTNAMES\napp  running  3    web=running  a,b\n"
	if code != 0 || out != want {
		t.Errorf("ls = %d\n%s\nwant\n%s", code, out, want)
	}
}

func TestDelete_Wait(t *testing.T) {
	url, reqs := agentAnswering(t, http.StatusOK, `{"id":"op_1","state":"succeeded"}`)
	if code, _, stderr := scactl("delete", "app", "--wait", "--agent", url); code != 0 {
		t.Fatalf("delete --wait = %d, %q", code, stderr)
	}
	if len(*reqs) != 2 || !strings.HasPrefix((*reqs)[1].line, "GET /v1/operations/op_1") {
		t.Errorf("requests = %+v", *reqs)
	}
}

type brokenPipe struct{}

func (brokenPipe) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

func TestOutputErrors(t *testing.T) {
	url, _ := agentAnswering(t, http.StatusOK, `{"items":[]}`)
	for _, args := range [][]string{{"info"}, {"host-restart"}, {"ls"}, {"ls", "-o", "table"}, {"redeploy", "app"}} {
		if code := newApp().Run(append(args, "--agent", url), brokenPipe{}, io.Discard); code != 1 {
			t.Errorf("%q to a closed pipe = %d, want 1", args, code)
		}
	}
	if err := writeJSON(io.Discard, func() {}); err == nil {
		t.Error("a value that is not JSON: no error")
	}
}

func TestParseArgs(t *testing.T) {
	for line, want := range map[string]string{
		"":                 "",
		"a b":              "a b",
		"--s x a":          "a",
		"a --s x b":        "a b",
		"a --s x -- --s y": "a --s y",
	} {
		fs := flag.NewFlagSet("", flag.ContinueOnError)
		s := fs.String("s", "", "")
		if err := parseArgs(fs, strings.Fields(line)); err != nil || strings.Join(fs.Args(), " ") != want {
			t.Errorf("parseArgs(%q) = %q, %v; want %q", line, fs.Args(), err, want)
		}
		if strings.Contains(line, "--s x") != (*s == "x") {
			t.Errorf("parseArgs(%q): --s is %q", line, *s)
		}
	}
}

func TestParseUnits(t *testing.T) {
	for s, want := range map[string]int64{"100": 100, "2k": 2048, " 1M ": 1 << 20, "1g": 1 << 30} {
		if n, err := parseMemory(s); err != nil || n != want {
			t.Errorf("parseMemory(%q) = %d, %v; want %d", s, n, err, want)
		}
	}
}

// A second run leaves the keys alone, so it must print the key they hold.
func TestKeygen_PrintsTheKeyOnDisk(t *testing.T) {
	dir := t.TempDir()
	_, first, _ := scactl("keygen", "--dir", dir)
	code, second, stderr := scactl("keygen", "--dir", dir)
	if code != 0 || first != second {
		t.Errorf("second run = %d, %q\n%s\nwant\n%s", code, stderr, second, first)
	}
}

func TestKeygen_Failures(t *testing.T) {
	if code, _, _ := scactl("keygen", "--dir", filepath.Join(write(t, ""), "sub")); code != 1 {
		t.Errorf("a file in the way = %d, want 1", code)
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "sign.key.tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := scactl("keygen", "--dir", dir); code != 1 {
		t.Errorf("an unwritable key = %d, want 1", code)
	}
}

func TestKeyDir_BadKeys(t *testing.T) {
	good := t.TempDir()
	if code, _, stderr := scactl("keygen", "--dir", good); code != 0 {
		t.Fatal(stderr)
	}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(good, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	notAKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")}))
	for name, files := range map[string]map[string]string{
		"cert without key": {"client.crt": read("client.crt")},
		"broken cert":      {"client.crt": "x", "client.key": read("client.key")},
		"sign key not PEM": {"sign.key": "x"},
		"sign key broken":  {"sign.key": notAKey},
	} {
		dir := t.TempDir()
		for f, content := range files {
			if err := os.WriteFile(filepath.Join(dir, f), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if code, _, _ := scactl("info", "--agent", "http://127.0.0.1:1", "--key-dir", dir); code != 1 {
			t.Errorf("%s: exit %d, want 1", name, code)
		}
	}
}

func TestKeyID(t *testing.T) {
	dir := t.TempDir()
	if code, _, stderr := scactl("keygen", "--dir", dir); code != 0 {
		t.Fatal(stderr)
	}
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("X-SCA-Key-Id")
		_, _ = io.WriteString(w, "{}")
	}))
	defer srv.Close()
	if err := os.WriteFile(filepath.Join(dir, "key-id"), []byte("k1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := scactl("info", "--agent", srv.URL, "--key-dir", dir); code != 0 || got != "k1" {
		t.Errorf("info = %d, %q; key id %q, want k1", code, stderr, got)
	}
}
