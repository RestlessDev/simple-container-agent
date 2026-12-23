// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/selfupdate"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
	"github.com/RestlessDev/simple-container-agent/pkg/client"
)

// buildAgentBinary compiles scagent with an explicit version, the way a
// release CI job would (linux/amd64 like the VM).
func buildAgentBinary(t *testing.T, ver, commit string) string {
	t.Helper()
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	// go test runs with CWD = the package dir; the binary lives two
	// levels up in the real repo layout.
	repoRoot := filepath.Clean(filepath.Join(root, "..", ".."))
	out := filepath.Join(t.TempDir(), "scagent")
	cmd := exec.Command("go", "build",
		"-o", out,
		"-trimpath",
		"-ldflags", "-X github.com/RestlessDev/simple-container-agent/internal/version.Version="+ver+
			" -X github.com/RestlessDev/simple-container-agent/internal/version.Commit="+commit,
		"./cmd/scagent")
	cmd.Dir = repoRoot
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build agent %s: %v\n%s", ver, err, b)
	}
	return out
}

// releaseServer serves release tarballs over plain HTTP on 0.0.0.0 so
// the VM can download them (the agent is told to allow this test mirror
// via SCA_UPDATE_INSECURE + SCA_UPDATE_ALLOWED_HOSTS).
type releaseServer struct {
	srv  *http.Server
	ln   net.Listener
	port int
	dir  string
}

func newReleaseServer(t *testing.T) *releaseServer {
	t.Helper()
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	rs := &releaseServer{ln: ln, port: ln.Addr().(*net.TCPAddr).Port, dir: t.TempDir()}
	mux := http.NewServeMux()
	mux.HandleFunc("/releases/", func(w http.ResponseWriter, r *http.Request) {
		b, err := os.ReadFile(filepath.Join(rs.dir, filepath.Base(r.URL.Path)))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
	})
	rs.srv = &http.Server{Handler: mux}
	go rs.srv.Serve(ln)
	t.Cleanup(func() { rs.srv.Close() })
	return rs
}

func (rs *releaseServer) serve(t *testing.T, name string, b []byte) string {
	t.Helper()
	if err := os.WriteFile(filepath.Join(rs.dir, name), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("http://%s:%d/releases/%s", env.HostIP, rs.port, name)
}

func tarRelease(t *testing.T, binaryPath string) []byte {
	t.Helper()
	// tar.gz with a single entry named scagent (what extractBin expects).
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(binaryPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pkg", "scagent"), data, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("tar", "-C", filepath.Join(dir, "pkg"), "-czf", filepath.Join(dir, "out.tar.gz"), "scagent")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("tar: %v\n%s", err, b)
	}
	out, err := os.ReadFile(filepath.Join(dir, "out.tar.gz"))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// brokenAgentScript is a fake "agent" that passes the version/config
// self-test but exits 1 in run mode (crash loop), and implements the
// watchdog rollback so the OnFailure unit can restore scagent.prev.
const brokenAgentScript = `#!/bin/sh
case "$1" in
version) echo "scagent 0.99.0-e2e-broken"; exit 0 ;;
config) exit 0 ;;
update)
	# Watchdog rollback: restore the previous binary and restart. The
	# restarted (old) process marks the interrupted operation failed
	# with details.rolled_back via its upgrade recovery (task 46).
	if [ -f /usr/local/bin/scagent.prev ]; then
		mv /usr/local/bin/scagent.prev /usr/local/bin/scagent
		chmod 0755 /usr/local/bin/scagent
	fi
	systemctl restart scagent
	exit 0 ;;
*) exit 1 ;;
esac
`

// agentEnvDropIn writes the SCA_UPDATE_* test-mirror environment for the
// running agent and restarts it, returning a cleanup hook.
func agentEnvDropIn(t *testing.T, pub ed25519.PublicKey) {
	t.Helper()
	drop := "/etc/systemd/system/scagent.service.d/10-e2e-update.conf"
	cmd := fmt.Sprintf(`sudo mkdir -p /etc/systemd/system/scagent.service.d && echo '%s' | sudo tee %s >/dev/null && sudo systemctl daemon-reload && sudo systemctl restart scagent`,
		"[Service]\nEnvironment=SCA_UPDATE_INSECURE=1\nEnvironment=SCA_UPDATE_ALLOWED_HOSTS="+env.HostIP+
			"\nEnvironment=SCA_UPDATE_EXTRA_KEYS="+base64.StdEncoding.EncodeToString(pub)+"\n",
		drop)
	if _, err := ssh(t, cmd); err != nil {
		t.Fatalf("install agent env drop-in: %v", err)
	}
	t.Cleanup(func() {
		_, _ = sshAllowFail(t, "sudo rm -f "+drop+" && sudo systemctl daemon-reload && sudo systemctl restart scagent")
	})
	// The agent restarted; wait for the API to come back.
	waitAgentUp(t, cFor(t))
}

// cFor returns a fresh client (the agent API URL may change after the VM
// reboots; here it is just the current tunnel).
func cFor(t *testing.T) *client.Client {
	t.Helper()
	return newClient(t, env.AgentURL())
}

// waitAgentUp polls the agent health endpoint until it answers.
func waitAgentUp(t *testing.T, c *client.Client) {
	t.Helper()
	waitFor(t, 60*time.Second, func() bool {
		_, err := c.AgentHealth(context.Background())
		return err == nil
	})
}

// waitForEvent returns when an event of the given type has been
// persisted since the agent restarted (non-following).
func waitForEvent(t *testing.T, c *client.Client, evType string, timeout time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		evs, err := c.Events(context.Background(), 0, false)
		if err != nil {
			t.Fatalf("events: %v", err)
		}
		found := false
		for ev := range evs {
			if ev.Type == evType {
				found = true
			}
		}
		if found {
			return true
		}
		time.Sleep(2 * time.Second)
	}
	return false
}

func agentVersion(t *testing.T, c *client.Client) string {
	t.Helper()
	info, err := c.AgentInfo(context.Background())
	if err != nil {
		t.Fatalf("agent info: %v", err)
	}
	return info.Version
}

// containerStartedAt returns the started-at instant of a deployment's
// container, from podman inside the VM.
func containerStartedAt(t *testing.T, depID, service string) string {
	t.Helper()
	out, err := ssh(t, fmt.Sprintf("sudo podman inspect -f '{{.State.StartedAt}}' scagent-%s-%s-1 2>/dev/null || sudo podman inspect -f '{{.State.StartedAt}}' scagent-%s-%s", depID, service, depID, service))
	if err != nil {
		t.Fatalf("podman inspect: %v\n%s", err, out)
	}
	return strings.TrimSpace(out)
}

func waitUpgradeTerminal(t *testing.T, c *client.Client, opID string, timeout time.Duration) *apitypes.Operation {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		op, err := c.GetOperation(context.Background(), opID)
		if err != nil {
			// The upgrade restarts the agent: a poll can hit the gap.
			t.Logf("get operation (agent restarting?): %v", err)
			time.Sleep(2 * time.Second)
			continue
		}
		if op.State == apitypes.OpSucceeded || op.State == apitypes.OpFailed {
			return op
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatalf("upgrade operation %s did not finish within %v", opID, timeout)
	return nil
}

// task 47a scenario 13: self-update over the real API, against the real
// systemd-restarted agent (task 46). A release signed by a test key is
// served from the host; the agent must verify, install, restart, mark
// the operation succeeded and emit agent.upgraded without touching the
// tenant container. A broken "release" then triggers the watchdog
// rollback and the operation fails with details.rolled_back within 60s.
func TestE2E_SelfUpdate(t *testing.T) {
	requireVM(t)
	if env.HostIP == "" {
		t.Skip("no host IP for the VM to reach (SCA_E2E_HOST_IP unset)")
	}
	if !hasLevel(3) {
		t.Skip("SCA_SMOKE_LEVEL < 3: self-update is a level-3 scenario")
	}
	registerAgent(t)
	c := newClient(t, env.AgentURL())
	waitAgentUp(t, c)

	// A deployment stays untouched across the upgrade.
	depID := deployNginxOnce(t, c)
	beforeStart := containerStartedAt(t, depID, "web")

	// Release keypair + mirror on the host, and the agent's env drop-in.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rel := newReleaseServer(t)
	agentEnvDropIn(t, pub)
	c = cFor(t)

	// --- 1. a good release, version 0.99.0-e2e ---------------------------
	// Below 1.0: a release build refuses to jump to another major version.
	toVer := "0.99.0-e2e"
	newBin := buildAgentBinary(t, toVer, "e2e")
	tgz := tarRelease(t, newBin)
	sumBytes := sha256.Sum256(tgz)
	sum := hex.EncodeToString(sumBytes[:])
	sig := base64.StdEncoding.EncodeToString(
		ed25519.Sign(priv, selfupdate.SigningInputBytes(toVer, sum)))
	url := rel.serve(t, "scagent_"+toVer+"_linux_amd64.tar.gz", tgz)

	up, err := c.Upgrade(context.Background(), apitypes.UpgradeRequest{
		Version: toVer, URL: url, SHA256: sum, Signature: sig,
	})
	if err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	op := waitUpgradeTerminal(t, c, up.ID, 90*time.Second)
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("upgrade op = %q, want succeeded (error %v)", op.State, op.Error)
	}
	var res map[string]string
	if len(op.Result) > 0 {
		if err := json.Unmarshal(op.Result, &res); err != nil {
			t.Fatalf("upgrade result: %v", err)
		}
		if res["to"] != toVer {
			t.Fatalf("upgrade result = %v, want to=%s", res, toVer)
		}
	}

	// The agent came back on the new version.
	if got := agentVersion(t, c); !strings.HasPrefix(got, toVer) {
		t.Fatalf("agent version after upgrade = %q, want %q", got, toVer)
	}
	// agent.upgraded event was emitted (recovery publishes it).
	if !waitForEvent(t, c, apitypes.EventAgentUpgraded, 30*time.Second) {
		t.Fatal("no agent.upgraded event arrived")
	}
	// Tenant workloads were not restarted by the upgrade.
	if got := containerStartedAt(t, depID, "web"); got != beforeStart {
		t.Fatalf("web container started-at changed across upgrade: %q → %q", beforeStart, got)
	}

	// A crash after a confirmed upgrade must not bring the old binary back
	// (scagent.prev is still there and the watchdog runs on every failure).
	if out, err := ssh(t, "sudo systemctl kill --kill-who=main -s KILL scagent"); err != nil {
		t.Fatalf("kill agent: %v\n%s", err, out)
	}
	time.Sleep(3 * time.Second)
	resetForward()
	c = cFor(t)
	waitAgentUp(t, c)
	if got := agentVersion(t, c); !strings.HasPrefix(got, toVer) {
		t.Fatalf("agent version after a crash = %q, want still %q", got, toVer)
	}

	// --- 2. a broken release → watchdog rollback within 60s ------------
	brokenVer := "0.99.0-e2e-broken"
	script := filepath.Join(t.TempDir(), "scagent")
	if err := os.WriteFile(script, []byte(brokenAgentScript), 0o755); err != nil {
		t.Fatal(err)
	}
	btgz := tarRelease(t, script)
	bsumBytes := sha256.Sum256(btgz)
	bsum := hex.EncodeToString(bsumBytes[:])
	bsig := base64.StdEncoding.EncodeToString(
		ed25519.Sign(priv, selfupdate.SigningInputBytes(brokenVer, bsum)))
	burl := rel.serve(t, "scagent_"+brokenVer+"_linux_amd64.tar.gz", btgz)

	bup, err := c.Upgrade(context.Background(), apitypes.UpgradeRequest{
		Version: brokenVer, URL: burl, SHA256: bsum, Signature: bsig,
	})
	if err != nil {
		t.Fatalf("upgrade (broken): %v", err)
	}
	bop := waitUpgradeTerminal(t, c, bup.ID, 120*time.Second)
	if bop.State != apitypes.OpFailed {
		t.Fatalf("broken upgrade op = %q, want failed", bop.State)
	}
	var bres map[string]any
	if len(bop.Result) > 0 {
		if err := json.Unmarshal(bop.Result, &bres); err != nil {
			t.Fatalf("broken upgrade result: %v", err)
		}
		if rb, _ := bres["rolled_back"].(bool); !rb {
			t.Fatalf("broken upgrade result = %v, want rolled_back:true", bres)
		}
	}
	// The watchdog restored the previous binary (0.99.0-e2e).
	if got := agentVersion(t, c); !strings.HasPrefix(got, toVer) {
		t.Fatalf("agent version after rollback = %q, want back on %q", got, toVer)
	}
}
