// SPDX-License-Identifier: Apache-2.0

// Package e2e runs the simple-container-agent end-to-end scenarios against
// the dev VM created by dev/vm-test.sh. Build tag: //go:build e2e.
//
// The harness (vm-test.sh e2e) provides the environment via
// SCA_E2E_* variables, starts the fake control plane, and exposes:
//
//	SCA_E2E_VM_IP          the VM's IP (192.168.122.x)
//	SCA_E2E_SSH_KEY        the dev ssh private key path
//	SCA_E2E_SSH_USER       the ssh user (dev)
//	SCA_E2E_FAKECP_ADMIN   the fake CP admin API base URL (127.0.0.1:9444)
//	SCA_E2E_KEYDIR         the fake CP data dir (holds keys/)
//	SCA_E2E_HOST_IP        the host IP the VM reaches us at (libvirt gateway)
//	SCA_E2E_FAKECP_PORT    the agent-facing fake CP port
//	SCA_E2E_LEVEL          the smoke level; scenarios gate on it
//	SCA_E2E_FEATURES       the SCA_FEATURES the agent was installed with
//	SCA_E2E_NESTED         1 also runs the tests of the unsupported nested profile
package e2e

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
	"github.com/RestlessDev/simple-container-agent/pkg/client"
)

// Env carries the harness-provided settings.
type Env struct {
	VMIP        string
	SSHKey      string
	SSHUser     string
	FakeCPAdmin string
	KeyDir      string
	HostIP      string
	FakeCPPort  string
	Level       string
}

var env = loadEnv()

func loadEnv() Env {
	e := Env{
		VMIP:        os.Getenv("SCA_E2E_VM_IP"),
		SSHKey:      os.Getenv("SCA_E2E_SSH_KEY"),
		SSHUser:     os.Getenv("SCA_E2E_SSH_USER"),
		FakeCPAdmin: os.Getenv("SCA_E2E_FAKECP_ADMIN"),
		KeyDir:      os.Getenv("SCA_E2E_KEYDIR"),
		HostIP:      os.Getenv("SCA_E2E_HOST_IP"),
		FakeCPPort:  os.Getenv("SCA_E2E_FAKECP_PORT"),
		Level:       os.Getenv("SCA_E2E_LEVEL"),
	}
	if e.SSHUser == "" {
		e.SSHUser = "dev"
	}
	return e
}

// hasLevel reports whether the smoke level config enables level n.
func hasLevel(n int) bool {
	// Level is set by the harness (SCA_SMOKE_LEVEL). Scale 0..3.
	l, err := strconv.Atoi(strings.TrimSpace(env.Level))
	if err != nil {
		l = 0
	}
	return l >= n
}

// ssh runs cmd in the VM via the dev ssh key and returns its combined
// output. It fails the test on a non-zero exit unless allowed is true.
func ssh(t *testing.T, cmd string) (string, error) {
	t.Helper()
	return runSSH(t, cmd, false)
}

func sshAllowFail(t *testing.T, cmd string) (string, error) {
	t.Helper()
	return runSSH(t, cmd, true)
}

func runSSH(t *testing.T, cmd string, allowFail bool) (string, error) {
	t.Helper()
	args := []string{
		"-o", "IdentitiesOnly=yes",
		"-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "LogLevel=ERROR",
		"-o", "ConnectTimeout=5",
		"-i", env.SSHKey,
		env.SSHUser + "@" + env.VMIP,
		cmd,
	}
	out, err := exec.Command("ssh", args...).CombinedOutput()
	if err != nil && !allowFail {
		t.Fatalf("ssh %q failed: %v\n%s", cmd, err, out)
	}
	return string(out), err
}

// registerAgent gets a fresh sca1. setup code from the fake CP and runs
// `scagent register` in the VM with it. It returns after registration.
func registerAgent(t *testing.T) {
	t.Helper()
	code := issueSetupCode(t)
	cmd := "sudo SCA_SETUP_CODE=" + code + " scagent register --allow-insecure-cp 2>&1; echo EXIT=$?"
	out, err := ssh(t, cmd)
	if err != nil {
		t.Fatalf("register failed: %v\n%s", err, out)
	}
	needle := "registered agent"
	if !strings.Contains(out, needle) && !strings.Contains(out, "already registered") {
		t.Fatalf("registration did not complete (%q not in output):\n%s", needle, out)
	}
}

// issueSetupCode asks the fake CP admin API for a fresh, unused setup code.
func issueSetupCode(t *testing.T) string {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, env.FakeCPAdmin+"/admin/codes", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("admin codes: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin codes status = %d", resp.StatusCode)
	}
	body := make([]byte, 2048)
	n, _ := resp.Body.Read(body)
	s := string(body[:n])
	start := strings.Index(s, `"code":"`)
	if start < 0 {
		t.Fatalf("admin codes response lacks a code: %s", s)
	}
	start += len(`"code":"`)
	end := strings.Index(s[start:], `"`)
	if end < 0 {
		t.Fatalf("admin codes response malformed: %s", s)
	}
	return s[start : start+end]
}

// newClient returns a pkg/client bound to the agent, presenting the fake
// CP's client cert/sign key so the agent accepts the mTLS connection.
func newClient(t *testing.T, agentURL string) *client.Client {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(
		filepath.Join(env.KeyDir, "keys", "cp-client.crt"),
		filepath.Join(env.KeyDir, "keys", "cp-client.key"),
	)
	if err != nil {
		t.Fatalf("load cp-client cert: %v", err)
	}
	signKey := loadSignKey(t)
	pub := signKey.Public().(ed25519.PublicKey)
	// The fake CP registers its signing key with id
	// base64url(pub) (cmd/fakecp). Send that so the agent's verifier
	// resolves X-SCA-Key-Id against its pinned set.
	keyID := base64.RawURLEncoding.EncodeToString(pub)
	c, err := client.New(client.Options{
		BaseURL:            agentURL,
		ClientCert:         cert,
		SignKey:            signKey,
		KeyID:              keyID,
		Timeout:            15 * time.Second,
		InsecureSkipVerify: true, // dev VM self-signed cert
	})
	if err != nil {
		t.Fatalf("newClient: %v", err)
	}
	return c
}

func loadSignKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(env.KeyDir, "keys", "cp-sign.key"))
	if err != nil {
		t.Fatalf("read cp-sign.key: %v", err)
	}
	// Raw ed25519 seed (32 bytes) or private key (64 bytes); else PEM.
	if len(raw) == ed25519.PrivateKeySize {
		return ed25519.PrivateKey(append([]byte(nil), raw...))
	}
	if len(raw) == ed25519.SeedSize {
		return ed25519.NewKeyFromSeed(append([]byte(nil), raw...))
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		t.Fatalf("cp-sign.key is neither raw ed25519 nor PEM")
	}
	// PEM body is base64 of the 32-byte seed.
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(blk.Bytes)))
	if err != nil || len(seed) != ed25519.SeedSize {
		// Poll PKCS8 ("BEGIN PRIVATE KEY") form used by fakecp.
		k, perr := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if perr != nil {
			t.Fatalf("cp-sign.key PEM is neither a base64 32-byte seed nor PKCS8: %v / %v", err, perr)
		}
		ed, okk := k.(ed25519.PrivateKey)
		if !okk {
			t.Fatalf("cp-sign.key PKCS8 key is %T, want ed25519.PrivateKey", k)
		}
		return ed
	}
	return ed25519.NewKeyFromSeed(seed)
}

// AgentURL returns the agent's reachable base URL for the SDK client. The
// agent's fail-closed firewall only serves its API on the tunnel (10.77.0.1)
// or loopback — not the VM admin IP. The harness therefore routes SDK
// traffic over an SSH local port-forward onto the VM's loopback, where the
// agent accepts it and the mTLS + request-signing path is exercised for
// real. The forward is started once and reused (-N keeps the session silent).
var agentForward = struct {
	sync.Mutex
	url string
	cmd *exec.Cmd
}{}

func (e Env) AgentURL() string {
	agentForward.Lock()
	defer agentForward.Unlock()
	if agentForward.url != "" {
		return agentForward.url
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic("AgentURL: " + err.Error())
	}
	hostPort := l.Addr().(*net.TCPAddr).Port
	_ = l.Close() // hand the port to ssh -L
	cmd := exec.Command("ssh",
		"-o", "IdentitiesOnly=yes",
		"-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "LogLevel=ERROR",
		"-o", "ExitOnForwardFailure=yes",
		"-N", "-L", fmt.Sprintf("127.0.0.1:%d:127.0.0.1:8443", hostPort),
		"-i", env.SSHKey, env.SSHUser+"@"+env.VMIP,
	)
	if err := cmd.Start(); err != nil {
		panic("AgentURL forward: " + err.Error())
	}
	agentForward.cmd = cmd
	agentForward.url = fmt.Sprintf("https://127.0.0.1:%d", hostPort)
	// Wait for the forward to actually accept connections.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cmd.ProcessState != nil { // ssh exited (e.g. ExitOnForwardFailure)
			panic("agent port-forward exited early")
		}
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", hostPort), 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return agentForward.url
		}
		time.Sleep(200 * time.Millisecond)
	}
	panic("agent port-forward never became reachable")
}

// cleanupForward tears down the SSH port-forward at process exit.
func cleanupForward() {
	agentForward.Lock()
	defer agentForward.Unlock()
	if agentForward.cmd != nil {
		_ = agentForward.cmd.Process.Kill()
		_ = agentForward.cmd.Wait()
		agentForward.cmd = nil
		agentForward.url = ""
	}
}

// resetForward tears down and clears the cached SSH port-forward so the next
// AgentURL() call re-establishes it. Used after a VM reboot, which kills the
// orphaned ssh session. Returns true if there was an active forward.
func resetForward() bool {
	agentForward.Lock()
	defer agentForward.Unlock()
	if agentForward.cmd == nil {
		return false
	}
	_ = agentForward.cmd.Process.Kill()
	_ = agentForward.cmd.Wait()
	agentForward.cmd = nil
	agentForward.url = ""
	return true
}

// waitFor polls f until it returns true or d elapses.
func waitFor(t *testing.T, d time.Duration, f func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if f() {
			return true
		}
		time.Sleep(500 * time.Millisecond)
	}
	return false
}

// waitOp polls an operation to a terminal (succeeded/failed) state.
func waitOp(t *testing.T, c *client.Client, id string) *apitypes.Operation {
	t.Helper()
	op, err := c.WaitOperation(context.Background(), id, 500*time.Millisecond)
	if err != nil {
		t.Fatalf("WaitOperation: %v", err)
	}
	return op
}

// task 47a scenario 1.
func TestE2E_RegisterAndHeartbeat(t *testing.T) {
	if env.VMIP == "" {
		t.Skip("no VM (SCA_E2E_VM_IP unset); run: ./dev/vm-test.sh e2e")
	}
	registerAgent(t)
	// The agent's heartbeat reaches the fake CP within 2 intervals (60s).
	// Verify the fake CP records the agent.
	ok := waitFor(t, 90*time.Second, func() bool {
		return adminAgentsHasRegistered(t)
	})
	if !ok {
		t.Fatal("agent did not appear in fake CP /admin/agents within 90s")
	}
}

// adminAgentsHasRegistered queries the fake CP admin API for any agent.
func adminAgentsHasRegistered(t *testing.T) bool {
	req, _ := http.NewRequest(http.MethodGet, env.FakeCPAdmin+"/admin/agents", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	b := make([]byte, 4096)
	n, _ := resp.Body.Read(b)
	return strings.Contains(string(b[:n]), `"agent_id"`)
}
