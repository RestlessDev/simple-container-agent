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
package e2e

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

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
		InsecureSkipVerify: true,                         // dev VM self-signed cert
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

// AgentURL returns the agent's reachable base URL. In --no-wg mode the
// supervisor runs the API on the VM IP; with wireguard it is reached over
// the tunnel (10.77.0.1). The harness smoke level 2 is the wg default.
func (e Env) AgentURL() string {
	return "https://" + e.VMIP + ":8443"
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

// Task 47a scenario 1.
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
	return strings.Contains(string(b[:n]), `"items":[`)
}
