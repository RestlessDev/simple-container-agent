// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
	"github.com/RestlessDev/simple-container-agent/pkg/client"
	"github.com/RestlessDev/simple-container-agent/pkg/cpkit"
)

// pushFeatureFlags signs and applies a fleet config generation carrying
// the given feature flags (mirrors TestE2E_ProxyGroupUpdate's bundle).
func pushFeatureFlags(t *testing.T, c *client.Client, gen int64, flags map[string]bool) {
	t.Helper()
	signKey := loadSignKey(t)
	signID := base64.RawURLEncoding.EncodeToString(signKey.Public().(ed25519.PublicKey))
	cpPub := signKey.Public().(ed25519.PublicKey)
	cfg := apitypes.FleetConfig{
		Generation: gen,
		DataPath:   "direct",
		Overlay:    apitypes.Overlay{CIDR: "10.0.0.0/16"},
		CPKeys: []apitypes.CPKey{
			{ID: signID, Ed25519: base64.StdEncoding.EncodeToString(cpPub), Role: "admin"},
			cpClientKey(t),
		},
		APISources:         []apitypes.APISource{{CIDR: "10.0.0.0/16"}},
		ProxyGroups:        map[string][]apitypes.ProxyEntry{"default": {{CIDR: "10.0.0.0/16"}}},
		HeartbeatIntervalS: 30,
		FeatureFlags:       flags,
	}
	bundle, err := cpkit.SignFleetConfig(cfg, signID, signKey)
	if err != nil {
		t.Fatalf("sign fleet config: %v", err)
	}
	if _, err := c.PutConfig(context.Background(), bundle); err != nil {
		t.Fatalf("put config: %v", err)
	}
}

// setLocalFeature flips a features.<name> line in the VM's config.yaml
// and restarts the agent; the original value is restored on cleanup.
func setLocalFeature(t *testing.T, name string, on bool) {
	t.Helper()
	out, _ := sshAllowFail(t, "sudo grep -c '^  "+name+": ' /etc/scagent/config.yaml")
	if strings.TrimSpace(out) != "1" {
		t.Skipf("config.yaml has no features.%s line (installed with an older template)", name)
	}
	set := func(v bool) {
		val := "false"
		if v {
			val = "true"
		}
		if _, err := ssh(t, "sudo sed -i 's/^  "+name+": .*/  "+name+": "+val+"/' /etc/scagent/config.yaml && sudo systemctl restart scagent"); err != nil {
			t.Fatalf("set features.%s: %v", name, err)
		}
		time.Sleep(5 * time.Second)
		resetForward()
	}
	set(on)
	t.Cleanup(func() { set(false) })
}

const nestedCompose = `services:
  ws:
    image: quay.io/podman/stable:latest
    user: root
    command: ["sh", "-c", "echo podman:$${SCA_NESTED_SUBID_START}:$${SCA_NESTED_SUBID_COUNT} > /etc/subuid && cp /etc/subuid /etc/subgid && exec sleep infinity"]
`

func nestedRequest(id string) apitypes.DeploymentRequest {
	mem := int64(2 << 30)
	return apitypes.DeploymentRequest{
		DeploymentID: id,
		Compose:      nestedCompose,
		Services: map[string]apitypes.ServiceOverlay{
			"ws": {Profile: apitypes.ProfileNested, Resources: &apitypes.ServiceResources{MemoryBytes: &mem}},
		},
	}
}

// guide §12.5: without the local opt-in the nested profile is refused.
func TestE2E_NestedRefusedWithoutLocalOptIn(t *testing.T) {
	requireVM(t)
	registerAgent(t)
	c := newClient(t, env.AgentURL())
	id := "e2e-" + randSuffix()
	t.Cleanup(func() { _, _ = c.DeleteDeployment(context.Background(), id, client.WithPurgeVolumes(true)) })
	op, err := c.CreateDeployment(context.Background(), nestedRequest(id))
	if err == nil {
		op = waitOp(t, c, op.ID)
		if op.State == apitypes.OpSucceeded {
			t.Fatal("nested profile admitted without features.nested_containers")
		}
		if op.Error == nil || !strings.Contains(string(mustJSONE2E(op.Error)), apitypes.RuleNestedNotAllowed) {
			t.Fatalf("error = %+v, want %s", op.Error, apitypes.RuleNestedNotAllowed)
		}
		return
	}
	if !strings.Contains(err.Error(), apitypes.RuleNestedNotAllowed) {
		t.Fatalf("create error = %v, want %s", err, apitypes.RuleNestedNotAllowed)
	}
}

// guide §12.5: with all gates open, a non-root user inside a nested
// service runs containers; escape checks hold.
func TestE2E_NestedPodmanInside(t *testing.T) {
	requireVM(t)
	registerAgent(t)
	setLocalFeature(t, "nested_containers", true)
	c := newClient(t, env.AgentURL())
	pushFeatureFlags(t, c, time.Now().Unix(), map[string]bool{"nested_containers": true})

	info, err := c.AgentInfo(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !info.Capabilities["nested_containers"] {
		t.Fatalf("capabilities.nested_containers = false (preflight failed?): %v", info.Capabilities)
	}

	id := "e2e-" + randSuffix()
	t.Cleanup(func() { _, _ = c.DeleteDeployment(context.Background(), id, client.WithPurgeVolumes(true)) })
	op, err := c.CreateDeployment(context.Background(), nestedRequest(id))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if op = waitOp(t, c, op.ID); op.State != apitypes.OpSucceeded {
		t.Fatalf("create op = %q (error %v)", op.State, op.Error)
	}
	cont := "scagent-" + id + "-ws-1"
	inside := func(cmd string) (string, error) {
		return sshAllowFail(t, "sudo podman exec --user podman "+cont+" sh -c '"+cmd+"' 2>&1")
	}
	if out, err := inside("podman run --rm docker.io/library/alpine echo nested-ok"); err != nil || !strings.Contains(out, "nested-ok") {
		t.Fatalf("nested podman run: %v: %s", err, out)
	}
	if out, err := inside("mkdir -p /tmp/b && printf 'FROM docker.io/library/alpine\\nRUN echo built > /built\\n' > /tmp/b/Containerfile && podman build -q -t local/b /tmp/b && podman run --rm local/b cat /built"); err != nil || !strings.Contains(out, "built") {
		t.Fatalf("nested podman build: %v: %s", err, out)
	}
	// Escape checks: the host's PID 1 is invisible, host filesystems
	// cannot be mounted, the agent API and the metadata IP are closed.
	if out, _ := inside("cat /proc/1/comm"); strings.Contains(out, "systemd") {
		t.Fatalf("host PID 1 visible: %s", out)
	}
	if out, err := sshAllowFail(t, "sudo podman exec "+cont+" sh -c 'mount /dev/vda1 /mnt 2>&1 || mount /dev/sda1 /mnt 2>&1'"); err == nil && !strings.Contains(out, "denied") && !strings.Contains(out, "No such") && !strings.Contains(out, "not permitted") {
		t.Fatalf("host disk mountable from the nested service: %s", out)
	}
	for _, target := range []string{env.VMIP + "/8443", "169.254.169.254/80"} {
		if out, err := inside("timeout 5 bash -c \"</dev/tcp/" + target + "\" && echo OPEN || echo CLOSED"); err == nil && strings.Contains(out, "OPEN") {
			t.Fatalf("%s reachable from the nested service", target)
		}
	}
}

func mustJSONE2E(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
