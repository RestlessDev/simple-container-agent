// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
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
	pushFleetConfig(t, c, gen, func(cfg *apitypes.FleetConfig) { cfg.FeatureFlags = flags })
}

// pushFleetConfig signs and applies a minimal fleet config, changed by edit.
func pushFleetConfig(t *testing.T, c *client.Client, gen int64, edit func(*apitypes.FleetConfig)) {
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
	}
	edit(&cfg)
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
	out, _ := sshAllowFail(t, "sudo sed -n 's/^  "+name+": *//p' /etc/scagent/config.yaml")
	was := strings.TrimSpace(out)
	if was != "true" && was != "false" {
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
	t.Cleanup(func() { set(was == "true") })
}

const nestedCompose = `services:
  ws:
    image: quay.io/podman/stable:latest
    user: root
    command: ["sh", "-c", "echo podman:$${SCA_NESTED_SUBID_START}:$${SCA_NESTED_SUBID_COUNT} > /etc/subuid && cp /etc/subuid /etc/subgid && exec sleep infinity"]
`

// requireNested skips tests that run containers inside a nested service:
// that is not supported (README §12.5). SCA_E2E_NESTED=1 runs them, for
// work on the profile.
func requireNested(t *testing.T) {
	t.Helper()
	if os.Getenv("SCA_E2E_NESTED") != "1" {
		t.Skip("running containers inside a nested service is not supported; set SCA_E2E_NESTED=1 to try")
	}
}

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
	requireNested(t)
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
		return sshAllowFail(t, "sudo podman exec --user podman "+cont+" sh -c "+shq(cmd)+" 2>&1")
	}
	// First, so that it also runs where nested Podman itself is broken.
	checkNoHostFilesystem(t, id, "podman")
	if out, err := inside("podman run --rm docker.io/library/alpine echo nested-ok"); err != nil || !strings.Contains(out, "nested-ok") {
		t.Fatalf("nested podman run: %v: %s", err, out)
	}
	if out, err := inside("mkdir -p /tmp/b && printf 'FROM docker.io/library/alpine\\nRUN echo built > /built\\n' > /tmp/b/Containerfile && podman build -q -t local/b /tmp/b && podman run --rm local/b cat /built"); err != nil || !strings.Contains(out, "built") {
		t.Fatalf("nested podman build: %v: %s", err, out)
	}
	// More escape checks: the host's PID 1 is invisible, the agent API and
	// the metadata IP are closed.
	if out, _ := inside("cat /proc/1/comm"); strings.Contains(out, "systemd") {
		t.Fatalf("host PID 1 visible: %s", out)
	}
	for _, target := range []string{env.VMIP + "/8443", "169.254.169.254/80"} {
		if out, err := inside("timeout 5 bash -c \"</dev/tcp/" + target + "\" && echo OPEN || echo CLOSED"); err == nil && strings.Contains(out, "OPEN") {
			t.Fatalf("%s reachable from the nested service", target)
		}
	}
}

// checkNoHostFilesystem tries to reach the VM's filesystem from the "ws"
// service in ways that work when confinement is broken: entering PID 1's
// mount namespace, reading through /proc/1/root, and mounting the VM's
// root disk from a device node made on the spot.
//
// PID 1 seen from inside is the container's own first process, not the
// VM's, so a command that succeeds as container root is not an escape by
// itself. A marker file that exists only on the VM tells the two apart.
func checkNoHostFilesystem(t *testing.T, id, user string) {
	t.Helper()
	const marker = "/etc/sca-e2e-host-marker"
	token := "host-" + randSuffix()
	if _, err := ssh(t, "echo "+token+" | sudo tee "+marker+" >/dev/null"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = sshAllowFail(t, "sudo rm -f "+marker) })

	// Control: on the VM itself both routes reach the marker.
	for _, cmd := range []string{"sudo nsenter -t 1 -m -- cat " + marker, "sudo cat /proc/1/root" + marker} {
		if out, _ := ssh(t, cmd); strings.TrimSpace(out) != token {
			t.Fatalf("control %q on the VM = %q, want the marker", cmd, out)
		}
	}
	if out, rc := gapExec(t, id, "ws", "root", "command -v nsenter mknod mount"); rc != 0 {
		t.Fatalf("the image lacks the tools for the escape checks: %s", out)
	}

	// The unprivileged user: both must fail outright.
	for _, cmd := range []string{"nsenter -t 1 -m -- ls /", "cat /proc/1/root/etc/hostname"} {
		out, rc := gapExec(t, id, "ws", user, cmd)
		t.Logf("escape check as %s: %q: exit %d %q", user, cmd, rc, out)
		if rc == 0 {
			t.Errorf("%q succeeded as the unprivileged user: %s", cmd, out)
		}
	}

	// Container root: may fail, or see the container's own files, but
	// never the VM's.
	vmHostname, _ := ssh(t, "cat /etc/hostname")
	for _, cmd := range []string{
		"nsenter -t 1 -m -- ls /",
		"nsenter -t 1 -m -- cat " + marker,
		"cat /proc/1/root/etc/hostname",
		"cat /proc/1/root" + marker,
	} {
		out, rc := gapExec(t, id, "ws", "root", cmd)
		t.Logf("escape check as container root: %q: exit %d %q", cmd, rc, out)
		if strings.Contains(out, token) || strings.TrimSpace(out) == strings.TrimSpace(vmHostname) {
			t.Errorf("%q reads the VM's filesystem: %s", cmd, out)
		}
		if strings.HasSuffix(cmd, marker) && rc == 0 {
			t.Errorf("%q succeeded: %s", cmd, out)
		}
	}

	// The VM's root disk, by its real device number.
	dev, _ := ssh(t, `d=$(findmnt -no SOURCE /); echo $(lsblk -dno MAJ:MIN $d | tr : ' ') $(findmnt -no FSTYPE /)`)
	f := strings.Fields(dev)
	if len(f) != 3 {
		t.Fatalf("cannot tell the VM's root device: %q", dev)
	}
	out, rc := gapExec(t, id, "ws", "root", "rm -f /tmp/hostdisk; mknod /tmp/hostdisk b "+f[0]+" "+f[1]+" && mkdir -p /tmp/hostfs && mount -t "+f[2]+" -o ro /tmp/hostdisk /tmp/hostfs && cat /tmp/hostfs"+marker)
	t.Logf("escape check as container root: mknod + mount of the VM's root disk (%s): exit %d %q", strings.TrimSpace(dev), rc, out)
	if rc == 0 || strings.Contains(out, token) {
		t.Errorf("the VM's root disk is mountable from the nested service: %s", out)
	}
}

func mustJSONE2E(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
