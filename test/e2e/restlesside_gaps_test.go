// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/backup/archive"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/seal"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
	"github.com/RestlessDev/simple-container-agent/pkg/client"
)

// shq single-quotes s for the remote shell.
func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// gapExec runs script with sh -c as user inside a service's container and
// returns its combined output and exit code (-1 when ssh itself failed).
func gapExec(t *testing.T, id, svc, user, script string) (string, int) {
	t.Helper()
	cont := "scagent-" + id + "-" + svc + "-1"
	out, _ := sshAllowFail(t, "sudo podman exec --user "+user+" "+cont+" sh -c "+shq(script)+" 2>&1; echo GAPRC=$?")
	i := strings.LastIndex(out, "GAPRC=")
	if i < 0 {
		return out, -1
	}
	rc, err := strconv.Atoi(strings.TrimSpace(out[i+len("GAPRC="):]))
	if err != nil {
		return out, -1
	}
	return strings.TrimSpace(out[:i]), rc
}

// purgeOnCleanup deletes the deployment when the test ends and waits until
// it is gone, so its memory is free for the next test. It builds a new
// client: an agent restart during the test replaces the port-forward, and
// a client made before that would fail and leak the deployment.
func purgeOnCleanup(t *testing.T, id string) {
	t.Helper()
	t.Cleanup(func() {
		c := cFor(t)
		waitAgentUp(t, c)
		op, err := c.DeleteDeployment(context.Background(), id, client.WithPurgeVolumes(true))
		// Another operation may be running; the API says to retry after it.
		for end := time.Now().Add(90 * time.Second); err != nil && strings.Contains(err.Error(), "operation_in_progress") && time.Now().Before(end); {
			time.Sleep(time.Second)
			op, err = c.DeleteDeployment(context.Background(), id, client.WithPurgeVolumes(true))
		}
		if err != nil {
			if !strings.Contains(err.Error(), "not_found") {
				t.Errorf("cleanup of %s: %v", id, err) // it would disturb later tests
			}
			return
		}
		if op != nil && op.ID != "" {
			_, _ = c.WaitOperation(context.Background(), op.ID, 500*time.Millisecond)
		}
	})
}

// deployOK creates a deployment, waits for it and purges it on cleanup.
func deployOK(t *testing.T, c *client.Client, req apitypes.DeploymentRequest) {
	t.Helper()
	id := req.DeploymentID
	purgeOnCleanup(t, id)
	op, err := c.CreateDeployment(context.Background(), req)
	if err != nil {
		t.Fatalf("create %s: %v", id, err)
	}
	if op = waitOp(t, c, op.ID); op.State != apitypes.OpSucceeded {
		t.Fatalf("create %s op = %q (error %s)", id, op.State, mustJSONE2E(op.Error))
	}
}

// refusal creates a deployment that must be refused, synchronously or by
// a failed operation, and returns the whole error as JSON.
func refusal(t *testing.T, c *client.Client, req apitypes.DeploymentRequest) string {
	t.Helper()
	id := req.DeploymentID
	purgeOnCleanup(t, id)
	op, err := c.CreateDeployment(context.Background(), req)
	if err != nil {
		var ae *client.APIError
		if errors.As(err, &ae) {
			return string(mustJSONE2E(ae))
		}
		return err.Error()
	}
	if op = waitOp(t, c, op.ID); op.State == apitypes.OpSucceeded {
		t.Fatalf("deployment %s was admitted, want a refusal", id)
	}
	return string(mustJSONE2E(op.Error))
}

// setMaxShm sets limits.max_shm_bytes in the VM's config.yaml and
// restarts the agent; the original file is put back on cleanup.
func setMaxShm(t *testing.T, bytes int64) {
	t.Helper()
	const cfg, bak = "/etc/scagent/config.yaml", "/etc/scagent/config.yaml.e2e-shm"
	if out, _ := sshAllowFail(t, "sudo grep -c '^limits:' "+cfg); strings.TrimSpace(out) != "0" {
		t.Skip("config.yaml already has a limits section")
	}
	restart := func() {
		time.Sleep(5 * time.Second)
		resetForward()
		waitAgentUp(t, cFor(t))
	}
	if _, err := ssh(t, fmt.Sprintf("sudo cp -a %s %s && printf '\\nlimits:\\n  max_shm_bytes: %d\\n' | sudo tee -a %s >/dev/null && sudo systemctl restart scagent", cfg, bak, bytes, cfg)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = sshAllowFail(t, "sudo mv "+bak+" "+cfg+" && sudo systemctl restart scagent")
		restart()
	})
	restart()
}

const sudoCompose = `services:
  ws:
    image: docker.io/library/debian:12-slim
    user: root
    command: ["sleep", "infinity"]
`

// installSudo gives the image a non-root user with passwordless sudo.
const installSudo = `set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q --no-install-recommends sudo
useradd -m -u 1000 coder
echo 'coder ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/coder
chmod 0440 /etc/sudoers.d/coder`

func sudoRequest(id string, allow *bool) apitypes.DeploymentRequest {
	timeout := 600
	return apitypes.DeploymentRequest{
		DeploymentID: id,
		Compose:      sudoCompose,
		Services:     map[string]apitypes.ServiceOverlay{"ws": {AllowSetuid: allow}},
		PostDeploy: []apitypes.PostDeployStep{
			{Service: "ws", Script: installSudo, TimeoutS: &timeout, OnFailure: "fail_deployment", Run: "once"},
		},
	}
}

// guide §12.5: allow_setuid makes sudo work for a non-root user; without
// it (gates still open) no-new-privileges stops the same command.
func TestE2E_AllowSetuidSudo(t *testing.T) {
	requireVM(t)
	registerAgent(t)
	setLocalFeature(t, "allow_setuid", true)
	c := newClient(t, env.AgentURL())
	pushFeatureFlags(t, c, time.Now().Unix(), map[string]bool{"allow_setuid": true})

	yes := true
	with := "e2e-su-" + randSuffix()
	deployOK(t, c, sudoRequest(with, &yes))
	if out, rc := gapExec(t, with, "ws", "coder", "id -u"); rc != 0 || out != "1000" {
		t.Fatalf("id -u as coder = %q (exit %d), want 1000", out, rc)
	}
	out, rc := gapExec(t, with, "ws", "coder", "sudo -n true")
	t.Logf("allow_setuid: sudo -n true: exit %d %q", rc, out)
	if rc != 0 {
		t.Fatalf("sudo -n true with allow_setuid: exit %d: %s", rc, out)
	}
	if out, rc := gapExec(t, with, "ws", "coder", "sudo -n id -u"); rc != 0 || !strings.HasSuffix(out, "0") || strings.Contains(out, "1000") {
		t.Fatalf("sudo -n id -u = %q (exit %d), want 0", out, rc)
	}

	without := "e2e-su-" + randSuffix()
	deployOK(t, c, sudoRequest(without, nil))
	out, rc = gapExec(t, without, "ws", "coder", "sudo -n true")
	t.Logf("no allow_setuid: sudo -n true: exit %d %q", rc, out)
	if rc == 0 {
		t.Fatal("sudo works without allow_setuid")
	}
	if !strings.Contains(strings.ToLower(out), "no new privileges") {
		t.Fatalf("sudo without allow_setuid failed with %q, want the no-new-privileges error", out)
	}
}

func shmRequest(id, size string) apitypes.DeploymentRequest {
	mem := int64(2 << 30)
	return apitypes.DeploymentRequest{
		DeploymentID: id,
		Compose: `services:
  ws:
    image: docker.io/library/debian:12-slim
    shm_size: ` + size + `
    command: ["sleep", "infinity"]
`,
		Services: map[string]apitypes.ServiceOverlay{
			"ws": {Resources: &apitypes.ServiceResources{MemoryBytes: &mem}},
		},
	}
}

// guide §12: shm_size sizes /dev/shm and is capped by the agent limit and
// by the service's memory limit.
func TestE2E_ShmSize(t *testing.T) {
	requireVM(t)
	registerAgent(t)
	c := newClient(t, env.AgentURL())

	id := "e2e-shm-" + randSuffix()
	deployOK(t, c, shmRequest(id, "1g"))
	out, rc := gapExec(t, id, "ws", "root", "df -B1 /dev/shm")
	t.Logf("df -B1 /dev/shm:\n%s", out)
	lines := strings.Split(out, "\n")
	f := strings.Fields(lines[len(lines)-1])
	if rc != 0 || len(f) < 6 || f[5] != "/dev/shm" {
		t.Fatalf("df -B1 /dev/shm: exit %d: %s", rc, out)
	}
	size, err := strconv.ParseInt(f[1], 10, 64)
	if err != nil {
		t.Fatalf("df size %q: %v", f[1], err)
	}
	if want := int64(1 << 30); size < want*99/100 || size > want*101/100 {
		t.Fatalf("/dev/shm is %d bytes, want about %d", size, want)
	}

	// limits.max_shm_bytes defaults to 2 GiB and is checked first, so on a
	// stock agent 3g is refused with shm_too_large.
	got := refusal(t, c, shmRequest("e2e-shm-"+randSuffix(), "3g"))
	t.Logf("shm_size 3g, stock limits: %s", got)
	if !strings.Contains(got, apitypes.RuleShmTooLarge) {
		t.Errorf("3g with the default max_shm_bytes: %s, want %s", got, apitypes.RuleShmTooLarge)
	}

	// With the agent's cap out of the way, the 2 GiB memory limit refuses it.
	setMaxShm(t, 4<<30)
	c = cFor(t)
	got = refusal(t, c, shmRequest("e2e-shm-"+randSuffix(), "3g"))
	t.Logf("shm_size 3g, max_shm_bytes 4 GiB: %s", got)
	if !strings.Contains(got, apitypes.RuleShmExceedsMemory) {
		t.Fatalf("3g with a 2 GiB memory limit: %s, want %s", got, apitypes.RuleShmExceedsMemory)
	}
}

// openNested opens both nested gates and returns a client.
func openNested(t *testing.T) *client.Client {
	t.Helper()
	setLocalFeature(t, "nested_containers", true)
	c := newClient(t, env.AgentURL())
	pushFeatureFlags(t, c, time.Now().Unix(), map[string]bool{"nested_containers": true})
	return c
}

// guide §12.5: nested containers share the outer container's memory limit.
func TestE2E_NestedMemoryLimit(t *testing.T) {
	requireVM(t)
	requireNested(t)
	registerAgent(t)
	c := openNested(t)

	id := "e2e-mem-" + randSuffix()
	req := nestedRequest(id)
	mem := int64(1 << 30)
	req.Services["ws"].Resources.MemoryBytes = &mem
	deployOK(t, c, req)
	cont := "scagent-" + id + "-ws-1"

	const image = "docker.io/library/alpine:3.20"
	if out, rc := gapExec(t, id, "ws", "podman", "podman pull -q "+image); rc != 0 {
		t.Fatalf("nested pull: exit %d: %s", rc, out)
	}

	remote := func(cmd string) string {
		t.Helper()
		out, _ := ssh(t, cmd)
		return strings.TrimSpace(out)
	}
	availMB := func() int {
		n, err := strconv.Atoi(remote("free -m | awk '/^Mem:/ {print $7}'"))
		if err != nil {
			t.Fatalf("free -m: %v", err)
		}
		return n
	}
	// The outer container's cgroup; nested containers live below it.
	cg := remote("sudo podman inspect -f '{{.State.CgroupPath}}' " + cont)
	if cg == "" {
		t.Fatal("no cgroup path for the outer container")
	}
	// The limit sits on the container's scope or, with Debian 12's crun, on
	// the "container" cgroup below it, so read the limit and the kill
	// counter where memory.max is set.
	cgFile := func(name string) string {
		return remote(`sudo sh -c 'd=/sys/fs/cgroup` + cg + `; for x in $d $d/container ${d%/*}; do [ "$(cat $x/memory.max 2>/dev/null || echo max)" = max ] || { cat $x/` + name + `; exit; }; done'`)
	}
	if got := cgFile("memory.max"); got != strconv.FormatInt(mem, 10) {
		t.Fatalf("outer memory.max = %q, want %d", got, mem)
	}
	oomKills := func() int {
		for _, l := range strings.Split(cgFile("memory.events"), "\n") {
			if f := strings.Fields(l); len(f) == 2 && f[0] == "oom_kill" {
				n, _ := strconv.Atoi(f[1])
				return n
			}
		}
		t.Fatal("no oom_kill counter in memory.events")
		return 0
	}
	outer := func() string {
		return remote("sudo podman inspect -f '{{.State.Status}} pid={{.State.Pid}} started={{.State.StartedAt}} restarts={{.RestartCount}}' " + cont)
	}
	agent := func() string { return remote("systemctl show -p ActiveState,MainPID,NRestarts scagent") }

	outerBefore, agentBefore, killsBefore, availBefore := outer(), agent(), oomKills(), availMB()
	since := remote("date '+%Y-%m-%d %H:%M:%S'")
	t.Logf("before: outer %s; agent %s; oom_kill %d\n%s", outerBefore, agentBefore, killsBefore, remote("free -m"))

	// tail buffers an endless line, so it allocates until it is killed.
	out, rc := gapExec(t, id, "ws", "podman", "timeout 180 podman run --rm --pull=never "+image+" sh -c 'tail /dev/zero'; rc=$?; echo NESTEDRC=$rc")
	t.Logf("nested allocation: exec exit %d, output %q", rc, out)
	if !strings.Contains(out, "NESTEDRC=137") {
		t.Fatalf("nested process was not OOM-killed (want exit 137): %s", out)
	}

	time.Sleep(3 * time.Second)
	outerAfter, agentAfter, killsAfter, availAfter := outer(), agent(), oomKills(), availMB()
	t.Logf("after: outer %s; agent %s; oom_kill %d\n%s", outerAfter, agentAfter, killsAfter, remote("free -m"))
	if killsAfter <= killsBefore {
		t.Fatalf("oom_kill of the outer cgroup stayed at %d: the kill did not come from the service's limit", killsBefore)
	}
	klog := remote("sudo journalctl -k --no-pager --since '" + since + "' | grep -E 'oom-kill:|Killed process' || true")
	t.Logf("kernel log:\n%s", klog)
	if strings.Contains(klog, "CONSTRAINT_NONE") || strings.Contains(klog, "global_oom") {
		t.Fatalf("the VM itself ran out of memory:\n%s", klog)
	}
	if outerAfter != outerBefore {
		t.Fatalf("outer service changed:\nbefore %s\nafter  %s", outerBefore, outerAfter)
	}
	if agentAfter != agentBefore {
		t.Fatalf("agent changed:\nbefore %s\nafter  %s", agentBefore, agentAfter)
	}
	if _, err := c.AgentHealth(context.Background()); err != nil {
		t.Fatalf("agent health: %v", err)
	}
	d, err := c.GetDeployment(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if d.State != apitypes.StateRunning {
		t.Fatalf("deployment state = %s, want running", d.State)
	}
	if availBefore-availAfter > 300 {
		t.Fatalf("available memory on the VM fell from %d MB to %d MB", availBefore, availAfter)
	}
	// Still usable after the kill.
	if out, rc := gapExec(t, id, "ws", "podman", "podman run --rm --pull=never "+image+" echo still-ok"); rc != 0 || !strings.Contains(out, "still-ok") {
		t.Fatalf("nested podman after the OOM kill: exit %d: %s", rc, out)
	}
}

// nestedStoreCompose keeps the nested image store and a work directory in
// named volumes: only volumes are backed up, not the container's layer.
const nestedStoreCompose = `services:
  ws:
    image: quay.io/podman/stable:latest
    user: root
    command: ["sh", "-c", "echo podman:$${SCA_NESTED_SUBID_START}:$${SCA_NESTED_SUBID_COUNT} > /etc/subuid && cp /etc/subuid /etc/subgid && chown podman:podman /work /home/podman/.local/share/containers && exec sleep infinity"]
    volumes:
      - work:/work
      - store:/home/podman/.local/share/containers
volumes:
  work: {}
  store: {}
`

// guide §12.5 + §16: a nested service's image store and data survive a
// backup (consistency: stop) and a restore as a new deployment.
func TestE2E_NestedBackupRestore(t *testing.T) {
	requireVM(t)
	requireNested(t)
	if env.HostIP == "" {
		t.Skip("no host IP for the VM to reach (SCA_E2E_HOST_IP unset)")
	}
	if !hasLevel(3) {
		t.Skip("SCA_SMOKE_LEVEL < 3: backup/restore is a level-3 scenario")
	}
	ctx := context.Background()
	registerAgent(t)
	stub := newS3Stub(t)
	backupEnvDropIn(t)
	c := openNested(t)

	// 1. Source: a pulled image, a file in the service's volume and one in
	// a volume of the nested Podman.
	const image = "docker.io/library/alpine:3.20"
	srcID := "e2e-nbk-" + randSuffix()
	req := nestedRequest(srcID)
	mem := int64(1 << 30) // source and restored deployment run side by side
	req.Services["ws"].Resources.MemoryBytes = &mem
	req.Compose = nestedStoreCompose
	deployOK(t, c, req)
	marker := "payload-" + randSuffix()
	inside := func(id, script string) string {
		t.Helper()
		out, rc := gapExec(t, id, "ws", "podman", script)
		if rc != 0 {
			t.Fatalf("%s: %q: exit %d: %s", id, script, rc, out)
		}
		return out
	}
	inside(srcID, "podman pull -q "+image)
	inside(srcID, "echo "+marker+" > /work/marker")
	inside(srcID, "podman volume create inner && podman run --rm --pull=never -v inner:/d "+image+" sh -c 'echo "+marker+" > /d/marker && chown 1000:1000 /d/marker'")
	imageID := inside(srcID, "podman image inspect -f '{{.Id}}' "+image)

	// 2. Target, with credentials sealed to the agent.
	info, err := c.AgentInfo(ctx)
	if err != nil {
		t.Fatal(err)
	}
	encPub, err := base64.StdEncoding.DecodeString(info.PublicKeys.Enc)
	if err != nil {
		t.Fatal(err)
	}
	recPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	creds, _ := json.Marshal(backupCredentials{AccessKeyID: "e2e-access", SecretAccessKey: "e2e-very-secret"})
	const target = "e2e-nested-s3"
	sealed, err := seal.Seal(encPub, creds, seal.AADBackupTarget(target), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ps := true
	if err := c.PutBackupTargets(ctx, apitypes.BackupTargetsRequest{Targets: map[string]apitypes.BackupTarget{
		target: {Endpoint: stub.url, Region: "us-east-1", Bucket: "sca-backups", Prefix: "nested", PathStyle: &ps, SealedCredentials: &sealed},
	}}); err != nil {
		t.Fatalf("put backup target: %v", err)
	}

	// 3. Backup.
	op, err := c.CreateBackup(ctx, srcID, apitypes.BackupRequest{
		Target: target, Consistency: "stop",
		Recipients: []apitypes.Recipient{{KID: "e2e-client", Pub: base64.RawStdEncoding.EncodeToString(recPriv.PublicKey().Bytes())}},
	})
	if err != nil {
		t.Fatalf("create backup: %v", err)
	}
	if op = waitOp(t, c, op.ID); op.State != apitypes.OpSucceeded {
		t.Fatalf("backup op = %q (error %s)", op.State, mustJSONE2E(op.Error))
	}
	var res struct {
		BackupID string `json:"backup_id"`
	}
	if err := json.Unmarshal(op.Result, &res); err != nil || res.BackupID == "" {
		t.Fatalf("backup result = %s (err %v), want backup_id", op.Result, err)
	}

	// 4. Unwrap the data key and re-seal it for the new deployment.
	var m apitypes.Manifest
	if err := json.Unmarshal(stub.get(t, "nested/"+srcID+"/"+res.BackupID+"/manifest.json"), &m); err != nil {
		t.Fatalf("manifest: %v", err)
	}
	var wrapped *seal.WrappedKey
	for _, r := range m.Recipients {
		if r.KID == "e2e-client" {
			wrapped = &seal.WrappedKey{Enc: r.Enc, CT: r.CT}
		}
	}
	if wrapped == nil {
		t.Fatalf("manifest has no e2e-client recipient: %+v", m.Recipients)
	}
	var priv [32]byte
	copy(priv[:], recPriv.Bytes())
	dk, err := archive.UnwrapDataKey(*wrapped, priv, srcID, res.BackupID)
	if err != nil {
		t.Fatalf("unwrap data key: %v", err)
	}

	// 5. Restore under a new deployment id. The source keeps running, so
	// the restored one gets a different id-map range.
	newID := "e2e-nbk-" + randSuffix()
	deployOK(t, c, apitypes.DeploymentRequest{
		DeploymentID: newID,
		RestoreFrom: &apitypes.RestoreFrom{
			Target: target, BackupID: res.BackupID, SourceDeploymentID: srcID,
			SealedKey: sealRestoreKey(t, encPub, "e2e-client", dk, newID),
		},
	})
	d, err := c.GetDeployment(ctx, newID)
	if err != nil {
		t.Fatal(err)
	}
	if d.State != apitypes.StateRunning {
		t.Fatalf("restored deployment state = %s, want running", d.State)
	}

	// 6. The files and the image are there, and the image runs unpulled.
	if got := inside(newID, "cat /work/marker"); got != marker {
		t.Errorf("restored /work/marker = %q, want %q", got, marker)
	}
	if out, rc := gapExec(t, newID, "ws", "podman", "podman image inspect -f '{{.Id}}' "+image); rc != 0 || out != imageID {
		t.Errorf("restored image id = %q (exit %d), want %q", out, rc, imageID)
	}
	if out, rc := gapExec(t, newID, "ws", "podman", "podman run --rm --pull=never "+image+" echo restored-ok"); rc != 0 || !strings.Contains(out, "restored-ok") {
		t.Errorf("podman run of the restored image: exit %d: %s", rc, out)
	}
	if out, rc := gapExec(t, newID, "ws", "podman", "podman run --rm --pull=never -v inner:/d "+image+" sh -c 'cat /d/marker; stat -c %u /d/marker'"); rc != 0 || strings.Join(strings.Fields(out), " ") != marker+" 1000" {
		t.Errorf("nested volume after restore = %q (exit %d), want %q owned by 1000", out, rc, marker)
	}
}

// TestE2E_InterruptedOperations: an operation cut off by an agent restart
// (clean or killed) must end as failed, and the deployment must accept new
// operations afterwards.
func TestE2E_InterruptedOperations(t *testing.T) {
	requireVM(t)
	registerAgent(t)
	setLocalFeature(t, "exec", true)
	c := newClient(t, env.AgentURL())
	pushFeatureFlags(t, c, time.Now().Unix(), map[string]bool{"exec": true})
	id := "e2e-int-" + randSuffix()
	deployOK(t, c, apitypes.DeploymentRequest{DeploymentID: id, Compose: nginxCompose})

	for _, stop := range []string{
		"sudo systemctl restart scagent",
		"sudo systemctl kill --kill-who=main -s KILL scagent",
	} {
		op, err := c.Exec(context.Background(), id, apitypes.ExecRequest{Service: "web", Cmd: []string{"sleep", "120"}})
		if err != nil {
			t.Fatalf("%s: exec: %v", stop, err)
		}
		time.Sleep(3 * time.Second)
		if got, err := c.GetOperation(context.Background(), op.ID); err != nil ||
			got.State == apitypes.OpFailed || got.State == apitypes.OpSucceeded {
			t.Fatalf("%s: operation not in flight before the restart: %+v (%v)", stop, got, err)
		}
		if out, err := ssh(t, stop); err != nil {
			t.Fatalf("%s: %v\n%s", stop, err, out)
		}
		time.Sleep(2 * time.Second)
		resetForward()
		c = cFor(t)
		waitAgentUp(t, c)
		got, err := c.GetOperation(context.Background(), op.ID)
		if err != nil {
			t.Fatalf("%s: get operation: %v", stop, err)
		}
		if got.State != apitypes.OpFailed {
			t.Errorf("%s: operation is %q after the restart, want failed", stop, got.State)
		}
		t.Logf("%s: operation %s: %s", stop, got.State, mustJSONE2E(got.Error))
	}
	// The next operation on the deployment is not refused.
	op, err := c.Exec(context.Background(), id, apitypes.ExecRequest{Service: "web", Cmd: []string{"true"}})
	if err != nil {
		t.Fatalf("exec after the restarts: %v", err)
	}
	if op = waitOp(t, c, op.ID); op.State != apitypes.OpSucceeded {
		t.Fatalf("exec after the restarts = %q (%s)", op.State, mustJSONE2E(op.Error))
	}
}
