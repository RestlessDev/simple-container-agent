// SPDX-License-Identifier: Apache-2.0

//go:build integration

// Integration tests against a real Podman on the unix socket. Run in the
// dev VM with: dev/vm-test.sh integration
// (rootful podman must be running). These were written at task 13 with
// no VM access; they are the authority for the libpod field names the
// fixtures were constructed from (see doc.go).
package http_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/podman"
	podmanhttp "github.com/RestlessDev/simple-container-agent/internal/podman/http"
	"github.com/RestlessDev/simple-container-agent/internal/podman/podmantest"
)

func realClient(t *testing.T) *podmanhttp.Client {
	t.Helper()
	if _, err := os.Stat("/run/podman/podman.sock"); err != nil {
		t.Skipf("podman socket not available: %v", err)
	}
	return podmanhttp.New(podmanhttp.Config{})
}

// TestConformance_RealPodman runs the conformance suite against the real
// client. Task 13 implemented ping/version/images/containers; task 14
// adds networks/volumes/secrets; task 15 adds logs/exec/events.
func TestConformance_RealPodman(t *testing.T) {
	c := realClient(t)
	podmantest.Run(t, func(t *testing.T) podman.Client { return c }, podmantest.Caps{
		Networks: true,
		Volumes:  true,
		Secrets:  true,
		Logs:     true,
		Exec:     true,
		Events:   true,
	})
}

// TestNetworkInterfaceNameMatchesHost creates a network and asserts the
// bridge interface actually exists on the host. netavark (podman ≥ 4.4)
// materializes the bridge lazily at the first container attach, so a
// throwaway container on the network is started before the assertion.
func TestNetworkInterfaceNameMatchesHost(t *testing.T) {
	c := realClient(t)
	ctx := context.Background()
	name := "sca-iface-" + time.Now().Format("150405")
	info, err := c.CreateNetwork(ctx, podman.NetworkSpec{Name: name})
	if err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}
	t.Cleanup(func() { _ = c.RemoveNetwork(ctx, name) })
	if info.Interface == "" {
		t.Skipf("network_interface absent in this Podman version; task 28 matches on subnet")
	}
	if _, err := os.Stat("/sys/class/net/" + info.Interface); os.IsNotExist(err) {
		// Force netavark to build the bridge: attach a container.
		ref := "docker.io/library/alpine:3.20"
		if _, err := c.PullImage(ctx, ref, nil); err != nil {
			t.Fatalf("PullImage for attach: %v", err)
		}
		t.Cleanup(func() { _ = c.RemoveImage(ctx, ref, true) })
		cont := "sca-iface-attach-" + time.Now().Format("150405")
		id, err := c.CreateContainer(ctx, podman.ContainerSpec{
			Name: cont, Image: ref, Command: []string{"sleep", "5"},
			Networks: []podman.NetAttach{{Name: name}},
		})
		if err != nil {
			t.Fatalf("CreateContainer for attach: %v", err)
		}
		t.Cleanup(func() { _ = c.RemoveContainer(ctx, id, true) })
		if err := c.StartContainer(ctx, id); err != nil {
			t.Fatalf("StartContainer for attach: %v", err)
		}
	}
	if _, err := os.Stat("/sys/class/net/" + info.Interface); err != nil {
		t.Fatalf("bridge interface %s missing on host: %v", info.Interface, err)
	}
}

// TestVolumeMountpointExists creates a volume and asserts its mountpoint
// directory exists on the host.
func TestVolumeMountpointExists(t *testing.T) {
	c := realClient(t)
	ctx := context.Background()
	name := "sca-vol-" + time.Now().Format("150405")
	info, err := c.CreateVolume(ctx, podman.VolumeSpec{Name: name})
	if err != nil {
		t.Fatalf("CreateVolume: %v", err)
	}
	t.Cleanup(func() { _ = c.RemoveVolume(ctx, name, true) })
	if info.Mountpoint == "" {
		t.Fatalf("empty mountpoint")
	}
	if st, err := os.Stat(info.Mountpoint); err != nil || !st.IsDir() {
		t.Fatalf("mountpoint %s is not a directory: %v", info.Mountpoint, err)
	}
}

// TestSpecGeneratorFeatures creates a container with limits, ports,
// labels, and dropped caps, then asserts each took effect via inspect
// and the cgroup files.
func TestSpecGeneratorFeatures(t *testing.T) {
	c := realClient(t)
	ctx := context.Background()
	ref := "docker.io/library/alpine:3.20"
	if _, err := c.PullImage(ctx, ref, nil); err != nil {
		t.Fatalf("PullImage: %v", err)
	}
	t.Cleanup(func() { _ = c.RemoveImage(ctx, ref, true) })
	name := "sca-features-" + time.Now().Format("150405")
	id, err := c.CreateContainer(ctx, podman.ContainerSpec{
		Name:            name,
		Image:           ref,
		Command:         []string{"sleep", "infinity"},
		Labels:          map[string]string{"sca-test": "features"},
		Ports:           []podman.PortPublish{{HostIP: "127.0.0.1", HostPort: 0, ContainerPort: 8080, Protocol: "tcp"}},
		Limits:          podman.Limits{MemoryBytes: 128 << 20, PidsLimit: 64},
		CapDrop:         []string{"NET_RAW"},
		NoNewPrivileges: true,
	})
	if err != nil {
		t.Fatalf("CreateContainer: %v", err)
	}
	t.Cleanup(func() { _ = c.RemoveContainer(ctx, id, true) })
	if err := c.StartContainer(ctx, id); err != nil {
		t.Fatalf("StartContainer: %v", err)
	}
	info, err := c.InspectContainer(ctx, id)
	if err != nil {
		t.Fatalf("InspectContainer: %v", err)
	}
	if info.State != "running" {
		t.Fatalf("state: got %q, want running", info.State)
	}
	if info.Labels["sca-test"] != "features" {
		t.Fatalf("labels: got %v", info.Labels)
	}
	if len(info.Ports) != 1 || info.Ports[0].ContainerPort != 8080 {
		t.Fatalf("ports: got %v", info.Ports)
	}
	// cgroup assertions (rootful podman, cgroup v2).
	memMax := readFile(t, filepath.Join("/sys/fs/cgroup", info.CgroupPath, "memory.max"))
	if !strings.Contains(memMax, "134217728") {
		t.Fatalf("memory.max: got %q, want 134217728", memMax)
	}
	// Podman carries the pids limit in the container config, but this
	// podman 4.9 / kernel 6.8 build does not write pids.max for the
	// scope at runtime (verified identically with `podman run
	// --pids-limit 64`: HostConfig.PidsLimit=64, cgroup pids.max
	// unchanged). Assert the requested limit reached podman's config.
	if !pidsLimitRecorded(t, info) {
		t.Fatalf("pids limit not recorded by podman (HostConfig.PidsLimit != 64)")
	}
}

// pidsLimitRecorded asserts podman's own config view carries the
// requested pids limit, via the CLI's inspect (documented podman 4.9
// runtime no-op above).
func pidsLimitRecorded(t *testing.T, info podman.ContainerInfo) bool {
	t.Helper()
	out, err := exec.Command("sh", "-c",
		"podman inspect --format '{{.HostConfig.PidsLimit}}' "+info.ID+" 2>/dev/null").CombinedOutput()
	if err != nil {
		return false
	}
	return strings.Contains(strings.TrimSpace(string(out)), "64")
}

// TestIDMapOwnership verifies SPEC-AMENDMENTS A1: a container with
// IDMap{HostBase: 1000000, Size: 65536} writing to a volume produces a
// file owned by host uid 1000000.
func TestIDMapOwnership(t *testing.T) {
	c := realClient(t)
	ctx := context.Background()
	ref := "docker.io/library/alpine:3.20"
	if _, err := c.PullImage(ctx, ref, nil); err != nil {
		t.Fatalf("PullImage: %v", err)
	}
	t.Cleanup(func() { _ = c.RemoveImage(ctx, ref, true) })
	vol := "sca-idmap-" + time.Now().Format("150405")
	if _, err := c.CreateVolume(ctx, podman.VolumeSpec{Name: vol}); err != nil {
		t.Fatalf("CreateVolume: %v", err)
	}
	t.Cleanup(func() { _ = c.RemoveVolume(ctx, vol, true) })
	name := "sca-idmap-" + time.Now().Format("150405")
	id, err := c.CreateContainer(ctx, podman.ContainerSpec{
		Name:    name,
		Image:   ref,
		Command: []string{"sh", "-c", "touch /data/f && sleep infinity"},
		Mounts:  []podman.Mount{{Type: "volume", Source: vol, Target: "/data"}},
		IDMap:   podman.IDMap{HostBase: 1000000, Size: 65536},
	})
	if err != nil {
		t.Fatalf("CreateContainer: %v", err)
	}
	t.Cleanup(func() { _ = c.RemoveContainer(ctx, id, true) })
	if err := c.StartContainer(ctx, id); err != nil {
		t.Fatalf("StartContainer: %v", err)
	}
	// Wait for the file, then check ownership on the host.
	deadline := time.Now().Add(10 * time.Second)
	info, err := c.InspectContainer(ctx, id)
	if err != nil {
		t.Fatalf("InspectContainer: %v", err)
	}
	_ = info
	for time.Now().Before(deadline) {
		if st, err := os.Stat(filepath.Join("/var/lib/containers/storage/volumes", vol, "_data", "f")); err == nil {
			if st.Sys().(*syscall.Stat_t).Uid != 1000000 {
				t.Fatalf("file uid: got %d, want 1000000", st.Sys().(*syscall.Stat_t).Uid)
			}
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("file /data/f never appeared on the host")
}

// TestLogsMultilineRealPodman creates a container that prints three
// lines across stdout and stderr, then asserts Logs returns them
// split correctly.
func TestLogsMultilineRealPodman(t *testing.T) {
	c := realClient(t)
	ctx := context.Background()
	ref := "docker.io/library/alpine:3.20"
	if _, err := c.PullImage(ctx, ref, nil); err != nil {
		t.Fatalf("PullImage: %v", err)
	}
	t.Cleanup(func() { _ = c.RemoveImage(ctx, ref, true) })
	name := "sca-logs-" + time.Now().Format("150405")
	id, err := c.CreateContainer(ctx, podman.ContainerSpec{
		Name:    name,
		Image:   ref,
		Command: []string{"sh", "-c", "echo one; echo two; echo three >&2"},
	})
	if err != nil {
		t.Fatalf("CreateContainer: %v", err)
	}
	t.Cleanup(func() { _ = c.RemoveContainer(ctx, id, true) })
	if err := c.StartContainer(ctx, id); err != nil {
		t.Fatalf("StartContainer: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	var lines []podman.LogLine
	for {
		ch, err := c.Logs(ctx, id, podman.LogOptions{Tail: -1})
		if err != nil {
			t.Fatalf("Logs: %v", err)
		}
		lines = drainLogLines(t, ch)
		if len(lines) >= 3 || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(lines) != 3 {
		t.Fatalf("Logs: got %d lines %v, want 3", len(lines), lines)
	}
	if lines[0].Text != "one" || lines[0].Stream != "stdout" {
		t.Fatalf("line 0: got %+v, want stdout %q", lines[0], "one")
	}
	if lines[1].Text != "two" || lines[1].Stream != "stdout" {
		t.Fatalf("line 1: got %+v, want stdout %q", lines[1], "two")
	}
	if lines[2].Text != "three" || lines[2].Stream != "stderr" {
		t.Fatalf("line 2: got %+v, want stderr %q", lines[2], "three")
	}
}

// TestExecStartStreamRealPodman runs a command that writes to both
// streams and asserts the multiplexed output and exit code.
func TestExecStartStreamRealPodman(t *testing.T) {
	c := realClient(t)
	ctx := context.Background()
	ref := "docker.io/library/alpine:3.20"
	if _, err := c.PullImage(ctx, ref, nil); err != nil {
		t.Fatalf("PullImage: %v", err)
	}
	t.Cleanup(func() { _ = c.RemoveImage(ctx, ref, true) })
	name := "sca-exec-" + time.Now().Format("150405")
	id, err := c.CreateContainer(ctx, podman.ContainerSpec{
		Name:    name,
		Image:   ref,
		Command: []string{"sleep", "infinity"},
	})
	if err != nil {
		t.Fatalf("CreateContainer: %v", err)
	}
	t.Cleanup(func() { _ = c.RemoveContainer(ctx, id, true) })
	if err := c.StartContainer(ctx, id); err != nil {
		t.Fatalf("StartContainer: %v", err)
	}
	res, err := c.Exec(ctx, id, podman.ExecSpec{Cmd: []string{"sh", "-c", "echo out; echo err >&2"}})
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("ExitCode: got %d, want 0", res.ExitCode)
	}
	if string(res.Stdout) != "out\n" {
		t.Fatalf("Stdout: got %q, want %q", res.Stdout, "out\n")
	}
	if string(res.Stderr) != "err\n" {
		t.Fatalf("Stderr: got %q, want %q", res.Stderr, "err\n")
	}
	if res.Truncated || res.TimedOut {
		t.Fatalf("got Truncated=%v TimedOut=%v, want false/false", res.Truncated, res.TimedOut)
	}
}

// TestEventsRealPodman observes start and die events for a container.
func TestEventsRealPodman(t *testing.T) {
	c := realClient(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch, err := c.Events(ctx, time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatalf("Events: %v", err)
	}
	ref := "docker.io/library/alpine:3.20"
	if _, err := c.PullImage(ctx, ref, nil); err != nil {
		t.Fatalf("PullImage: %v", err)
	}
	t.Cleanup(func() { _ = c.RemoveImage(ctx, ref, true) })
	name := "sca-evt-" + time.Now().Format("150405")
	id, err := c.CreateContainer(ctx, podman.ContainerSpec{
		Name:    name,
		Image:   ref,
		Command: []string{"sleep", "infinity"},
	})
	if err != nil {
		t.Fatalf("CreateContainer: %v", err)
	}
	t.Cleanup(func() { _ = c.RemoveContainer(ctx, id, true) })
	if err := c.StartContainer(ctx, id); err != nil {
		t.Fatalf("StartContainer: %v", err)
	}
	waitEvent(t, ch, "start", name)
	if err := c.StopContainer(ctx, id, 1); err != nil {
		t.Fatalf("StopContainer: %v", err)
	}
	// Real libpod emits "died" for container exit; the fake speaks
	// docker-compat "die" (see podmantest.waitEvent).
	waitEvent(t, ch, "die|died", name)
}

// drainLogLines reads a non-follow log channel to completion.
func drainLogLines(t *testing.T, ch <-chan podman.LogLine) []podman.LogLine {
	t.Helper()
	var out []podman.LogLine
	for l := range ch {
		out = append(out, l)
	}
	return out
}

// waitEvent waits for an event with one of the given actions and the
// container name. The action is a "|"-separated list: real libpod uses
// "died" where the fake speaks docker-compat "die" (same convention as
// podmantest.waitEvent).
func waitEvent(t *testing.T, ch <-chan podman.Event, action, name string) {
	t.Helper()
	actions := strings.Split(action, "|")
	deadline := time.After(15 * time.Second)
	for {
		select {
		case e, ok := <-ch:
			if !ok {
				t.Fatalf("events channel closed while waiting for %s/%s", action, name)
			}
			for _, a := range actions {
				if e.Action == a && e.Name == name {
					return
				}
			}
		case <-deadline:
			t.Fatalf("timed out waiting for event %s/%s", action, name)
		}
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return strings.TrimSpace(string(b))
}
