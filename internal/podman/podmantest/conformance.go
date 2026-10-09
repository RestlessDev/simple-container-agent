// SPDX-License-Identifier: Apache-2.0

// Package podmantest is a conformance suite for podman.Client
// implementations. Run it against the in-memory fake in unit tests and
// against the real libpod client in integration tests (tasks 13-15), so
// both are held to the same behavior.
package podmantest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/podman"
)

// Caps describes capabilities that may differ between implementations.
// The zero value means only the task-13 subset (ping, version, images,
// containers) is supported; tasks 14-15 flip the rest on as the real
// client implements them.
type Caps struct {
	// ExecTimeoutKills reports that Exec with a Timeout kills the
	// process (real Podman) instead of returning a TimedOut result
	// (the fake).
	ExecTimeoutKills bool
	// Networks reports CreateNetwork/InspectNetwork/RemoveNetwork.
	Networks bool
	// Volumes reports CreateVolume/RemoveVolume.
	Volumes bool
	// Secrets reports CreateSecret/RemoveSecret.
	Secrets bool
	// Logs reports Logs.
	Logs bool
	// Exec reports Exec.
	Exec bool
	// Events reports Events.
	Events bool
}

var uniqCounter atomic.Int64

// uniq returns a resource name unique within this process and across
// runs, so the same suite can run on a real host without colliding with
// stale state.
func uniq(prefix string) string {
	n := uniqCounter.Add(1)
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("sca-test-%s-%d-%s", prefix, n, hex.EncodeToString(b[:]))
}

// pullRef is the image the suite pulls into real podman. The fake
// client accepts any ref, but a real registry must be asked for
// something that exists.
const pullRef = "docker.io/library/alpine:3.20"

// Run executes the conformance suite against newClient. Each sub-test
// creates its own client, uses uniquely named resources, and cleans up
// with t.Cleanup.
func Run(t *testing.T, newClient func(t *testing.T) podman.Client, caps Caps) {
	t.Helper()
	t.Run("Ping", func(t *testing.T) {
		c := newClient(t)
		if err := c.Ping(context.Background()); err != nil {
			t.Fatalf("Ping: %v", err)
		}
	})

	t.Run("Lifecycle", func(t *testing.T) {
		c := newClient(t)
		ctx := context.Background()
		ref := pullRef
		name := uniq("life")
		digest, err := c.PullImage(ctx, ref, nil)
		if err != nil {
			t.Fatalf("PullImage: %v", err)
		}
		if digest == "" {
			t.Fatalf("PullImage returned empty digest")
		}
		img, err := c.InspectImage(ctx, ref)
		if err != nil {
			t.Fatalf("InspectImage: %v", err)
		}
		if img.ID == "" {
			t.Fatalf("InspectImage returned empty ID")
		}
		t.Cleanup(func() { _ = c.RemoveImage(ctx, ref, true) })
		id, err := c.CreateContainer(ctx, podman.ContainerSpec{Name: name, Image: ref, Command: []string{"sleep", "infinity"}})
		if err != nil {
			t.Fatalf("CreateContainer: %v", err)
		}
		t.Cleanup(func() { _ = c.RemoveContainer(ctx, id, true) })
		info, err := c.InspectContainer(ctx, id)
		if err != nil {
			t.Fatalf("InspectContainer: %v", err)
		}
		if info.State != "created" {
			t.Fatalf("state after create: got %q, want created", info.State)
		}
		if err := c.StartContainer(ctx, id); err != nil {
			t.Fatalf("StartContainer: %v", err)
		}
		info, _ = c.InspectContainer(ctx, id)
		if info.State != "running" {
			t.Fatalf("state after start: got %q, want running", info.State)
		}
		if info.StartedAt.IsZero() {
			t.Fatalf("started_at not set")
		}
		if err := c.StopContainer(ctx, id, 10); err != nil {
			t.Fatalf("StopContainer: %v", err)
		}
		info, _ = c.InspectContainer(ctx, id)
		if info.State != "exited" {
			t.Fatalf("state after stop: got %q, want exited", info.State)
		}
		if err := c.RemoveContainer(ctx, id, false); err != nil {
			t.Fatalf("RemoveContainer: %v", err)
		}
		if _, err := c.InspectContainer(ctx, id); !errors.Is(err, podman.ErrNotFound) {
			t.Fatalf("InspectContainer after remove: got %v, want ErrNotFound", err)
		}
	})

	t.Run("DuplicateNameConflict", func(t *testing.T) {
		c := newClient(t)
		ctx := context.Background()
		ref := pullRef
		name := uniq("dup")
		if _, err := c.PullImage(ctx, ref, nil); err != nil {
			t.Fatalf("PullImage: %v", err)
		}
		t.Cleanup(func() { _ = c.RemoveImage(ctx, ref, true) })
		id1, err := c.CreateContainer(ctx, podman.ContainerSpec{Name: name, Image: ref})
		if err != nil {
			t.Fatalf("CreateContainer 1: %v", err)
		}
		t.Cleanup(func() { _ = c.RemoveContainer(ctx, id1, true) })
		if _, err := c.CreateContainer(ctx, podman.ContainerSpec{Name: name, Image: ref}); !errors.Is(err, podman.ErrConflict) {
			t.Fatalf("duplicate name: got %v, want ErrConflict", err)
		}
	})

	t.Run("RemoveMissingIsNotFound", func(t *testing.T) {
		c := newClient(t)
		ctx := context.Background()
		missing := uniq("missing")
		if err := c.RemoveContainer(ctx, missing, false); !errors.Is(err, podman.ErrNotFound) {
			t.Fatalf("RemoveContainer missing: got %v, want ErrNotFound", err)
		}
		if _, err := c.InspectContainer(ctx, missing); !errors.Is(err, podman.ErrNotFound) {
			t.Fatalf("InspectContainer missing: got %v, want ErrNotFound", err)
		}
		if _, err := c.InspectImage(ctx, missing); !errors.Is(err, podman.ErrNotFound) {
			t.Fatalf("InspectImage missing: got %v, want ErrNotFound", err)
		}
		if caps.Networks {
			if _, err := c.InspectNetwork(ctx, missing); !errors.Is(err, podman.ErrNotFound) {
				t.Fatalf("InspectNetwork missing: got %v, want ErrNotFound", err)
			}
			if err := c.RemoveNetwork(ctx, missing); !errors.Is(err, podman.ErrNotFound) {
				t.Fatalf("RemoveNetwork missing: got %v, want ErrNotFound", err)
			}
		}
		if caps.Volumes {
			if err := c.RemoveVolume(ctx, missing, false); !errors.Is(err, podman.ErrNotFound) {
				t.Fatalf("RemoveVolume missing: got %v, want ErrNotFound", err)
			}
		}
		if caps.Secrets {
			if err := c.RemoveSecret(ctx, missing); !errors.Is(err, podman.ErrNotFound) {
				t.Fatalf("RemoveSecret missing: got %v, want ErrNotFound", err)
			}
		}
	})

	t.Run("NetworkLifecycle", func(t *testing.T) {
		if !caps.Networks {
			t.Skip("networks not supported")
		}
		c := newClient(t)
		ctx := context.Background()
		name := uniq("net")
		info, err := c.CreateNetwork(ctx, podman.NetworkSpec{Name: name})
		if err != nil {
			t.Fatalf("CreateNetwork: %v", err)
		}
		t.Cleanup(func() { _ = c.RemoveNetwork(ctx, name) })
		if info.ID == "" || info.Interface == "" {
			t.Fatalf("CreateNetwork: got %+v, want ID and Interface", info)
		}
		got, err := c.InspectNetwork(ctx, name)
		if err != nil {
			t.Fatalf("InspectNetwork: %v", err)
		}
		if got.Name != name || got.ID != info.ID {
			t.Fatalf("InspectNetwork: got %+v, want name %q id %q", got, name, info.ID)
		}
		if err := c.RemoveNetwork(ctx, name); err != nil {
			t.Fatalf("RemoveNetwork: %v", err)
		}
		if _, err := c.InspectNetwork(ctx, name); !errors.Is(err, podman.ErrNotFound) {
			t.Fatalf("InspectNetwork after remove: got %v, want ErrNotFound", err)
		}
	})

	t.Run("NetworkInUse", func(t *testing.T) {
		if !caps.Networks {
			t.Skip("networks not supported")
		}
		c := newClient(t)
		ctx := context.Background()
		ref := pullRef
		net := uniq("net")
		cont := uniq("cont")
		if _, err := c.PullImage(ctx, ref, nil); err != nil {
			t.Fatalf("PullImage: %v", err)
		}
		t.Cleanup(func() { _ = c.RemoveImage(ctx, ref, true) })
		if _, err := c.CreateNetwork(ctx, podman.NetworkSpec{Name: net}); err != nil {
			t.Fatalf("CreateNetwork: %v", err)
		}
		id, err := c.CreateContainer(ctx, podman.ContainerSpec{
			Name:     cont,
			Image:    ref,
			Networks: []podman.NetAttach{{Name: net}},
		})
		if err != nil {
			t.Fatalf("CreateContainer: %v", err)
		}
		t.Cleanup(func() { _ = c.RemoveContainer(ctx, id, true) })
		if err := c.RemoveNetwork(ctx, net); !errors.Is(err, podman.ErrConflict) {
			t.Fatalf("RemoveNetwork with attached container: got %v, want ErrConflict", err)
		}
		if err := c.RemoveContainer(ctx, id, true); err != nil {
			t.Fatalf("RemoveContainer: %v", err)
		}
		if err := c.RemoveNetwork(ctx, net); err != nil {
			t.Fatalf("RemoveNetwork after container removed: %v", err)
		}
	})

	t.Run("VolumeLifecycle", func(t *testing.T) {
		if !caps.Volumes {
			t.Skip("volumes not supported")
		}
		c := newClient(t)
		ctx := context.Background()
		name := uniq("vol")
		info, err := c.CreateVolume(ctx, podman.VolumeSpec{Name: name})
		if err != nil {
			t.Fatalf("CreateVolume: %v", err)
		}
		t.Cleanup(func() { _ = c.RemoveVolume(ctx, name, true) })
		if info.Mountpoint == "" {
			t.Fatalf("CreateVolume: got %+v, want Mountpoint", info)
		}
		if err := c.RemoveVolume(ctx, name, false); err != nil {
			t.Fatalf("RemoveVolume: %v", err)
		}
		if err := c.RemoveVolume(ctx, name, false); !errors.Is(err, podman.ErrNotFound) {
			t.Fatalf("RemoveVolume twice: got %v, want ErrNotFound", err)
		}
	})

	t.Run("VolumeInUse", func(t *testing.T) {
		if !caps.Volumes {
			t.Skip("volumes not supported")
		}
		c := newClient(t)
		ctx := context.Background()
		ref := pullRef
		vol := uniq("vol")
		cont := uniq("cont")
		if _, err := c.PullImage(ctx, ref, nil); err != nil {
			t.Fatalf("PullImage: %v", err)
		}
		t.Cleanup(func() { _ = c.RemoveImage(ctx, ref, true) })
		if _, err := c.CreateVolume(ctx, podman.VolumeSpec{Name: vol}); err != nil {
			t.Fatalf("CreateVolume: %v", err)
		}
		id, err := c.CreateContainer(ctx, podman.ContainerSpec{
			Name:   cont,
			Image:  ref,
			Mounts: []podman.Mount{{Type: "volume", Source: vol, Target: "/data"}},
		})
		if err != nil {
			t.Fatalf("CreateContainer: %v", err)
		}
		t.Cleanup(func() { _ = c.RemoveContainer(ctx, id, true) })
		if err := c.RemoveVolume(ctx, vol, false); !errors.Is(err, podman.ErrConflict) {
			t.Fatalf("RemoveVolume in use: got %v, want ErrConflict", err)
		}
		if err := c.RemoveContainer(ctx, id, true); err != nil {
			t.Fatalf("RemoveContainer: %v", err)
		}
		if err := c.RemoveVolume(ctx, vol, false); err != nil {
			t.Fatalf("RemoveVolume after container removed: %v", err)
		}
	})

	t.Run("SecretLifecycle", func(t *testing.T) {
		if !caps.Secrets {
			t.Skip("secrets not supported")
		}
		c := newClient(t)
		ctx := context.Background()
		name := uniq("sec")
		if err := c.CreateSecret(ctx, name, []byte("s3cr3t")); err != nil {
			t.Fatalf("CreateSecret: %v", err)
		}
		t.Cleanup(func() { _ = c.RemoveSecret(ctx, name) })
		if err := c.CreateSecret(ctx, name, []byte("other")); !errors.Is(err, podman.ErrConflict) {
			t.Fatalf("duplicate secret: got %v, want ErrConflict", err)
		}
		if err := c.RemoveSecret(ctx, name); err != nil {
			t.Fatalf("RemoveSecret: %v", err)
		}
		if err := c.RemoveSecret(ctx, name); !errors.Is(err, podman.ErrNotFound) {
			t.Fatalf("RemoveSecret twice: got %v, want ErrNotFound", err)
		}
	})

	t.Run("ListContainersLabelFilter", func(t *testing.T) {
		c := newClient(t)
		ctx := context.Background()
		ref := pullRef
		if _, err := c.PullImage(ctx, ref, nil); err != nil {
			t.Fatalf("PullImage: %v", err)
		}
		t.Cleanup(func() { _ = c.RemoveImage(ctx, ref, true) })
		mk := func(name string, labels map[string]string) string {
			id, err := c.CreateContainer(ctx, podman.ContainerSpec{Name: name, Image: ref, Labels: labels})
			if err != nil {
				t.Fatalf("CreateContainer %s: %v", name, err)
			}
			t.Cleanup(func() { _ = c.RemoveContainer(ctx, id, true) })
			return id
		}
		mk(uniq("c1"), map[string]string{"app": "a", "tier": "x"})
		mk(uniq("c2"), map[string]string{"app": "a", "tier": "y"})
		mk(uniq("c3"), map[string]string{"app": "b"})
		all, err := c.ListContainers(ctx, nil)
		if err != nil {
			t.Fatalf("ListContainers(nil): %v", err)
		}
		if len(all) != 3 {
			t.Fatalf("ListContainers(nil): got %d, want 3", len(all))
		}
		appA, _ := c.ListContainers(ctx, map[string]string{"app": "a"})
		if len(appA) != 2 {
			t.Fatalf("ListContainers(app=a): got %d, want 2", len(appA))
		}
		tierX, _ := c.ListContainers(ctx, map[string]string{"app": "a", "tier": "x"})
		if len(tierX) != 1 {
			t.Fatalf("ListContainers(app=a,tier=x): got %d, want 1", len(tierX))
		}
		none, _ := c.ListContainers(ctx, map[string]string{"app": "zzz"})
		if len(none) != 0 {
			t.Fatalf("ListContainers(app=zzz): got %d, want 0", len(none))
		}
	})

	t.Run("LabelsRoundTrip", func(t *testing.T) {
		c := newClient(t)
		ctx := context.Background()
		ref := pullRef
		name := uniq("lbl")
		if _, err := c.PullImage(ctx, ref, nil); err != nil {
			t.Fatalf("PullImage: %v", err)
		}
		t.Cleanup(func() { _ = c.RemoveImage(ctx, ref, true) })
		labels := map[string]string{"k1": "v1", "k2": "v2"}
		id, err := c.CreateContainer(ctx, podman.ContainerSpec{Name: name, Image: ref, Labels: labels})
		if err != nil {
			t.Fatalf("CreateContainer: %v", err)
		}
		t.Cleanup(func() { _ = c.RemoveContainer(ctx, id, true) })
		info, err := c.InspectContainer(ctx, id)
		if err != nil {
			t.Fatalf("InspectContainer: %v", err)
		}
		if info.Labels["k1"] != "v1" || info.Labels["k2"] != "v2" {
			t.Fatalf("labels: got %v, want %v", info.Labels, labels)
		}
	})

	t.Run("LogsTail", func(t *testing.T) {
		if !caps.Logs {
			t.Skip("logs not supported")
		}
		c := newClient(t)
		ctx := context.Background()
		ref := pullRef
		name := uniq("logs")
		text := "hello-" + uniq("txt")
		if _, err := c.PullImage(ctx, ref, nil); err != nil {
			t.Fatalf("PullImage: %v", err)
		}
		t.Cleanup(func() { _ = c.RemoveImage(ctx, ref, true) })
		id, err := c.CreateContainer(ctx, podman.ContainerSpec{Name: name, Image: ref, Command: []string{"echo", text}})
		if err != nil {
			t.Fatalf("CreateContainer: %v", err)
		}
		t.Cleanup(func() { _ = c.RemoveContainer(ctx, id, true) })
		if err := c.StartContainer(ctx, id); err != nil {
			t.Fatalf("StartContainer: %v", err)
		}
		// The container may still be starting on a real host; poll.
		deadline := time.Now().Add(10 * time.Second)
		var lines []podman.LogLine
		for {
			ch, err := c.Logs(ctx, id, podman.LogOptions{Tail: -1})
			if err != nil {
				t.Fatalf("Logs: %v", err)
			}
			lines = drainLogs(ch)
			if len(lines) > 0 || time.Now().After(deadline) {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if len(lines) != 1 || lines[0].Text != text {
			t.Fatalf("Logs(Tail=-1): got %v, want one line %q", lines, text)
		}
		ch, _ := c.Logs(ctx, id, podman.LogOptions{Tail: 1})
		last := drainLogs(ch)
		if len(last) != 1 || last[0].Text != text {
			t.Fatalf("Logs(Tail=1): got %v, want one line %q", last, text)
		}
		ch, _ = c.Logs(ctx, id, podman.LogOptions{Tail: 0})
		if got := drainLogs(ch); len(got) != 0 {
			t.Fatalf("Logs(Tail=0): got %d lines, want 0", len(got))
		}
		ch, _ = c.Logs(ctx, id, podman.LogOptions{Tail: -1, Since: time.Now().Add(time.Hour)})
		if got := drainLogs(ch); len(got) != 0 {
			t.Fatalf("Logs(Since=+1h): got %d lines, want 0", len(got))
		}
	})

	t.Run("Exec", func(t *testing.T) {
		if !caps.Exec {
			t.Skip("exec not supported")
		}
		c := newClient(t)
		ctx := context.Background()
		ref := pullRef
		name := uniq("exec")
		if _, err := c.PullImage(ctx, ref, nil); err != nil {
			t.Fatalf("PullImage: %v", err)
		}
		t.Cleanup(func() { _ = c.RemoveImage(ctx, ref, true) })
		id, err := c.CreateContainer(ctx, podman.ContainerSpec{Name: name, Image: ref, Command: []string{"sleep", "infinity"}})
		if err != nil {
			t.Fatalf("CreateContainer: %v", err)
		}
		t.Cleanup(func() { _ = c.RemoveContainer(ctx, id, true) })
		if err := c.StartContainer(ctx, id); err != nil {
			t.Fatalf("StartContainer: %v", err)
		}
		res, err := c.Exec(ctx, id, podman.ExecSpec{Cmd: []string{"true"}})
		if err != nil {
			t.Fatalf("Exec: %v", err)
		}
		if res.ExitCode != 0 {
			t.Fatalf("Exec exit code: got %d, want 0", res.ExitCode)
		}
		if len(res.Stdout) != 0 || len(res.Stderr) != 0 {
			t.Fatalf("Exec output: got stdout=%q stderr=%q, want empty", res.Stdout, res.Stderr)
		}
	})

	t.Run("Events", func(t *testing.T) {
		if !caps.Events {
			t.Skip("events not supported")
		}
		c := newClient(t)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		ch, err := c.Events(ctx, time.Now().Add(-time.Hour))
		if err != nil {
			t.Fatalf("Events: %v", err)
		}
		ref := pullRef
		name := uniq("evt")
		if _, err := c.PullImage(ctx, ref, nil); err != nil {
			t.Fatalf("PullImage: %v", err)
		}
		t.Cleanup(func() { _ = c.RemoveImage(ctx, ref, true) })
		id, err := c.CreateContainer(ctx, podman.ContainerSpec{Name: name, Image: ref, Command: []string{"sleep", "infinity"}})
		if err != nil {
			t.Fatalf("CreateContainer: %v", err)
		}
		t.Cleanup(func() { _ = c.RemoveContainer(ctx, id, true) })
		if err := c.StartContainer(ctx, id); err != nil {
			t.Fatalf("StartContainer: %v", err)
		}
		waitEvent(t, ch, "start", name)
		// 1s stop: alpine's sleep ignores SIGTERM, so podman SIGKILLs at
		// the timeout and emits "died" (docker-compat "die" on the fake).
		if err := c.StopContainer(ctx, id, 1); err != nil {
			t.Fatalf("StopContainer: %v", err)
		}
		waitEvent(t, ch, "die|died", name)
		cancel()
		select {
		case _, ok := <-ch:
			if ok {
				t.Fatalf("Events channel must close after ctx cancel")
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("Events channel did not close after ctx cancel")
		}
	})
}

// drainLogs reads a non-follow log channel to completion.
func drainLogs(ch <-chan podman.LogLine) []podman.LogLine {
	var out []podman.LogLine
	for l := range ch {
		out = append(out, l)
	}
	return out
}

// waitEvent waits up to 10 s for an event with the given action and
// container name.
func waitEvent(t *testing.T, ch <-chan podman.Event, action, name string) {
	t.Helper()
	// actions is a "|"-separated list: real libpod uses "died" where the
	// fake speaks docker-compat "die".
	actions := strings.Split(action, "|")
	deadline := time.After(15 * time.Second)
	for {
		select {
		case e, ok := <-ch:
			if !ok {
				t.Fatalf("event channel closed while waiting for %s %s", action, name)
			}
			for _, a := range actions {
				if e.Action == a && e.Name == name {
					return
				}
			}
		case <-deadline:
			t.Fatalf("timed out waiting for event %s %s", action, name)
		}
	}
}
