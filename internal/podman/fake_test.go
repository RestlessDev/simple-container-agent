// SPDX-License-Identifier: Apache-2.0

package podman_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/podman"
	"github.com/RestlessDev/simple-container-agent/code/internal/podman/podmantest"
	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
)

func newFake(t *testing.T) (*podman.Fake, *sys.FakeClock) {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	return podman.NewFake(clk), clk
}

func TestFake_Conformance(t *testing.T) {
	podmantest.Run(t, func(t *testing.T) podman.Client {
		f, _ := newFake(t)
		return f
	}, podmantest.Caps{
		Networks: true,
		Volumes:  true,
		Secrets:  true,
		Logs:     true,
		Exec:     true,
		Events:   true,
	})
}

func TestFake_FailOnPersists(t *testing.T) {
	f, _ := newFake(t)
	ctx := context.Background()
	boom := errors.New("boom")
	f.FailOn("CreateContainer", boom)
	for i := 0; i < 2; i++ {
		if _, err := f.CreateContainer(ctx, podman.ContainerSpec{Name: "c", Image: "img"}); !errors.Is(err, boom) {
			t.Fatalf("attempt %d: got %v, want boom", i+1, err)
		}
	}
}

func TestFake_FailOnceConsumed(t *testing.T) {
	f, _ := newFake(t)
	ctx := context.Background()
	boom := errors.New("boom")
	f.FailOnce("CreateContainer", boom)
	if _, err := f.CreateContainer(ctx, podman.ContainerSpec{Name: "c", Image: "img"}); !errors.Is(err, boom) {
		t.Fatalf("first call: got %v, want boom", err)
	}
	if _, err := f.CreateContainer(ctx, podman.ContainerSpec{Name: "c", Image: "img"}); !errors.Is(err, podman.ErrNotFound) {
		t.Fatalf("second call: got %v, want podman.ErrNotFound (image missing, not boom)", err)
	}
}

func TestFake_CallsRecordsOrder(t *testing.T) {
	f, clk := newFake(t)
	ctx := context.Background()
	ref := "img:latest"
	_, _ = f.PullImage(ctx, ref, nil)
	id, _ := f.CreateContainer(ctx, podman.ContainerSpec{Name: "web", Image: ref})
	_ = f.StartContainer(ctx, id)
	_ = f.StopContainer(ctx, id, 10)
	_ = f.RemoveContainer(ctx, id, false)
	got := f.Calls()
	want := []string{
		"PullImage:img:latest",
		"CreateContainer:web",
		"StartContainer:" + id,
		"StopContainer:" + id,
		"RemoveContainer:" + id,
	}
	if len(got) != len(want) {
		t.Fatalf("calls: got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("calls[%d]: got %q, want %q", i, got[i], want[i])
		}
	}
	clk.Advance(time.Second)
}

func TestFake_NetworkRemovalOrder(t *testing.T) {
	f, _ := newFake(t)
	ctx := context.Background()
	ref := "img:latest"
	_, _ = f.PullImage(ctx, ref, nil)
	_, _ = f.CreateNetwork(ctx, podman.NetworkSpec{Name: "net1"})
	_, _ = f.CreateVolume(ctx, podman.VolumeSpec{Name: "vol1"})
	id, err := f.CreateContainer(ctx, podman.ContainerSpec{
		Name:     "web",
		Image:    ref,
		Networks: []podman.NetAttach{{Name: "net1"}},
		Mounts:   []podman.Mount{{Type: "volume", Source: "vol1", Target: "/data"}},
	})
	if err != nil {
		t.Fatalf("CreateContainer: %v", err)
	}
	// Removing the network or volume before the container must fail.
	if err := f.RemoveNetwork(ctx, "net1"); !errors.Is(err, podman.ErrConflict) {
		t.Fatalf("RemoveNetwork before container: got %v, want podman.ErrConflict", err)
	}
	if err := f.RemoveVolume(ctx, "vol1", false); !errors.Is(err, podman.ErrConflict) {
		t.Fatalf("RemoveVolume before container: got %v, want podman.ErrConflict", err)
	}
	// After the container is gone, both succeed.
	if err := f.RemoveContainer(ctx, id, true); err != nil {
		t.Fatalf("RemoveContainer: %v", err)
	}
	if err := f.RemoveNetwork(ctx, "net1"); err != nil {
		t.Fatalf("RemoveNetwork after container: %v", err)
	}
	if err := f.RemoveVolume(ctx, "vol1", false); err != nil {
		t.Fatalf("RemoveVolume after container: %v", err)
	}
}

func TestFake_InspectReturnsCopy(t *testing.T) {
	f, _ := newFake(t)
	ctx := context.Background()
	_, _ = f.PullImage(ctx, "img:latest", nil)
	id, _ := f.CreateContainer(ctx, podman.ContainerSpec{
		Name:   "web",
		Image:  "img:latest",
		Labels: map[string]string{"k": "v"},
		Ports:  []podman.PortPublish{{HostPort: 8080, ContainerPort: 80, Protocol: "tcp"}},
	})
	info, _ := f.InspectContainer(ctx, id)
	info.Labels["k"] = "mutated"
	info.Ports[0].HostPort = 9999
	info.State = "running"
	again, _ := f.InspectContainer(ctx, id)
	if again.Labels["k"] != "v" {
		t.Fatalf("labels mutated: got %v", again.Labels)
	}
	if again.Ports[0].HostPort != 8080 {
		t.Fatalf("ports mutated: got %v", again.Ports)
	}
	if again.State != "created" {
		t.Fatalf("state mutated: got %q", again.State)
	}
}

func TestFake_RemoveImageInUse(t *testing.T) {
	f, _ := newFake(t)
	ctx := context.Background()
	_, _ = f.PullImage(ctx, "img:latest", nil)
	id, _ := f.CreateContainer(ctx, podman.ContainerSpec{Name: "web", Image: "img:latest"})
	if err := f.RemoveImage(ctx, "img:latest", false); !errors.Is(err, podman.ErrConflict) {
		t.Fatalf("RemoveImage in use: got %v, want podman.ErrConflict", err)
	}
	if err := f.RemoveImage(ctx, "img:latest", true); err != nil {
		t.Fatalf("RemoveImage force: %v", err)
	}
	_ = f.RemoveContainer(ctx, id, true)
}

func TestFake_PruneImages(t *testing.T) {
	f, _ := newFake(t)
	ctx := context.Background()
	_, _ = f.PullImage(ctx, "used:latest", nil)
	_, _ = f.PullImage(ctx, "free:latest", nil)
	_, _ = f.CreateContainer(ctx, podman.ContainerSpec{Name: "web", Image: "used:latest"})
	freed, err := f.PruneImages(ctx)
	if err != nil {
		t.Fatalf("PruneImages: %v", err)
	}
	if freed <= 0 {
		t.Fatalf("freed: got %d, want > 0", freed)
	}
	if _, err := f.InspectImage(ctx, "free:latest"); !errors.Is(err, podman.ErrNotFound) {
		t.Fatalf("free image still present: %v", err)
	}
	if _, err := f.InspectImage(ctx, "used:latest"); err != nil {
		t.Fatalf("used image pruned: %v", err)
	}
}

func TestFake_ExecRequiresRunning(t *testing.T) {
	f, _ := newFake(t)
	ctx := context.Background()
	_, _ = f.PullImage(ctx, "img:latest", nil)
	id, _ := f.CreateContainer(ctx, podman.ContainerSpec{Name: "web", Image: "img:latest"})
	if _, err := f.Exec(ctx, id, podman.ExecSpec{Cmd: []string{"true"}}); !errors.Is(err, podman.ErrConflict) {
		t.Fatalf("Exec on created container: got %v, want podman.ErrConflict", err)
	}
	_ = f.StartContainer(ctx, id)
	res, err := f.Exec(ctx, id, podman.ExecSpec{Cmd: []string{"true"}})
	if err != nil {
		t.Fatalf("Exec on running container: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit code: got %d, want 0", res.ExitCode)
	}
}

func TestFake_ExecUsesSetResult(t *testing.T) {
	f, _ := newFake(t)
	ctx := context.Background()
	_, _ = f.PullImage(ctx, "img:latest", nil)
	id, _ := f.CreateContainer(ctx, podman.ContainerSpec{Name: "web", Image: "img:latest"})
	_ = f.StartContainer(ctx, id)
	f.SetExecResult(id, podman.ExecResult{ExitCode: 7, Stdout: []byte("out"), Stderr: []byte("err"), Truncated: true})
	res, err := f.Exec(ctx, id, podman.ExecSpec{Cmd: []string{"false"}})
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if res.ExitCode != 7 || string(res.Stdout) != "out" || string(res.Stderr) != "err" || !res.Truncated {
		t.Fatalf("Exec result: got %+v", res)
	}
}

func TestFake_LogsTailSemantics(t *testing.T) {
	f, clk := newFake(t)
	ctx := context.Background()
	_, _ = f.PullImage(ctx, "img:latest", nil)
	id, _ := f.CreateContainer(ctx, podman.ContainerSpec{Name: "web", Image: "img:latest"})
	base := clk.Now()
	f.SetLogs(id, []podman.LogLine{
		{Time: base, Stream: "stdout", Text: "l1"},
		{Time: base.Add(time.Second), Stream: "stderr", Text: "l2"},
		{Time: base.Add(2 * time.Second), Stream: "stdout", Text: "l3"},
		{Time: base.Add(3 * time.Second), Stream: "stdout", Text: "l4"},
		{Time: base.Add(4 * time.Second), Stream: "stdout", Text: "l5"},
	})
	all := drain(f, ctx, id, podman.LogOptions{Tail: -1})
	if len(all) != 5 {
		t.Fatalf("Tail=-1: got %d lines, want 5", len(all))
	}
	last2 := drain(f, ctx, id, podman.LogOptions{Tail: 2})
	if len(last2) != 2 || last2[0].Text != "l4" || last2[1].Text != "l5" {
		t.Fatalf("Tail=2: got %v", last2)
	}
	if got := drain(f, ctx, id, podman.LogOptions{Tail: 0}); len(got) != 0 {
		t.Fatalf("Tail=0: got %d lines, want 0", len(got))
	}
	since := drain(f, ctx, id, podman.LogOptions{Tail: -1, Since: base.Add(2 * time.Second)})
	if len(since) != 3 {
		t.Fatalf("Since: got %d lines, want 3", len(since))
	}
	until := drain(f, ctx, id, podman.LogOptions{Tail: -1, Until: base.Add(2 * time.Second)})
	if len(until) != 3 {
		t.Fatalf("Until: got %d lines, want 3", len(until))
	}
	stderr := drain(f, ctx, id, podman.LogOptions{Tail: -1, Stderr: true})
	if len(stderr) != 1 || stderr[0].Text != "l2" {
		t.Fatalf("Stderr: got %v", stderr)
	}
}

func drain(f *podman.Fake, ctx context.Context, id string, o podman.LogOptions) []podman.LogLine {
	ch, err := f.Logs(ctx, id, o)
	if err != nil {
		panic(err)
	}
	var out []podman.LogLine
	for l := range ch {
		out = append(out, l)
	}
	return out
}

func TestFake_LogsFollowClosedByCloseLogs(t *testing.T) {
	f, _ := newFake(t)
	ctx := context.Background()
	_, _ = f.PullImage(ctx, "img:latest", nil)
	id, _ := f.CreateContainer(ctx, podman.ContainerSpec{Name: "web", Image: "img:latest"})
	ch, err := f.Logs(ctx, id, podman.LogOptions{Follow: true})
	if err != nil {
		t.Fatalf("Logs: %v", err)
	}
	select {
	case _, ok := <-ch:
		if !ok {
			t.Fatalf("channel closed before CloseLogs")
		}
	default:
	}
	f.CloseLogs(id)
	select {
	case _, ok := <-ch:
		if ok {
			t.Fatalf("channel still open after CloseLogs")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("channel did not close after CloseLogs")
	}
}

func TestFake_LogsFollowClosedByCtxCancel(t *testing.T) {
	f, _ := newFake(t)
	ctx, cancel := context.WithCancel(context.Background())
	_, _ = f.PullImage(ctx, "img:latest", nil)
	id, _ := f.CreateContainer(ctx, podman.ContainerSpec{Name: "web", Image: "img:latest"})
	ch, err := f.Logs(ctx, id, podman.LogOptions{Follow: true})
	if err != nil {
		t.Fatalf("Logs: %v", err)
	}
	cancel()
	select {
	case _, ok := <-ch:
		if ok {
			t.Fatalf("channel still open after ctx cancel")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("channel did not close after ctx cancel")
	}
}

func TestFake_StartStopNoop(t *testing.T) {
	f, _ := newFake(t)
	ctx := context.Background()
	_, _ = f.PullImage(ctx, "img:latest", nil)
	id, _ := f.CreateContainer(ctx, podman.ContainerSpec{Name: "web", Image: "img:latest"})
	_ = f.StartContainer(ctx, id)
	if err := f.StartContainer(ctx, id); err != nil {
		t.Fatalf("Start on running: %v", err)
	}
	_ = f.StopContainer(ctx, id, 10)
	if err := f.StopContainer(ctx, id, 10); err != nil {
		t.Fatalf("Stop on stopped: %v", err)
	}
	info, _ := f.InspectContainer(ctx, id)
	if info.State != "exited" {
		t.Fatalf("state: got %q, want exited", info.State)
	}
}

func TestFake_RemoveRunningWithoutForce(t *testing.T) {
	f, _ := newFake(t)
	ctx := context.Background()
	_, _ = f.PullImage(ctx, "img:latest", nil)
	id, _ := f.CreateContainer(ctx, podman.ContainerSpec{Name: "web", Image: "img:latest"})
	_ = f.StartContainer(ctx, id)
	if err := f.RemoveContainer(ctx, id, false); !errors.Is(err, podman.ErrConflict) {
		t.Fatalf("RemoveContainer running: got %v, want podman.ErrConflict", err)
	}
	if err := f.RemoveContainer(ctx, id, true); err != nil {
		t.Fatalf("RemoveContainer force: %v", err)
	}
}

func TestFake_CreateContainerValidatesDependencies(t *testing.T) {
	f, _ := newFake(t)
	ctx := context.Background()
	// Missing image.
	if _, err := f.CreateContainer(ctx, podman.ContainerSpec{Name: "a", Image: "nope:latest"}); !errors.Is(err, podman.ErrNotFound) {
		t.Fatalf("missing image: got %v, want podman.ErrNotFound", err)
	}
	_, _ = f.PullImage(ctx, "img:latest", nil)
	// Missing network.
	if _, err := f.CreateContainer(ctx, podman.ContainerSpec{Name: "b", Image: "img:latest", Networks: []podman.NetAttach{{Name: "nope"}}}); !errors.Is(err, podman.ErrNotFound) {
		t.Fatalf("missing network: got %v, want podman.ErrNotFound", err)
	}
	// Missing volume.
	if _, err := f.CreateContainer(ctx, podman.ContainerSpec{Name: "c", Image: "img:latest", Mounts: []podman.Mount{{Type: "volume", Source: "nope", Target: "/d"}}}); !errors.Is(err, podman.ErrNotFound) {
		t.Fatalf("missing volume: got %v, want podman.ErrNotFound", err)
	}
	// Missing secret (mount and env).
	if _, err := f.CreateContainer(ctx, podman.ContainerSpec{Name: "d", Image: "img:latest", Secrets: []podman.SecretMount{{Name: "nope", Target: "/s"}}}); !errors.Is(err, podman.ErrNotFound) {
		t.Fatalf("missing secret mount: got %v, want podman.ErrNotFound", err)
	}
	if _, err := f.CreateContainer(ctx, podman.ContainerSpec{Name: "e", Image: "img:latest", SecretEnv: map[string]string{"TOKEN": "nope"}}); !errors.Is(err, podman.ErrNotFound) {
		t.Fatalf("missing secret env: got %v, want podman.ErrNotFound", err)
	}
}

func TestFake_ListContainersSorted(t *testing.T) {
	f, _ := newFake(t)
	ctx := context.Background()
	_, _ = f.PullImage(ctx, "img:latest", nil)
	for _, n := range []string{"zebra", "alpha", "mike"} {
		_, _ = f.CreateContainer(ctx, podman.ContainerSpec{Name: n, Image: "img:latest"})
	}
	got, _ := f.ListContainers(ctx, nil)
	if len(got) != 3 {
		t.Fatalf("got %d containers, want 3", len(got))
	}
	if got[0].Name != "alpha" || got[1].Name != "mike" || got[2].Name != "zebra" {
		t.Fatalf("order: got %v", []string{got[0].Name, got[1].Name, got[2].Name})
	}
}

func TestFake_SetContainerStateHealthStats(t *testing.T) {
	f, _ := newFake(t)
	ctx := context.Background()
	_, _ = f.PullImage(ctx, "img:latest", nil)
	id, _ := f.CreateContainer(ctx, podman.ContainerSpec{Name: "web", Image: "img:latest"})
	f.SetContainerState(id, "exited", 137)
	f.SetHealth(id, "unhealthy")
	f.SetStats(id, podman.ContainerStats{MemUsage: 42, PIDs: 3})
	info, _ := f.InspectContainer(ctx, id)
	if info.State != "exited" || info.ExitCode != 137 {
		t.Fatalf("state: got %q exit %d", info.State, info.ExitCode)
	}
	if info.Health != "unhealthy" {
		t.Fatalf("health: got %q", info.Health)
	}
	st, _ := f.Stats(ctx, id)
	if st.MemUsage != 42 || st.PIDs != 3 {
		t.Fatalf("stats: got %+v", st)
	}
}

func TestFake_EventsReplaySince(t *testing.T) {
	f, clk := newFake(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	now := clk.Now()
	f.EmitEvent(podman.Event{Type: "container", Action: "start", ID: "c1", Name: "web", Time: now})
	f.EmitEvent(podman.Event{Type: "container", Action: "die", ID: "c1", Name: "web", Time: now.Add(time.Second)})
	ch, err := f.Events(ctx, now.Add(500*time.Millisecond))
	if err != nil {
		t.Fatalf("Events: %v", err)
	}
	first := <-ch
	if first.Action != "die" {
		t.Fatalf("first replayed event: got %q, want die", first.Action)
	}
	// The channel stays open for streaming; it closes on ctx cancel.
	select {
	case e, ok := <-ch:
		if ok {
			t.Fatalf("unexpected extra event %+v", e)
		}
	case <-time.After(200 * time.Millisecond):
	}
	cancel()
	select {
	case _, ok := <-ch:
		if ok {
			t.Fatalf("channel still open after ctx cancel")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("channel did not close after ctx cancel")
	}
}

func TestFake_ConcurrentUse(t *testing.T) {
	f, _ := newFake(t)
	ctx := context.Background()
	_, _ = f.PullImage(ctx, "img:latest", nil)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			name := fmt.Sprintf("c%d", i)
			id, err := f.CreateContainer(ctx, podman.ContainerSpec{Name: name, Image: "img:latest"})
			if err != nil {
				t.Errorf("CreateContainer %s: %v", name, err)
				return
			}
			_ = f.StartContainer(ctx, id)
			_, _ = f.InspectContainer(ctx, id)
			_, _ = f.ListContainers(ctx, nil)
			_ = f.StopContainer(ctx, id, 10)
			_ = f.RemoveContainer(ctx, id, false)
		}(i)
	}
	wg.Wait()
	// 1 PullImage + 8 goroutines x 4 recorded calls each.
	if got := f.Calls(); len(got) != 33 {
		t.Fatalf("calls: got %d, want 33", len(got))
	}
}

func TestFake_RestartContainer(t *testing.T) {
	f, _ := newFake(t)
	ctx := context.Background()
	_, _ = f.PullImage(ctx, "img:latest", nil)
	id, _ := f.CreateContainer(ctx, podman.ContainerSpec{Name: "web", Image: "img:latest"})
	_ = f.StartContainer(ctx, id)
	if err := f.RestartContainer(ctx, id, 10); err != nil {
		t.Fatalf("RestartContainer: %v", err)
	}
	info, _ := f.InspectContainer(ctx, id)
	if info.State != "running" || info.RestartCount != 1 {
		t.Fatalf("after restart: state=%q restart=%d", info.State, info.RestartCount)
	}
}

func TestFake_VersionAndPing(t *testing.T) {
	f, _ := newFake(t)
	ctx := context.Background()
	if err := f.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}
	v, err := f.Version(ctx)
	if err != nil {
		t.Fatalf("Version: %v", err)
	}
	if v.Version == "" {
		t.Fatalf("Version: empty")
	}
}

func TestFake_SecretRoundTrip(t *testing.T) {
	f, _ := newFake(t)
	ctx := context.Background()
	if err := f.CreateSecret(ctx, "dbpass", []byte("hunter2")); err != nil {
		t.Fatalf("CreateSecret: %v", err)
	}
	if err := f.CreateSecret(ctx, "dbpass", []byte("x")); !errors.Is(err, podman.ErrConflict) {
		t.Fatalf("duplicate secret: got %v, want podman.ErrConflict", err)
	}
	if err := f.RemoveSecret(ctx, "dbpass"); err != nil {
		t.Fatalf("RemoveSecret: %v", err)
	}
}

func TestFake_NetworkInspectMatchesCreate(t *testing.T) {
	f, _ := newFake(t)
	ctx := context.Background()
	info, err := f.CreateNetwork(ctx, podman.NetworkSpec{Name: "net1", Subnet: "10.5.0.0/16"})
	if err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}
	got, err := f.InspectNetwork(ctx, "net1")
	if err != nil {
		t.Fatalf("InspectNetwork: %v", err)
	}
	if got.ID != info.ID || len(got.Subnets) != 1 || got.Subnets[0] != "10.5.0.0/16" {
		t.Fatalf("InspectNetwork: got %+v, want %+v", got, info)
	}
}

func TestFake_VolumeLabelsRoundTrip(t *testing.T) {
	f, _ := newFake(t)
	ctx := context.Background()
	info, err := f.CreateVolume(ctx, podman.VolumeSpec{Name: "vol1", Labels: map[string]string{"app": "db"}})
	if err != nil {
		t.Fatalf("CreateVolume: %v", err)
	}
	if info.Labels["app"] != "db" {
		t.Fatalf("labels: got %v", info.Labels)
	}
}
