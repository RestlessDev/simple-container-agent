// SPDX-License-Identifier: Apache-2.0

package container

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
)

// fakeDeployments implements DeploymentSource.
type fakeDeployments struct{ ids []string }

func (f *fakeDeployments) ListDeploymentIDs(context.Context) ([]string, error) { return f.ids, nil }

// fakeQuota implements Quota.
type fakeQuota struct{ used int64 }

func (f *fakeQuota) Usage(context.Context, string) (int64, error) { return f.used, nil }

// fakeDiskLimit implements DiskLimitSource.
type fakeDiskLimit struct{ limit int64 }

func (f *fakeDiskLimit) DiskLimit(context.Context, string) (int64, error) { return f.limit, nil }

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// newTestCollector builds a collector over a podman fake, a state store
// and a fake clock. The clock starts at 2026-09-20T15:04:05Z.
func newTestCollector(t *testing.T) (*Collector, *podman.Fake, *sys.FakeClock, *fakeDeployments) {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 20, 15, 4, 5, 0, time.UTC))
	pf := podman.NewFake(clk)
	deps := &fakeDeployments{}
	c := NewCollector(CollectorDeps{
		Podman:      pf,
		Quota:       &fakeQuota{used: 734003200},
		DiskLimit:   &fakeDiskLimit{limit: 10737418240},
		Deployments: deps,
		Store:       NewStore(testutil.TempStore(t)),
		Clock:       clk,
		Log:         testLogger(),
		Interval:    5 * time.Second,
	})
	return c, pf, clk, deps
}

// addContainer creates a running container with the deployment/service
// labels and returns its id.
func addContainer(t *testing.T, pf *podman.Fake, depID, svc string) string {
	t.Helper()
	if _, err := pf.PullImage(context.Background(), "example.com/img:latest", nil); err != nil {
		t.Fatalf("PullImage: %v", err)
	}
	id, err := pf.CreateContainer(context.Background(), podman.ContainerSpec{
		Name:  depID + "-" + svc,
		Image: "example.com/img:latest",
		Labels: map[string]string{
			deploymentLabel: depID,
			serviceLabel:    svc,
		},
	})
	if err != nil {
		t.Fatalf("CreateContainer: %v", err)
	}
	if err := pf.StartContainer(context.Background(), id); err != nil {
		t.Fatalf("StartContainer: %v", err)
	}
	return id
}

func TestCPUPercent_FromCumulativeNanos(t *testing.T) {
	c, pf, clk, deps := newTestCollector(t)
	deps.ids = []string{"app-1"}
	id := addContainer(t, pf, "app-1", "web")
	// First sample: 0.5 s of CPU over 5 s wall -> 10%.
	pf.SetStats(id, podman.ContainerStats{Time: clk.Now(), CPUTotalNanos: 500_000_000, MemUsage: 100})
	clk.Advance(5 * time.Second)
	c.sampleAll(context.Background())
	// Second sample: 1.5 s of CPU over 5 s wall -> 30%.
	pf.SetStats(id, podman.ContainerStats{Time: clk.Now(), CPUTotalNanos: 1_500_000_000, MemUsage: 200})
	clk.Advance(5 * time.Second)
	c.sampleAll(context.Background())

	s, ok := c.Latest("app-1")
	if !ok {
		t.Fatal("no sample for app-1")
	}
	if got := s.Services["web"].CPUPercent; got != 20.0 {
		t.Fatalf("cpu_percent = %v, want 20.0 (1e9 ns over 5 s)", got)
	}
	if s.Services["web"].MemoryBytes != 200 {
		t.Fatalf("memory_bytes = %d, want 200", s.Services["web"].MemoryBytes)
	}
}

func TestCPUPercent_CanExceed100WithSeveralCores(t *testing.T) {
	c, pf, clk, deps := newTestCollector(t)
	deps.ids = []string{"app-1"}
	id := addContainer(t, pf, "app-1", "web")
	pf.SetStats(id, podman.ContainerStats{Time: clk.Now(), CPUTotalNanos: 0})
	clk.Advance(5 * time.Second)
	c.sampleAll(context.Background())
	// 12 s of CPU over 5 s wall -> 240% (two cores fully used).
	pf.SetStats(id, podman.ContainerStats{Time: clk.Now(), CPUTotalNanos: 12_000_000_000})
	clk.Advance(5 * time.Second)
	c.sampleAll(context.Background())
	s, _ := c.Latest("app-1")
	if got := s.Services["web"].CPUPercent; got != 240.0 {
		t.Fatalf("cpu_percent = %v, want 240.0", got)
	}
}

func TestCPUPercent_CounterResetOnRestart(t *testing.T) {
	c, pf, clk, deps := newTestCollector(t)
	deps.ids = []string{"app-1"}
	id := addContainer(t, pf, "app-1", "web")
	pf.SetStats(id, podman.ContainerStats{Time: clk.Now(), CPUTotalNanos: 5_000_000_000})
	clk.Advance(5 * time.Second)
	c.sampleAll(context.Background())
	// Container recreated: the cumulative counter is lower.
	pf.SetStats(id, podman.ContainerStats{Time: clk.Now(), CPUTotalNanos: 1_000_000_000})
	clk.Advance(5 * time.Second)
	c.sampleAll(context.Background())
	s, _ := c.Latest("app-1")
	if got := s.Services["web"].CPUPercent; got != 0 {
		t.Fatalf("cpu_percent after counter reset = %v, want 0 (not negative)", got)
	}
}

func TestCollector_SkipsStoppedContainers(t *testing.T) {
	c, pf, clk, deps := newTestCollector(t)
	deps.ids = []string{"app-1"}
	id := addContainer(t, pf, "app-1", "web")
	pf.SetContainerState(id, "exited", 0)
	clk.Advance(5 * time.Second)
	c.sampleAll(context.Background())
	s, ok := c.Latest("app-1")
	if !ok {
		t.Fatal("no sample for app-1")
	}
	svc := s.Services["web"]
	if svc.State != "stopped" {
		t.Fatalf("state = %q, want stopped", svc.State)
	}
	if svc.CPUPercent != 0 || svc.MemoryBytes != 0 || svc.NetRXBytes != 0 || svc.Pids != 0 {
		t.Fatalf("stopped service must report zeros: %+v", svc)
	}
}

func TestCollector_DiskUsageFromQuota(t *testing.T) {
	c, pf, clk, deps := newTestCollector(t)
	deps.ids = []string{"app-1"}
	addContainer(t, pf, "app-1", "web")
	clk.Advance(5 * time.Second)
	c.sampleAll(context.Background())
	s, _ := c.Latest("app-1")
	if s.Disk.UsedBytes != 734003200 {
		t.Fatalf("disk.used_bytes = %d, want 734003200", s.Disk.UsedBytes)
	}
	if s.Disk.QuotaBytes != 10737418240 {
		t.Fatalf("disk.quota_bytes = %d, want 10737418240", s.Disk.QuotaBytes)
	}
}

func TestCollector_DeletedDeploymentDropsSeries(t *testing.T) {
	c, pf, clk, deps := newTestCollector(t)
	deps.ids = []string{"app-1"}
	addContainer(t, pf, "app-1", "web")
	clk.Advance(5 * time.Second)
	c.sampleAll(context.Background())
	if _, ok := c.Latest("app-1"); !ok {
		t.Fatal("no sample for app-1")
	}
	// Deployment deleted: the next round drops the series.
	deps.ids = nil
	clk.Advance(5 * time.Second)
	c.sampleAll(context.Background())
	if _, ok := c.Latest("app-1"); ok {
		t.Fatal("series for deleted deployment still present")
	}
	if len(c.All()) != 0 {
		t.Fatalf("All() = %d samples, want 0", len(c.All()))
	}
}

func TestCollector_BoundedCardinality(t *testing.T) {
	c, pf, clk, deps := newTestCollector(t)
	for i := 0; i < maxDeployments+1; i++ {
		depID := "app-" + pad3(i)
		deps.ids = append(deps.ids, depID)
		addContainer(t, pf, depID, "web")
	}
	clk.Advance(5 * time.Second)
	c.sampleAll(context.Background())
	if got := len(c.All()); got != maxDeployments {
		t.Fatalf("All() = %d samples, want %d (bounded cardinality)", got, maxDeployments)
	}
	if _, ok := c.Latest("app-" + pad3(maxDeployments)); ok {
		t.Fatal("deployment beyond the cap was sampled")
	}
}

func TestCollector_StatsErrorForOneContainerDoesNotBreakOthers(t *testing.T) {
	c, pf, clk, deps := newTestCollector(t)
	deps.ids = []string{"app-1"}
	addContainer(t, pf, "app-1", "a")
	addContainer(t, pf, "app-1", "b")
	// ListContainers sorts by name: "a" is sampled first, "b" second.
	pf.FailNth("Stats", 2, errors.New("podman: transient"))
	clk.Advance(5 * time.Second)
	c.sampleAll(context.Background())
	s, ok := c.Latest("app-1")
	if !ok {
		t.Fatal("no sample for app-1")
	}
	if _, ok := s.Services["a"]; !ok {
		t.Fatalf("service a missing: %+v", s.Services)
	}
	if _, ok := s.Services["b"]; !ok {
		t.Fatalf("service b missing (one error must not break others): %+v", s.Services)
	}
}

func TestCollector_SamplesEvery5sFakeClock(t *testing.T) {
	c, pf, clk, deps := newTestCollector(t)
	deps.ids = []string{"app-1"}
	addContainer(t, pf, "app-1", "web")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		c.Run(ctx)
		close(done)
	}()
	clk.BlockUntil(1) // the Run loop's ticker is registered
	clk.Advance(5 * time.Second)
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, ok := c.Latest("app-1"); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no sample after one 5 s tick")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
}

func TestCollector_OomKilledAndRestartsFromInspect(t *testing.T) {
	c, pf, clk, deps := newTestCollector(t)
	deps.ids = []string{"app-1"}
	id := addContainer(t, pf, "app-1", "web")
	pf.SetOOMKilled(id, true)
	if err := pf.RestartContainer(context.Background(), id, 0); err != nil {
		t.Fatalf("RestartContainer: %v", err)
	}
	clk.Advance(5 * time.Second)
	c.sampleAll(context.Background())
	s, _ := c.Latest("app-1")
	svc := s.Services["web"]
	if !svc.OOMKilled {
		t.Fatal("oom_killed = false, want true")
	}
	if svc.Restarts != 1 {
		t.Fatalf("restarts = %d, want 1", svc.Restarts)
	}
}

func TestCollector_HealthStringsMatchGuide(t *testing.T) {
	c, pf, clk, deps := newTestCollector(t)
	deps.ids = []string{"app-1"}
	for _, tc := range []struct{ in, want string }{
		{"", ""},
		{"starting", "starting"},
		{"healthy", "healthy"},
		{"unhealthy", "unhealthy"},
	} {
		id := addContainer(t, pf, "app-1", "svc-"+tc.in)
		pf.SetHealth(id, tc.in)
	}
	clk.Advance(5 * time.Second)
	c.sampleAll(context.Background())
	s, _ := c.Latest("app-1")
	for _, tc := range []struct{ in, want string }{
		{"", ""},
		{"starting", "starting"},
		{"healthy", "healthy"},
		{"unhealthy", "unhealthy"},
	} {
		if got := s.Services["svc-"+tc.in].Health; got != tc.want {
			t.Fatalf("health %q -> %q, want %q", tc.in, got, tc.want)
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// pad3 zero-pads n to three digits so lexicographic order matches
// numeric order ("app-000" < "app-100").
func pad3(n int) string {
	return fmt.Sprintf("%03d", n)
}
