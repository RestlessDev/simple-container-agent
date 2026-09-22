// SPDX-License-Identifier: Apache-2.0

package host

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
	"github.com/RestlessDev/simple-container-agent/code/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// fakeFS serves the fixture proc trees and a canned statfs.
type fakeFS struct {
	dir    string
	statfs Statfs
}

func (f *fakeFS) ReadFile(name string) ([]byte, error) {
	rel := filepath.Base(name)
	if filepath.Base(filepath.Dir(name)) == "net" {
		rel = filepath.Join("net", "dev")
	}
	return os.ReadFile(filepath.Join("testdata", f.dir, rel))
}

func (f *fakeFS) Statfs(path string) (Statfs, error) { return f.statfs, nil }

func newFakeFS(dir string) *fakeFS {
	return &fakeFS{
		dir: dir,
		statfs: Statfs{
			Blocks: 2097152,
			Bfree:  1572864,
			Bsize:  51200,
			Files:  52428800,
			Ffree:  52218800,
		},
	}
}

// fakeAllocated implements AllocatedSource.
type fakeAllocated struct{ a apitypes.HostAllocated }

func (f *fakeAllocated) Allocated() apitypes.HostAllocated { return f.a }

// fakeContainers implements ContainerCountSource.
type fakeContainers struct{ c apitypes.HostContainers }

func (f *fakeContainers) ContainerCounts() apitypes.HostContainers { return f.c }

// fakeTunnel implements TunnelSource.
type fakeTunnel struct{ rx, tx int64 }

func (f *fakeTunnel) TunnelCounters() (int64, int64) { return f.rx, f.tx }

func newTestCollector(t *testing.T, dir string) (*Collector, *fakeFS, *sys.FakeClock) {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 20, 15, 4, 5, 0, time.UTC))
	fs := newFakeFS(dir)
	c := NewCollector(fs, clk, newTestStore(t), Options{DataDir: "/var/lib/containers"})
	return c, fs, clk
}

func TestCollector_SampleFromFixtures(t *testing.T) {
	c, fs, clk := newTestCollector(t, "proc1")
	c.sample() // first: deltas are zero
	clk.Advance(5 * time.Second)
	fs.dir = "proc2"
	s := c.sample()
	if s.CPU.Percent != 25.0 {
		t.Fatalf("cpu percent = %v, want 25.0", s.CPU.Percent)
	}
	if len(s.CPU.PerCore) != 2 || s.CPU.PerCore[0] != 25.0 || s.CPU.PerCore[1] != 25.0 {
		t.Fatalf("per core = %v, want [25 25]", s.CPU.PerCore)
	}
	if s.CPU.Load1 != 0.8 || s.CPU.Load5 != 0.7 || s.CPU.Load15 != 0.6 {
		t.Fatalf("load = %v %v %v", s.CPU.Load1, s.CPU.Load5, s.CPU.Load15)
	}
	if s.Memory.TotalBytes != 8589934592 || s.Memory.UsedBytes != 3221225472 || s.Memory.AvailableBytes != 5368709120 {
		t.Fatalf("memory = %+v", s.Memory)
	}
	if len(s.Disks) != 1 {
		t.Fatalf("disks = %+v, want 1", s.Disks)
	}
	d := s.Disks[0]
	if d.Mount != "/var/lib/containers" || d.TotalBytes != 107374182400 || d.UsedBytes != 26843545600 ||
		d.InodesUsed != 210000 || d.InodesTotal != 52428800 {
		t.Fatalf("disk = %+v", d)
	}
	if s.Network.RXBytes != 123516789 || s.Network.TXBytes != 98805432 {
		t.Fatalf("network bytes = %+v", s.Network)
	}
	if s.Network.RXBps != 12000.0 || s.Network.TXBps != 8000.0 {
		t.Fatalf("network bps = %+v", s.Network)
	}
	if s.Tunnel.RXBytes != 1048576 || s.Tunnel.TXBytes != 2097152 {
		t.Fatalf("tunnel = %+v", s.Tunnel)
	}
}

func TestCollector_FirstSampleZeroDeltas(t *testing.T) {
	c, _, _ := newTestCollector(t, "proc1")
	s := c.sample()
	if s.CPU.Percent != 0 {
		t.Fatalf("first percent = %v, want 0", s.CPU.Percent)
	}
	if s.Network.RXBps != 0 || s.Network.TXBps != 0 {
		t.Fatalf("first bps = %+v, want 0", s.Network)
	}
}

func TestCollector_SourcesWired(t *testing.T) {
	c, _, _ := newTestCollector(t, "proc1")
	c.SetSources(
		&fakeAllocated{a: apitypes.HostAllocated{MemoryBytes: 4294967296, CPUMillicores: 3000, DiskBytes: 26843545600, Ports: 200}},
		&fakeContainers{c: apitypes.HostContainers{Running: 14, Stopped: 5, Unhealthy: 0}},
		&fakeTunnel{rx: 111, tx: 222},
	)
	s := c.sample()
	if s.Allocated.MemoryBytes != 4294967296 || s.Allocated.CPUMillicores != 3000 || s.Allocated.Ports != 200 {
		t.Fatalf("allocated = %+v", s.Allocated)
	}
	if s.Containers.Running != 14 || s.Containers.Stopped != 5 {
		t.Fatalf("containers = %+v", s.Containers)
	}
	if s.Tunnel.RXBytes != 111 || s.Tunnel.TXBytes != 222 {
		t.Fatalf("tunnel = %+v, want source values", s.Tunnel)
	}
}

func TestCollector_SourcesNilMeansZero(t *testing.T) {
	c, _, _ := newTestCollector(t, "proc1")
	s := c.sample()
	if s.Allocated != (apitypes.HostAllocated{}) || s.Containers != (apitypes.HostContainers{}) {
		t.Fatalf("nil sources must be zero: %+v %+v", s.Allocated, s.Containers)
	}
	// Tunnel falls back to the wg-sca interface counters.
	if s.Tunnel.RXBytes != 1048576 {
		t.Fatalf("tunnel rx = %d, want wg-sca fallback 1048576", s.Tunnel.RXBytes)
	}
}

func TestCollector_LatestReturnsCopy(t *testing.T) {
	c, _, _ := newTestCollector(t, "proc1")
	c.sample()
	got := c.Latest()
	got.CPU.PerCore[0] = 999
	got.Disks[0].UsedBytes = 999
	again := c.Latest()
	if again.CPU.PerCore[0] == 999 || again.Disks[0].UsedBytes == 999 {
		t.Fatalf("Latest is not a copy: %+v", again)
	}
}

func TestCollector_RunSamplesEvery5sFakeClock(t *testing.T) {
	clk := sys.NewFakeClock(time.Date(2026, 9, 20, 15, 4, 5, 0, time.UTC))
	fs := newFakeFS("proc1")
	c := NewCollector(fs, clk, newTestStore(t), Options{DataDir: "/var/lib/containers"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.Run(ctx)
	clk.BlockUntil(2) // sample + downsample tickers registered

	clk.Advance(4 * time.Second)
	if got := c.Latest(); !got.Time.IsZero() {
		t.Fatalf("sample before 5 s: %+v", got)
	}
	clk.Advance(1 * time.Second)
	waitFor(t, func() bool { return !c.Latest().Time.IsZero() })
	if got := c.Latest(); got.Time.Unix() != 1789916645+5 {
		t.Fatalf("sample time = %v, want T+5s", got.Time)
	}
}

func TestCollector_RunPersistsRawSamples(t *testing.T) {
	clk := sys.NewFakeClock(time.Date(2026, 9, 20, 15, 4, 5, 0, time.UTC))
	fs := newFakeFS("proc1")
	st := newTestStore(t)
	c := NewCollector(fs, clk, st, Options{DataDir: "/var/lib/containers"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.Run(ctx)
	clk.BlockUntil(2) // sample + downsample tickers registered

	clk.Advance(5 * time.Second)
	waitFor(t, func() bool {
		got, _, _ := st.Range(ctx, time.Unix(1789916645, 0), time.Unix(1789916655, 0), 5*time.Second, 10, -1)
		return len(got) == 1
	})
	got, _, _ := st.Range(ctx, time.Unix(1789916645, 0), time.Unix(1789916655, 0), 5*time.Second, 10, -1)
	if len(got) != 1 || got[0].Time.Unix() != 1789916650 {
		t.Fatalf("persisted: %+v", got)
	}
}

func TestSample_JSONMatchesGuide152Golden(t *testing.T) {
	c, fs, clk := newTestCollector(t, "proc1")
	c.SetSources(
		&fakeAllocated{a: apitypes.HostAllocated{MemoryBytes: 4294967296, CPUMillicores: 3000, DiskBytes: 26843545600, Ports: 200}},
		&fakeContainers{c: apitypes.HostContainers{Running: 14, Stopped: 5, Unhealthy: 0}},
		nil,
	)
	c.sample()
	clk.Advance(5 * time.Second)
	fs.dir = "proc2"
	s := c.sample()
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	testutil.Golden(t, "host_sample", b)
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met within timeout")
}
