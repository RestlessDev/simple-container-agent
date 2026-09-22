// SPDX-License-Identifier: Apache-2.0

package host

import (
	"context"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
	"github.com/RestlessDev/simple-container-agent/code/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	return NewStore(testutil.TempStore(t))
}

func sampleAt(ts int64, cpu float64, rx int64) apitypes.HostSample {
	return apitypes.HostSample{
		Time: time.Unix(ts, 0).UTC(),
		CPU:  apitypes.HostCPU{Percent: cpu, PerCore: []float64{cpu}},
		Memory: apitypes.HostMemory{
			TotalBytes: 1000, UsedBytes: 500, AvailableBytes: 500, SwapUsedBytes: 10,
		},
		Disks: []apitypes.HostDisk{{Mount: "/var/lib/containers", TotalBytes: 100, UsedBytes: 50, InodesUsed: 5, InodesTotal: 10}},
		Network: apitypes.HostNetwork{
			RXBytes: rx, TXBytes: rx / 2, RXBps: 1.5, TXBps: 0.5,
		},
		Tunnel: apitypes.HostTunnel{RXBytes: rx / 10, TXBytes: rx / 20},
		Allocated: apitypes.HostAllocated{
			MemoryBytes: 200, CPUMillicores: 100, DiskBytes: 50, Ports: 3,
		},
		Containers: apitypes.HostContainers{Running: 2, Stopped: 1, Unhealthy: 0},
	}
}

func TestStore_AppendAndRangeRaw(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	for _, ts := range []int64{100, 105, 110} {
		if err := s.Append(ctx, sampleAt(ts, 10, 1000)); err != nil {
			t.Fatal(err)
		}
	}
	got, next, err := s.Range(ctx, time.Unix(100, 0), time.Unix(110, 0), 5*time.Second, 10, -1)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].Time.Unix() != 100 || got[2].Time.Unix() != 110 {
		t.Fatalf("got %+v", got)
	}
	if next != 0 {
		t.Fatalf("next = %d, want 0", next)
	}
}

func TestStore_RangeClipsToRetention(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	for _, ts := range []int64{100, 200, 300} {
		if err := s.Append(ctx, sampleAt(ts, 10, 1000)); err != nil {
			t.Fatal(err)
		}
	}
	got, _, err := s.Range(ctx, time.Unix(150, 0), time.Unix(250, 0), 5*time.Second, 10, -1)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Time.Unix() != 200 {
		t.Fatalf("got %+v, want only ts 200", got)
	}
}

func TestStore_RangePaginationCursor(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	for _, ts := range []int64{100, 105, 110, 115} {
		if err := s.Append(ctx, sampleAt(ts, 10, 1000)); err != nil {
			t.Fatal(err)
		}
	}
	page1, next, err := s.Range(ctx, time.Unix(100, 0), time.Unix(115, 0), 5*time.Second, 2, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(page1) != 2 || next != 105 {
		t.Fatalf("page1 len=%d next=%d", len(page1), next)
	}
	page2, next, err := s.Range(ctx, time.Unix(100, 0), time.Unix(115, 0), 5*time.Second, 2, next)
	if err != nil {
		t.Fatal(err)
	}
	if len(page2) != 2 || next != 0 {
		t.Fatalf("page2 len=%d next=%d", len(page2), next)
	}
}

func TestStore_SurvivesRestart(t *testing.T) {
	ctx := context.Background()
	path := t.TempDir() + "/state.db"
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	st, err := state.Open(ctx, path, clk)
	if err != nil {
		t.Fatal(err)
	}
	s := NewStore(st)
	if err := s.Append(ctx, sampleAt(100, 10, 1000)); err != nil {
		t.Fatal(err)
	}
	// Reopen the same DB file: history must still be there (catch-up
	// after an outage).
	_ = st.Close()
	st2, err := state.Open(ctx, path, clk)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st2.Close() }()
	s2 := NewStore(st2)
	got, _, err := s2.Range(ctx, time.Unix(100, 0), time.Unix(100, 0), 5*time.Second, 10, -1)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("after reopen: %d rows, want 1", len(got))
	}
}

func TestDownsample_MeanOfGaugesLastOfCounters(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	// 12 raw rows = one complete minute bucket [0, 60).
	for i := 0; i < 12; i++ {
		ts := int64(i * 5)
		if err := s.Append(ctx, sampleAt(ts, float64(i*10), int64(i*100))); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Unix(60, 0).UTC()
	if err := s.Downsample(ctx, now); err != nil {
		t.Fatal(err)
	}
	got, _, err := s.Range(ctx, time.Unix(0, 0), time.Unix(60, 0), 60*time.Second, 10, -1)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d downsampled rows, want 1", len(got))
	}
	d := got[0]
	if d.Time.Unix() != 0 {
		t.Fatalf("bucket time = %d, want 0", d.Time.Unix())
	}
	// cpu.percent: mean of 0,10,...,110 = 55.
	if d.CPU.Percent != 55 {
		t.Fatalf("cpu percent = %v, want 55", d.CPU.Percent)
	}
	if len(d.CPU.PerCore) != 1 || d.CPU.PerCore[0] != 55 {
		t.Fatalf("per core = %v, want [55]", d.CPU.PerCore)
	}
	// memory: mean of 500 = 500.
	if d.Memory.UsedBytes != 500 {
		t.Fatalf("memory used = %d, want 500", d.Memory.UsedBytes)
	}
	// network bps: mean of 1.5 = 1.5.
	if d.Network.RXBps != 1.5 {
		t.Fatalf("rx bps = %v, want 1.5", d.Network.RXBps)
	}
	// counters: last value.
	if d.Network.RXBytes != 1100 {
		t.Fatalf("rx bytes = %d, want 1100 (last)", d.Network.RXBytes)
	}
	if d.Tunnel.RXBytes != 110 {
		t.Fatalf("tunnel rx = %d, want 110 (last)", d.Tunnel.RXBytes)
	}
	// disks/allocated/containers: last value.
	if d.Disks[0].UsedBytes != 50 || d.Allocated.Ports != 3 || d.Containers.Running != 2 {
		t.Fatalf("last blocks wrong: %+v", d)
	}
}

func TestDownsample_IdempotentOnRerun(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	for i := 0; i < 12; i++ {
		if err := s.Append(ctx, sampleAt(int64(i*5), 10, 100)); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Unix(60, 0).UTC()
	if err := s.Downsample(ctx, now); err != nil {
		t.Fatal(err)
	}
	if err := s.Downsample(ctx, now); err != nil {
		t.Fatal(err)
	}
	got, _, _ := s.Range(ctx, time.Unix(0, 0), time.Unix(60, 0), 60*time.Second, 10, -1)
	if len(got) != 1 {
		t.Fatalf("got %d rows after rerun, want 1", len(got))
	}
}

func TestDownsample_PartialBucketNotWrittenUntilComplete(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	// Only 6 raw rows: bucket [0, 60) is incomplete at now=30.
	for i := 0; i < 6; i++ {
		if err := s.Append(ctx, sampleAt(int64(i*5), 10, 100)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Downsample(ctx, time.Unix(30, 0).UTC()); err != nil {
		t.Fatal(err)
	}
	got, _, _ := s.Range(ctx, time.Unix(0, 0), time.Unix(60, 0), 60*time.Second, 10, -1)
	if len(got) != 0 {
		t.Fatalf("partial bucket written: %d rows", len(got))
	}
	// Complete the bucket and re-run.
	for i := 6; i < 12; i++ {
		if err := s.Append(ctx, sampleAt(int64(i*5), 10, 100)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Downsample(ctx, time.Unix(60, 0).UTC()); err != nil {
		t.Fatal(err)
	}
	got, _, _ = s.Range(ctx, time.Unix(0, 0), time.Unix(60, 0), 60*time.Second, 10, -1)
	if len(got) != 1 {
		t.Fatalf("complete bucket not written: %d rows", len(got))
	}
}

func TestDownsample_GapInRawDataStillProducesBucketFromAvailableRows(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	// Bucket [0, 60) with a gap: rows at 0, 10, 20, 40, 50 (no 30).
	for _, ts := range []int64{0, 10, 20, 40, 50} {
		if err := s.Append(ctx, sampleAt(ts, 10, 100)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Downsample(ctx, time.Unix(60, 0).UTC()); err != nil {
		t.Fatal(err)
	}
	got, _, _ := s.Range(ctx, time.Unix(0, 0), time.Unix(60, 0), 60*time.Second, 10, -1)
	if len(got) != 1 {
		t.Fatalf("gap bucket not produced: %d rows", len(got))
	}
	if got[0].CPU.Percent != 10 {
		t.Fatalf("gap bucket cpu = %v, want 10 (mean of available)", got[0].CPU.Percent)
	}
}

func TestPrune_RawOlderThan24hDeleted(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Unix(100000, 0).UTC()
	old := now.Add(-25 * time.Hour)
	if err := s.Append(ctx, sampleAt(old.Unix(), 10, 100)); err != nil {
		t.Fatal(err)
	}
	if err := s.Append(ctx, sampleAt(now.Unix(), 10, 100)); err != nil {
		t.Fatal(err)
	}
	if err := s.Prune(ctx, now); err != nil {
		t.Fatal(err)
	}
	got, _, _ := s.Range(ctx, old, now, 5*time.Second, 10, -1)
	if len(got) != 1 || got[0].Time.Unix() != now.Unix() {
		t.Fatalf("after prune: %+v, want only the fresh row", got)
	}
}

func TestPrune_Downsampled7DaysKept(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Unix(1000000, 0).UTC()
	keep := now.Add(-6*24*time.Hour - 23*time.Hour) // 6d23h: stays
	drop := now.Add(-7*24*time.Hour - time.Hour)    // 7d1h: deleted
	// Downsampled rows are inserted at resolution 60 directly.
	for _, ts := range []int64{keep.Unix(), drop.Unix()} {
		if err := s.st.AppendHostMetric(ctx, state.HostMetric{TSUnix: ts, Resolution: 60, SampleJSON: []byte(`{}`)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Prune(ctx, now); err != nil {
		t.Fatal(err)
	}
	rows, _, _ := s.st.RangeHostMetrics(ctx, 60, drop.Unix(), now.Unix(), 10, -1)
	if len(rows) != 1 || rows[0].TSUnix != keep.Unix() {
		t.Fatalf("after prune: %+v, want only the 6d23h row", rows)
	}
}

func TestPrune_BatchedTransactions(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	now := time.Unix(1000000, 0).UTC()
	cutoff := now.Add(-24 * time.Hour).Unix()
	// 12000 old raw rows (all strictly older than the cutoff): pruned
	// in batches of 5000.
	for i := 0; i < 12000; i++ {
		ts := cutoff - 5 - int64(i)*5
		if err := s.Append(ctx, sampleAt(ts, 10, 100)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Prune(ctx, now); err != nil {
		t.Fatal(err)
	}
	got, _, _ := s.Range(ctx, time.Unix(cutoff-5-12000*5, 0), now, 5*time.Second, 10, -1)
	if len(got) != 0 {
		t.Fatalf("old rows survived prune: %d", len(got))
	}
}
