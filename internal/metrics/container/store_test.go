// SPDX-License-Identifier: Apache-2.0

package container

import (
	"context"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func sample(depID string, ts int64, cpu float64, mem int64) apitypes.DeploymentSample {
	return apitypes.DeploymentSample{
		DeploymentID: depID,
		Time:         time.Unix(ts, 0).UTC(),
		Services: map[string]apitypes.ServiceSample{
			"web": {State: "running", CPUPercent: cpu, MemoryBytes: mem, NetRXBytes: 100},
		},
		Disk: apitypes.DeploymentSampleDisk{UsedBytes: 50, QuotaBytes: 1000},
	}
}

func TestStore_AppendAndRange(t *testing.T) {
	st := NewStore(testutil.TempStore(t))
	ctx := context.Background()
	for _, ts := range []int64{100, 105, 110} {
		if err := st.Append(ctx, sample("app-1", ts, 10, 100)); err != nil {
			t.Fatalf("Append(%d): %v", ts, err)
		}
	}
	got, next, err := st.Range(ctx, "app-1", time.Unix(100, 0), time.Unix(110, 0), 5*time.Second, 10, -1)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d samples, want 3", len(got))
	}
	if got[0].Time.Unix() != 100 || got[2].Time.Unix() != 110 {
		t.Fatalf("order wrong: %+v", got)
	}
	if next != 0 {
		t.Fatalf("next = %d, want 0", next)
	}
}

func TestStore_Downsample(t *testing.T) {
	st := NewStore(testutil.TempStore(t))
	ctx := context.Background()
	// One complete minute bucket: 100..115 (4 raw samples at 5 s).
	for i, ts := range []int64{100, 105, 110, 115} {
		cpu := float64(10 * (i + 1))
		mem := int64(100 * (i + 1))
		if err := st.Append(ctx, sample("app-1", ts, cpu, mem)); err != nil {
			t.Fatal(err)
		}
	}
	// A partial bucket (120) must not be downsampled yet.
	if err := st.Append(ctx, sample("app-1", 120, 50, 500)); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(180, 0).UTC() // last complete minute is 120
	if err := st.Downsample(ctx, now); err != nil {
		t.Fatal(err)
	}
	got, _, err := st.Range(ctx, "app-1", time.Unix(60, 0), time.Unix(60, 0), 60*time.Second, 10, -1)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("downsampled rows = %d, want 1", len(got))
	}
	ds := got[0]
	if ds.Time.Unix() != 60 {
		t.Fatalf("downsampled time = %d, want 60 (bucket start)", ds.Time.Unix())
	}
	// Gauges are the mean of the bucket: cpu (10+20+30+40)/4 = 25, mem 250.
	if ds.Services["web"].CPUPercent != 25 {
		t.Fatalf("downsampled cpu = %v, want 25", ds.Services["web"].CPUPercent)
	}
	if ds.Services["web"].MemoryBytes != 250 {
		t.Fatalf("downsampled memory = %d, want 250", ds.Services["web"].MemoryBytes)
	}
	// Cumulative counters and disk are the last value.
	if ds.Services["web"].NetRXBytes != 100 {
		t.Fatalf("downsampled net = %d, want 100 (last)", ds.Services["web"].NetRXBytes)
	}
	if ds.Disk.UsedBytes != 50 {
		t.Fatalf("downsampled disk = %d, want 50 (last)", ds.Disk.UsedBytes)
	}
	// Re-running is idempotent.
	if err := st.Downsample(ctx, now); err != nil {
		t.Fatal(err)
	}
	got, _, _ = st.Range(ctx, "app-1", time.Unix(60, 0), time.Unix(60, 0), 60*time.Second, 10, -1)
	if len(got) != 1 {
		t.Fatalf("after re-run: %d rows, want 1", len(got))
	}
}

func TestStore_Prune(t *testing.T) {
	stateStore := testutil.TempStore(t)
	st := NewStore(stateStore)
	ctx := context.Background()
	now := time.Unix(1_000_000, 0).UTC()
	// Raw rows: one inside retention (now-1h), one outside (now-25h).
	if err := st.Append(ctx, sample("app-1", now.Add(-time.Hour).Unix(), 10, 100)); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(ctx, sample("app-1", now.Add(-25*time.Hour).Unix(), 10, 100)); err != nil {
		t.Fatal(err)
	}
	// Downsampled rows: one inside (now-6d), one outside (now-8d).
	for _, ts := range []int64{now.Add(-6 * 24 * time.Hour).Unix(), now.Add(-8 * 24 * time.Hour).Unix()} {
		if err := stateStore.AppendDeploymentMetric(ctx, state.DeploymentMetric{
			DeploymentID: "app-1", TSUnix: ts, Resolution: 60, SampleJSON: []byte(`{}`),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Prune(ctx, now); err != nil {
		t.Fatal(err)
	}
	raw, _, _ := st.Range(ctx, "app-1", time.Unix(0, 0), now, 5*time.Second, 100, -1)
	if len(raw) != 1 {
		t.Fatalf("raw rows after prune = %d, want 1", len(raw))
	}
	ds, _, _ := st.Range(ctx, "app-1", time.Unix(0, 0), now, 60*time.Second, 100, -1)
	if len(ds) != 1 {
		t.Fatalf("downsampled rows after prune = %d, want 1", len(ds))
	}
}

func TestHub_SlowSubscriberClosed(t *testing.T) {
	h := NewHub(2)
	ch := h.Subscribe()
	h.Publish(sample("app-1", 1, 1, 1))
	h.Publish(sample("app-1", 2, 1, 1))
	// Buffer (2) is full; the next publish closes the subscriber.
	h.Publish(sample("app-1", 3, 1, 1))
	// Drain the two buffered samples, then the channel is closed.
	if _, ok := <-ch; !ok {
		t.Fatal("first buffered sample missing")
	}
	if _, ok := <-ch; !ok {
		t.Fatal("second buffered sample missing")
	}
	if _, ok := <-ch; ok {
		t.Fatal("slow subscriber channel still open")
	}
}

func TestHub_UnsubscribeStopsDelivery(t *testing.T) {
	h := NewHub(2)
	ch := h.Subscribe()
	h.Unsubscribe(ch)
	if _, ok := <-ch; ok {
		t.Fatal("unsubscribed channel still open")
	}
}
