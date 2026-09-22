// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
)

func TestHostMetrics_AppendAndRange(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	for _, ts := range []int64{100, 105, 110, 115} {
		if err := s.AppendHostMetric(ctx, HostMetric{TSUnix: ts, Resolution: 5, SampleJSON: []byte(`{"t":` + itoa(ts) + `}`)}); err != nil {
			t.Fatalf("AppendHostMetric(%d): %v", ts, err)
		}
	}
	rows, next, err := s.RangeHostMetrics(ctx, 5, 100, 115, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 {
		t.Fatalf("got %d rows, want 4", len(rows))
	}
	if rows[0].TSUnix != 100 || rows[3].TSUnix != 115 {
		t.Fatalf("order wrong: %+v", rows)
	}
	if next != 0 {
		t.Fatalf("next = %d, want 0 (page not full)", next)
	}
}

func TestHostMetrics_RangePagination(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	for _, ts := range []int64{100, 105, 110, 115} {
		if err := s.AppendHostMetric(ctx, HostMetric{TSUnix: ts, Resolution: 5, SampleJSON: []byte(`{}`)}); err != nil {
			t.Fatal(err)
		}
	}
	page1, next, err := s.RangeHostMetrics(ctx, 5, 100, 115, 2, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(page1) != 2 || page1[0].TSUnix != 100 || page1[1].TSUnix != 105 {
		t.Fatalf("page 1: %+v", page1)
	}
	if next != 105 {
		t.Fatalf("next = %d, want 105", next)
	}
	page2, next, err := s.RangeHostMetrics(ctx, 5, 100, 115, 2, next)
	if err != nil {
		t.Fatal(err)
	}
	if len(page2) != 2 || page2[0].TSUnix != 110 || page2[1].TSUnix != 115 {
		t.Fatalf("page 2: %+v", page2)
	}
	if next != 0 {
		t.Fatalf("next = %d, want 0", next)
	}
}

func TestHostMetrics_RangeClipsToWindow(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	for _, ts := range []int64{100, 200, 300} {
		if err := s.AppendHostMetric(ctx, HostMetric{TSUnix: ts, Resolution: 5, SampleJSON: []byte(`{}`)}); err != nil {
			t.Fatal(err)
		}
	}
	rows, _, err := s.RangeHostMetrics(ctx, 5, 150, 250, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].TSUnix != 200 {
		t.Fatalf("got %+v, want only ts 200", rows)
	}
}

func TestHostMetrics_ResolutionIsSeparate(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.AppendHostMetric(ctx, HostMetric{TSUnix: 100, Resolution: 5, SampleJSON: []byte(`{"r":5}`)}); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendHostMetric(ctx, HostMetric{TSUnix: 100, Resolution: 60, SampleJSON: []byte(`{"r":60}`)}); err != nil {
		t.Fatal(err)
	}
	raw, _, _ := s.RangeHostMetrics(ctx, 5, 100, 100, 10, 0)
	ds, _, _ := s.RangeHostMetrics(ctx, 60, 100, 100, 10, 0)
	if len(raw) != 1 || len(ds) != 1 {
		t.Fatalf("raw=%d ds=%d, want 1 and 1", len(raw), len(ds))
	}
	if string(raw[0].SampleJSON) != `{"r":5}` || string(ds[0].SampleJSON) != `{"r":60}` {
		t.Fatalf("raw=%s ds=%s", raw[0].SampleJSON, ds[0].SampleJSON)
	}
}

func TestHostMetrics_AppendReplaces(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	if err := s.AppendHostMetric(ctx, HostMetric{TSUnix: 100, Resolution: 5, SampleJSON: []byte(`{"v":1}`)}); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendHostMetric(ctx, HostMetric{TSUnix: 100, Resolution: 5, SampleJSON: []byte(`{"v":2}`)}); err != nil {
		t.Fatal(err)
	}
	rows, _, _ := s.RangeHostMetrics(ctx, 5, 100, 100, 10, 0)
	if len(rows) != 1 || string(rows[0].SampleJSON) != `{"v":2}` {
		t.Fatalf("got %+v, want replaced row", rows)
	}
}

func TestHostMetrics_DeleteOlderThanBatched(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	for _, ts := range []int64{100, 105, 110, 115, 120} {
		if err := s.AppendHostMetric(ctx, HostMetric{TSUnix: ts, Resolution: 5, SampleJSON: []byte(`{}`)}); err != nil {
			t.Fatal(err)
		}
	}
	n, err := s.DeleteHostMetricsOlderThan(ctx, 5, 115, 2)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("deleted %d, want 2 (batch limit)", n)
	}
	rows, _, _ := s.RangeHostMetrics(ctx, 5, 100, 120, 10, 0)
	if len(rows) != 3 || rows[0].TSUnix != 110 {
		t.Fatalf("after batch: %+v", rows)
	}
	n, err = s.DeleteHostMetricsOlderThan(ctx, 5, 115, 100)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("deleted %d, want 1", n)
	}
	rows, _, _ = s.RangeHostMetrics(ctx, 5, 100, 120, 10, 0)
	if len(rows) != 2 || rows[0].TSUnix != 115 {
		t.Fatalf("after second batch: %+v", rows)
	}
}

func TestMigration0008_HostMetricsTable(t *testing.T) {
	ctx := context.Background()
	path := t.TempDir() + "/state.db"
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	s, err := Open(ctx, path, clk)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := s.AppendHostMetric(ctx, HostMetric{TSUnix: 1, Resolution: 5, SampleJSON: []byte(`{}`)}); err != nil {
		t.Fatalf("host_metrics table unusable: %v", err)
	}
	// Re-open is idempotent (migration already recorded).
	_ = s.Close()
	s2, err := Open(ctx, path, clk)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = s2.Close() }()
	rows, _, err := s2.RangeHostMetrics(ctx, 5, 1, 1, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("after reopen: %d rows, want 1", len(rows))
	}
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
