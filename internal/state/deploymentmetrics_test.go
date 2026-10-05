// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/sys"
)

func TestDeploymentMetrics_AppendAndRange(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	for _, ts := range []int64{100, 105, 110, 115} {
		if err := s.AppendDeploymentMetric(ctx, DeploymentMetric{DeploymentID: "dep-1", TSUnix: ts, Resolution: 5, SampleJSON: []byte(`{"t":` + itoa(ts) + `}`)}); err != nil {
			t.Fatalf("AppendDeploymentMetric(%d): %v", ts, err)
		}
	}
	// A second deployment's rows are isolated.
	if err := s.AppendDeploymentMetric(ctx, DeploymentMetric{DeploymentID: "dep-2", TSUnix: 100, Resolution: 5, SampleJSON: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	rows, next, err := s.RangeDeploymentMetrics(ctx, "dep-1", 5, 100, 115, 10, 0)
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
	rows, _, err = s.RangeDeploymentMetrics(ctx, "dep-2", 5, 100, 115, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("dep-2 rows = %d, want 1", len(rows))
	}
}

func TestDeploymentMetrics_RangePagination(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	for _, ts := range []int64{100, 105, 110, 115} {
		if err := s.AppendDeploymentMetric(ctx, DeploymentMetric{DeploymentID: "dep-1", TSUnix: ts, Resolution: 5, SampleJSON: []byte(`{}`)}); err != nil {
			t.Fatal(err)
		}
	}
	page1, next, err := s.RangeDeploymentMetrics(ctx, "dep-1", 5, 100, 115, 2, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(page1) != 2 || page1[0].TSUnix != 100 || page1[1].TSUnix != 105 {
		t.Fatalf("page 1: %+v", page1)
	}
	if next != 105 {
		t.Fatalf("next = %d, want 105", next)
	}
	page2, next, err := s.RangeDeploymentMetrics(ctx, "dep-1", 5, 100, 115, 2, next)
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

func TestDeploymentMetrics_Buckets(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	// dep-1: rows in minute 60, 120 and 180; dep-2: a row in minute 60.
	for _, ts := range []int64{100, 130, 200} {
		if err := s.AppendDeploymentMetric(ctx, DeploymentMetric{DeploymentID: "dep-1", TSUnix: ts, Resolution: 5, SampleJSON: []byte(`{}`)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.AppendDeploymentMetric(ctx, DeploymentMetric{DeploymentID: "dep-2", TSUnix: 110, Resolution: 5, SampleJSON: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	buckets, err := s.DeploymentMetricBuckets(ctx, 5, 200)
	if err != nil {
		t.Fatal(err)
	}
	if len(buckets) != 4 {
		t.Fatalf("got %d buckets, want 4: %+v", len(buckets), buckets)
	}
	if buckets[0] != (DeploymentMetricBucket{DeploymentID: "dep-1", Bucket: 60}) {
		t.Fatalf("bucket 0 = %+v", buckets[0])
	}
	if buckets[1] != (DeploymentMetricBucket{DeploymentID: "dep-2", Bucket: 60}) {
		t.Fatalf("bucket 1 = %+v", buckets[1])
	}
	if buckets[2] != (DeploymentMetricBucket{DeploymentID: "dep-1", Bucket: 120}) {
		t.Fatalf("bucket 2 = %+v", buckets[2])
	}
	if buckets[3] != (DeploymentMetricBucket{DeploymentID: "dep-1", Bucket: 180}) {
		t.Fatalf("bucket 3 = %+v", buckets[3])
	}
}

func TestDeploymentMetrics_DeleteOlderThan(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	for _, ts := range []int64{100, 105, 110, 115} {
		if err := s.AppendDeploymentMetric(ctx, DeploymentMetric{DeploymentID: "dep-1", TSUnix: ts, Resolution: 5, SampleJSON: []byte(`{}`)}); err != nil {
			t.Fatal(err)
		}
	}
	n, err := s.DeleteDeploymentMetricsOlderThan(ctx, 5, 110, 10)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("deleted %d, want 2", n)
	}
	rows, _, _ := s.RangeDeploymentMetrics(ctx, "dep-1", 5, 100, 120, 10, 0)
	if len(rows) != 2 || rows[0].TSUnix != 110 || rows[1].TSUnix != 115 {
		t.Fatalf("after delete: %+v", rows)
	}
}

func TestDeploymentMetrics_DeletedWithDeployment(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	newTestDeployment(t, s, "dep-1")
	for _, ts := range []int64{100, 105} {
		if err := s.AppendDeploymentMetric(ctx, DeploymentMetric{DeploymentID: "dep-1", TSUnix: ts, Resolution: 5, SampleJSON: []byte(`{}`)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteDeployment(ctx, "dep-1"); err != nil {
		t.Fatalf("DeleteDeployment: %v", err)
	}
	rows, _, err := s.RangeDeploymentMetrics(ctx, "dep-1", 5, 0, 1000, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("rows after deployment delete = %d, want 0", len(rows))
	}
}

func TestDeploymentMetrics_LatestPerDeployment(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	for _, ts := range []int64{100, 105, 110} {
		if err := s.AppendDeploymentMetric(ctx, DeploymentMetric{DeploymentID: "dep-1", TSUnix: ts, Resolution: 5, SampleJSON: []byte(`{"t":` + itoa(ts) + `}`)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.AppendDeploymentMetric(ctx, DeploymentMetric{DeploymentID: "dep-2", TSUnix: 200, Resolution: 5, SampleJSON: []byte(`{"t":200}`)}); err != nil {
		t.Fatal(err)
	}
	// Downsampled rows must not shadow raw rows.
	if err := s.AppendDeploymentMetric(ctx, DeploymentMetric{DeploymentID: "dep-1", TSUnix: 60, Resolution: 60, SampleJSON: []byte(`{"t":60}`)}); err != nil {
		t.Fatal(err)
	}
	latest, err := s.LatestDeploymentMetrics(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(latest) != 2 {
		t.Fatalf("got %d latest rows, want 2: %+v", len(latest), latest)
	}
	if latest[0].DeploymentID != "dep-1" || latest[0].TSUnix != 110 {
		t.Fatalf("latest[0] = %+v", latest[0])
	}
	if latest[1].DeploymentID != "dep-2" || latest[1].TSUnix != 200 {
		t.Fatalf("latest[1] = %+v", latest[1])
	}
}

func TestMigration0012_DeploymentMetricsTable(t *testing.T) {
	ctx := context.Background()
	path := t.TempDir() + "/state.db"
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	s, err := Open(ctx, path, clk)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := s.AppendDeploymentMetric(ctx, DeploymentMetric{DeploymentID: "dep-1", TSUnix: 1, Resolution: 5, SampleJSON: []byte(`{}`)}); err != nil {
		t.Fatalf("deployment_metrics table unusable: %v", err)
	}
	// Re-open is idempotent (migration already recorded).
	_ = s.Close()
	s2, err := Open(ctx, path, clk)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = s2.Close() }()
	rows, _, err := s2.RangeDeploymentMetrics(ctx, "dep-1", 5, 1, 1, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("after reopen: %d rows, want 1", len(rows))
	}
}
