// SPDX-License-Identifier: Apache-2.0

package container

import (
	"context"
	"encoding/json"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// rawResolution is the resolution of the raw 5 s samples.
const rawResolution = 5

// downsampleResolution is the resolution of the 60 s buckets.
const downsampleResolution = 60

// Store persists deployment samples in the state database
// (deployment_metrics table, migration 0012) and runs the downsampling
// and pruning jobs. Deleting a deployment deletes its rows (state
// store cascade).
type Store struct {
	st *state.Store
}

// NewStore wraps a state store.
func NewStore(st *state.Store) *Store { return &Store{st: st} }

// Append persists one raw sample (resolution 5 s).
func (s *Store) Append(ctx context.Context, sample apitypes.DeploymentSample) error {
	b, err := json.Marshal(sample)
	if err != nil {
		return err
	}
	return s.st.AppendDeploymentMetric(ctx, state.DeploymentMetric{
		DeploymentID: sample.DeploymentID,
		TSUnix:       sample.Time.Unix(),
		Resolution:   rawResolution,
		SampleJSON:   b,
	})
}

// Range returns up to limit samples of one deployment at the given
// resolution in [from, to], oldest first. after is the exclusive
// pagination cursor (the last ts_unix of the previous page); pass -1
// for the first page. next is the last ts_unix when more rows exist,
// else 0. Rows outside retention are already pruned, so the range is
// silently clipped.
func (s *Store) Range(ctx context.Context, depID string, from, to time.Time, res time.Duration, limit int, after int64) ([]apitypes.DeploymentSample, int64, error) {
	resSec := int(res / time.Second)
	rows, next, err := s.st.RangeDeploymentMetrics(ctx, depID, resSec, from.Unix(), to.Unix(), limit, after)
	if err != nil {
		return nil, 0, err
	}
	out := make([]apitypes.DeploymentSample, 0, len(rows))
	for _, r := range rows {
		var sample apitypes.DeploymentSample
		if err := json.Unmarshal(r.SampleJSON, &sample); err != nil {
			return nil, 0, err
		}
		out = append(out, sample)
	}
	return out, next, nil
}

// Downsample computes one resolution=60 row per complete minute bucket
// of raw rows, per deployment: gauges (cpu percent, memory) are the
// mean of the bucket, cumulative counters (network, block) and the disk
// block are the last value. INSERT OR REPLACE makes re-running
// idempotent.
func (s *Store) Downsample(ctx context.Context, now time.Time) error {
	lastComplete := now.Truncate(time.Minute).Add(-time.Minute).Unix()
	buckets, err := s.st.DeploymentMetricBuckets(ctx, rawResolution, lastComplete+59)
	if err != nil {
		return err
	}
	for _, b := range buckets {
		if b.Bucket > lastComplete {
			continue // partial bucket: not written until complete
		}
		rows, _, err := s.st.RangeDeploymentMetrics(ctx, b.DeploymentID, rawResolution, b.Bucket, b.Bucket+59, 10000, -1)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			continue
		}
		agg, err := aggregateBucket(b.DeploymentID, rows)
		if err != nil {
			return err
		}
		bj, err := json.Marshal(agg)
		if err != nil {
			return err
		}
		if err := s.st.AppendDeploymentMetric(ctx, state.DeploymentMetric{
			DeploymentID: b.DeploymentID,
			TSUnix:       b.Bucket,
			Resolution:   downsampleResolution,
			SampleJSON:   bj,
		}); err != nil {
			return err
		}
	}
	return nil
}

// Prune deletes raw rows older than 24 h and downsampled rows older
// than 7 days, in batches of at most 5000 rows per transaction.
func (s *Store) Prune(ctx context.Context, now time.Time) error {
	rawCutoff := now.Add(-24 * time.Hour).Unix()
	dsCutoff := now.Add(-7 * 24 * time.Hour).Unix()
	for {
		n, err := s.st.DeleteDeploymentMetricsOlderThan(ctx, rawResolution, rawCutoff, 5000)
		if err != nil {
			return err
		}
		if n < 5000 {
			break
		}
	}
	for {
		n, err := s.st.DeleteDeploymentMetricsOlderThan(ctx, downsampleResolution, dsCutoff, 5000)
		if err != nil {
			return err
		}
		if n < 5000 {
			break
		}
	}
	return nil
}

// aggregateBucket reduces the raw rows of one minute bucket of one
// deployment to one downsampled sample.
func aggregateBucket(depID string, rows []state.DeploymentMetric) (apitypes.DeploymentSample, error) {
	samples := make([]apitypes.DeploymentSample, 0, len(rows))
	for _, r := range rows {
		var s apitypes.DeploymentSample
		if err := json.Unmarshal(r.SampleJSON, &s); err != nil {
			return apitypes.DeploymentSample{}, err
		}
		samples = append(samples, s)
	}
	last := samples[len(samples)-1]
	out := apitypes.DeploymentSample{
		DeploymentID: depID,
		Time:         time.Unix(rows[0].TSUnix/60*60, 0).UTC(),
		Services:     make(map[string]apitypes.ServiceSample, len(last.Services)),
		Disk:         last.Disk,
	}
	for svc := range last.Services {
		out.Services[svc] = aggregateService(samples, svc)
	}
	return out, nil
}

// aggregateService reduces one service across the bucket's samples:
// gauges are the mean, cumulative counters and the state are the last.
func aggregateService(samples []apitypes.DeploymentSample, svc string) apitypes.ServiceSample {
	var cpuSum float64
	var memSum int64
	var n int
	var last apitypes.ServiceSample
	for _, s := range samples {
		ss, ok := s.Services[svc]
		if !ok {
			continue
		}
		n++
		cpuSum += ss.CPUPercent
		memSum += ss.MemoryBytes
		last = ss
	}
	if n == 0 {
		return apitypes.ServiceSample{}
	}
	last.CPUPercent = cpuSum / float64(n)
	last.MemoryBytes = memSum / int64(n)
	return last
}
