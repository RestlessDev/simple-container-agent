// SPDX-License-Identifier: Apache-2.0

package host

import (
	"context"
	"encoding/json"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// rawResolution is the resolution of the raw 5 s samples.
const rawResolution = 5

// downsampleResolution is the resolution of the 60 s buckets.
const downsampleResolution = 60

// Store persists host samples in the state database (host_metrics
// table, migration 0008) and runs the downsampling and pruning jobs.
type Store struct {
	st *state.Store
}

// NewStore wraps a state store.
func NewStore(st *state.Store) *Store { return &Store{st: st} }

// Append persists one raw sample (resolution 5 s).
func (s *Store) Append(ctx context.Context, sample apitypes.HostSample) error {
	b, err := json.Marshal(sample)
	if err != nil {
		return err
	}
	return s.st.AppendHostMetric(ctx, state.HostMetric{
		TSUnix:     sample.Time.Unix(),
		Resolution: rawResolution,
		SampleJSON: b,
	})
}

// Range returns up to limit samples of the given resolution in
// [from, to], oldest first. after is the exclusive pagination cursor
// (the last ts_unix of the previous page); pass -1 for the first page.
// next is the last ts_unix when more rows exist, else 0. Rows outside
// retention are already pruned, so the range is silently clipped.
func (s *Store) Range(ctx context.Context, from, to time.Time, res time.Duration, limit int, after int64) ([]apitypes.HostSample, int64, error) {
	resSec := int(res / time.Second)
	rows, next, err := s.st.RangeHostMetrics(ctx, resSec, from.Unix(), to.Unix(), limit, after)
	if err != nil {
		return nil, 0, err
	}
	out := make([]apitypes.HostSample, 0, len(rows))
	for _, r := range rows {
		var sample apitypes.HostSample
		if err := json.Unmarshal(r.SampleJSON, &sample); err != nil {
			return nil, 0, err
		}
		out = append(out, sample)
	}
	return out, next, nil
}

// Downsample computes one resolution=60 row per complete minute bucket
// of raw rows: gauges (cpu, load, memory, network bps) are the mean of
// the bucket, cumulative counters (network bytes, tunnel) and the
// disks/allocated/containers blocks are the last value. INSERT OR
// REPLACE makes re-running idempotent.
func (s *Store) Downsample(ctx context.Context, now time.Time) error {
	lastComplete := now.Truncate(time.Minute).Add(-time.Minute).Unix()
	buckets, err := s.st.HostMetricBuckets(ctx, rawResolution, lastComplete+59)
	if err != nil {
		return err
	}
	for _, m := range buckets {
		if m > lastComplete {
			continue // partial bucket: not written until complete
		}
		rows, _, err := s.st.RangeHostMetrics(ctx, rawResolution, m, m+59, 10000, -1)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			continue
		}
		agg, err := aggregateBucket(rows)
		if err != nil {
			return err
		}
		b, err := json.Marshal(agg)
		if err != nil {
			return err
		}
		if err := s.st.AppendHostMetric(ctx, state.HostMetric{
			TSUnix:     m,
			Resolution: downsampleResolution,
			SampleJSON: b,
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
		n, err := s.st.DeleteHostMetricsOlderThan(ctx, rawResolution, rawCutoff, 5000)
		if err != nil {
			return err
		}
		if n < 5000 {
			break
		}
	}
	for {
		n, err := s.st.DeleteHostMetricsOlderThan(ctx, downsampleResolution, dsCutoff, 5000)
		if err != nil {
			return err
		}
		if n < 5000 {
			break
		}
	}
	return nil
}

// aggregateBucket reduces the raw rows of one minute bucket to one
// downsampled sample.
func aggregateBucket(rows []state.HostMetric) (apitypes.HostSample, error) {
	samples := make([]apitypes.HostSample, 0, len(rows))
	for _, r := range rows {
		var s apitypes.HostSample
		if err := json.Unmarshal(r.SampleJSON, &s); err != nil {
			return apitypes.HostSample{}, err
		}
		samples = append(samples, s)
	}
	last := samples[len(samples)-1]
	out := apitypes.HostSample{
		Time: time.Unix(rows[0].TSUnix, 0).UTC(),
		CPU: apitypes.HostCPU{
			Percent: meanFloats(cpuPercents(samples)),
			Load1:   meanFloats(loads(samples, 0)),
			Load5:   meanFloats(loads(samples, 1)),
			Load15:  meanFloats(loads(samples, 2)),
		},
		Memory: apitypes.HostMemory{
			TotalBytes:     meanInts(memTotals(samples)),
			UsedBytes:      meanInts(memUseds(samples)),
			AvailableBytes: meanInts(memAvails(samples)),
			SwapUsedBytes:  meanInts(memSwapUseds(samples)),
		},
		Disks: last.Disks,
		Network: apitypes.HostNetwork{
			RXBytes: last.Network.RXBytes, // cumulative: last
			TXBytes: last.Network.TXBytes,
			RXBps:   meanFloats(netBps(samples, true)),
			TXBps:   meanFloats(netBps(samples, false)),
		},
		Tunnel:     last.Tunnel, // cumulative: last
		Allocated:  last.Allocated,
		Containers: last.Containers,
	}
	if len(samples) > 0 {
		perCore := make([]float64, len(samples[0].CPU.PerCore))
		for i := range perCore {
			perCore[i] = meanFloats(perCoreAt(samples, i))
		}
		out.CPU.PerCore = perCore
	}
	return out, nil
}

func cpuPercents(ss []apitypes.HostSample) []float64 {
	out := make([]float64, len(ss))
	for i, s := range ss {
		out[i] = s.CPU.Percent
	}
	return out
}

func loads(ss []apitypes.HostSample, i int) []float64 {
	out := make([]float64, len(ss))
	for j, s := range ss {
		switch i {
		case 0:
			out[j] = s.CPU.Load1
		case 1:
			out[j] = s.CPU.Load5
		default:
			out[j] = s.CPU.Load15
		}
	}
	return out
}

func perCoreAt(ss []apitypes.HostSample, i int) []float64 {
	out := make([]float64, len(ss))
	for j, s := range ss {
		if i < len(s.CPU.PerCore) {
			out[j] = s.CPU.PerCore[i]
		}
	}
	return out
}

func memTotals(ss []apitypes.HostSample) []int64 {
	out := make([]int64, len(ss))
	for i, s := range ss {
		out[i] = s.Memory.TotalBytes
	}
	return out
}

func memUseds(ss []apitypes.HostSample) []int64 {
	out := make([]int64, len(ss))
	for i, s := range ss {
		out[i] = s.Memory.UsedBytes
	}
	return out
}

func memAvails(ss []apitypes.HostSample) []int64 {
	out := make([]int64, len(ss))
	for i, s := range ss {
		out[i] = s.Memory.AvailableBytes
	}
	return out
}

func memSwapUseds(ss []apitypes.HostSample) []int64 {
	out := make([]int64, len(ss))
	for i, s := range ss {
		out[i] = s.Memory.SwapUsedBytes
	}
	return out
}

func netBps(ss []apitypes.HostSample, rx bool) []float64 {
	out := make([]float64, len(ss))
	for i, s := range ss {
		if rx {
			out[i] = s.Network.RXBps
		} else {
			out[i] = s.Network.TXBps
		}
	}
	return out
}

func meanFloats(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	var sum float64
	for _, x := range v {
		sum += x
	}
	return sum / float64(len(v))
}

func meanInts(v []int64) int64 {
	if len(v) == 0 {
		return 0
	}
	var sum int64
	for _, x := range v {
		sum += x
	}
	return sum / int64(len(v))
}
