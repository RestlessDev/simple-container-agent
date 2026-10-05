// SPDX-License-Identifier: Apache-2.0

// Package container collects per-deployment metrics (task 33): every
// 5 s it samples each deployment's service containers (CPU percent from
// two cumulative samples, memory, network and block counters, pids,
// restarts, OOM flag, health) and the deployment's disk usage from the
// quota manager. Samples are kept as the latest per deployment, fanned
// out to stream subscribers, and persisted for the history endpoint.
package container

import (
	"context"
	"errors"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Container labels the engine sets (task 21).
const (
	deploymentLabel = "scagent.deployment"
	serviceLabel    = "scagent.service"
)

// Cardinality caps (guide §15.2: bounded cardinality).
const (
	maxDeployments = 100
	maxServices    = 100
)

// Podman is the subset of the podman client the collector needs.
type Podman interface {
	ListContainers(ctx context.Context, labels map[string]string) ([]podman.ContainerInfo, error)
	Stats(ctx context.Context, id string) (podman.ContainerStats, error)
}

// Quota reports a deployment's disk usage (task 27).
type Quota interface {
	Usage(ctx context.Context, projectKey string) (int64, error)
}

// DiskLimitSource reports a deployment's disk quota in bytes (the
// spec's disk_quota_bytes or the agent default; wired by task 38).
type DiskLimitSource interface {
	DiskLimit(ctx context.Context, depID string) (int64, error)
}

// DeploymentSource lists the deployment ids to sample.
type DeploymentSource interface {
	ListDeploymentIDs(ctx context.Context) ([]string, error)
}

// CollectorDeps is what the collector needs.
type CollectorDeps struct {
	Podman      Podman
	Quota       Quota
	DiskLimit   DiskLimitSource
	Deployments DeploymentSource
	Store       *Store
	Clock       sys.Clock
	Log         *slog.Logger
	Interval    time.Duration // sample period, default 5 s
}

// prevService is the previous cumulative stats of one service, for the
// CPU percent delta.
type prevService struct {
	time          time.Time
	cpuTotalNanos int64
}

// Collector samples every deployment every Interval. A slow disk never
// blocks sampling: persisted samples go through a buffered channel and
// are dropped-oldest (with a counter) when the writer lags. If a poll
// round takes longer than the interval, the next tick is skipped rather
// than overlapping.
type Collector struct {
	deps      CollectorDeps
	hub       *Hub
	persistCh chan apitypes.DeploymentSample
	mu        sync.RWMutex
	latest    map[string]apitypes.DeploymentSample
	prev      map[string]prevService
	drops     atomic.Int64
	busy      atomic.Bool
}

// NewCollector builds a collector. The hub buffer is 64 samples.
func NewCollector(deps CollectorDeps) *Collector {
	if deps.Interval <= 0 {
		deps.Interval = 5 * time.Second
	}
	if deps.Log == nil {
		deps.Log = slog.Default()
	}
	return &Collector{
		deps:      deps,
		hub:       NewHub(64),
		persistCh: make(chan apitypes.DeploymentSample, 64),
		latest:    make(map[string]apitypes.DeploymentSample),
		prev:      make(map[string]prevService),
	}
}

// Run samples every Interval until ctx is cancelled.
func (c *Collector) Run(ctx context.Context) {
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for s := range c.persistCh {
			if err := c.deps.Store.Append(ctx, s); err != nil {
				c.deps.Log.Warn("container metrics: persist", "err", err)
			}
		}
	}()
	ticker := c.deps.Clock.NewTicker(c.deps.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			close(c.persistCh)
			<-writerDone
			return
		case <-ticker.C():
			if c.busy.Swap(true) {
				continue // previous round still running: skip, don't overlap
			}
			c.sampleAll(ctx)
			c.busy.Store(false)
		}
	}
}

// sampleAll samples every deployment (concurrency 4, sequential rounds)
// and publishes the results.
func (c *Collector) sampleAll(ctx context.Context) {
	ids, err := c.deps.Deployments.ListDeploymentIDs(ctx)
	if err != nil {
		c.deps.Log.Warn("container metrics: list deployments", "err", err)
		return
	}
	sort.Strings(ids)
	c.prune(ids)
	if len(ids) > maxDeployments {
		c.deps.Log.Warn("container metrics: deployment count exceeds cap",
			"cap", maxDeployments, "count", len(ids))
		ids = ids[:maxDeployments]
	}
	samples := make([]apitypes.DeploymentSample, 0, len(ids))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for _, id := range ids {
		wg.Add(1)
		go func(depID string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			s, err := c.sampleDeployment(ctx, depID)
			if err != nil {
				c.deps.Log.Warn("container metrics: sample deployment",
					"deployment_id", depID, "err", err)
				return
			}
			mu.Lock()
			samples = append(samples, s)
			mu.Unlock()
		}(id)
	}
	wg.Wait()
	sort.Slice(samples, func(i, j int) bool { return samples[i].DeploymentID < samples[j].DeploymentID })
	for _, s := range samples {
		c.mu.Lock()
		c.latest[s.DeploymentID] = s
		c.mu.Unlock()
		c.hub.Publish(s)
		c.persist(s)
	}
}

// prune drops the latest and prev entries of deployments that no longer
// exist (deleted deployments must not leak series).
func (c *Collector) prune(ids []string) {
	alive := make(map[string]bool, len(ids))
	for _, id := range ids {
		alive[id] = true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for depID := range c.latest {
		if !alive[depID] {
			delete(c.latest, depID)
		}
	}
	for key := range c.prev {
		if depID := key[:strings.Index(key, "/")]; !alive[depID] {
			delete(c.prev, key)
		}
	}
}

// sampleDeployment samples one deployment's services and disk.
func (c *Collector) sampleDeployment(ctx context.Context, depID string) (apitypes.DeploymentSample, error) {
	containers, err := c.deps.Podman.ListContainers(ctx, map[string]string{deploymentLabel: depID})
	if err != nil {
		return apitypes.DeploymentSample{}, err
	}
	now := c.deps.Clock.Now().UTC().Truncate(time.Second)
	s := apitypes.DeploymentSample{
		DeploymentID: depID,
		Time:         now,
		Services:     make(map[string]apitypes.ServiceSample, len(containers)),
	}
	for _, ci := range containers {
		svc := ci.Labels[serviceLabel]
		if svc == "" {
			continue
		}
		if len(s.Services) >= maxServices {
			c.deps.Log.Warn("container metrics: service count exceeds cap",
				"deployment_id", depID, "cap", maxServices)
			break
		}
		s.Services[svc] = c.sampleService(ctx, depID, svc, ci)
	}
	if used, err := c.deps.Quota.Usage(ctx, depID); err == nil {
		s.Disk.UsedBytes = used
	} else {
		c.deps.Log.Warn("container metrics: quota usage", "deployment_id", depID, "err", err)
	}
	if limit, err := c.deps.DiskLimit.DiskLimit(ctx, depID); err == nil {
		s.Disk.QuotaBytes = limit
	} else {
		c.deps.Log.Warn("container metrics: disk limit", "deployment_id", depID, "err", err)
	}
	return s, nil
}

// sampleService samples one service container. A stopped container
// (podman ErrNotRunning) reports zeros with state "stopped" (guide
// §15.2); any other stats error keeps the container's state and zero
// counters without breaking the other services.
func (c *Collector) sampleService(ctx context.Context, depID, svc string, ci podman.ContainerInfo) apitypes.ServiceSample {
	st, err := c.deps.Podman.Stats(ctx, ci.ID)
	if err != nil {
		if errors.Is(err, podman.ErrNotRunning) {
			return apitypes.ServiceSample{State: "stopped"}
		}
		c.deps.Log.Warn("container metrics: stats",
			"deployment_id", depID, "service", svc, "err", err)
		return apitypes.ServiceSample{State: stateOf(ci.State)}
	}
	out := apitypes.ServiceSample{
		State:            stateOf(ci.State),
		MemoryBytes:      st.MemUsage,
		MemoryLimitBytes: st.MemLimit,
		NetRXBytes:       st.NetRx,
		NetTXBytes:       st.NetTx,
		BlockReadBytes:   st.BlockRead,
		BlockWriteBytes:  st.BlockWrite,
		Pids:             st.PIDs,
		Restarts:         ci.RestartCount,
		OOMKilled:        ci.OOMKilled,
		Health:           ci.Health,
	}
	key := depID + "/" + svc
	c.mu.Lock()
	prev, had := c.prev[key]
	c.prev[key] = prevService{time: st.Time, cpuTotalNanos: st.CPUTotalNanos}
	c.mu.Unlock()
	if had && !prev.time.IsZero() {
		dt := st.Time.Sub(prev.time).Seconds()
		dcpu := st.CPUTotalNanos - prev.cpuTotalNanos
		if dt > 0 && dcpu >= 0 {
			out.CPUPercent = float64(dcpu) / 1e9 / dt * 100
		}
	}
	return out
}

// stateOf maps a podman container state onto the guide's two states.
func stateOf(s string) string {
	if s == "running" {
		return "running"
	}
	return "stopped"
}

// persist queues a sample for the writer, dropping the oldest queued
// sample when the writer lags.
func (c *Collector) persist(s apitypes.DeploymentSample) {
	select {
	case c.persistCh <- s:
	default:
		<-c.persistCh
		c.persistCh <- s
		c.drops.Add(1)
	}
}

// Latest returns the most recent sample of one deployment.
func (c *Collector) Latest(depID string) (apitypes.DeploymentSample, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	s, ok := c.latest[depID]
	return s, ok
}

// All returns the latest sample of every deployment, sorted by id.
func (c *Collector) All() []apitypes.DeploymentSample {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]apitypes.DeploymentSample, 0, len(c.latest))
	for _, s := range c.latest {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DeploymentID < out[j].DeploymentID })
	return out
}

// Subscribe returns a channel of deployment samples as they are
// collected. The buffer is bounded (64); a slow subscriber is closed
// rather than blocking the collector.
func (c *Collector) Subscribe() chan apitypes.DeploymentSample { return c.hub.Subscribe() }

// Unsubscribe stops delivery to a subscriber channel.
func (c *Collector) Unsubscribe(ch chan apitypes.DeploymentSample) { c.hub.Unsubscribe(ch) }

// Drops returns how many samples were dropped because the writer
// lagged (diagnostics).
func (c *Collector) Drops() int64 { return c.drops.Load() }
