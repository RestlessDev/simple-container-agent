// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"encoding/json"
	"io/fs"
	"log/slog"
	"path/filepath"
	"strings"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/capacity"
	"github.com/RestlessDev/simple-container-agent/internal/quota"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// diskWatcher implements the observable half of disk-pressure protection
// (guide §14.4): when free disk drops below disk.low_free_percent it
// emits host.disk_low (once per episode) and prunes unused images to
// recover space. Admission refuses new deployments and starts with
// 409 host_disk_low independently (the capacity ledger checks on every
// request).
type diskWatcher struct {
	ledger interface {
		DiskPressure(context.Context) (capacity.Pressure, error)
	}
	probe  capacity.DiskProbe
	pruner interface {
		PruneImages(context.Context) (int64, error)
	}
	st       *state.Store
	clk      sys.Clock
	log      *slog.Logger
	interval time.Duration

	// stopLargest is disk.pressure_policy = "stop_largest": on entering
	// critical pressure, stop the running deployment using the most disk.
	stopLargest bool
	stopper     interface {
		Stop(ctx context.Context, id, service string, timeoutS int) (apitypes.Operation, error)
	}
	// sizer returns the disk a deployment uses (quota usage, or the size
	// of its volumes when quotas are unavailable).
	sizer func(ctx context.Context, depID string) (int64, error)

	// quotas reports per-project usage for quota.exceeded (nil when the
	// quota backend cannot).
	quotas interface {
		DeploymentProjects(ctx context.Context, depID string) ([]quota.ProjectUsage, error)
	}

	last    capacity.Pressure
	flagged map[string]bool // depID/resourceKey currently at its quota
}

// Run checks every interval (default 30 s) until ctx ends.
func (w *diskWatcher) Run(ctx context.Context) {
	iv := w.interval
	if iv <= 0 {
		iv = 30 * time.Second
	}
	for {
		w.check(ctx)
		select {
		case <-ctx.Done():
			return
		case <-w.clk.After(iv):
		}
	}
}

// check performs one observation.
func (w *diskWatcher) check(ctx context.Context) {
	w.checkPressure(ctx)
	w.checkQuotas(ctx)
}

// checkPressure handles host disk pressure.
func (w *diskWatcher) checkPressure(ctx context.Context) {
	p, err := w.ledger.DiskPressure(ctx)
	if err != nil {
		return // probe errors already fail admission closed
	}
	prev := w.last
	w.last = p
	if p == capacity.PressureNone || p <= prev {
		return
	}
	level := "low"
	if p == capacity.PressureCritical {
		level = "critical"
	}
	data := map[string]any{"level": level}
	if pct, err := w.probe.FreePercent(ctx); err == nil {
		data["free_percent"] = pct
	}
	if w.pruner != nil {
		if freed, err := w.pruner.PruneImages(ctx); err == nil {
			data["pruned_image_bytes"] = freed
		} else {
			w.log.Warn("disk pressure: image prune failed", "err", err)
		}
	}
	if p == capacity.PressureCritical && w.stopLargest {
		if again, err := w.ledger.DiskPressure(ctx); err == nil && again == capacity.PressureCritical {
			if id := w.stopLargestDeployment(ctx); id != "" {
				data["stopped_deployment_id"] = id
			}
		}
	}
	raw, _ := json.Marshal(data)
	if _, err := w.st.AppendEvent(ctx, state.Event{Type: apitypes.EventHostDiskLow, DataJSON: raw}); err != nil {
		w.log.Warn("disk pressure: append event", "err", err)
	}
	w.log.Warn("disk pressure", "level", level)
}

// stopLargestDeployment stops the running deployment that uses the most
// disk (disk.pressure_policy "stop_largest", once per critical episode;
// stopping halts growth, the volumes stay). It returns the id stopped.
func (w *diskWatcher) stopLargestDeployment(ctx context.Context) string {
	if w.stopper == nil || w.sizer == nil {
		return ""
	}
	deps, err := w.st.ListDeployments(ctx, state.DeploymentFilter{Desired: apitypes.StateRunning})
	if err != nil {
		w.log.Warn("disk pressure: list deployments", "err", err)
		return ""
	}
	best, bestSize := "", int64(-1)
	for _, d := range deps {
		n, err := w.sizer(ctx, d.ID)
		if err != nil {
			continue
		}
		if n > bestSize || (n == bestSize && d.ID < best) {
			best, bestSize = d.ID, n
		}
	}
	if best == "" {
		return ""
	}
	if _, err := w.stopper.Stop(ctx, best, "", 0); err != nil {
		w.log.Error("disk pressure: stop_largest", "deployment", best, "err", err)
		return ""
	}
	w.log.Warn("disk pressure critical: stopped the largest deployment", "deployment", best, "bytes", bestSize)
	return best
}

// quotaFullPct and quotaRearmPct bound one quota.exceeded episode: the
// event fires when a project's usage reaches 99 % of its hard limit (XFS
// refuses the write that would cross it) and re-arms below 90 %.
const (
	quotaFullPct  = 99
	quotaRearmPct = 90
)

// checkQuotas emits quota.exceeded once per episode for every volume
// project (a volume's own quota_bytes, or the shared stack quota) that
// reached its limit.
func (w *diskWatcher) checkQuotas(ctx context.Context) {
	if w.quotas == nil {
		return
	}
	if w.flagged == nil {
		w.flagged = map[string]bool{}
	}
	deps, err := w.st.ListDeployments(ctx, state.DeploymentFilter{})
	if err != nil {
		return
	}
	seen := map[string]bool{}
	for _, d := range deps {
		ps, err := w.quotas.DeploymentProjects(ctx, d.ID)
		if err != nil {
			continue
		}
		for _, p := range ps {
			if p.HardBytes <= 0 {
				continue
			}
			key := d.ID + "/" + p.ResourceKey
			seen[key] = true
			pct := p.UsedBytes * 100 / p.HardBytes
			if pct < quotaRearmPct {
				delete(w.flagged, key)
				continue
			}
			if pct < quotaFullPct || w.flagged[key] {
				continue
			}
			w.flagged[key] = true
			data := map[string]any{"used_bytes": p.UsedBytes, "quota_bytes": p.HardBytes}
			switch {
			case p.ResourceKey == "stack":
				data["scope"] = "stack"
			case strings.HasPrefix(p.ResourceKey, "volume:"):
				data["scope"] = "volume"
				data["volume"] = strings.TrimPrefix(p.ResourceKey, "volume:")
			default:
				data["scope"] = "volume"
			}
			raw, _ := json.Marshal(data)
			if _, err := w.st.AppendEvent(ctx, state.Event{Type: apitypes.EventQuotaExceeded, DeploymentID: d.ID, DataJSON: raw}); err != nil {
				w.log.Warn("quota: append event", "err", err)
			}
		}
	}
	for k := range w.flagged {
		if !seen[k] {
			delete(w.flagged, k)
		}
	}
}

// xfsReporter reports quota projects only while the backend enforces
// quotas (no xfs_quota calls on a host without prjquota).
type xfsReporter struct{ x *quota.XFS }

func (r xfsReporter) DeploymentProjects(ctx context.Context, depID string) ([]quota.ProjectUsage, error) {
	if ok, _ := r.x.Supported(ctx); !ok {
		return nil, nil
	}
	return r.x.DeploymentProjects(ctx, depID)
}

func quotaReporter(x *quota.XFS) xfsReporter { return xfsReporter{x: x} }

// deploymentSizer measures a deployment's disk use for stop_largest: the
// quota usage when quotas are enforced, else the bytes under its volume
// directories.
func deploymentSizer(x *quota.XFS, mounts interface {
	VolumeMounts(ctx context.Context, depID string) (map[string]string, error)
}) func(context.Context, string) (int64, error) {
	return func(ctx context.Context, depID string) (int64, error) {
		if ok, _ := x.Supported(ctx); ok {
			if n, err := x.Usage(ctx, depID); err == nil && n > 0 {
				return n, nil
			}
		}
		dirs, err := mounts.VolumeMounts(ctx, depID)
		if err != nil {
			return 0, err
		}
		var total int64
		for _, dir := range dirs {
			_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
				if err != nil {
					return nil
				}
				if d.Type().IsRegular() {
					if info, err := d.Info(); err == nil {
						total += info.Size()
					}
				}
				return nil
			})
		}
		return total, nil
	}
}
