// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/capacity"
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

	last capacity.Pressure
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
	raw, _ := json.Marshal(data)
	if _, err := w.st.AppendEvent(ctx, state.Event{Type: apitypes.EventHostDiskLow, DataJSON: raw}); err != nil {
		w.log.Warn("disk pressure: append event", "err", err)
	}
	w.log.Warn("disk pressure", "level", level)
}
