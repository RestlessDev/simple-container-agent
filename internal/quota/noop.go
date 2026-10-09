// SPDX-License-Identifier: Apache-2.0

package quota

import (
	"context"
	"log/slog"
	"sync"
)

// Noop is a Manager that does nothing; used by tests and when the quota
// backend is disabled (the mount lacks prjquota and quota.required is
// false). It logs a warning once so a silently unenforced quota is
// visible in the agent log.
type Noop struct {
	once sync.Once
	log  *slog.Logger
}

// NewNoop returns a Manager that does nothing, logging a warning once.
func NewNoop(log *slog.Logger) *Noop {
	return &Noop{log: log}
}

// Supported implements Manager: quotas are not enforced.
func (n *Noop) Supported(context.Context) (bool, string) {
	n.warn()
	return false, "quota backend disabled"
}

// Apply implements Manager.
func (n *Noop) Apply(context.Context, string, []string, int64) error {
	n.warn()
	return nil
}

// EnsureLayerQuota implements Manager.
func (n *Noop) EnsureLayerQuota(context.Context, string, string, int64) error {
	n.warn()
	return nil
}

// EnsureVolumeQuota implements Manager.
func (n *Noop) EnsureVolumeQuota(context.Context, string, string, string, int64) error {
	n.warn()
	return nil
}

// Usage implements Manager.
func (n *Noop) Usage(context.Context, string) (int64, error) {
	n.warn()
	return 0, nil
}

// Remove implements Manager.
func (n *Noop) Remove(context.Context, string) error {
	n.warn()
	return nil
}

// Release implements Manager.
func (n *Noop) Release(context.Context, string) error {
	n.warn()
	return nil
}

func (n *Noop) warn() {
	if n == nil || n.log == nil {
		return
	}
	n.once.Do(func() {
		n.log.Warn("disk quotas not enforced: no quota backend")
	})
}
