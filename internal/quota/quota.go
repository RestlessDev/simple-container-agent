// SPDX-License-Identifier: Apache-2.0

// Package quota is the disk-quota backend interface (task 27 implements
// the xfs-project backend). The engine (task 21) depends only on this
// interface; tests use Noop.
package quota

import (
	"context"
)

// Manager enforces per-deployment disk quotas: a writable-layer quota
// per service and a quota per named volume, released together under the
// deployment's project key.
type Manager interface {
	// EnsureLayerQuota sets the writable-layer quota of one service.
	EnsureLayerQuota(ctx context.Context, projectKey, service string, bytes int64) error
	// EnsureVolumeQuota sets the quota of one named volume.
	EnsureVolumeQuota(ctx context.Context, projectKey, volume string, bytes int64) error
	// Release drops every quota of the deployment.
	Release(ctx context.Context, projectKey string) error
}

// Noop is a Manager that does nothing; used by tests and when the quota
// backend is disabled.
type Noop struct{}

// EnsureLayerQuota implements Manager.
func (Noop) EnsureLayerQuota(context.Context, string, string, int64) error { return nil }

// EnsureVolumeQuota implements Manager.
func (Noop) EnsureVolumeQuota(context.Context, string, string, int64) error { return nil }

// Release implements Manager.
func (Noop) Release(context.Context, string) error { return nil }
