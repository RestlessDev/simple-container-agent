// SPDX-License-Identifier: Apache-2.0

package quota

import (
	"context"
)

// Manager enforces per-deployment disk quotas. The engine (task 21) uses
// EnsureLayerQuota/EnsureVolumeQuota/Release; the reconciler (task 31)
// re-applies quotas with Apply every pass. Supported reports whether the
// backend can enforce quotas at all; when it cannot, Apply degrades to a
// warning-only no-op unless the deployment requires quotas.
type Manager interface {
	// Supported reports whether the backend can enforce quotas, with a
	// reason when it cannot (e.g. the mount lacks prjquota).
	Supported(ctx context.Context) (bool, string)
	// Apply sets the quota of one deployment's directories to
	// limitBytes, idempotently. A limit of 0 removes the limit.
	Apply(ctx context.Context, depID string, dirs []string, limitBytes int64) error
	// EnsureLayerQuota sets the writable-layer quota of one service.
	// The XFS backend does not enforce layer quotas (documented
	// limitation) and logs a warning once.
	EnsureLayerQuota(ctx context.Context, projectKey, service string, bytes int64) error
	// EnsureVolumeQuota limits one volume directory (the volume's
	// mountpoint as Podman reports it). Directories of one deployment
	// that pass the same key share one project and one limit: the engine
	// uses "volume:<name>" for a volume with its own quota_bytes and
	// "stack" for the rest (the stack's disk_quota_bytes).
	EnsureVolumeQuota(ctx context.Context, depID, key, dir string, bytes int64) error
	// Usage reports the bytes currently used by a deployment's
	// quota'd directories.
	Usage(ctx context.Context, projectKey string) (int64, error)
	// Remove clears the limits and project mappings of a deployment.
	Remove(ctx context.Context, depID string) error
	// Release drops every quota of the deployment (alias of Remove).
	Release(ctx context.Context, projectKey string) error
}
