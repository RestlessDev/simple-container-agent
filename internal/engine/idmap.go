// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"os"
	"path/filepath"

	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/internal/state"
)

// Per-deployment user-namespace ID maps (SPEC-AMENDMENTS A1). Every
// deployment gets one block of the host UID/GID space, allocated by the
// state store (deployments.idmap_index): host_base = 1_000_000 +
// index*65536, size 65536. The map is passed to every service's
// container (userns=private + idmappings), so services in one stack
// share a range, different stacks never overlap, and backups can
// normalize ownership to container-relative uids (task 43/45).
const (
	idMapHostBase = 1_000_000
	idMapSize     = 65536
)

// HostBaseForIndex returns the host UID that container root (uid 0)
// maps to for the deployment with the given idmap index. Negative
// indexes map to no shift (0).
func HostBaseForIndex(idx int) int {
	if idx < 0 {
		return 0
	}
	return idMapHostBase + idx*idMapSize
}

// IDMapForIndex returns the IDMap for a deployment's allocated index,
// or the zero map (no user-namespace shift) for a negative index.
func IDMapForIndex(idx int) podman.IDMap {
	if idx < 0 {
		return podman.IDMap{}
	}
	return podman.IDMap{HostBase: HostBaseForIndex(idx), Size: idMapSize}
}

// IDMapFor returns the IDMap of a stored deployment: its first block's
// base, sized by the number of blocks it owns.
func IDMapFor(d state.Deployment) podman.IDMap {
	m := IDMapForIndex(d.IDMapIndex)
	if m.Size > 0 {
		m.Size = idMapSize * max(d.IDMapBlocks, 1)
	}
	return m
}

// deployIDMap returns the stored idmap of the deployment (zero when
// the row is missing or has no index yet). The run carries the idmap
// from persist; this read covers the lifecycle/patch/reconcile paths
// that rebuild a plan from the stored row.
func (e *Engine) deployIDMap(ctx context.Context, depID string) podman.IDMap {
	dep, err := e.deps.Store.GetDeployment(ctx, depID)
	if err != nil {
		return podman.IDMap{}
	}
	return IDMapFor(dep)
}

// chownVolumeData gives the volume's backing directory to the
// deployment's host user-namespace base, so the container's root user
// (which the userns maps to host_base) can write to it (task 22, A1).
// The podman volume mountpoint's data directory may not exist yet; in
// that case the mountpoint itself is chowned and the first mount
// inherits it. Non-root invocations are a no-op (the volume keeps
// root ownership; only the VM's root-driven integration proves the
// ownership story end to end).
func chownVolumeData(mountpoint string, hostBase int) error {
	if hostBase <= 0 || os.Geteuid() != 0 {
		return nil
	}
	target := filepath.Join(mountpoint, "_data")
	if info, err := os.Stat(target); err != nil || !info.IsDir() {
		target = mountpoint
	}
	if err := os.Chown(target, hostBase, hostBase); err != nil {
		return err
	}
	return nil
}
