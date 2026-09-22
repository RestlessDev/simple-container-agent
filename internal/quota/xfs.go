// SPDX-License-Identifier: Apache-2.0

package quota

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
)

// ProjectStore persists the project-id allocation (the state store's
// quota_projects table, task 27).
type ProjectStore interface {
	GetQuotaProject(ctx context.Context, depID, resourceKey string) (int, bool, error)
	AllocateQuotaProject(ctx context.Context, projectID int, depID, resourceKey string) error
	ListQuotaProjectIDs(ctx context.Context) ([]int, error)
	ListQuotaProjectsForDeployment(ctx context.Context, depID string) ([]state.QuotaProject, error)
	DeleteQuotaProjectsForDeployment(ctx context.Context, depID string) error
}

// XFS enforces quotas with xfs_quota(8) project quotas on the mount
// point, which must be XFS mounted with the prjquota option (the
// installer, task 42, formats the data disk that way). One project id
// per (deployment, directory) is allocated from base upward and
// persisted in the ProjectStore.
type XFS struct {
	run        sys.Runner
	st         ProjectStore
	mountPoint string
	base       int
	mountinfo  string // path to /proc/self/mountinfo; overridable in tests
	log        *slog.Logger
	layerOnce  sync.Once
}

// NewXFS returns a Manager backed by xfs_quota project quotas on
// mountPoint. Project ids are allocated from base upward and persisted
// in st.
func NewXFS(run sys.Runner, st ProjectStore, mountPoint string, base int) *XFS {
	return &XFS{
		run:        run,
		st:         st,
		mountPoint: mountPoint,
		base:       base,
		mountinfo:  "/proc/self/mountinfo",
	}
}

// Supported implements Manager: it reports whether the mount point is
// XFS mounted with prjquota, by inspecting /proc/self/mountinfo.
func (s *XFS) Supported(ctx context.Context) (bool, string) {
	return s.detectSupported()
}

func (s *XFS) detectSupported() (bool, string) {
	data, err := os.ReadFile(s.mountinfo)
	if err != nil {
		return false, "cannot read " + s.mountinfo + ": " + err.Error()
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		if fields[4] != s.mountPoint {
			continue
		}
		// Super options are the last field, after the " - " separator.
		opts := fields[len(fields)-1]
		if strings.Contains(opts, "prjquota") {
			return true, ""
		}
		return false, "mount " + s.mountPoint + " lacks prjquota"
	}
	return false, "mount point " + s.mountPoint + " not found in mountinfo"
}

// Apply implements Manager: it sets the project id and hard limit of
// each directory, idempotently. A limit of 0 removes the limit.
func (s *XFS) Apply(ctx context.Context, depID string, dirs []string, limitBytes int64) error {
	for _, dir := range dirs {
		if err := s.applyOne(ctx, depID, dir, limitBytes); err != nil {
			return err
		}
	}
	return nil
}

func (s *XFS) applyOne(ctx context.Context, depID, dir string, limitBytes int64) error {
	if err := validateDir(dir); err != nil {
		return err
	}
	id, err := s.projectID(ctx, depID, dir)
	if err != nil {
		return err
	}
	if err := s.runQuota(ctx, fmt.Sprintf("project -s -p %s %d", dir, id)); err != nil {
		return fmt.Errorf("quota: project setup for %s: %w", dir, err)
	}
	if err := s.runQuota(ctx, fmt.Sprintf("limit -p bhard=%d %d", limitBytes, id)); err != nil {
		return fmt.Errorf("quota: limit for %s: %w", dir, err)
	}
	return nil
}

// runQuota runs one xfs_quota -x -c <cmd> <mount> and fails on a
// non-zero exit.
func (s *XFS) runQuota(ctx context.Context, cmd string) error {
	res, err := s.run.Run(ctx, sys.Cmd{Name: "xfs_quota", Args: []string{"-x", "-c", cmd, s.mountPoint}})
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("xfs_quota %q: exit %d: %s", cmd, res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}
	return nil
}

// projectID returns the project id allocated to (depID, resourceKey),
// allocating the smallest free id at or above base when none exists.
func (s *XFS) projectID(ctx context.Context, depID, resourceKey string) (int, error) {
	if id, found, err := s.st.GetQuotaProject(ctx, depID, resourceKey); err != nil {
		return 0, err
	} else if found {
		return id, nil
	}
	for attempt := 0; attempt < 10; attempt++ {
		ids, err := s.st.ListQuotaProjectIDs(ctx)
		if err != nil {
			return 0, err
		}
		id := nextFreeID(ids, s.base)
		err = s.st.AllocateQuotaProject(ctx, id, depID, resourceKey)
		if err == nil {
			return id, nil
		}
		if !errors.Is(err, state.ErrConflict) {
			return 0, err
		}
		// Another caller took the id; retry with a fresh list.
	}
	return 0, fmt.Errorf("quota: could not allocate a project id for %s/%s", depID, resourceKey)
}

// nextFreeID returns the smallest id >= base not present in ids.
func nextFreeID(ids []int, base int) int {
	used := make(map[int]bool, len(ids))
	for _, id := range ids {
		used[id] = true
	}
	for id := base; ; id++ {
		if !used[id] {
			return id
		}
	}
}

// EnsureLayerQuota implements Manager. The XFS backend does not enforce
// writable-layer quotas (documented limitation, task 27 out of scope);
// it logs a warning once and succeeds.
func (s *XFS) EnsureLayerQuota(ctx context.Context, projectKey, service string, bytes int64) error {
	if s.log != nil {
		s.layerOnce.Do(func() {
			s.log.Warn("writable-layer quotas not enforced by the XFS backend (documented limitation)")
		})
	}
	return nil
}

// EnsureVolumeQuota implements Manager: it applies the quota to the
// volume's _data directory. Podman's volume path is <graphroot>/volumes;
// the installer points the graph root at the quota mount point, so the
// directory is <mountPoint>/volumes/<name>/_data.
func (s *XFS) EnsureVolumeQuota(ctx context.Context, projectKey, volume string, bytes int64) error {
	dir := volumeDir(s.mountPoint, "scagent-"+projectKey+"-"+volume)
	return s.Apply(ctx, projectKey, []string{dir}, bytes)
}

// volumeDir returns the _data directory of a Podman volume whose graph
// root is the quota mount point.
func volumeDir(mountPoint, name string) string {
	return filepath.Join(mountPoint, "volumes", name, "_data")
}

// Usage implements Manager: it sums the used bytes of the deployment's
// project ids from `xfs_quota report -p -b -N` (blocks are KiB).
func (s *XFS) Usage(ctx context.Context, depID string) (int64, error) {
	projects, err := s.st.ListQuotaProjectsForDeployment(ctx, depID)
	if err != nil {
		return 0, err
	}
	if len(projects) == 0 {
		return 0, nil
	}
	res, err := s.run.Run(ctx, sys.Cmd{Name: "xfs_quota", Args: []string{"-x", "-c", "report -p -b -N", s.mountPoint}})
	if err != nil {
		return 0, err
	}
	if res.ExitCode != 0 {
		return 0, fmt.Errorf("xfs_quota report: exit %d: %s", res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}
	want := make(map[int]bool, len(projects))
	for _, p := range projects {
		want[p.ProjectID] = true
	}
	var used int64
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || !strings.HasPrefix(fields[0], "#") {
			continue
		}
		id, err := strconv.Atoi(fields[0][1:])
		if err != nil || !want[id] {
			continue
		}
		blocks, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil {
			continue
		}
		used += blocks * 1024
	}
	return used, nil
}

// Remove implements Manager: it clears the limit of every project of the
// deployment and releases the project ids.
func (s *XFS) Remove(ctx context.Context, depID string) error {
	projects, err := s.st.ListQuotaProjectsForDeployment(ctx, depID)
	if err != nil {
		return err
	}
	for _, p := range projects {
		if err := s.runQuota(ctx, fmt.Sprintf("limit -p bhard=0 %d", p.ProjectID)); err != nil {
			return fmt.Errorf("quota: clearing project %d: %w", p.ProjectID, err)
		}
	}
	return s.st.DeleteQuotaProjectsForDeployment(ctx, depID)
}

// Release implements Manager (alias of Remove).
func (s *XFS) Release(ctx context.Context, projectKey string) error {
	return s.Remove(ctx, projectKey)
}

// validateDir rejects directories that would break the single -c
// argument of xfs_quota (spaces, quotes, control characters). The
// backend always uses argv, never a shell.
func validateDir(dir string) error {
	if dir == "" {
		return errors.New("quota: empty directory")
	}
	if strings.ContainsAny(dir, " \t\n\r\"'`$;|&<>") {
		return fmt.Errorf("quota: directory %q contains characters unsafe for xfs_quota", dir)
	}
	return nil
}
