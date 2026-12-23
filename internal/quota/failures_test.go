// SPDX-License-Identifier: Apache-2.0

package quota

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
)

// brokenStore is a ProjectStore of which one call fails.
type brokenStore struct {
	ProjectStore
	get, ids, allocate, list error
}

func (b *brokenStore) GetQuotaProject(ctx context.Context, dep, key string) (int, bool, error) {
	if b.get != nil {
		return 0, false, b.get
	}
	return b.ProjectStore.GetQuotaProject(ctx, dep, key)
}

func (b *brokenStore) ListQuotaProjectIDs(ctx context.Context) ([]int, error) {
	if b.ids != nil {
		return nil, b.ids
	}
	return b.ProjectStore.ListQuotaProjectIDs(ctx)
}

func (b *brokenStore) AllocateQuotaProject(ctx context.Context, id int, dep, key string) error {
	if b.allocate != nil {
		return b.allocate
	}
	return b.ProjectStore.AllocateQuotaProject(ctx, id, dep, key)
}

func (b *brokenStore) ListQuotaProjectsForDeployment(ctx context.Context, dep string) ([]state.QuotaProject, error) {
	if b.list != nil {
		return nil, b.list
	}
	return b.ProjectStore.ListQuotaProjectsForDeployment(ctx, dep)
}

func TestXFS_DatabaseFailures(t *testing.T) {
	broken := errors.New("database closed")
	ctx := context.Background()
	for name, st := range map[string]*brokenStore{
		"get": {get: broken}, "ids": {ids: broken}, "allocate": {allocate: broken}, "always taken": {allocate: state.ErrConflict},
	} {
		st.ProjectStore = NewFakeProjectStore()
		x := newTestXFS(t, sys.NewFakeRunner(), st)
		if err := x.Apply(ctx, "app", []string{mnt + "/a"}, 1); err == nil {
			t.Errorf("%s: Apply: no error", name)
		}
		if err := x.EnsureVolumeQuota(ctx, "app", "volume:a", mnt+"/a", 1); err == nil {
			t.Errorf("%s: EnsureVolumeQuota: no error", name)
		}
	}
	x := newTestXFS(t, sys.NewFakeRunner(), &brokenStore{ProjectStore: NewFakeProjectStore(), list: broken})
	if _, err := x.Usage(ctx, "app"); !errors.Is(err, broken) {
		t.Errorf("Usage: %v", err)
	}
	if err := x.Release(ctx, "app"); !errors.Is(err, broken) {
		t.Errorf("Release: %v", err)
	}
}

// A limit that xfs_quota refuses is an error, not an unlimited volume.
func TestXFS_CommandFailures(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		res sys.Result
		err error
	}{"cannot run": {err: errors.New("no xfs_quota")}, "refused": {res: sys.Result{ExitCode: 1, Stderr: []byte("no permission")}}} {
		for _, step := range []string{"project", "limit"} {
			run := sys.NewFakeRunner()
			if step == "limit" {
				run.On("xfs_quota", "-x", "-c", "project -s -p "+mnt+"/a 10000").Return(sys.Result{}, nil)
			}
			run.On("xfs_quota").Return(c.res, c.err)
			x := newTestXFS(t, run, NewFakeProjectStore())
			if err := x.Apply(ctx, "app", []string{mnt + "/a"}, 1); err == nil {
				t.Errorf("%s, %s: Apply: no error", name, step)
			}
			if err := x.EnsureVolumeQuota(ctx, "app", mnt+"/a", mnt+"/a", 1); err == nil {
				t.Errorf("%s, %s: EnsureVolumeQuota: no error", name, step)
			}
			if _, err := x.Usage(ctx, "app"); err == nil {
				t.Errorf("%s: Usage: no error", name)
			}
			// The project ids stay, so that a later try clears the limits.
			if err := x.Remove(ctx, "app"); err == nil {
				t.Errorf("%s: Remove: no error", name)
			}
			if ps, _ := x.st.ListQuotaProjectsForDeployment(ctx, "app"); len(ps) != 1 {
				t.Errorf("%s: projects after a failed removal = %v", name, ps)
			}
		}
	}
	x := newTestXFS(t, sys.NewFakeRunner(), NewFakeProjectStore())
	if err := x.EnsureVolumeQuota(ctx, "app", "k", "", 1); err == nil {
		t.Error("no directory: no error")
	}
	x.log = slog.New(slog.DiscardHandler)
	if err := x.EnsureLayerQuota(ctx, "app", "web", 1); err != nil {
		t.Error(err)
	}
	x.mountinfo = filepath.Join(t.TempDir(), "missing")
	if ok, why := x.Supported(ctx); ok || why == "" {
		t.Errorf("without mountinfo: %v, %q", ok, why)
	}
}

func TestReport_SkipsOtherLines(t *testing.T) {
	run := sys.NewFakeRunner()
	run.On("xfs_quota").Return(sys.Result{Stdout: []byte("header line\n#x 1 2 3\n#7 1\n#8 /name 1 0 4 00\n")}, nil)
	got, err := newTestXFS(t, run, NewFakeProjectStore()).report(context.Background())
	if err != nil || len(got) != 1 || got[8] != [2]int64{1024, 4096} {
		t.Errorf("report = %v, %v", got, err)
	}
}

func TestNoop_AcceptsEverything(t *testing.T) {
	n, ctx := NewNoop(nil), context.Background()
	used, err := n.Usage(ctx, "a")
	if used != 0 || errors.Join(err, n.Apply(ctx, "a", nil, 1), n.EnsureLayerQuota(ctx, "a", "s", 1),
		n.EnsureVolumeQuota(ctx, "a", "k", "d", 1), n.Remove(ctx, "a"), n.Release(ctx, "a")) != nil {
		t.Error("the disabled backend failed")
	}
	if ok, why := n.Supported(ctx); ok || why == "" {
		t.Errorf("Supported = %v, %q", ok, why)
	}
}
