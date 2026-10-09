// SPDX-License-Identifier: Apache-2.0

package quota

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/RestlessDev/simple-container-agent/internal/sys"
)

const mnt = "/var/lib/scagent"

func newTestXFS(t *testing.T, f *sys.FakeRunner, st ProjectStore) *XFS {
	t.Helper()
	x := NewXFS(f, st, mnt, 10000)
	return x
}

func TestApply_CreatesProjectAndLimit(t *testing.T) {
	f := sys.NewFakeRunner()
	f.On("xfs_quota").Return(sys.Result{}, nil)
	x := newTestXFS(t, f, NewFakeProjectStore())

	dir := "/var/lib/scagent/volumes/scagent-dep-1-data/_data"
	if err := x.Apply(context.Background(), "dep-1", []string{dir}, 10*1024*1024); err != nil {
		t.Fatal(err)
	}
	want := []sys.Cmd{
		{Name: "xfs_quota", Args: []string{"-x", "-c", "project -s -p " + dir + " 10000", mnt}},
		{Name: "xfs_quota", Args: []string{"-x", "-c", "limit -p bhard=10485760 10000", mnt}},
	}
	if len(f.Calls) != len(want) {
		t.Fatalf("got %d calls, want %d: %+v", len(f.Calls), len(want), f.Calls)
	}
	for i := range want {
		if f.Calls[i].Name != want[i].Name || !eqArgs(f.Calls[i].Args, want[i].Args) {
			t.Errorf("call %d = %q %q, want %q %q", i, f.Calls[i].Name, f.Calls[i].Args, want[i].Name, want[i].Args)
		}
	}
}

func TestApply_Idempotent(t *testing.T) {
	f := sys.NewFakeRunner()
	f.On("xfs_quota").Return(sys.Result{}, nil)
	st := NewFakeProjectStore()
	x := newTestXFS(t, f, st)

	dir := "/var/lib/scagent/volumes/scagent-dep-1-data/_data"
	if err := x.Apply(context.Background(), "dep-1", []string{dir}, 1024); err != nil {
		t.Fatal(err)
	}
	if err := x.Apply(context.Background(), "dep-1", []string{dir}, 1024); err != nil {
		t.Fatal(err)
	}
	if len(f.Calls) != 4 {
		t.Fatalf("got %d calls, want 4 (two per Apply)", len(f.Calls))
	}
	// The project id is reused, not re-allocated.
	if id, found, err := st.GetQuotaProject(context.Background(), "dep-1", dir); err != nil || !found || id != 10000 {
		t.Fatalf("project id = %d, %v, %v; want 10000, true, nil", id, found, err)
	}
}

func TestApply_ChangeLimit(t *testing.T) {
	f := sys.NewFakeRunner()
	f.On("xfs_quota").Return(sys.Result{}, nil)
	x := newTestXFS(t, f, NewFakeProjectStore())

	dir := "/var/lib/scagent/volumes/scagent-dep-1-data/_data"
	if err := x.Apply(context.Background(), "dep-1", []string{dir}, 1024); err != nil {
		t.Fatal(err)
	}
	if err := x.Apply(context.Background(), "dep-1", []string{dir}, 2048); err != nil {
		t.Fatal(err)
	}
	last := f.Calls[len(f.Calls)-1]
	if got := last.Args[2]; got != "limit -p bhard=2048 10000" {
		t.Fatalf("last limit command = %q, want bhard=2048 on project 10000", got)
	}
}

func TestApply_ZeroLimitMeansNoQuota(t *testing.T) {
	f := sys.NewFakeRunner()
	f.On("xfs_quota").Return(sys.Result{}, nil)
	x := newTestXFS(t, f, NewFakeProjectStore())

	dir := "/var/lib/scagent/volumes/scagent-dep-1-data/_data"
	if err := x.Apply(context.Background(), "dep-1", []string{dir}, 0); err != nil {
		t.Fatal(err)
	}
	last := f.Calls[len(f.Calls)-1]
	if got := last.Args[2]; got != "limit -p bhard=0 10000" {
		t.Fatalf("last limit command = %q, want bhard=0 (no quota)", got)
	}
}

func TestApply_ProjectIDsAllocatedFromBase(t *testing.T) {
	f := sys.NewFakeRunner()
	f.On("xfs_quota").Return(sys.Result{}, nil)
	st := NewFakeProjectStore()
	x := newTestXFS(t, f, st)

	dirA := "/var/lib/scagent/volumes/scagent-dep-1-data/_data"
	dirB := "/var/lib/scagent/volumes/scagent-dep-2-data/_data"
	if err := x.Apply(context.Background(), "dep-1", []string{dirA}, 1024); err != nil {
		t.Fatal(err)
	}
	if err := x.Apply(context.Background(), "dep-2", []string{dirB}, 1024); err != nil {
		t.Fatal(err)
	}
	if id, _, _ := st.GetQuotaProject(context.Background(), "dep-1", dirA); id != 10000 {
		t.Fatalf("dep-1 project = %d, want 10000", id)
	}
	if id, _, _ := st.GetQuotaProject(context.Background(), "dep-2", dirB); id != 10001 {
		t.Fatalf("dep-2 project = %d, want 10001", id)
	}
	// Releasing dep-1 frees 10000 for reuse.
	if err := x.Remove(context.Background(), "dep-1"); err != nil {
		t.Fatal(err)
	}
	dirC := "/var/lib/scagent/volumes/scagent-dep-3-data/_data"
	if err := x.Apply(context.Background(), "dep-3", []string{dirC}, 1024); err != nil {
		t.Fatal(err)
	}
	if id, _, _ := st.GetQuotaProject(context.Background(), "dep-3", dirC); id != 10000 {
		t.Fatalf("dep-3 project = %d, want 10000 (reused)", id)
	}
}

func TestApply_DirsWithSpacesAndQuotesRejected(t *testing.T) {
	f := sys.NewFakeRunner()
	f.On("xfs_quota").Return(sys.Result{}, nil)
	x := newTestXFS(t, f, NewFakeProjectStore())

	for _, dir := range []string{"/var/lib/scagent/volumes/a b/_data", "/var/lib/scagent/volumes/a\"b/_data", ""} {
		if err := x.Apply(context.Background(), "dep-1", []string{dir}, 1024); err == nil {
			t.Errorf("Apply(%q) succeeded, want error", dir)
		}
	}
	if len(f.Calls) != 0 {
		t.Fatalf("unsafe dirs must not reach xfs_quota; got %d calls", len(f.Calls))
	}
}

func TestUsage_ParsesReport(t *testing.T) {
	// report -p -b -N: blocks are KiB (1024 bytes); header suppressed by -N.
	fixture := `#0       /                       123456  0      0       00 [--------]
#10000   /var/lib/scagent/volumes/scagent-app-1-data/_data  7890  0  10240  00 [--------]
#10001   /var/lib/scagent/volumes/scagent-app-1-logs/_data   2048  0  5120   00 [--------]
`
	f := sys.NewFakeRunner()
	f.On("xfs_quota", "-x", "-c", "report -p -b -N", mnt).Return(sys.Result{Stdout: []byte(fixture)}, nil)
	st := NewFakeProjectStore()
	ctx := context.Background()
	_ = st.AllocateQuotaProject(ctx, 10000, "app-1", "d1")
	_ = st.AllocateQuotaProject(ctx, 10001, "app-1", "d2")
	x := newTestXFS(t, f, st)

	used, err := x.Usage(ctx, "app-1")
	if err != nil {
		t.Fatal(err)
	}
	if want := int64(7890+2048) * 1024; used != want {
		t.Fatalf("Usage = %d, want %d", used, want)
	}
}

func TestUsage_NoProjectsIsZero(t *testing.T) {
	f := sys.NewFakeRunner()
	x := newTestXFS(t, f, NewFakeProjectStore())
	used, err := x.Usage(context.Background(), "nobody")
	if err != nil {
		t.Fatal(err)
	}
	if used != 0 {
		t.Fatalf("Usage = %d, want 0", used)
	}
	if len(f.Calls) != 0 {
		t.Fatalf("no projects must not run xfs_quota; got %d calls", len(f.Calls))
	}
}

func TestRemove_ClearsLimitAndReleasesID(t *testing.T) {
	f := sys.NewFakeRunner()
	f.On("xfs_quota").Return(sys.Result{}, nil)
	st := NewFakeProjectStore()
	x := newTestXFS(t, f, st)

	dir := "/var/lib/scagent/volumes/scagent-dep-1-data/_data"
	if err := x.Apply(context.Background(), "dep-1", []string{dir}, 1024); err != nil {
		t.Fatal(err)
	}
	if err := x.Remove(context.Background(), "dep-1"); err != nil {
		t.Fatal(err)
	}
	last := f.Calls[len(f.Calls)-1]
	if got := last.Args[2]; got != "limit -p bhard=0 10000" {
		t.Fatalf("clear command = %q, want limit -p bhard=0 10000", got)
	}
	ids, err := st.ListQuotaProjectIDs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 0 {
		t.Fatalf("project ids not released: %v", ids)
	}
}

func TestSupported_DetectsMountOptions(t *testing.T) {
	withPrj := `36 35 98:0 / / rw,noatime - ext4 /dev/root rw,errors=continue
37 36 99:0 / /var/lib/scagent rw,relatime - xfs /dev/vdb rw,prjquota
`
	withoutPrj := `36 35 98:0 / / rw,noatime - ext4 /dev/root rw,errors=continue
37 36 99:0 / /var/lib/scagent rw,relatime - xfs /dev/vdb rw
`
	notMounted := `36 35 98:0 / / rw,noatime - ext4 /dev/root rw,errors=continue
`
	for _, tc := range []struct {
		name string
		fixt string
		ok   bool
		why  string
	}{
		{"with prjquota", withPrj, true, ""},
		{"without prjquota", withoutPrj, false, "lacks prjquota"},
		{"mount not present", notMounted, false, "not found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "mountinfo")
			if err := os.WriteFile(path, []byte(tc.fixt), 0o600); err != nil {
				t.Fatal(err)
			}
			x := NewXFS(sys.NewFakeRunner(), NewFakeProjectStore(), mnt, 10000)
			x.mountinfo = path
			ok, why := x.Supported(context.Background())
			if ok != tc.ok {
				t.Fatalf("Supported = %v, want %v", ok, tc.ok)
			}
			if tc.ok && why != "" {
				t.Fatalf("Supported reason = %q, want empty", why)
			}
			if !tc.ok && !strings.Contains(why, tc.why) {
				t.Fatalf("Supported reason = %q, want it to contain %q", why, tc.why)
			}
		})
	}
}

func TestNoop_LogsOnce(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	n := NewNoop(log)
	ctx := context.Background()
	_ = n.Apply(ctx, "dep-1", []string{"/x"}, 1)
	_ = n.EnsureVolumeQuota(ctx, "dep-1", "stack", "/x", 1)
	_, _ = n.Usage(ctx, "dep-1")
	if got := strings.Count(buf.String(), "disk quotas not enforced"); got != 1 {
		t.Fatalf("warning logged %d times, want 1", got)
	}
}

func eqArgs(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestEnsureVolumeQuota_SharedKeyOneProject(t *testing.T) {
	f := sys.NewFakeRunner()
	f.On("xfs_quota").Return(sys.Result{}, nil)
	x := newTestXFS(t, f, NewFakeProjectStore())
	ctx := context.Background()
	a := mnt + "/containers/volumes/scagent-web-a/_data"
	b := mnt + "/containers/volumes/scagent-web-b/_data"
	c := mnt + "/containers/volumes/scagent-web-pg-data/_data"
	for _, step := range []struct{ key, dir string }{{"stack", a}, {"stack", b}, {"volume:pg-data", c}} {
		if err := x.EnsureVolumeQuota(ctx, "web", step.key, step.dir, 1<<20); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{
		"project -s -p " + a + " 10000", "limit -p bhard=1048576 10000",
		"project -s -p " + b + " 10000", "limit -p bhard=1048576 10000",
		"project -s -p " + c + " 10001", "limit -p bhard=1048576 10001",
	}
	if len(f.Calls) != len(want) {
		t.Fatalf("calls = %+v", f.Calls)
	}
	for i, w := range want {
		if f.Calls[i].Args[2] != w {
			t.Errorf("call %d = %q, want %q", i, f.Calls[i].Args[2], w)
		}
	}
}

func TestEnsureVolumeQuota_RejectsDirOffMount(t *testing.T) {
	f := sys.NewFakeRunner()
	f.On("xfs_quota").Return(sys.Result{}, nil)
	x := newTestXFS(t, f, NewFakeProjectStore())
	for _, dir := range []string{"/var/lib/containers/storage/volumes/v/_data", "/var/lib/scagentx/v"} {
		err := x.EnsureVolumeQuota(context.Background(), "web", "stack", dir, 1)
		if err == nil || !strings.Contains(err.Error(), "not on the quota filesystem") {
			t.Fatalf("%s: err = %v", dir, err)
		}
	}
	if len(f.Calls) != 0 {
		t.Fatalf("xfs_quota ran: %+v", f.Calls)
	}
}

func TestDeploymentProjects_ParsesRealReport(t *testing.T) {
	// Real xfs_quota output without /etc/projid: "#id used soft hard warn grace".
	fixture := "#0          12      0      0  00 [--------]\n" +
		"#10000    20476      0  20480  00 [--------]\n"
	f := sys.NewFakeRunner()
	f.On("xfs_quota", "-x", "-c", "report -p -b -N", mnt).Return(sys.Result{Stdout: []byte(fixture)}, nil)
	f.On("xfs_quota").Return(sys.Result{}, nil)
	x := newTestXFS(t, f, NewFakeProjectStore())
	ctx := context.Background()
	if err := x.EnsureVolumeQuota(ctx, "web", "stack", mnt+"/containers/volumes/v/_data", 20480*1024); err != nil {
		t.Fatal(err)
	}
	ps, err := x.DeploymentProjects(ctx, "web")
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 1 || ps[0].ResourceKey != "stack" || ps[0].UsedBytes != 20476*1024 || ps[0].HardBytes != 20480*1024 {
		t.Fatalf("projects = %+v", ps)
	}
	if used, _ := x.Usage(ctx, "web"); used != 20476*1024 {
		t.Fatalf("usage = %d", used)
	}
}
