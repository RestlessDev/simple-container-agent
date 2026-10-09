// SPDX-License-Identifier: Apache-2.0

//go:build integration

// TestMigrationAcrossIDMaps is the task-45 VM integration test: a
// deployment on idmap slot 0 (host base 1_000_000) is backed up with
// consistency:stop and restored as a NEW deployment (slot 1, host base
// 1_065_536) on the same machine. Idmapped storage means the files land
// on disk owned by the new slot, and the restored container sees the
// plain container uids (0 / 1000) again.
//
// Run with dev/vm-test.sh integration (rootful podman on the unix
// socket, root in the VM).
package backup_test

import (
	"bytes"
	"context"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/backup"
	"github.com/RestlessDev/simple-container-agent/internal/backup/archive"
	"github.com/RestlessDev/simple-container-agent/internal/capacity"
	"github.com/RestlessDev/simple-container-agent/internal/config"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/atrest"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/seal"
	"github.com/RestlessDev/simple-container-agent/internal/engine"
	"github.com/RestlessDev/simple-container-agent/internal/ops"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	podmanhttp "github.com/RestlessDev/simple-container-agent/internal/podman/http"
	"github.com/RestlessDev/simple-container-agent/internal/ports"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// migCompose writes one root-owned file and one uid-1000-owned file
// into the named volume at container start and then idles. The alpine
// image is already local in the dev VM (no pull needed).
const migCompose = `services:
  writer:
    image: docker.io/library/alpine:3.20
    command: ["sh", "-c", "echo root-ok > /data/root.txt && touch /data/user1000.txt && chown 1000:1000 /data/user1000.txt && sleep 600"]
    ports:
      - "8080"
    volumes:
      - data:/data
volumes:
  data: {}
`

// miniS3 is an in-process S3 stub (single/multipart-free object store)
// standing in for MinIO on the host (guide §16.1 "MinIO/fake S3").
type miniS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
}

func newMiniS3() (*miniS3, *httptest.Server) {
	f := &miniS3{objects: map[string][]byte{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.URL.Path, "/")
		key = strings.TrimPrefix(key, "test-bucket/")
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.Method {
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			f.objects[key] = body
			w.WriteHeader(200)
		case http.MethodGet:
			obj, ok := f.objects[key]
			if !ok {
				w.WriteHeader(404)
				return
			}
			w.WriteHeader(200)
			_, _ = w.Write(obj)
		case http.MethodHead:
			if _, ok := f.objects[key]; !ok {
				w.WriteHeader(404)
			} else {
				w.WriteHeader(200)
			}
		case http.MethodDelete:
			delete(f.objects, key)
			w.WriteHeader(204)
		default:
			w.WriteHeader(405)
		}
	}))
	return f, srv
}

func pub32(b byte) [32]byte {
	var out [32]byte
	for i := range out {
		out[i] = b
	}
	return out
}

// memTargetStore holds one backup target.
type memTargetStore struct {
	targets map[string]backup.Target
}

func (m *memTargetStore) Get(ctx context.Context, name string) (backup.Target, error) {
	tt, ok := m.targets[name]
	if !ok {
		return backup.Target{}, io.ErrUnexpectedEOF
	}
	return tt, nil
}

func (m *memTargetStore) All(ctx context.Context) ([]backup.Target, error) {
	out := make([]backup.Target, 0, len(m.targets))
	for _, t := range m.targets {
		out = append(out, t)
	}
	return out, nil
}

type migQuota struct{}

func (migQuota) Supported(context.Context) (bool, string) { return true, "" }
func (migQuota) Apply(context.Context, string, []string, int64) error {
	return nil
}
func (migQuota) EnsureLayerQuota(context.Context, string, string, int64) error {
	return nil
}
func (migQuota) EnsureVolumeQuota(context.Context, string, string, string, int64) error {
	return nil
}
func (migQuota) Usage(context.Context, string) (int64, error) { return 0, nil }
func (migQuota) Remove(context.Context, string) error         { return nil }
func (migQuota) Release(context.Context, string) error        { return nil }

type migFirewall struct{}

func (migFirewall) Apply(context.Context) error { return nil }

type migFreeProbe struct{}

func (migFreeProbe) Free(proto string, port int) bool { return true }

type migDiskProbe struct{ pct float64 }

func (d migDiskProbe) FreePercent(context.Context) (float64, error) { return d.pct, nil }

type migSeal struct{ priv []byte }

func (s migSeal) Open(sv apitypes.SealedValue, aad []byte) ([]byte, error) {
	return seal.Open(s.priv, sv, aad)
}

// migEnv is a real-engine environment: real podman over the unix
// socket, a temp state store, and no-op fakes for the backend seams
// that are not under test (quota, firewall, probes).
type migEnv struct {
	e        *engine.Engine
	st       *state.Store
	client   podman.Client
	hostBase func(ctx context.Context, depID string) int
}

func newMigEnv(t *testing.T) *migEnv {
	t.Helper()
	if _, err := os.Stat("/run/podman/podman.sock"); err != nil {
		t.Skipf("podman socket not available: %v", err)
	}
	clk := sys.RealClock{}
	st := testutil.TempStoreClock(t, clk)
	client := podmanhttp.New(podmanhttp.Config{})
	pub, priv, err := seal.GenerateKeyPair(rand.New(rand.NewSource(2)))
	if err != nil {
		t.Fatalf("generate keypair: %v", err)
	}
	var boxKey [32]byte
	for i := range boxKey {
		boxKey[i] = byte(i + 1)
	}
	box := atrest.NewBox(boxKey)
	rnd := rand.New(rand.NewSource(1))
	cfg := config.Default()
	allocs := ports.New(st, ports.DefaultRange(), cfg.Policy().ReservedPorts, migFreeProbe{}, rnd)
	ledger := capacity.New(st, capacity.Host{MemoryBytes: 8 << 30, CPUs: 4, DiskBytes: 100 << 30, PortsTotal: 20000},
		capacity.Config{
			ReserveMemoryBytes:   512 << 20,
			ReserveDiskPercent:   10,
			ReserveCPUMillicores: 1000,
			OvercommitCPU:        4.0,
			OvercommitMemory:     1.0,
			OvercommitDisk:       1.0,
			MaxDeployments:       50,
			DefaultMemoryBytes:   512 << 20,
			DiskLowPercent:       10,
			DiskCriticalPercent:  3,
		}, migDiskProbe{pct: 50})
	e := engine.New(engine.Deps{
		Store: st, Podman: client, Ops: &ops.Service{Store: st, Clock: clk, Rand: rnd},
		Ports: allocs, Cap: ledger, Sealer: migSeal{priv: priv}, AtRest: box,
		Clock: clk, Rand: rnd, Cfg: cfg, Quota: migQuota{}, Firewall: migFirewall{},
		EncPub: pub,
	})
	t.Cleanup(func() { e.Shutdown(context.Background()) })
	return &migEnv{
		e:      e,
		st:     st,
		client: client,
		hostBase: func(ctx context.Context, depID string) int {
			dep, err := st.GetDeployment(ctx, depID)
			if err != nil {
				t.Fatalf("GetDeployment(%s): %v", depID, err)
			}
			return engine.HostBaseForIndex(dep.IDMapIndex)
		},
	}
}

// pruneMigLeftovers removes podman resources the test's own namespace
// (scagent-mig-*) from interrupted runs, so a rerun starts clean. The
// state store is temp and starts empty every run.
func pruneMigLeftovers(t *testing.T, env *migEnv) {
	t.Helper()
	ctx := context.Background()
	cons, err := env.client.ListContainers(ctx, map[string]string{"scagent.deployment": "mig-src"})
	if err == nil {
		for _, c := range cons {
			_ = env.client.RemoveContainer(ctx, c.ID, true)
		}
	}
	cons, err = env.client.ListContainers(ctx, map[string]string{"scagent.deployment": "mig-new"})
	if err == nil {
		for _, c := range cons {
			_ = env.client.RemoveContainer(ctx, c.ID, true)
		}
	}
	for _, name := range []string{"scagent-mig-src-data", "scagent-mig-new-data"} {
		_ = env.client.RemoveVolume(ctx, name, true)
	}
	for _, name := range []string{"scagent-mig-src-default", "scagent-mig-new-default"} {
		_ = env.client.RemoveNetwork(ctx, name)
	}
}

// migDeployReq builds a create request for depID from the writer
// compose, with an http port published into the default group (the
// restore asserts the new deployment got FRESH ports).
func migDeployReq(depID string) (apitypes.DeploymentRequest, error) {
	groups := []string{"default"}
	req := apitypes.DeploymentRequest{
		DeploymentID: depID,
		Compose:      migCompose,
		Services: map[string]apitypes.ServiceOverlay{
			"writer": {
				Ports: []apitypes.PortSpec{
					{ContainerPort: 8080, Protocol: "tcp", Kind: "http", Hostnames: []string{"mig.example.test"}, Groups: &groups},
				},
			},
		},
		Hostnames: []string{"mig.example.test"},
	}
	return req, nil
}

// migWaitOp polls the operation row until it leaves running.
func (env *migEnv) migWaitOp(t *testing.T, opID string) state.Operation {
	t.Helper()
	deadline := time.Now().Add(3 * time.Minute)
	for time.Now().Before(deadline) {
		op, err := env.st.GetOperation(context.Background(), opID)
		if err != nil {
			t.Fatalf("GetOperation(%s): %v", opID, err)
		}
		if op.State == apitypes.OpSucceeded || op.State == apitypes.OpFailed {
			return op
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("operation %s did not finish (still running)", opID)
	return state.Operation{}
}

// migRemove deletes a deployment and waits for the op, leaving no
// containers behind.
func (env *migEnv) migRemove(t *testing.T, depID string) {
	t.Helper()
	op, err := env.e.Delete(context.Background(), depID, engine.DeleteOptions{PurgeVolumes: true})
	if err != nil {
		t.Fatalf("delete %s: %v", depID, err)
	}
	done := env.migWaitOp(t, op.ID)
	if done.State != apitypes.OpSucceeded {
		t.Fatalf("delete %s op %s: error=%s progress=%s", depID, done.State, done.ErrorJSON, done.ProgressJSON)
	}
	vols, err := env.client.ListVolumes(context.Background())
	if err == nil {
		for _, v := range vols {
			if v.Labels["scagent.deployment"] == depID {
				t.Fatalf("delete %s left volume %s behind", depID, v.Name)
			}
		}
	}
}

// migVolumeDir resolves the on-disk data dir of one deployment's
// "data" volume.
func (env *migEnv) migVolumeDir(t *testing.T, ctx context.Context, depID string) string {
	t.Helper()
	mounts, err := env.e.VolumeMounts(ctx, depID)
	if err != nil {
		t.Fatalf("VolumeMounts(%s): %v", depID, err)
	}
	mnt, ok := mounts["data"]
	if !ok {
		t.Fatalf("volume mounts of %s = %v, want data", depID, mounts)
	}
	return mnt
}

// migFileUID returns the uid of a path on disk.
func migFileUID(t *testing.T, path string) int {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("lstat %s: %v", path, err)
	}
	return int(info.Sys().(*syscall.Stat_t).Uid)
}

// migWaitFile polls until path exists (container start + command).
func migWaitFile(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Lstat(path); err == nil {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("file %s never appeared on disk", path)
}

// migOps adapts the real engine to backup.DeploymentOps with the same
// ownership normalization the production wiring uses (task 45: archive
// container-relative uids, -host_base).
type migOps struct {
	env *migEnv
	t   *testing.T
}

func (o migOps) StopWholeStack(ctx context.Context, depID string) (bool, error) {
	dep, err := o.env.st.GetDeployment(ctx, depID)
	if err != nil {
		return false, err
	}
	if dep.State != apitypes.StateRunning {
		return false, nil
	}
	op, err := o.env.e.Stop(ctx, depID, "", 0)
	if err != nil {
		return false, err
	}
	o.env.migWaitOp(o.t, op.ID)
	return true, nil
}

func (o migOps) StartWholeStack(ctx context.Context, depID string) error {
	dep, err := o.env.st.GetDeployment(ctx, depID)
	if err != nil {
		return err
	}
	if dep.State == apitypes.StateRunning {
		return nil
	}
	op, err := o.env.e.Start(ctx, depID, "")
	if err != nil {
		return err
	}
	o.env.migWaitOp(o.t, op.ID)
	return nil
}

func (o migOps) VolumeReaders(ctx context.Context, depID string) ([]backup.VolumeReader, error) {
	vols, err := o.env.e.VolumeMounts(ctx, depID)
	if err != nil {
		return nil, err
	}
	offset := 0
	if dep, err := o.env.st.GetDeployment(ctx, depID); err == nil {
		offset = engine.HostBaseForIndex(dep.IDMapIndex)
	}
	out := make([]backup.VolumeReader, 0, len(vols))
	for base, mnt := range vols {
		dir := mnt
		out = append(out, backup.VolumeReader{
			Name: base,
			Open: func(ctx context.Context) (io.ReadCloser, error) {
				pr, pw := io.Pipe()
				go func() {
					err := archive.TarVolume(ctx, dir, pw, archive.TarOptions{UIDOffset: -offset, GIDOffset: -offset})
					_ = pw.CloseWithError(err)
				}()
				return pr, nil
			},
		})
	}
	return out, nil
}

func TestMigrationAcrossIDMaps(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("userns file-ownership assertions need root")
	}
	env := newMigEnv(t)
	ctx := context.Background()
	pruneMigLeftovers(t, env) // the agent and failed runs may have left scagent-mig-* resources

	// 1. Source deployment on idmap slot 0 (host base 1_000_000).
	req, err := migDeployReq("mig-src")
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	op, err := env.e.Create(ctx, req)
	if err != nil {
		t.Fatalf("create mig-src: %v", err)
	}
	done := env.migWaitOp(t, op.ID)
	if done.State != apitypes.OpSucceeded {
		t.Fatalf("create mig-src op %s: error=%s progress=%s", done.State, done.ErrorJSON, done.ProgressJSON)
	}
	if got, want := env.hostBase(ctx, "mig-src"), 1_000_000; got != want {
		t.Fatalf("mig-src host base = %d, want %d (idmap slot 0)", got, want)
	}

	// 2. The start command wrote the files with container uids 0/1000.
	srcVol := env.migVolumeDir(t, ctx, "mig-src")
	migWaitFile(t, filepath.Join(srcVol, "root.txt"))
	if uid := migFileUID(t, filepath.Join(srcVol, "root.txt")); uid != 1_000_000 {
		t.Fatalf("root.txt on disk uid = %d, want %d (container root on slot 0)", uid, 1_000_000)
	}
	if uid := migFileUID(t, filepath.Join(srcVol, "user1000.txt")); uid != 1_001_000 {
		t.Fatalf("user1000.txt on disk uid = %d, want %d (container uid 1000 on slot 0)", uid, 1_001_000)
	}

	// 3. Backup with consistency:stop to the in-process fake S3.
	_, srv := newMiniS3()
	defer srv.Close()
	stores := &memTargetStore{targets: map[string]backup.Target{
		"b2": {
			Name: "b2", Endpoint: srv.URL, Region: "us-east-1", Bucket: "test-bucket",
			Prefix: "prod", PathStyle: true,
		},
	}}
	o := &backup.Orchestrator{
		Targets:       stores,
		Deployment:    migOps{env: env, t: t},
		AllowInsecure: true, StagingDir: t.TempDir(),
		DataKeyRand: bytes.NewReader(bytes.Repeat([]byte{7}, 400)),
		ResolveCredentials: func(ctx context.Context, name string) (backup.Credentials, error) {
			return backup.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}, nil
		},
		Spec:   func(ctx context.Context, depID string) ([]byte, error) { return env.e.BackupSpec(ctx, depID) },
		Secret: func(ctx context.Context, depID string) ([]byte, error) { return env.e.BackupSecrets(ctx, depID) },
	}
	res, err := o.RunToBackup(ctx, backup.BackupRequest{
		DeploymentID: "mig-src", Target: "b2", Consistency: "stop",
		Recipients: []archive.Recipient{{KeyID: "mig-src", Pub: pub32(1)}},
	})
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	dk, err := archive.NewDataKey(bytes.NewReader(bytes.Repeat([]byte{7}, 400)))
	if err != nil {
		t.Fatalf("data key: %v", err)
	}

	// 4. Restore as a NEW deployment (slot 1, host base 1_065_536).
	r := backup.NewRestorer(engine.NewRestoreEngine(env.e))
	r.Store = stores
	r.ResolveCredentials = func(ctx context.Context, name string) (backup.Credentials, error) {
		return backup.Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}, nil
	}
	r.AllowInsecureEndpoint = true
	newDep, err := r.Restore(ctx, backup.RestoreRequest{
		DeploymentID: "mig-new", SourceDeploymentID: "mig-src",
		Target: "b2", BackupID: res.BackupID, DataKey: dk, Start: true,
	}, &apitypes.RestoreOverrides{})
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	if newDep.State != apitypes.StateRunning {
		t.Fatalf("restored deployment state = %s, want running", newDep.State)
	}
	if got, want := env.hostBase(ctx, "mig-new"), 1_065_536; got != want {
		t.Fatalf("mig-new host base = %d, want %d (idmap slot 1)", got, want)
	}
	srcDep, err := env.st.GetDeployment(ctx, "mig-src")
	if err != nil {
		t.Fatalf("GetDeployment(mig-src): %v", err)
	}
	newRow, err := env.st.GetDeployment(ctx, "mig-new")
	if err != nil {
		t.Fatalf("GetDeployment(mig-new): %v", err)
	}
	if srcDep.IDMapIndex == newRow.IDMapIndex {
		t.Fatalf("new deployment reused idmap index %d", newRow.IDMapIndex)
	}

	// 5. On-disk ownership follows the NEW slot: 1_000_000+65536+{0,1000}.
	newVol := env.migVolumeDir(t, ctx, "mig-new")
	migWaitFile(t, filepath.Join(newVol, "root.txt"))
	if uid := migFileUID(t, filepath.Join(newVol, "root.txt")); uid != 1_065_536 {
		t.Fatalf("restored root.txt uid = %d, want %d (slot-1 base)", uid, 1_065_536)
	}
	if uid := migFileUID(t, filepath.Join(newVol, "user1000.txt")); uid != 1_066_536 {
		t.Fatalf("restored user1000.txt uid = %d, want %d", uid, 1_066_536)
	}
	got, err := os.ReadFile(filepath.Join(newVol, "root.txt"))
	if err != nil || string(got) != "root-ok\n" {
		t.Fatalf("root.txt content = %q (err %v)", got, err)
	}

	// 6. The container sees the plain uids again.
	execRes, err := env.client.Exec(ctx, "scagent-mig-new-writer-1",
		podman.ExecSpec{Cmd: []string{"ls", "-ln", "/data/user1000.txt"}, Timeout: 30 * time.Second})
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if execRes.ExitCode != 0 || !strings.Contains(string(execRes.Stdout), "1000 ") {
		t.Fatalf("exec ls = %d %q, want uid 1000 for user1000.txt", execRes.ExitCode, execRes.Stdout)
	}

	// 7. Fresh host ports, not the backup's.
	srcAllocs, err := env.st.ListPortAllocations(ctx, "mig-src")
	if err != nil || len(srcAllocs) != 1 {
		t.Fatalf("src port allocations = %v (err %v), want 1", srcAllocs, err)
	}
	newAllocs, err := env.st.ListPortAllocations(ctx, "mig-new")
	if err != nil || len(newAllocs) != 1 {
		t.Fatalf("new port allocations = %v (err %v), want 1", newAllocs, err)
	}
	if srcAllocs[0].HostPort == newAllocs[0].HostPort {
		t.Fatalf("restored deployment reused host port %d", newAllocs[0].HostPort)
	}

	// 8. Leave the VM clean: delete both deployments.
	env.migRemove(t, "mig-new")
	env.migRemove(t, "mig-src")
}
