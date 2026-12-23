// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/seal"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// realSealer opens sealed values with a real X25519 key, so resealed
// at-rest secrets genuinely round-trip in the restore tests.
type realSealer struct{ priv []byte }

func (s realSealer) Open(sv apitypes.SealedValue, aad []byte) ([]byte, error) {
	return seal.Open(s.priv, sv, aad)
}

// restoreTestEnv is the task-45 restore adapter test env: a real agent
// keypair whose public half the engine re-seals to, plus the shared
// fakes.
type restoreTestEnv struct {
	*testEnv
	pub, priv []byte
}

func newRestoreTestEngine(t *testing.T) *restoreTestEnv {
	t.Helper()
	pub, priv, err := seal.GenerateKeyPair(rand.New(rand.NewSource(2)))
	if err != nil {
		t.Fatalf("generate keypair: %v", err)
	}
	env := newTestEngineOpts(t, engineOpts{diskPct: 50, sealer: realSealer{priv: priv}, encPub: pub})
	return &restoreTestEnv{testEnv: env, pub: pub, priv: priv}
}

// restoreReq is a skeleton create request with a deployment id distinct
// from happyReq's. start stays true so the adapter's forced start:false
// skeleton path is exercised.
func restoreReq() apitypes.DeploymentRequest {
	req := happyReq()
	req.DeploymentID = "app-new"
	return req
}

func TestRestoreEngine_CreateSkeletonCreatesEmptyStack(t *testing.T) {
	env := newRestoreTestEngine(t)
	ad := NewRestoreEngine(env.e)
	ctx := context.Background()

	idMap, mounts, err := ad.CreateSkeleton(ctx, restoreReq())
	if err != nil {
		t.Fatalf("CreateSkeleton: %v", err)
	}
	// The skeleton allocates the deployment's idmap slot and reports its
	// host base (A1): the first index maps to 1_000_000.
	if idMap != 1_000_000 {
		t.Fatalf("idMapBase = %d, want 1000000 (first idmap slot)", idMap)
	}
	mnt, ok := mounts["pgdata"]
	if !ok {
		t.Fatalf("mounts missing pgdata: %v", mounts)
	}
	if !strings.Contains(mnt, "scagent-app-new-pgdata") {
		t.Fatalf("pgdata mountpoint = %q, want skeleton volume path", mnt)
	}

	dep, err := env.st.GetDeployment(ctx, "app-new")
	if err != nil {
		t.Fatalf("skeleton row: %v", err)
	}
	if dep.State != apitypes.StateStopped || dep.Desired != apitypes.StateStopped {
		t.Fatalf("skeleton state = %s/%s, want stopped/stopped", dep.State, dep.Desired)
	}

	vols, err := env.fake.ListVolumes(ctx)
	if err != nil {
		t.Fatalf("ListVolumes: %v", err)
	}
	if len(vols) != 1 || vols[0].Labels[deploymentLabel] != "app-new" {
		t.Fatalf("volumes = %+v, want one managed skeleton volume", vols)
	}
	cons, err := env.fake.ListContainers(ctx, map[string]string{deploymentLabel: "app-new"})
	if err != nil {
		t.Fatalf("ListContainers: %v", err)
	}
	if len(cons) != 0 {
		t.Fatalf("skeleton created %d containers, want 0", len(cons))
	}
	allocs, err := env.st.ListPortAllocations(ctx, "app-new")
	if err != nil || len(allocs) != 2 {
		t.Fatalf("port allocations = %v (err %v), want 2", allocs, err)
	}
}

func TestRestoreEngine_CreateSkeletonFailureCleansUp(t *testing.T) {
	env := newRestoreTestEngine(t)
	ad := NewRestoreEngine(env.e)
	env.fake.FailOnce("CreateVolume", errors.New("boom"))
	ctx := context.Background()

	_, _, err := ad.CreateSkeleton(ctx, restoreReq())
	if err == nil {
		t.Fatal("expected skeleton to fail")
	}
	if _, err := env.st.GetDeployment(ctx, "app-new"); err != state.ErrNotFound {
		t.Fatalf("row survived failed skeleton: %v", err)
	}
	vols, _ := env.fake.ListVolumes(ctx)
	if len(vols) != 0 {
		t.Fatalf("volumes leaked after failed skeleton: %+v", vols)
	}
	if allocs, err := env.st.ListPortAllocations(ctx, "app-new"); err == nil && len(allocs) > 0 {
		t.Fatalf("ports leaked after failed skeleton: %v", allocs)
	}
}

func TestRestoreEngine_SwapInVolumes(t *testing.T) {
	env := newRestoreTestEngine(t)
	ad := NewRestoreEngine(env.e)
	ctx := context.Background()
	if _, _, err := ad.CreateSkeleton(ctx, restoreReq()); err != nil {
		t.Fatalf("CreateSkeleton: %v", err)
	}

	mnt := filepath.Join(t.TempDir(), "data")
	staged := filepath.Join(t.TempDir(), "staged")
	if err := os.MkdirAll(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mnt, "old.txt"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(staged, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staged, "new.txt"), []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}

	ad.mounts = func(ctx context.Context, depID string) (map[string]string, error) {
		return map[string]string{"pgdata": mnt}, nil
	}
	if err := ad.SwapInVolumes(ctx, "app-new", map[string]string{"pgdata": staged}); err != nil {
		t.Fatalf("SwapInVolumes: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(mnt, "new.txt"))
	if err != nil || string(b) != "new" {
		t.Fatalf("swapped content = %q (err %v)", b, err)
	}
	if _, err := os.Stat(filepath.Join(mnt, "old.txt")); !os.IsNotExist(err) {
		t.Fatalf("old content still at mountpoint")
	}
	entries, _ := os.ReadDir(filepath.Dir(mnt))
	for _, en := range entries {
		if strings.Contains(en.Name(), "aside") {
			t.Fatalf("aside dir leaked: %s", en.Name())
		}
	}
}

func TestRestoreEngine_SwapInVolumesUnknownVolume(t *testing.T) {
	env := newRestoreTestEngine(t)
	ad := NewRestoreEngine(env.e)
	ctx := context.Background()
	if _, _, err := ad.CreateSkeleton(ctx, restoreReq()); err != nil {
		t.Fatalf("CreateSkeleton: %v", err)
	}
	ad.mounts = func(ctx context.Context, depID string) (map[string]string, error) {
		return map[string]string{"pgdata": filepath.Join(t.TempDir(), "data")}, nil
	}
	err := ad.SwapInVolumes(ctx, "app-new", map[string]string{"nope": t.TempDir()})
	if err == nil || !strings.Contains(err.Error(), `volume "nope"`) {
		t.Fatalf("err = %v, want unknown-volume error", err)
	}
}

func TestRestoreEngine_ResealSecretsRoundTrips(t *testing.T) {
	env := newRestoreTestEngine(t)
	ad := NewRestoreEngine(env.e)
	ctx := context.Background()
	if _, _, err := ad.CreateSkeleton(ctx, restoreReq()); err != nil {
		t.Fatalf("CreateSkeleton: %v", err)
	}

	secrets := []byte(`{"env_secret":{"DB_PASS":"hunter2"},"registry_auth":[{"server":"reg.example.com","username":"robot","password":"tok"}]}`)
	if err := ad.ResealSecrets(ctx, "app-new", secrets); err != nil {
		t.Fatalf("ResealSecrets: %v", err)
	}

	// Stored spec carries at-rest-wrapped values that open with the
	// agent's own key under the NEW deployment's AADs.
	spec, err := env.e.loadSpec(ctx, "app-new")
	if err != nil {
		t.Fatalf("loadSpec: %v", err)
	}
	if spec.EnvSecret == nil {
		t.Fatal("env_secret not stored")
	}
	plain, err := env.e.deps.Sealer.Open(spec.EnvSecret.Sealed, seal.AADEnvSecret("app-new"))
	if err != nil {
		t.Fatalf("open resealed env_secret: %v", err)
	}
	var got map[string]string
	if err := json.Unmarshal(plain, &got); err != nil || got["DB_PASS"] != "hunter2" {
		t.Fatalf("env_secret plaintext = %v (err %v)", got, err)
	}
	if len(spec.RegistryAuth) != 1 {
		t.Fatalf("registry_auth = %d entries, want 1", len(spec.RegistryAuth))
	}
	auth, err := env.e.deps.Sealer.Open(spec.RegistryAuth[0].Sealed, seal.AADRegistryAuth("app-new", "reg.example.com"))
	if err != nil {
		t.Fatalf("open resealed registry auth: %v", err)
	}
	if !strings.Contains(string(auth), `"tok"`) {
		t.Fatalf("registry plaintext = %s", auth)
	}

	// The stored spec must not carry secret plaintext anywhere.
	if d, err := env.st.GetDeployment(ctx, "app-new"); err != nil {
		t.Fatalf("row: %v", err)
	} else if strings.Contains(string(d.SpecJSON), "hunter2") {
		t.Fatal("plaintext leaked into stored spec")
	}
}

func TestRestoreEngine_BuildStackStopsWhenStartFalse(t *testing.T) {
	env := newRestoreTestEngine(t)
	ad := NewRestoreEngine(env.e)
	ctx := context.Background()
	if _, _, err := ad.CreateSkeleton(ctx, restoreReq()); err != nil {
		t.Fatalf("CreateSkeleton: %v", err)
	}
	if err := ad.ResealSecrets(ctx, "app-new", []byte(`{"env_secret":{"A":"1"}}`)); err != nil {
		t.Fatalf("ResealSecrets: %v", err)
	}

	dep, err := ad.BuildStack(ctx, "app-new", false, nil)
	if err != nil {
		t.Fatalf("BuildStack: %v", err)
	}
	if dep.State != apitypes.StateStopped {
		t.Fatalf("state = %s, want stopped", dep.State)
	}
	if len(dep.Services) != 2 {
		t.Fatalf("services = %v, want 2", dep.Services)
	}
	cons, _ := env.fake.ListContainers(ctx, map[string]string{deploymentLabel: "app-new"})
	if len(cons) != 2 {
		t.Fatalf("containers = %d, want 2", len(cons))
	}
	for _, c := range cons {
		if c.State == "running" {
			t.Fatalf("container %s running despite start:false", c.Name)
		}
	}
	svcs, err := env.st.ListServices(ctx, "app-new")
	if err != nil || len(svcs) != 2 || svcs[0].ContainerID == "" {
		t.Fatalf("service rows = %+v (err %v), want persisted container ids", svcs, err)
	}
	if len(env.e.images.held) != 0 {
		t.Fatalf("images still held after the build: %v", env.e.images.held)
	}
}

func TestRestoreEngine_BuildStackStartsAndAppliesOverrides(t *testing.T) {
	env := newRestoreTestEngine(t)
	ad := NewRestoreEngine(env.e)
	ctx := context.Background()
	if _, _, err := ad.CreateSkeleton(ctx, restoreReq()); err != nil {
		t.Fatalf("CreateSkeleton: %v", err)
	}
	if err := ad.ResealSecrets(ctx, "app-new", []byte(`{"env_secret":{"A":"1"}}`)); err != nil {
		t.Fatalf("ResealSecrets: %v", err)
	}

	overrides := &apitypes.RestoreOverrides{
		Hostnames: []string{"restored.example.com"},
		Env:       map[string]string{"EXTRA": "1"},
	}
	ch := make(chan error, 1)
	var dep *apitypes.Deployment
	go func() {
		d, err := ad.BuildStack(ctx, "app-new", true, overrides)
		dep = d
		ch <- err
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		select {
		case err := <-ch:
			if err != nil {
				t.Fatalf("BuildStack: %v", err)
			}
			if dep.State != apitypes.StateRunning {
				t.Fatalf("state = %s, want running", dep.State)
			}
			if dep.Hostnames[0] != "restored.example.com" {
				t.Fatalf("hostnames = %v, want override", dep.Hostnames)
			}
			cons, _ := env.fake.ListContainers(ctx, map[string]string{deploymentLabel: "app-new"})
			if len(cons) != 2 {
				t.Fatalf("containers = %d, want 2", len(cons))
			}
			for _, c := range cons {
				if c.State != "running" {
					t.Fatalf("container %s = %s, want running", c.Name, c.State)
				}
			}
			spec, err := env.e.loadSpec(ctx, "app-new")
			if err != nil {
				t.Fatalf("loadSpec: %v", err)
			}
			if spec.Env["EXTRA"] != "1" {
				t.Fatalf("override env missing from stored spec: %v", spec.Env)
			}
			return
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("BuildStack did not finish")
		}
		env.clk.Advance(time.Second)
		time.Sleep(5 * time.Millisecond)
	}
}

func TestRestoreEngine_BuildStackFailureLeavesNothing(t *testing.T) {
	env := newRestoreTestEngine(t)
	ad := NewRestoreEngine(env.e)
	ctx := context.Background()
	if _, _, err := ad.CreateSkeleton(ctx, restoreReq()); err != nil {
		t.Fatalf("CreateSkeleton: %v", err)
	}
	env.fake.FailOnce("PullImage", errors.New("boom"))
	if _, err := ad.BuildStack(ctx, "app-new", false, nil); err == nil {
		t.Fatal("expected BuildStack to fail")
	}
	// The restore pipeline calls DeleteSkeleton after a failed build.
	if err := ad.DeleteSkeleton(ctx, "app-new"); err != nil {
		t.Fatalf("DeleteSkeleton: %v", err)
	}
	vols, _ := env.fake.ListVolumes(ctx)
	if len(vols) != 0 {
		t.Fatalf("volumes leaked: %+v", vols)
	}
	if _, err := env.st.GetDeployment(ctx, "app-new"); err != state.ErrNotFound {
		t.Fatalf("row still present: %v", err)
	}
	if allocs, err := env.st.ListPortAllocations(ctx, "app-new"); err == nil && len(allocs) > 0 {
		t.Fatalf("ports leaked: %v", allocs)
	}
}

func TestRestoreEngine_BackupSpecScrubsSecrets(t *testing.T) {
	env := newRestoreTestEngine(t)
	ctx := context.Background()
	req := happyReq()
	req.Start = nil
	op, err := env.e.Create(ctx, req)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	waitForOpAdvancing(t, env.testEnv, op.ID)

	spec, err := env.e.BackupSpec(ctx, req.DeploymentID)
	if err != nil {
		t.Fatalf("BackupSpec: %v", err)
	}
	var parsed apitypes.DeploymentRequest
	if err := json.Unmarshal(spec, &parsed); err != nil {
		t.Fatalf("BackupSpec is not a request: %v", err)
	}
	if parsed.EnvSecret != nil || len(parsed.RegistryAuth) != 0 {
		t.Fatal("BackupSpec kept secret fields")
	}
	if parsed.Compose == "" || parsed.Services["web"].Ports[0].ContainerPort != 8080 {
		t.Fatal("BackupSpec lost the normalized spec")
	}
}

func TestRestoreEngine_BackupSecretsOpensOwnValues(t *testing.T) {
	env := newRestoreTestEngine(t)
	ctx := context.Background()
	pub, priv, err := seal.GenerateKeyPair(rand.New(rand.NewSource(3)))
	if err != nil {
		t.Fatal(err)
	}
	plain, _ := json.Marshal(map[string]string{"DB_PASS": "hunter2"})
	sv, err := seal.Seal(pub, plain, seal.AADEnvSecret("app-1"), rand.New(rand.NewSource(4)))
	if err != nil {
		t.Fatal(err)
	}
	req := happyReq()
	req.Start = nil
	req.EnvSecret = &apitypes.EnvSecret{Sealed: sv}
	env.e.deps.Sealer = realSealer{priv: priv}
	op, err := env.e.Create(ctx, req)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	waitForOpAdvancing(t, env.testEnv, op.ID)

	secrets, err := env.e.BackupSecrets(ctx, "app-1")
	if err != nil {
		t.Fatalf("BackupSecrets: %v", err)
	}
	if !strings.Contains(string(secrets), "hunter2") {
		t.Fatalf("secrets part missing env plaintext: %s", secrets)
	}
}

// The swap must keep the volume's _data dir itself (owner = id-map
// base, mode, XFS project id from the skeleton) and move the staged
// entries into it; staging lives inside the mountpoint.
func TestRestoreEngine_SwapInVolumesKeepsMountpointDir(t *testing.T) {
	env := newRestoreTestEngine(t)
	ad := NewRestoreEngine(env.e)
	ctx := context.Background()

	mnt := filepath.Join(t.TempDir(), "_data")
	if err := os.MkdirAll(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(mnt, 0o751); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(mnt)
	if err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(mnt, ".scagent-restore")
	if err := os.MkdirAll(filepath.Join(staged, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staged, "sub", "f.txt"), []byte("restored"), 0o640); err != nil {
		t.Fatal(err)
	}
	ad.mounts = func(ctx context.Context, depID string) (map[string]string, error) {
		return map[string]string{"pgdata": mnt}, nil
	}
	if err := ad.SwapInVolumes(ctx, "app-new", map[string]string{"pgdata": staged}); err != nil {
		t.Fatalf("SwapInVolumes: %v", err)
	}
	after, err := os.Stat(mnt)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) {
		t.Fatal("mountpoint dir was replaced; owner/mode/quota project would be lost")
	}
	if after.Mode().Perm() != 0o751 {
		t.Fatalf("mountpoint mode = %v, want 0751 kept", after.Mode().Perm())
	}
	b, err := os.ReadFile(filepath.Join(mnt, "sub", "f.txt"))
	if err != nil || string(b) != "restored" {
		t.Fatalf("restored content = %q (err %v)", b, err)
	}
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Fatalf("staging dir left behind (err %v)", err)
	}
}

// A restore holds the per-deployment lock so the reconciler (which
// skips Locked deployments) never touches the half-built stack.
func TestRestoreEngine_LockMarksDeploymentLocked(t *testing.T) {
	env := newRestoreTestEngine(t)
	ad := NewRestoreEngine(env.e)
	unlock := ad.Lock("app-new")
	if !env.e.Locked("app-new") {
		t.Fatal("deployment not locked during restore")
	}
	unlock()
	if env.e.Locked("app-new") {
		t.Fatal("deployment still locked after release")
	}
}
