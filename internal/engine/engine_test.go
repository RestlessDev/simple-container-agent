// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"math/rand"
	"sync"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/capacity"
	"github.com/RestlessDev/simple-container-agent/internal/config"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/atrest"
	"github.com/RestlessDev/simple-container-agent/internal/ops"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/internal/ports"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// fakeSealer opens sealed values from a scripted map keyed by AAD and
// records every AAD it was asked to open.
type fakeSealer struct {
	mu     sync.Mutex
	opens  []string
	values map[string][]byte
	fail   bool
}

func (f *fakeSealer) Open(sv apitypes.SealedValue, aad []byte) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.opens = append(f.opens, string(aad))
	if f.fail {
		return nil, errors.New("decrypt failed")
	}
	v, ok := f.values[string(aad)]
	if !ok {
		return nil, errors.New("decrypt failed")
	}
	return append([]byte(nil), v...), nil
}

func (f *fakeSealer) AADs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.opens...)
}

func (f *fakeSealer) OpenCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.opens)
}

// fakeFirewall records Apply calls.
type fakeFirewall struct {
	mu    sync.Mutex
	calls int
	err   error
}

func (f *fakeFirewall) Apply(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.err
}

func (f *fakeFirewall) Count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// fakeQuota records quota calls.
type fakeQuota struct {
	mu          sync.Mutex
	calls       []string
	err         error
	unsupported bool // Supported reports false (no prjquota)
}

func (f *fakeQuota) EnsureLayerQuota(ctx context.Context, projectKey, service string, bytes int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "layer:"+service)
	return f.err
}

func (f *fakeQuota) EnsureVolumeQuota(ctx context.Context, depID, key, dir string, bytes int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, key)
	return f.err
}

func (f *fakeQuota) Release(ctx context.Context, projectKey string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "release")
	return f.err
}

func (f *fakeQuota) Supported(context.Context) (bool, string) {
	if f.unsupported {
		return false, "no prjquota"
	}
	return true, ""
}

func (f *fakeQuota) Apply(context.Context, string, []string, int64) error { return nil }

func (f *fakeQuota) Usage(context.Context, string) (int64, error) { return 0, nil }

func (f *fakeQuota) Remove(context.Context, string) error { return nil }

func (f *fakeQuota) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// freeProbe reports every port free.
type freeProbe struct{}

func (freeProbe) Free(proto string, port int) bool { return true }

// diskProbe returns a fixed free-disk percentage; the pointer lets
// tests simulate the disk filling up mid-test.
type diskProbe struct{ pct *float64 }

func (d diskProbe) FreePercent(ctx context.Context) (float64, error) { return *d.pct, nil }

// testEnv bundles the engine and its fakes for one test.
type testEnv struct {
	e       *Engine
	fake    *podman.Fake
	sealer  *fakeSealer
	st      *state.Store
	clk     *sys.FakeClock
	quota   *fakeQuota
	fw      *fakeFirewall
	alloc   *ports.Allocator
	ledger  *capacity.Ledger
	diskPct *float64 // live free-disk percentage of the probe
}

// engineOpts tweaks the standard test engine.
type engineOpts struct {
	diskPct float64 // free-disk percentage reported by the probe
	sealer  Opener  // non-nil replaces the scripted fakeSealer
	encPub  []byte  // non-nil wires Deps.EncPub (restore reseal tests)
}

// newTestEngine builds an engine over a temp store with fakes.
func newTestEngine(t *testing.T) *testEnv {
	t.Helper()
	return newTestEngineOpts(t, engineOpts{diskPct: 50})
}

// newTestEngineOpts builds an engine with custom options.
func newTestEngineOpts(t *testing.T, o engineOpts) *testEnv {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	st := testutil.TempStoreClock(t, clk)
	fake := podman.NewFake(clk)
	sealer := &fakeSealer{values: map[string][]byte{}}
	var opener Opener = sealer
	if o.sealer != nil {
		opener = o.sealer
	}
	var encPub []byte
	if len(o.encPub) > 0 {
		encPub = o.encPub
	}
	box := atrest.NewBox([32]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32})
	cfg := config.Default()
	rnd := rand.New(rand.NewSource(1))
	diskPct := o.diskPct
	opsSvc := &ops.Service{Store: st, Clock: clk, Rand: rnd}
	alloc := ports.New(st, ports.DefaultRange(), cfg.Policy().ReservedPorts, freeProbe{}, rnd)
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
		}, diskProbe{pct: &diskPct})
	quotaFake := &fakeQuota{}
	fw := &fakeFirewall{}
	e := New(Deps{
		Store: st, Podman: fake, Ops: opsSvc, Ports: alloc, Cap: ledger,
		Sealer: opener, AtRest: box, Clock: clk, Rand: rnd, Cfg: cfg,
		Quota: quotaFake, Firewall: fw, EncPub: encPub,
	})
	t.Cleanup(func() { e.Shutdown(context.Background()) })
	return &testEnv{e: e, fake: fake, sealer: sealer, st: st, clk: clk, quota: quotaFake, fw: fw, alloc: alloc, ledger: ledger, diskPct: &diskPct}
}

// waitForOp blocks until the operation reaches a terminal state.
func waitForOp(t *testing.T, st *state.Store, opID string) state.Operation {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		op, err := st.GetOperation(context.Background(), opID)
		if err != nil {
			t.Fatalf("GetOperation: %v", err)
		}
		if op.State == apitypes.OpSucceeded || op.State == apitypes.OpFailed {
			return op
		}
		if time.Now().After(deadline) {
			t.Fatalf("operation %s did not finish (state %s)", opID, op.State)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// sealedEnv builds an env_secret sealed value for the given plaintext.
func sealedEnv(t *testing.T, sealer *fakeSealer, depID string, plain map[string]string) *apitypes.EnvSecret {
	t.Helper()
	b, err := jsonMarshal(plain)
	if err != nil {
		t.Fatalf("marshal env_secret: %v", err)
	}
	sealer.values[string(aadEnvSecret(depID))] = b
	return &apitypes.EnvSecret{Sealed: apitypes.SealedValue{V: 1, Enc: "test", CT: "x"}}
}

// sealedAuth builds a registry_auth entry sealed for the given server.
func sealedAuth(t *testing.T, sealer *fakeSealer, depID, server string, creds map[string]string) apitypes.RegistryAuth {
	t.Helper()
	b, err := jsonMarshal(creds)
	if err != nil {
		t.Fatalf("marshal auth: %v", err)
	}
	sealer.values[string(aadRegistryAuth(depID, server))] = b
	return apitypes.RegistryAuth{Server: server, Sealed: apitypes.SealedValue{V: 1, Enc: "test", CT: "x"}}
}

// happyReq is the guide §11.1-style request: two services, overlay
// memory/cpu, budget, hostnames, port metadata.
func happyReq() apitypes.DeploymentRequest {
	memWeb := int64(1 << 30)
	cpuWeb := int64(1000)
	memDB := int64(1 << 30)
	cpuDB := int64(500)
	budget := int64(2 << 30)
	cpuBudget := int64(1500)
	diskBudget := int64(10 << 30)
	groups := []string{"default"}
	start := true
	return apitypes.DeploymentRequest{
		DeploymentID: "app-1",
		Start:        &start,
		Compose: `services:
  web:
    image: ghcr.io/acme/web:1.4
    ports:
      - "8080"
      - "9000/udp"
  db:
    image: docker.io/library/postgres:16
    volumes:
      - pgdata:/var/lib/postgresql/data
volumes:
  pgdata: {}
`,
		Resources: &apitypes.Resources{MemoryBytes: &budget, CPUMillicores: &cpuBudget, DiskQuotaBytes: &diskBudget},
		Services: map[string]apitypes.ServiceOverlay{
			"web": {
				Resources: &apitypes.ServiceResources{MemoryBytes: &memWeb, CPUMillicores: &cpuWeb},
				Ports: []apitypes.PortSpec{
					{ContainerPort: 8080, Protocol: "tcp", Kind: "http", Hostnames: []string{"blog.customer.com"}, Groups: &groups},
					{ContainerPort: 9000, Protocol: "udp", Kind: "udp", Groups: &groups},
				},
			},
			"db": {Resources: &apitypes.ServiceResources{MemoryBytes: &memDB, CPUMillicores: &cpuDB}},
		},
		Hostnames: []string{"blog.customer.com"},
		Env:       map[string]string{"APP_ENV": "prod"},
		Labels:    map[string]string{"tenant": "acme"},
	}
}

// jsonMarshal is a tiny helper to keep the test file readable.
func jsonMarshal(v any) ([]byte, error) {
	return json.Marshal(v)
}

// aadEnvSecret mirrors seal.AADEnvSecret for the fake sealer.
func aadEnvSecret(depID string) []byte { return []byte(depID + "|env_secret") }

// aadRegistryAuth mirrors seal.AADRegistryAuth for the fake sealer.
func aadRegistryAuth(depID, server string) []byte { return []byte(depID + "|registry_auth|" + server) }
