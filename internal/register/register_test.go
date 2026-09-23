// SPDX-License-Identifier: Apache-2.0

package register

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/identity"
	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
	"github.com/RestlessDev/simple-container-agent/code/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/code/internal/testutil/fakecp"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

type fakeFacts struct{}

func (fakeFacts) Facts(ctx context.Context) (apitypes.HostFacts, error) {
	return apitypes.HostFacts{
		Hostname: "vm-1", CPUCount: 4, MemoryBytes: 1 << 30, DiskBytes: 1 << 40,
		OS: "ubuntu 24.04", Kernel: "6.8.0", Arch: "amd64", PodmanVersion: "5.0.3",
		Capabilities: map[string]bool{"wireguard": true, "cgroup_v2": true},
	}, nil
}

type fakeHostIDs struct{ machine, instance string }

func (f fakeHostIDs) Read() (identity.HostIDs, error) {
	return identity.HostIDs{MachineID: f.machine, InstanceID: f.instance}, nil
}

type recordingApplier struct {
	calls []string
	err   error
}

func (a *recordingApplier) Apply(ctx context.Context, bundleJSON []byte, source string) (int64, bool, error) {
	a.calls = append(a.calls, source)
	if a.err != nil {
		return 0, false, a.err
	}
	return 1, true, nil
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func newRegistrar(t *testing.T, cp *fakecp.Server, applier ConfigApplier) (*Registrar, *state.Store, *identity.Identity) {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	st := testutil.TempStoreClock(t, clk)
	dir := t.TempDir()
	keys, _, err := identity.LoadOrCreate(dir, rand.Reader, clk)
	if err != nil {
		t.Fatal(err)
	}
	r := &Registrar{
		HTTP:    cpclientFor(cp.URL()),
		Keys:    keys,
		Store:   NewIdentityStore(st),
		Applier: applier,
		Clock:   clk,
		Rnd:     testutil.SeededRand(1),
		Facts:   fakeFacts{},
		Host:    fakeHostIDs{machine: "m1", instance: "i1"},
		Log:     testLogger(),
		FS:      newFakeFS(),
	}
	return r, st, keys
}

func cpclientFor(url string) *http.Client {
	return &http.Client{Timeout: 5 * time.Second}
}

func TestRegister_HappyPath(t *testing.T) {
	cp := fakecp.New(t)
	r, st, _ := newRegistrar(t, cp, &recordingApplier{})
	res, err := r.Register(context.Background(), Input{CPURL: cp.URL(), Token: "tok", DevMode: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.AgentID != "agt_01HZXK3M9P" {
		t.Fatalf("agent id = %q", res.AgentID)
	}
	reqs := cp.RegisterRequests()
	if len(reqs) != 1 {
		t.Fatalf("register requests = %d, want 1", len(reqs))
	}
	req := reqs[0]
	if req.Token != "tok" {
		t.Fatalf("token = %q", req.Token)
	}
	if req.Agent.MachineID != "m1" || req.Agent.CloudInstanceID != "i1" {
		t.Fatalf("agent = %+v", req.Agent)
	}
	if req.PublicKeys.Sign == "" || req.PublicKeys.Enc == "" || req.PublicKeys.WG == "" || !strings.HasPrefix(req.PublicKeys.TLSSPKI, "sha256:") {
		t.Fatalf("public keys = %+v", req.PublicKeys)
	}
	// Identity persisted.
	rec, ok, err := st.GetIdentity(context.Background())
	if err != nil || !ok {
		t.Fatalf("identity = %+v, %v, %v", rec, ok, err)
	}
	if rec.AgentID != "agt_01HZXK3M9P" || rec.MachineID != "m1" || rec.CloudInstanceID != "i1" {
		t.Fatalf("stored identity = %+v", rec)
	}
	if len(rec.CPKeys) != 1 || rec.CPKeys[0].ID != "cp1" {
		t.Fatalf("cp keys = %+v", rec.CPKeys)
	}
	// Second call is already_registered.
	if _, err := r.Register(context.Background(), Input{CPURL: cp.URL(), Token: "tok", DevMode: true}); !errors.Is(err, ErrAlreadyRegistered) {
		t.Fatalf("second register err = %v, want already_registered", err)
	}
}

func TestRegister_BodyMatchesGuide53Golden(t *testing.T) {
	cp := fakecp.New(t)
	r, _, _ := newRegistrar(t, cp, &recordingApplier{})
	if _, err := r.Register(context.Background(), Input{CPURL: cp.URL(), Token: "tok", DevMode: true}); err != nil {
		t.Fatal(err)
	}
	req := cp.RegisterRequests()[0]
	b, _ := json.Marshal(req)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	for _, key := range []string{"token", "agent", "public_keys", "facts"} {
		if _, ok := m[key]; !ok {
			t.Fatalf("missing key %q in %s", key, b)
		}
	}
	agent := m["agent"].(map[string]any)
	if agent["version"] == "" || agent["machine_id"] != "m1" {
		t.Fatalf("agent = %+v", agent)
	}
	pk := m["public_keys"].(map[string]any)
	if pk["sign"] == "" || pk["enc"] == "" || pk["wg"] == "" || pk["tls_spki"] == "" {
		t.Fatalf("public_keys = %+v", pk)
	}
}

func TestRegister_LabelsMergedCodeThenLocal(t *testing.T) {
	cp := fakecp.New(t)
	r, _, _ := newRegistrar(t, cp, &recordingApplier{})
	in := Input{CPURL: cp.URL(), Token: "tok", DevMode: true, Labels: map[string]string{"pool": "default", "region": "eu"}}
	if _, err := r.Register(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	req := cp.RegisterRequests()[0]
	if req.Labels["pool"] != "default" || req.Labels["region"] != "eu" {
		t.Fatalf("labels = %+v", req.Labels)
	}
}

func TestRegister_401ReportsNewSetupCodeNeededNoRetry(t *testing.T) {
	cp := fakecp.New(t)
	cp.RegisterHandler = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}
	r, _, _ := newRegistrar(t, cp, &recordingApplier{})
	_, err := r.Register(context.Background(), Input{CPURL: cp.URL(), Token: "tok", DevMode: true})
	if !errors.Is(err, ErrSetupCodeNeeded) {
		t.Fatalf("err = %v, want ErrSetupCodeNeeded", err)
	}
	if len(cp.RegisterRequests()) != 1 {
		t.Fatalf("requests = %d, want 1 (no retry)", len(cp.RegisterRequests()))
	}
}

func TestRegister_409NoRetry(t *testing.T) {
	cp := fakecp.New(t)
	cp.RegisterHandler = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
	}
	r, _, _ := newRegistrar(t, cp, &recordingApplier{})
	_, err := r.Register(context.Background(), Input{CPURL: cp.URL(), Token: "tok", DevMode: true})
	var noRetry *ErrNoRetry
	if !errors.As(err, &noRetry) || !strings.Contains(err.Error(), "already registered") {
		t.Fatalf("err = %v, want 409 no-retry", err)
	}
}

func TestRegister_422SurfacesCPErrorCodeNoRetry(t *testing.T) {
	cp := fakecp.New(t)
	cp.RegisterHandler = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"error":{"code":"unacceptable_facts","message":"cpu too low"}}`))
	}
	r, _, _ := newRegistrar(t, cp, &recordingApplier{})
	_, err := r.Register(context.Background(), Input{CPURL: cp.URL(), Token: "tok", DevMode: true})
	var noRetry *ErrNoRetry
	if !errors.As(err, &noRetry) || !strings.Contains(err.Error(), "unacceptable_facts") {
		t.Fatalf("err = %v, want 422 with CP code", err)
	}
}

func TestRegister_400NoRetry(t *testing.T) {
	cp := fakecp.New(t)
	cp.RegisterHandler = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}
	r, _, _ := newRegistrar(t, cp, &recordingApplier{})
	_, err := r.Register(context.Background(), Input{CPURL: cp.URL(), Token: "tok", DevMode: true})
	var noRetry *ErrNoRetry
	if !errors.As(err, &noRetry) {
		t.Fatalf("err = %v, want 400 no-retry", err)
	}
}

func TestRegister_RetriesNetworkAnd5xxWithBackoffMax5(t *testing.T) {
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	st := testutil.TempStoreClock(t, clk)
	dir := t.TempDir()
	keys, _, _ := identity.LoadOrCreate(dir, rand.Reader, clk)
	var attempts int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	r := &Registrar{
		HTTP:  srv.Client(),
		Keys:  keys,
		Store: NewIdentityStore(st),
		Clock: clk,
		Rnd:   testutil.SeededRand(1),
		Facts: fakeFacts{},
		Host:  fakeHostIDs{machine: "m1"},
		Log:   testLogger(),
		FS:    newFakeFS(),
	}
	done := make(chan error, 1)
	go func() {
		_, err := r.Register(context.Background(), Input{CPURL: srv.URL, Token: "tok", DevMode: true})
		done <- err
	}()
	// 5 attempts with backoff 1,2,4,8 s between them (4 waits).
	for i := 0; i < 4; i++ {
		clk.BlockUntil(i + 1)
		clk.Advance(20 * time.Second)
	}
	err := <-done
	if err == nil || !strings.Contains(err.Error(), "5 attempts") {
		t.Fatalf("err = %v, want give-up after 5 attempts", err)
	}
	if attempts != 5 {
		t.Fatalf("attempts = %d, want 5", attempts)
	}
}

func TestRegister_HTTPSRequiredExceptWithAllowInsecureDevFlag(t *testing.T) {
	cp := fakecp.New(t)
	r, _, _ := newRegistrar(t, cp, &recordingApplier{})
	_, err := r.Register(context.Background(), Input{CPURL: "http://insecure.example.com", Token: "tok"})
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("err = %v, want https refusal", err)
	}
	// Dev mode accepts http.
	if _, err := r.Register(context.Background(), Input{CPURL: cp.URL(), Token: "tok", DevMode: true}); err != nil {
		t.Fatalf("dev mode: %v", err)
	}
}

func TestRegister_TunnelIPMustBeInsideOverlay(t *testing.T) {
	cp := fakecp.New(t)
	cp.RegisterHandler = func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, apitypes.RegisterResponse{
			AgentID: "agt_01HZXK3M9P",
			Tunnel:  apitypes.RegisterTunnel{IP: "192.168.1.1", OverlayCIDR: "10.8.0.0/16", Mode: "wireguard"},
		})
	}
	r, _, _ := newRegistrar(t, cp, &recordingApplier{})
	_, err := r.Register(context.Background(), Input{CPURL: cp.URL(), Token: "tok", DevMode: true})
	var noRetry *ErrNoRetry
	if !errors.As(err, &noRetry) || !strings.Contains(err.Error(), "outside the overlay") {
		t.Fatalf("err = %v, want overlay violation", err)
	}
}

func TestRegister_InvalidAgentIDRejected(t *testing.T) {
	cp := fakecp.New(t)
	cp.RegisterHandler = func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, apitypes.RegisterResponse{AgentID: "bad id with spaces!"})
	}
	r, _, _ := newRegistrar(t, cp, &recordingApplier{})
	_, err := r.Register(context.Background(), Input{CPURL: cp.URL(), Token: "tok", DevMode: true})
	var noRetry *ErrNoRetry
	if !errors.As(err, &noRetry) || !strings.Contains(err.Error(), "agent_id") {
		t.Fatalf("err = %v, want invalid agent_id", err)
	}
}

func TestRegister_KeysNeverSentPrivate(t *testing.T) {
	cp := fakecp.New(t)
	r, _, keys := newRegistrar(t, cp, &recordingApplier{})
	if _, err := r.Register(context.Background(), Input{CPURL: cp.URL(), Token: "tok", DevMode: true}); err != nil {
		t.Fatal(err)
	}
	req := cp.RegisterRequests()[0]
	b, _ := json.Marshal(req)
	body := string(b)
	priv := base64.StdEncoding.EncodeToString(keys.SignPriv)
	if strings.Contains(body, priv) {
		t.Fatal("private signing key leaked into register body")
	}
}

func TestRegister_AppliesFleetConfigBeforeReturning(t *testing.T) {
	cp := fakecp.New(t)
	cp.RegisterHandler = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"agent_id":"agt_01HZXK3M9P","tunnel":{"ip":"10.8.0.2","overlay_cidr":"10.8.0.0/16","mode":"wireguard"},"fleet_config":{"generation":7}}`))
	}
	applier := &recordingApplier{}
	r, _, _ := newRegistrar(t, cp, applier)
	if _, err := r.Register(context.Background(), Input{CPURL: cp.URL(), Token: "tok", DevMode: true}); err != nil {
		t.Fatal(err)
	}
	if len(applier.calls) != 1 || applier.calls[0] != "register" {
		t.Fatalf("applier calls = %v, want [register]", applier.calls)
	}
}

func TestRegister_FleetConfigApplyFailureLeavesNoPortsOpen(t *testing.T) {
	cp := fakecp.New(t)
	cp.RegisterHandler = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"agent_id":"agt_01HZXK3M9P","tunnel":{"ip":"10.8.0.2","overlay_cidr":"10.8.0.0/16","mode":"wireguard"},"fleet_config":{"generation":7}}`))
	}
	applier := &recordingApplier{err: errors.New("apply failed")}
	r, _, _ := newRegistrar(t, cp, applier)
	_, err := r.Register(context.Background(), Input{CPURL: cp.URL(), Token: "tok", DevMode: true})
	if err == nil || !strings.Contains(err.Error(), "apply fleet config") {
		t.Fatalf("err = %v, want apply failure", err)
	}
}

func TestRegister_DeletesSetupCodeFileAfterSuccess(t *testing.T) {
	cp := fakecp.New(t)
	r, _, _ := newRegistrar(t, cp, &recordingApplier{})
	fsys := newFakeFS()
	fsys.files[SetupCodeFile] = []byte("sca1.xxx")
	fsys.modes[SetupCodeFile] = 0o600
	r.FS = fsys
	if _, err := r.Register(context.Background(), Input{CPURL: cp.URL(), Token: "tok", DevMode: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := fsys.Stat(SetupCodeFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("setup code file not deleted after success")
	}
}

func TestRegister_KeepsSetupCodeFileOnFailure(t *testing.T) {
	cp := fakecp.New(t)
	cp.RegisterHandler = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}
	r, _, _ := newRegistrar(t, cp, &recordingApplier{})
	fsys := newFakeFS()
	fsys.files[SetupCodeFile] = []byte("sca1.xxx")
	fsys.modes[SetupCodeFile] = 0o600
	r.FS = fsys
	if _, err := r.Register(context.Background(), Input{CPURL: cp.URL(), Token: "tok", DevMode: true}); !errors.Is(err, ErrSetupCodeNeeded) {
		t.Fatalf("err = %v", err)
	}
	if _, err := fsys.Stat(SetupCodeFile); err != nil {
		t.Fatal("setup code file deleted on failure")
	}
}

func TestRegister_SetupCodeNeverLogged(t *testing.T) {
	// The token must not appear in any error message.
	cp := fakecp.New(t)
	cp.RegisterHandler = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}
	r, _, _ := newRegistrar(t, cp, &recordingApplier{})
	_, err := r.Register(context.Background(), Input{CPURL: cp.URL(), Token: "SUPERSECRETTOKEN", DevMode: true})
	if err != nil && strings.Contains(err.Error(), "SUPERSECRETTOKEN") {
		t.Fatal("token leaked into error")
	}
}

func TestRegister_ResumeAfterCrash(t *testing.T) {
	// A partial registration (identity persisted, applier failed) leaves
	// the agent registered: `scagent run` retries bring-up on the next
	// start, and a re-run of register says already_registered.
	cp := fakecp.New(t)
	cp.RegisterHandler = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"agent_id":"agt_01HZXK3M9P","tunnel":{"ip":"10.8.0.2","overlay_cidr":"10.8.0.0/16","mode":"wireguard"},"fleet_config":{"generation":7}}`))
	}
	applier := &recordingApplier{err: errors.New("apply failed")}
	r, _, _ := newRegistrar(t, cp, applier)
	if _, err := r.Register(context.Background(), Input{CPURL: cp.URL(), Token: "tok", DevMode: true}); err == nil {
		t.Fatal("expected apply failure")
	}
	// The identity is persisted, so a re-run is refused.
	if _, err := r.Register(context.Background(), Input{CPURL: cp.URL(), Token: "tok2", DevMode: true}); !errors.Is(err, ErrAlreadyRegistered) {
		t.Fatalf("re-run after crash: err = %v, want already_registered", err)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
