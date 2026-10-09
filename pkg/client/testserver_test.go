// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"log/slog"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver/agentapi"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver/backupapi"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver/deployments"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver/eventsapi"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver/fleetapi"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver/logsapi"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver/metricsapi"
	"github.com/RestlessDev/simple-container-agent/internal/backup"
	"github.com/RestlessDev/simple-container-agent/internal/capacity"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/internal/engine"
	"github.com/RestlessDev/simple-container-agent/internal/events"
	"github.com/RestlessDev/simple-container-agent/internal/ops"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/internal/wireguard"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// testServer wires a real apiserver.Server with fake dependencies for
// the routes the client tests exercise)Skip, and returns an httptest
// server plus a client configured to talk to it (pinned to the server's
// SPKI, signing with the pinned admin key).
type testServer struct {
	t      *testing.T
	api    *apiserver.Server
	clk    sys.Clock
	priv   ed25519.PrivateKey
	keyID  string
	eng    *fakeEngine
	st     *fakeState
	bus    *events.Bus
	ops    *ops.Service
	ts     *httptest.Server
	client *Client
}

func newTestServer(t *testing.T) *testServer {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	pub, priv, _ := ed25519.GenerateKey(nil)
	ts := &testServer{
		t:     t,
		clk:   clk,
		priv:  priv,
		keyID: "k1",
		eng:   &fakeEngine{},
		st:    &fakeState{},
	}
	cert, _ := testutil.GenCert(t)
	st := testutil.TempStoreClock(t, clk)
	ts.bus = events.NewBus(st, clk)
	opsSvc := &ops.Service{Store: st, Clock: clk, Rand: testutil.SeededRand(1)}
	ts.ops = opsSvc
	s := apiserver.New(apiserver.Options{
		Ready: &fakeReadiness{ok: true},
		Cert:  *cert,
		Keys: sign.NewKeySet(
			sign.PinnedKey{ID: "k1", Pub: pub, Role: sign.RoleAdmin},
		),
		Clock:  clk,
		Rnd:    testutil.SeededRand(1),
		Logger: testLogger(),
		Idem:   st,
		Ops:    opsSvc,
	})
	agentapi.Register(s, agentapi.Deps{
		State:        st,
		Identity:     &fakeIdentity{},
		Capacity:     &fakeCapacity{},
		WG:           &fakeWG{},
		Health:       &fakeHealth{},
		Logs:         &fakeAgentLogs{},
		Rotator:      &fakeRotator{},
		Decommission: &fakeDecommissioner{},
		Features:     &fakeFeatures{},
		Clock:        clk,
		Version:      "test",
		Log:          testLogger(),
	})
	deployments.Register(s, deployments.Deps{
		Engine:    ts.eng,
		Lifecycle: ts.eng,
		State:     ts.st,
		Ops:       ts.eng,
		Restore:   nil,
		Hostnames: &fakeHostnames{},
		Features:  &fakeFeatures{},
		Clock:     clk,
		Log:       testLogger(),
	})
	logsapi.Register(s, logsapi.Deps{Podman: &fakeLogSource{}, State: st, Clock: clk, Log: testLogger()})
	eventsapi.Register(s, eventsapi.Deps{Bus: ts.bus, State: st, Clock: clk, Log: testLogger()})
	metricsapi.Register(s, metricsapi.Deps{
		Latest: func() apitypes.HostSample { return apitypes.HostSample{} },
		Range: func(ctx context.Context, from, to time.Time, res time.Duration, limit int, after int64) ([]apitypes.HostSample, int64, error) {
			return nil, 0, nil
		},
		Clock:               clk,
		Log:                 testLogger(),
		DeploymentLatest:    func() []apitypes.DeploymentSample { return nil },
		DeploymentLatestOne: func(depID string) (apitypes.DeploymentSample, bool) { return apitypes.DeploymentSample{}, false },
		DeploymentRange: func(ctx context.Context, depID string, from, to time.Time, res time.Duration, limit int, after int64) ([]apitypes.DeploymentSample, int64, error) {
			return nil, 0, nil
		},
		DeploymentExists: func(ctx context.Context, depID string) (bool, error) { return true, nil },
		Subscribe:        func() chan apitypes.DeploymentSample { return make(chan apitypes.DeploymentSample) },
		Unsubscribe:      func(ch chan apitypes.DeploymentSample) {},
	})
	fleetapi.Register(s, fleetapi.Deps{
		Apply: func(ctx context.Context, raw []byte, source string) (int64, bool, error) {
			return 0, false, nil
		},
		ApplyNetworkOnly: func(ctx context.Context, raw []byte) (int64, bool, error) {
			return 0, false, nil
		},
		Log: testLogger(),
	})
	backupapi.Register(s, backupapi.Deps{
		Backup:   &fakeBackupRunner{},
		Ops:      opsSvc,
		State:    &fakeDeploymentState{},
		Targets:  &fakeTargetStore{},
		Verifier: &fakeVerifier{},
		Restorer: &fakeRestorer{},
		Open: func(sv apitypes.SealedValue, aad []byte) ([]byte, error) {
			return []byte("key"), nil
		},
	})
	ts.api = s

	// Serve over TLS and pin the client to the server's SPKI.
	ts.ts = httptest.NewUnstartedServer(s.Handler())
	ts.ts.TLS = &tls.Config{Certificates: []tls.Certificate{*cert}}
	ts.ts.StartTLS()
	spki := spkiOf(t, cert)
	c, err := New(Options{
		BaseURL:      ts.ts.URL,
		ClientCert:   *cert,
		AgentSPKIPin: "sha256:" + spki,
		SignKey:      priv,
		KeyID:        "k1",
		Clock:        clk.Now,
	})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	ts.client = c
	return ts
}

func (ts *testServer) Close() {
	ts.ts.Close()
}

// spkiOf returns the hex SHA-256 of the certificate's SPKI.
func spkiOf(t *testing.T, cert *tls.Certificate) string {
	t.Helper()
	leaf := cert.Leaf
	if leaf == nil {
		leaf, _ = x509.ParseCertificate(cert.Certificate[0])
	}
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

type fakeReadiness struct{ ok bool }

func (f *fakeReadiness) Ready() (bool, string) { return f.ok, "" }

func testLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

// ---- fakes ----

type fakeIdentity struct{}

func (f *fakeIdentity) AgentID() string { return "agent-1" }
func (f *fakeIdentity) PublicKeys() apitypes.PublicKeys {
	return apitypes.PublicKeys{Sign: "c2lnbg", Enc: "ZW5j"}
}
func (f *fakeIdentity) Labels() map[string]string { return nil }
func (f *fakeIdentity) Tunnel() apitypes.TunnelInfo {
	return apitypes.TunnelInfo{Mode: "direct"}
}
func (f *fakeIdentity) Host() apitypes.HostFacts { return apitypes.HostFacts{} }
func (f *fakeIdentity) AppliedGeneration() int64 { return 0 }
func (f *fakeIdentity) StartedAt() time.Time     { return time.Time{} }

type fakeCapacity struct{}

func (f *fakeCapacity) Snapshot(ctx context.Context) (capacity.Snapshot, error) {
	return capacity.Snapshot{}, nil
}

type fakeWG struct{}

func (f *fakeWG) Status(ctx context.Context) (wireguard.Status, error) {
	return wireguard.Status{}, nil
}

type fakeHealth struct{}

func (f *fakeHealth) Health(ctx context.Context) apitypes.Health {
	return apitypes.Health{Status: "ok"}
}

type fakeAgentLogs struct{}

func (f *fakeAgentLogs) Logs(ctx context.Context, id string, o podman.LogOptions) (<-chan podman.LogLine, error) {
	ch := make(chan podman.LogLine)
	close(ch)
	return ch, nil
}

type fakeRotator struct{}

func (f *fakeRotator) Rotate(ctx context.Context) (apitypes.RotateKeyResponse, func(), error) {
	return apitypes.RotateKeyResponse{}, func() {}, nil
}

type fakeDecommissioner struct{}

func (f *fakeDecommissioner) Decommission(ctx context.Context) (apitypes.Operation, error) {
	return apitypes.Operation{ID: "op-1", State: apitypes.OpSucceeded}, nil
}

type fakeFeatures struct{}

func (f *fakeFeatures) Exec() bool                    { return true }
func (f *fakeFeatures) Features() []string            { return nil }
func (f *fakeFeatures) Capabilities() map[string]bool { return nil }

type fakeHostnames struct{}

func (f *fakeHostnames) All(ctx context.Context) ([]apitypes.HostnameRow, error) {
	return []apitypes.HostnameRow{}, nil
}

type fakeLogSource struct{}

func (f *fakeLogSource) Logs(ctx context.Context, id string, o podman.LogOptions) (<-chan podman.LogLine, error) {
	ch := make(chan podman.LogLine)
	close(ch)
	return ch, nil
}

// fakeEngine implements the deployment EngineAPI, LifecycleEngine and
// OpsAPI surfaces.
type fakeEngine struct {
	created []apitypes.DeploymentRequest
	ops     map[string]apitypes.Operation
}

func (f *fakeEngine) Create(ctx context.Context, req apitypes.DeploymentRequest) (apitypes.Operation, error) {
	f.created = append(f.created, req)
	return apitypes.Operation{ID: "op-create", State: apitypes.OpSucceeded, DeploymentID: req.DeploymentID}, nil
}
func (f *fakeEngine) DryRun(ctx context.Context, req apitypes.DeploymentRequest) (apitypes.DryRunResult, error) {
	return apitypes.DryRunResult{Valid: true}, nil
}
func (f *fakeEngine) Update(ctx context.Context, id string, req apitypes.DeploymentRequest, o engine.UpdateOptions) (apitypes.Operation, error) {
	return apitypes.Operation{ID: "op-update", State: apitypes.OpSucceeded, DeploymentID: id}, nil
}
func (f *fakeEngine) Patch(ctx context.Context, id string, p apitypes.DeploymentPatch) (apitypes.Operation, error) {
	return apitypes.Operation{ID: "op-patch", State: apitypes.OpSucceeded, DeploymentID: id}, nil
}
func (f *fakeEngine) UpdateHostnames(ctx context.Context, id string, h apitypes.HostnamesRequest) (apitypes.Operation, error) {
	return apitypes.Operation{ID: "op-hostnames", State: apitypes.OpSucceeded, DeploymentID: id}, nil
}
func (f *fakeEngine) Redeploy(ctx context.Context, id, service string, pull bool) (apitypes.Operation, error) {
	return apitypes.Operation{ID: "op-redeploy", State: apitypes.OpSucceeded, DeploymentID: id}, nil
}
func (f *fakeEngine) Start(ctx context.Context, id, service string) (apitypes.Operation, error) {
	return apitypes.Operation{ID: "op-start", State: apitypes.OpSucceeded, DeploymentID: id}, nil
}
func (f *fakeEngine) Stop(ctx context.Context, id, service string, timeoutS int) (apitypes.Operation, error) {
	return apitypes.Operation{ID: "op-stop", State: apitypes.OpSucceeded, DeploymentID: id}, nil
}
func (f *fakeEngine) Restart(ctx context.Context, id, service string) (apitypes.Operation, error) {
	return apitypes.Operation{ID: "op-restart", State: apitypes.OpSucceeded, DeploymentID: id}, nil
}
func (f *fakeEngine) Delete(ctx context.Context, id string, o engine.DeleteOptions) (apitypes.Operation, error) {
	return apitypes.Operation{ID: "op-delete", State: apitypes.OpSucceeded, DeploymentID: id}, nil
}
func (f *fakeEngine) Exec(ctx context.Context, id string, req apitypes.ExecRequest) (apitypes.Operation, error) {
	return apitypes.Operation{ID: "op-exec", State: apitypes.OpSucceeded, DeploymentID: id}, nil
}
func (f *fakeEngine) Wait(ctx context.Context, id string, max time.Duration) (apitypes.Operation, bool, error) {
	return apitypes.Operation{ID: id, State: apitypes.OpSucceeded}, true, nil
}
func (f *fakeEngine) Get(ctx context.Context, id string) (apitypes.Operation, error) {
	if f.ops != nil {
		if op, ok := f.ops[id]; ok {
			return op, nil
		}
	}
	return apitypes.Operation{ID: id, State: apitypes.OpSucceeded}, nil
}

// fakeState implements the deployments StateReader.
type fakeState struct{}

func (f *fakeState) List(ctx context.Context, fl deployments.ListFilter) ([]apitypes.DeploymentSummary, string, error) {
	return nil, "", nil
}
func (f *fakeState) Get(ctx context.Context, id string, refresh bool) (apitypes.Deployment, error) {
	return apitypes.Deployment{}, nil
}

// ---- backupapi fakes ----

type fakeBackupRunner struct{}

func (f *fakeBackupRunner) RunToBackup(ctx context.Context, req backup.BackupRequest) (*backup.BackupResult, error) {
	return &backup.BackupResult{BackupID: "bk-" + req.Target}, nil
}

type fakeVerifier struct{}

func (f *fakeVerifier) Verify(ctx context.Context, req backup.VerifyRequest) (*backup.VerifyResult, error) {
	return &backup.VerifyResult{OK: true}, nil
}

type fakeRestorer struct{}

func (f *fakeRestorer) Restore(ctx context.Context, req backup.RestoreRequest, ov *apitypes.RestoreOverrides) (*apitypes.Deployment, error) {
	return &apitypes.Deployment{}, nil
}

type fakeTargetStore struct{}

func (f *fakeTargetStore) Get(ctx context.Context, name string) (backup.Target, error) {
	return backup.Target{Name: name}, nil
}
func (f *fakeTargetStore) All(ctx context.Context) ([]backup.Target, error) { return nil, nil }
func (f *fakeTargetStore) Put(ctx context.Context, name string, t backup.Target, sealed apitypes.SealedValue) error {
	return nil
}
func (f *fakeTargetStore) Credentials(ctx context.Context, name string) (backup.Credentials, error) {
	return backup.Credentials{AccessKeyID: "ak", SecretAccessKey: "sk"}, nil
}

type fakeDeploymentState struct{}

func (f *fakeDeploymentState) GetDeployment(ctx context.Context, id string) (state.Deployment, error) {
	return state.Deployment{ID: id}, nil
}
func (f *fakeDeploymentState) SetLastBackupAt(ctx context.Context, depID string, at time.Time) error {
	return nil
}
