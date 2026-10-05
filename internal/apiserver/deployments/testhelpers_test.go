// SPDX-License-Identifier: Apache-2.0

package deployments

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/internal/engine"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// fakeReadiness is a scriptable Readiness.
type fakeReadiness struct{ ok bool }

func (f *fakeReadiness) Ready() (bool, string) { return f.ok, "" }

// testEnv wires a real apiserver.Server with the deployment routes and
// fake dependencies.
type testEnv struct {
	t    *testing.T
	api  *apiserver.Server
	clk  sys.Clock
	sg   *testSigner
	ro   *testSigner
	eng  *fakeEngine
	st   *fakeState
	ops  *fakeOps
	res  *fakeRestore
	hn   *fakeHostnames
	feat *fakeFeatures
}

func newTestEnv(t *testing.T) *testEnv {
	return newTestEnvDeps(t, nil)
}

// newTestEnvDeps builds a testEnv, letting the test adjust Deps before
// Register (e.g. a nil Restore handler).
func newTestEnvDeps(t *testing.T, mod func(*Deps)) *testEnv {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	pub, priv, _ := ed25519.GenerateKey(nil)
	roPub, roPriv, _ := ed25519.GenerateKey(nil)
	env := &testEnv{
		t:    t,
		clk:  clk,
		eng:  &fakeEngine{},
		st:   &fakeState{},
		ops:  &fakeOps{},
		res:  &fakeRestore{},
		hn:   &fakeHostnames{},
		feat: &fakeFeatures{},
		sg:   &testSigner{t: t, clk: clk, priv: priv, keyID: "k1"},
		ro:   &testSigner{t: t, clk: clk, priv: roPriv, keyID: "k2"},
	}
	cert, _ := testutil.GenCert(t)
	s := apiserver.New(apiserver.Options{
		Ready: &fakeReadiness{ok: true},
		Cert:  *cert,
		Keys: sign.NewKeySet(
			sign.PinnedKey{ID: "k1", Pub: pub, Role: sign.RoleAdmin},
			sign.PinnedKey{ID: "k2", Pub: roPub, Role: sign.RoleReadOnly},
		),
		Clock:  clk,
		Rnd:    testutil.SeededRand(1),
		Logger: testLogger(),
		Idem:   testutil.TempStoreClock(t, clk),
	})
	d := Deps{
		Engine:    env.eng,
		Lifecycle: env.eng,
		State:     env.st,
		Ops:       env.ops,
		Restore:   env.res,
		Hostnames: env.hn,
		Features:  env.feat,
		Clock:     clk,
		Log:       testLogger(),
	}
	if mod != nil {
		mod(&d)
	}
	Register(s, d)
	env.api = s
	return env
}

// signer returns the signer for the pinned admin key.
func (e *testEnv) signer() *testSigner { return e.sg }

// roSigner returns the signer for the pinned read-only key.
func (e *testEnv) roSigner() *testSigner { return e.ro }

// testSigner signs requests with one pinned key; each call uses a fresh
// nonce so consecutive requests are not replays.
type testSigner struct {
	t     *testing.T
	clk   sys.Clock
	priv  ed25519.PrivateKey
	keyID string
	n     int
}

func (s *testSigner) req(method, path string, body []byte) *http.Request {
	s.t.Helper()
	s.n++
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.RequestURI = "" // httptest sets it; client requests must not carry it
	sign.Sign(s.priv, s.keyID, req, body, s.clk.Now(), fmt.Sprintf("n%015d", s.n))
	return req
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// do signs and sends a request through the middleware chain, returning
// the status and body.
func (e *testEnv) do(sg *testSigner, method, path string, body []byte) (int, string) {
	e.t.Helper()
	status, _, resp := e.doFull(sg, method, path, body)
	return status, resp
}

// doFull is do but also returns the response headers.
func (e *testEnv) doFull(sg *testSigner, method, path string, body []byte) (int, http.Header, string) {
	e.t.Helper()
	rr := httptest.NewRecorder()
	e.api.Handler().ServeHTTP(rr, sg.req(method, path, body))
	return rr.Code, rr.Header(), rr.Body.String()
}

// doCT is do with extra request headers (e.g. Content-Type).
func (e *testEnv) doCT(sg *testSigner, method, path string, body []byte, hdr map[string]string) (int, string) {
	e.t.Helper()
	req := sg.req(method, path, body)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rr := httptest.NewRecorder()
	e.api.Handler().ServeHTTP(rr, req)
	return rr.Code, rr.Body.String()
}

// opID returns a valid operation id.
func opID(suffix string) string {
	return "op_" + strings.Repeat("a", 24) + suffix
}

// fakeEngine implements EngineAPI.
type fakeEngine struct {
	createFn    func(ctx context.Context, req apitypes.DeploymentRequest) (apitypes.Operation, error)
	dryRunFn    func(ctx context.Context, req apitypes.DeploymentRequest) (apitypes.DryRunResult, error)
	updateFn    func(ctx context.Context, id string, req apitypes.DeploymentRequest, o engine.UpdateOptions) (apitypes.Operation, error)
	patchFn     func(ctx context.Context, id string, p apitypes.DeploymentPatch) (apitypes.Operation, error)
	hostnamesFn func(ctx context.Context, id string, h apitypes.HostnamesRequest) (apitypes.Operation, error)
	redeployFn  func(ctx context.Context, id, service string, pull bool) (apitypes.Operation, error)
	startFn     func(ctx context.Context, id, service string) (apitypes.Operation, error)
	stopFn      func(ctx context.Context, id, service string, timeoutS int) (apitypes.Operation, error)
	restartFn   func(ctx context.Context, id, service string) (apitypes.Operation, error)
	deleteFn    func(ctx context.Context, id string, o engine.DeleteOptions) (apitypes.Operation, error)
	execFn      func(ctx context.Context, id string, req apitypes.ExecRequest) (apitypes.Operation, error)

	creates     int
	lastReq     apitypes.DeploymentRequest
	lastDryReq  apitypes.DeploymentRequest
	lastUpdate  apitypes.DeploymentRequest
	lastOpts    engine.UpdateOptions
	lastPatch   apitypes.DeploymentPatch
	lastHost    apitypes.HostnamesRequest
	lastService string
	lastPull    bool
	lastTimeout int
	lastDelete  engine.DeleteOptions
	lastExec    apitypes.ExecRequest
	execCalls   int
	deletes     int
}

func (f *fakeEngine) Create(ctx context.Context, req apitypes.DeploymentRequest) (apitypes.Operation, error) {
	f.creates++
	f.lastReq = req
	if f.createFn != nil {
		return f.createFn(ctx, req)
	}
	if err := validateLike(req); err != nil {
		return apitypes.Operation{}, err
	}
	return apitypes.Operation{ID: opID("c"), Kind: apitypes.OpDeploymentCreate, DeploymentID: req.DeploymentID, State: apitypes.OpRunning}, nil
}

// validateLike mirrors engine.validateRequest: the fake engine answers
// the same invalid_request the real engine would for a bad body, so the
// HTTP validation tests exercise the real mapping.
func validateLike(req apitypes.DeploymentRequest) error {
	if err := req.Validate(); err != nil {
		var ve *apitypes.ValidationError
		if errors.As(err, &ve) && len(ve.Fields) > 0 {
			return apierr.NewCode(apierr.InvalidRequest, ve.Fields[0].Msg).
				WithDetails("parameter", ve.Fields[0].Path)
		}
		return err
	}
	return nil
}

func (f *fakeEngine) DryRun(ctx context.Context, req apitypes.DeploymentRequest) (apitypes.DryRunResult, error) {
	f.lastDryReq = req
	if f.dryRunFn != nil {
		return f.dryRunFn(ctx, req)
	}
	return apitypes.DryRunResult{Valid: true, Capacity: apitypes.DryRunCapacity{Fits: true}}, nil
}

func (f *fakeEngine) Update(ctx context.Context, id string, req apitypes.DeploymentRequest, o engine.UpdateOptions) (apitypes.Operation, error) {
	f.lastUpdate = req
	f.lastOpts = o
	if f.updateFn != nil {
		return f.updateFn(ctx, id, req, o)
	}
	return apitypes.Operation{ID: opID("u"), Kind: apitypes.OpDeploymentUpdate, DeploymentID: id, State: apitypes.OpRunning}, nil
}

func (f *fakeEngine) Patch(ctx context.Context, id string, p apitypes.DeploymentPatch) (apitypes.Operation, error) {
	f.lastPatch = p
	if f.patchFn != nil {
		return f.patchFn(ctx, id, p)
	}
	return apitypes.Operation{ID: opID("p"), Kind: apitypes.OpDeploymentPatch, DeploymentID: id, State: apitypes.OpRunning}, nil
}

func (f *fakeEngine) UpdateHostnames(ctx context.Context, id string, h apitypes.HostnamesRequest) (apitypes.Operation, error) {
	f.lastHost = h
	if f.hostnamesFn != nil {
		return f.hostnamesFn(ctx, id, h)
	}
	return apitypes.Operation{ID: opID("h"), Kind: apitypes.OpDeploymentPatch, DeploymentID: id, State: apitypes.OpRunning}, nil
}

func (f *fakeEngine) Redeploy(ctx context.Context, id, service string, pull bool) (apitypes.Operation, error) {
	f.lastService = service
	f.lastPull = pull
	if f.redeployFn != nil {
		return f.redeployFn(ctx, id, service, pull)
	}
	return apitypes.Operation{ID: opID("r"), Kind: apitypes.OpDeploymentRedeploy, DeploymentID: id, State: apitypes.OpRunning}, nil
}

func (f *fakeEngine) Start(ctx context.Context, id, service string) (apitypes.Operation, error) {
	f.lastService = service
	if f.startFn != nil {
		return f.startFn(ctx, id, service)
	}
	return apitypes.Operation{ID: opID("s"), Kind: apitypes.OpDeploymentStart, DeploymentID: id, State: apitypes.OpRunning}, nil
}

func (f *fakeEngine) Stop(ctx context.Context, id, service string, timeoutS int) (apitypes.Operation, error) {
	f.lastService = service
	f.lastTimeout = timeoutS
	if f.stopFn != nil {
		return f.stopFn(ctx, id, service, timeoutS)
	}
	return apitypes.Operation{ID: opID("t"), Kind: apitypes.OpDeploymentStop, DeploymentID: id, State: apitypes.OpRunning}, nil
}

func (f *fakeEngine) Restart(ctx context.Context, id, service string) (apitypes.Operation, error) {
	f.lastService = service
	if f.restartFn != nil {
		return f.restartFn(ctx, id, service)
	}
	return apitypes.Operation{ID: opID("rs"), Kind: apitypes.OpDeploymentRestart, DeploymentID: id, State: apitypes.OpRunning}, nil
}

func (f *fakeEngine) Delete(ctx context.Context, id string, o engine.DeleteOptions) (apitypes.Operation, error) {
	f.deletes++
	f.lastDelete = o
	if f.deleteFn != nil {
		return f.deleteFn(ctx, id, o)
	}
	return apitypes.Operation{ID: opID("d"), Kind: apitypes.OpDeploymentDelete, DeploymentID: id, State: apitypes.OpRunning}, nil
}

func (f *fakeEngine) Exec(ctx context.Context, id string, req apitypes.ExecRequest) (apitypes.Operation, error) {
	f.execCalls++
	f.lastExec = req
	if f.execFn != nil {
		return f.execFn(ctx, id, req)
	}
	return apitypes.Operation{ID: opID("e"), Kind: apitypes.OpDeploymentExec, DeploymentID: id, State: apitypes.OpRunning}, nil
}

// fakeFeatures implements ExecFeature. Exec is enabled only when the
// local configuration AND the fleet flag both allow it (guide §11.6).
type fakeFeatures struct {
	local bool
	fleet bool
}

func (f *fakeFeatures) Exec() bool { return f.local && f.fleet }

// fakeState implements StateReader.
type fakeState struct {
	listFn func(ctx context.Context, f ListFilter) ([]apitypes.DeploymentSummary, string, error)
	getFn  func(ctx context.Context, id string, refresh bool) (apitypes.Deployment, error)
	lastF  ListFilter
	lastID string
	lastRF bool
}

func (f *fakeState) List(ctx context.Context, fl ListFilter) ([]apitypes.DeploymentSummary, string, error) {
	f.lastF = fl
	if f.listFn != nil {
		return f.listFn(ctx, fl)
	}
	return []apitypes.DeploymentSummary{}, "", nil
}

func (f *fakeState) Get(ctx context.Context, id string, refresh bool) (apitypes.Deployment, error) {
	f.lastID = id
	f.lastRF = refresh
	if f.getFn != nil {
		return f.getFn(ctx, id, refresh)
	}
	return apitypes.Deployment{DeploymentID: id, State: apitypes.StateRunning, Revision: 1}, nil
}

// fakeOps implements OpsAPI.
type fakeOps struct {
	waitFn func(ctx context.Context, id string, max time.Duration) (apitypes.Operation, bool, error)
	getFn  func(ctx context.Context, id string) (apitypes.Operation, error)
}

func (f *fakeOps) Wait(ctx context.Context, id string, max time.Duration) (apitypes.Operation, bool, error) {
	if f.waitFn != nil {
		return f.waitFn(ctx, id, max)
	}
	return apitypes.Operation{ID: id, State: apitypes.OpSucceeded}, true, nil
}

func (f *fakeOps) Get(ctx context.Context, id string) (apitypes.Operation, error) {
	if f.getFn != nil {
		return f.getFn(ctx, id)
	}
	return apitypes.Operation{ID: id, State: apitypes.OpSucceeded}, nil
}

// fakeRestore implements RestoreHandler.
type fakeRestore struct {
	restoreFn func(ctx context.Context, req apitypes.DeploymentRequest) (apitypes.Operation, error)
	calls     int
	lastReq   apitypes.DeploymentRequest
}

func (f *fakeRestore) Restore(ctx context.Context, req apitypes.DeploymentRequest) (apitypes.Operation, error) {
	f.calls++
	f.lastReq = req
	if f.restoreFn != nil {
		return f.restoreFn(ctx, req)
	}
	return apitypes.Operation{ID: opID("rs"), Kind: apitypes.OpDeploymentRestore, DeploymentID: req.DeploymentID, State: apitypes.OpRunning}, nil
}

// fakeHostnames implements HostnameIndex.
type fakeHostnames struct {
	allFn func(ctx context.Context) ([]apitypes.HostnameRow, error)
}

func (f *fakeHostnames) All(ctx context.Context) ([]apitypes.HostnameRow, error) {
	if f.allFn != nil {
		return f.allFn(ctx)
	}
	return nil, nil
}

// tlsClient is unused but keeps the tls import honest.
var _ = tls.VersionTLS13
