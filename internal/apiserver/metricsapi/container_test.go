// SPDX-License-Identifier: Apache-2.0

package metricsapi

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// newDeploymentEnv builds a server with the deployment metrics
// endpoints wired to fakes.
func newDeploymentEnv(t *testing.T) *deploymentEnv {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	pub, priv, _ := ed25519.GenerateKey(nil)
	env := &deploymentEnv{
		t:   t,
		clk: clk,
		sg:  &testSigner{t: t, clk: clk, priv: priv, keyID: "k1"},
	}
	cert, _ := testutil.GenCert(t)
	s := apiserver.New(apiserver.Options{
		Ready: &fakeReadiness{ok: true},
		Cert:  *cert,
		Keys: sign.NewKeySet(
			sign.PinnedKey{ID: "k1", Pub: pub, Role: sign.RoleAdmin},
		),
		Clock:  clk,
		Rnd:    testutil.SeededRand(1),
		Logger: testLogger(),
	})
	env.subCh = make(chan apitypes.DeploymentSample, 64)
	Register(s, Deps{
		Latest: func() apitypes.HostSample { return env.hostLatest },
		Range: func(context.Context, time.Time, time.Time, time.Duration, int, int64) ([]apitypes.HostSample, int64, error) {
			return nil, 0, nil
		},
		Clock: clk,
		Log:   testLogger(),
		DeploymentLatest: func() []apitypes.DeploymentSample {
			return env.deployments
		},
		DeploymentLatestOne: func(depID string) (apitypes.DeploymentSample, bool) {
			for _, s := range env.deployments {
				if s.DeploymentID == depID {
					return s, true
				}
			}
			return apitypes.DeploymentSample{}, false
		},
		DeploymentRange: func(ctx context.Context, depID string, from, to time.Time, res time.Duration, limit int, after int64) ([]apitypes.DeploymentSample, int64, error) {
			if env.rangeFn != nil {
				return env.rangeFn(ctx, depID, from, to, res, limit, after)
			}
			return nil, 0, nil
		},
		DeploymentExists: func(ctx context.Context, depID string) (bool, error) {
			return env.exists[depID], nil
		},
		Subscribe:   func() chan apitypes.DeploymentSample { return env.subCh },
		Unsubscribe: func(chan apitypes.DeploymentSample) {},
	})
	env.api = s
	return env
}

type deploymentEnv struct {
	t           *testing.T
	clk         *sys.FakeClock
	sg          *testSigner
	api         *apiserver.Server
	hostLatest  apitypes.HostSample
	deployments []apitypes.DeploymentSample
	exists      map[string]bool
	rangeFn     func(ctx context.Context, depID string, from, to time.Time, res time.Duration, limit int, after int64) ([]apitypes.DeploymentSample, int64, error)
	subCh       chan apitypes.DeploymentSample
}

func (e *deploymentEnv) do(method, path string) (int, string) {
	e.t.Helper()
	rr := httptest.NewRecorder()
	e.api.Handler().ServeHTTP(rr, e.sg.req(method, path, nil))
	return rr.Code, rr.Body.String()
}

func depSample(depID string, ts int64) apitypes.DeploymentSample {
	return apitypes.DeploymentSample{
		DeploymentID: depID,
		Time:         time.Unix(ts, 0).UTC(),
		Services: map[string]apitypes.ServiceSample{
			"web": {State: "running", CPUPercent: 12.5, MemoryBytes: 100},
		},
		Disk: apitypes.DeploymentSampleDisk{UsedBytes: 700, QuotaBytes: 1000},
	}
}

func TestDeploymentMetrics_List(t *testing.T) {
	env := newDeploymentEnv(t)
	env.deployments = []apitypes.DeploymentSample{depSample("app-1", 100), depSample("app-2", 100)}
	code, body := env.do("GET", "/v1/metrics/deployments")
	if code != http.StatusOK {
		t.Fatalf("status = %d, want 200", code)
	}
	var got apitypes.List[apitypes.DeploymentSample]
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Items) != 2 || got.Items[0].DeploymentID != "app-1" {
		t.Fatalf("items = %+v", got.Items)
	}
	if got.Next != nil {
		t.Fatalf("next = %v, want null", got.Next)
	}
}

func TestDeploymentMetrics_UnknownDeployment404(t *testing.T) {
	env := newDeploymentEnv(t)
	env.exists = map[string]bool{"app-1": true}
	code, body := env.do("GET", "/v1/deployments/nope/metrics")
	if code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 (body: %s)", code, body)
	}
	if !strings.Contains(body, "not_found") {
		t.Fatalf("error code missing: %s", body)
	}
}

func TestDeploymentMetrics_Get(t *testing.T) {
	env := newDeploymentEnv(t)
	env.exists = map[string]bool{"app-1": true}
	env.deployments = []apitypes.DeploymentSample{depSample("app-1", 100)}
	code, body := env.do("GET", "/v1/deployments/app-1/metrics")
	if code != http.StatusOK {
		t.Fatalf("status = %d, want 200", code)
	}
	var got apitypes.DeploymentSample
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	if got.DeploymentID != "app-1" || got.Services["web"].CPUPercent != 12.5 {
		t.Fatalf("sample = %+v", got)
	}
}

func TestDeploymentMetrics_History(t *testing.T) {
	env := newDeploymentEnv(t)
	env.exists = map[string]bool{"app-1": true}
	env.rangeFn = func(ctx context.Context, depID string, from, to time.Time, res time.Duration, limit int, after int64) ([]apitypes.DeploymentSample, int64, error) {
		return []apitypes.DeploymentSample{depSample("app-1", 100)}, 0, nil
	}
	code, body := env.do("GET", "/v1/deployments/app-1/metrics/history?resolution=5s&from=100&to=200")
	if code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", code, body)
	}
	var got apitypes.List[apitypes.DeploymentSample]
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Items) != 1 || got.Items[0].DeploymentID != "app-1" {
		t.Fatalf("items = %+v", got.Items)
	}
}

func TestPrometheus_TextExposition(t *testing.T) {
	env := newDeploymentEnv(t)
	env.hostLatest = apitypes.HostSample{CPU: apitypes.HostCPU{Percent: 10}}
	env.deployments = []apitypes.DeploymentSample{depSample("app-1", 100)}
	rr := httptest.NewRecorder()
	env.api.Handler().ServeHTTP(rr, env.sg.req("GET", "/v1/metrics/prometheus", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	if ct := rr.Header().Get("Content-Type"); ct != "text/plain; version=0.0.4; charset=utf-8" {
		t.Fatalf("content-type = %q", ct)
	}
	body := rr.Body.String()
	if !strings.Contains(body, "scagent_host_cpu_percent 10") {
		t.Fatalf("host series missing:\n%s", body)
	}
	if !strings.Contains(body, `scagent_container_cpu_percent{deployment="app-1",service="web"} 12.5`) {
		t.Fatalf("container series missing:\n%s", body)
	}
}

func TestStream_EmitsHostAndDeploymentEventsEvery5s(t *testing.T) {
	env := newDeploymentEnv(t)
	env.hostLatest = apitypes.HostSample{CPU: apitypes.HostCPU{Percent: 10}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rr := newSyncRecorder()
	req := env.sg.req("GET", "/v1/metrics/stream", nil).WithContext(ctx)
	done := make(chan struct{})
	go func() {
		env.api.Handler().ServeHTTP(rr, req)
		close(done)
	}()
	env.clk.BlockUntil(1) // the stream handler's 5 s ticker
	env.clk.Advance(5 * time.Second)
	env.subCh <- depSample("app-1", 100)
	waitFor(t, func() bool {
		body := rr.body()
		return strings.Contains(body, "event: host") && strings.Contains(body, "event: deployment")
	})
	body := rr.body()
	if !strings.Contains(body, "event: host\ndata:") {
		t.Fatalf("host event framing wrong:\n%s", body)
	}
	if !strings.Contains(body, `"deployment_id":"app-1"`) {
		t.Fatalf("deployment event data missing:\n%s", body)
	}
	cancel()
	<-done
}

func TestStream_DeploymentFilter(t *testing.T) {
	env := newDeploymentEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rr := newSyncRecorder()
	req := env.sg.req("GET", "/v1/metrics/stream?deployment_id=app-1", nil).WithContext(ctx)
	done := make(chan struct{})
	go func() {
		env.api.Handler().ServeHTTP(rr, req)
		close(done)
	}()
	env.clk.BlockUntil(1)
	env.subCh <- depSample("app-1", 100)
	env.subCh <- depSample("app-2", 100)
	waitFor(t, func() bool { return strings.Contains(rr.body(), `"deployment_id":"app-1"`) })
	time.Sleep(50 * time.Millisecond)
	if strings.Contains(rr.body(), `"deployment_id":"app-2"`) {
		t.Fatalf("filtered deployment leaked:\n%s", rr.body())
	}
	cancel()
	<-done
}

// syncRecorder is a ResponseRecorder safe for concurrent Write (handler
// goroutine) and body reads (test goroutine).
type syncRecorder struct {
	mu sync.Mutex
	*httptest.ResponseRecorder
}

func newSyncRecorder() *syncRecorder {
	return &syncRecorder{ResponseRecorder: httptest.NewRecorder()}
}

func (r *syncRecorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ResponseRecorder.Write(p)
}

func (r *syncRecorder) WriteHeader(code int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ResponseRecorder.WriteHeader(code)
}

func (r *syncRecorder) body() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ResponseRecorder.Body.String()
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not met within timeout")
}
