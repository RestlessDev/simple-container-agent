// SPDX-License-Identifier: Apache-2.0

package metricsapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/code/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
	"github.com/RestlessDev/simple-container-agent/code/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

type fakeReadiness struct{ ok bool }

func (f *fakeReadiness) Ready() (bool, string) { return f.ok, "" }

type testEnv struct {
	t       *testing.T
	api     *apiserver.Server
	clk     sys.Clock
	sg      *testSigner
	ro      *testSigner
	latest  apitypes.HostSample
	rangeFn func(ctx context.Context, from, to time.Time, res time.Duration, limit int, after int64) ([]apitypes.HostSample, int64, error)
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	pub, priv, _ := ed25519.GenerateKey(nil)
	roPub, roPriv, _ := ed25519.GenerateKey(nil)
	env := &testEnv{
		t:   t,
		clk: clk,
		sg:  &testSigner{t: t, clk: clk, priv: priv, keyID: "k1"},
		ro:  &testSigner{t: t, clk: clk, priv: roPriv, keyID: "k2"},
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
	})
	Register(s, Deps{
		Latest: func() apitypes.HostSample { return env.latest },
		Range: func(ctx context.Context, from, to time.Time, res time.Duration, limit int, after int64) ([]apitypes.HostSample, int64, error) {
			if env.rangeFn != nil {
				return env.rangeFn(ctx, from, to, res, limit, after)
			}
			return nil, 0, nil
		},
		Clock: clk,
		Log:   testLogger(),
	})
	env.api = s
	return env
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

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
	req.RequestURI = ""
	sign.Sign(s.priv, s.keyID, req, body, s.clk.Now(), fmt.Sprintf("n%015d", s.n))
	return req
}

func (e *testEnv) do(sg *testSigner, method, path string) (int, string) {
	e.t.Helper()
	rr := httptest.NewRecorder()
	e.api.Handler().ServeHTTP(rr, sg.req(method, path, nil))
	return rr.Code, rr.Body.String()
}

func sampleAt(ts int64) apitypes.HostSample {
	return apitypes.HostSample{
		Time: time.Unix(ts, 0).UTC(),
		CPU:  apitypes.HostCPU{Percent: 10, PerCore: []float64{10}, Load1: 0.5, Load5: 0.4, Load15: 0.3},
		Memory: apitypes.HostMemory{
			TotalBytes: 1000, UsedBytes: 500, AvailableBytes: 500, SwapUsedBytes: 0,
		},
		Disks: []apitypes.HostDisk{{Mount: "/", TotalBytes: 100, UsedBytes: 50, InodesUsed: 5, InodesTotal: 10}},
		Network: apitypes.HostNetwork{
			RXBytes: 100, TXBytes: 50, RXBps: 1.5, TXBps: 0.5,
		},
		Tunnel:     apitypes.HostTunnel{RXBytes: 10, TXBytes: 5},
		Allocated:  apitypes.HostAllocated{MemoryBytes: 200, CPUMillicores: 100, DiskBytes: 50, Ports: 3},
		Containers: apitypes.HostContainers{Running: 2, Stopped: 1, Unhealthy: 0},
	}
}

func TestHostEndpoint_JSONGolden(t *testing.T) {
	env := newTestEnv(t)
	env.latest = sampleAt(1789916645)
	status, body := env.do(env.sg, "GET", "/v1/metrics/host")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	testutil.Golden(t, "host_endpoint", []byte(body))
}

func TestHostEndpoint_RequiresReadRole(t *testing.T) {
	env := newTestEnv(t)
	env.latest = sampleAt(1789916645)
	// Unsigned: 401.
	rr := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/v1/metrics/host", nil)
	env.api.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned status = %d, want 401", rr.Code)
	}
	// Read-only role: 200.
	status, _ := env.do(env.ro, "GET", "/v1/metrics/host")
	if status != http.StatusOK {
		t.Fatalf("read-only status = %d, want 200", status)
	}
}

func TestHistoryEndpoint_FromToResolution60s(t *testing.T) {
	env := newTestEnv(t)
	env.rangeFn = func(ctx context.Context, from, to time.Time, res time.Duration, limit int, after int64) ([]apitypes.HostSample, int64, error) {
		if res != 60*time.Second {
			t.Fatalf("res = %v, want 60s", res)
		}
		if from.Unix() != 1789916400 || to.Unix() != 1789916645 {
			t.Fatalf("range = %v..%v", from, to)
		}
		if limit != maxPoints {
			t.Fatalf("limit = %d, want %d", limit, maxPoints)
		}
		if after != -1 {
			t.Fatalf("after = %d, want -1", after)
		}
		return []apitypes.HostSample{sampleAt(1789916400), sampleAt(1789916460)}, 0, nil
	}
	status, body := env.do(env.sg, "GET", "/v1/metrics/host/history?from=1789916400&to=1789916645&resolution=60s")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", status, body)
	}
	if !bytes.Contains([]byte(body), []byte(`"items"`)) || !bytes.Contains([]byte(body), []byte(`"next":null`)) {
		t.Fatalf("body = %s", body)
	}
}

func TestHistoryEndpoint_Resolution5sOnlyLast24h(t *testing.T) {
	env := newTestEnv(t)
	env.rangeFn = func(ctx context.Context, from, to time.Time, res time.Duration, limit int, after int64) ([]apitypes.HostSample, int64, error) {
		if res != 5*time.Second {
			t.Fatalf("res = %v, want 5s", res)
		}
		return []apitypes.HostSample{sampleAt(1789916645)}, 0, nil
	}
	status, body := env.do(env.sg, "GET", "/v1/metrics/host/history?resolution=5s")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", status, body)
	}
	if !bytes.Contains([]byte(body), []byte(`"time":"2026-09-20T15:04:05Z"`)) {
		t.Fatalf("body = %s", body)
	}
}

func TestHistoryEndpoint_AcceptsUnixSecondsAndRFC3339(t *testing.T) {
	env := newTestEnv(t)
	env.rangeFn = func(ctx context.Context, from, to time.Time, res time.Duration, limit int, after int64) ([]apitypes.HostSample, int64, error) {
		if from.Unix() != 1789916400 || to.Unix() != 1789916645 {
			t.Fatalf("range = %v..%v", from, to)
		}
		return nil, 0, nil
	}
	status, body := env.do(env.sg, "GET", "/v1/metrics/host/history?from=2026-09-20T15:00:00Z&to=2026-09-20T15:04:05Z")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", status, body)
	}
}

func TestHistoryEndpoint_ParamValidation(t *testing.T) {
	env := newTestEnv(t)
	cases := []struct {
		name string
		path string
		code int
	}{
		{"bad resolution", "/v1/metrics/host/history?resolution=10s", http.StatusBadRequest},
		{"bad from", "/v1/metrics/host/history?from=notatime", http.StatusBadRequest},
		{"bad to", "/v1/metrics/host/history?to=notatime", http.StatusBadRequest},
		{"from after to", "/v1/metrics/host/history?from=200&to=100", http.StatusBadRequest},
		{"bad cursor", "/v1/metrics/host/history?cursor=zzz", http.StatusBadRequest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			status, body := env.do(env.sg, "GET", c.path)
			if status != c.code {
				t.Fatalf("status = %d, want %d: %s", status, c.code, body)
			}
			if !bytes.Contains([]byte(body), []byte(`"code"`)) {
				t.Fatalf("body has no error code: %s", body)
			}
		})
	}
}

func TestHistoryEndpoint_ListEnvelopeItemsNext(t *testing.T) {
	env := newTestEnv(t)
	env.rangeFn = func(ctx context.Context, from, to time.Time, res time.Duration, limit int, after int64) ([]apitypes.HostSample, int64, error) {
		return []apitypes.HostSample{sampleAt(1789916400)}, 1789916400, nil
	}
	status, body := env.do(env.sg, "GET", "/v1/metrics/host/history")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", status, body)
	}
	if !bytes.Contains([]byte(body), []byte(`"next":"`)) {
		t.Fatalf("body has no next cursor: %s", body)
	}
	// The cursor round-trips: the next page passes it as after.
	env.rangeFn = func(ctx context.Context, from, to time.Time, res time.Duration, limit int, after int64) ([]apitypes.HostSample, int64, error) {
		if after != 1789916400 {
			t.Fatalf("after = %d, want 1789916400", after)
		}
		return nil, 0, nil
	}
	status, _ = env.do(env.sg, "GET", "/v1/metrics/host/history?cursor="+cursorFrom(t, body))
	if status != http.StatusOK {
		t.Fatalf("second page status = %d, want 200", status)
	}
}

func cursorFrom(t *testing.T, body string) string {
	t.Helper()
	// {"items":[...],"next":"<cursor>"}
	idx := bytes.Index([]byte(body), []byte(`"next":"`))
	if idx < 0 {
		t.Fatalf("no next in %s", body)
	}
	rest := body[idx+len(`"next":"`):]
	end := bytes.IndexByte([]byte(rest), '"')
	if end < 0 {
		t.Fatalf("unterminated cursor in %s", body)
	}
	return rest[:end]
}

func TestHistoryEndpoint_RequiresReadRole(t *testing.T) {
	env := newTestEnv(t)
	rr := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/v1/metrics/host/history", nil)
	env.api.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned status = %d, want 401", rr.Code)
	}
	status, _ := env.do(env.ro, "GET", "/v1/metrics/host/history")
	if status != http.StatusOK {
		t.Fatalf("read-only status = %d, want 200", status)
	}
}
