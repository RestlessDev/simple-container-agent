// SPDX-License-Identifier: Apache-2.0

package eventsapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/code/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/code/internal/events"
	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
	"github.com/RestlessDev/simple-container-agent/code/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

type testEnv struct {
	t   *testing.T
	api *apiserver.Server
	clk *sys.FakeClock
	st  *state.Store
	bus *events.Bus
	sg  *testSigner
	ro  *testSigner
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	st := testutil.TempStoreClock(t, clk)
	ctx := context.Background()
	if err := st.CreateDeployment(ctx, state.Deployment{
		ID: "app-1", State: "running", Desired: "running", SpecHash: "h", IDMapIndex: 0,
	}); err != nil {
		t.Fatal(err)
	}
	bus := events.NewBus(st, clk)
	pub, priv, _ := ed25519.GenerateKey(nil)
	roPub, roPriv, _ := ed25519.GenerateKey(nil)
	env := &testEnv{
		t:   t,
		clk: clk,
		st:  st,
		bus: bus,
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
	Register(s, Deps{Bus: bus, State: st, Clock: clk, Log: testLogger()})
	env.api = s
	return env
}

func (e *testEnv) get(sg *testSigner, path string) *httptest.ResponseRecorder {
	e.t.Helper()
	rr := httptest.NewRecorder()
	e.api.Handler().ServeHTTP(rr, sg.req("GET", path, nil))
	return rr
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestEvents_SinceFiltersBySeq(t *testing.T) {
	env := newTestEnv(t)
	env.bus.Publish(events.Event{Type: apitypes.EventServiceStarted, DeploymentID: "app-1", Service: "web"})
	env.bus.Publish(events.Event{Type: apitypes.EventServiceDied, DeploymentID: "app-1", Service: "web"})
	env.bus.Publish(events.Event{Type: apitypes.EventServiceOOM, DeploymentID: "app-1", Service: "web"})
	rr := env.get(env.sg, "/v1/events?since=1")
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	body := rr.Body.String()
	if strings.Contains(body, `"seq":1`) {
		t.Fatalf("event with seq <= since returned: %s", body)
	}
	if !strings.Contains(body, `"seq":2`) || !strings.Contains(body, `"seq":3`) {
		t.Fatalf("missing events after since: %s", body)
	}
}

func TestEvents_FollowStreams(t *testing.T) {
	env := newTestEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	req := env.sg.req("GET", "/v1/events?follow=true", nil).WithContext(ctx)
	rr := newSyncRecorder()
	done := make(chan struct{})
	go func() {
		env.api.Handler().ServeHTTP(rr, req)
		close(done)
	}()
	env.bus.Publish(events.Event{Type: apitypes.EventServiceStarted, DeploymentID: "app-1", Service: "web"})
	waitFor(t, func() bool { return strings.Contains(rr.body(), `"type":"service.started"`) })
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("follow did not stop on cancel")
	}
}

func TestEvents_DeploymentFilterEndpoint(t *testing.T) {
	env := newTestEnv(t)
	env.bus.Publish(events.Event{Type: apitypes.EventServiceStarted, DeploymentID: "app-1", Service: "web"})
	env.bus.Publish(events.Event{Type: apitypes.EventServiceStarted, DeploymentID: "app-2", Service: "db"})
	rr := env.get(env.sg, "/v1/deployments/app-1/events")
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	body := rr.Body.String()
	if strings.Contains(body, "app-2") {
		t.Fatalf("other deployment's event leaked: %s", body)
	}
	if !strings.Contains(body, `"deployment_id":"app-1"`) {
		t.Fatalf("missing app-1 event: %s", body)
	}
	rr = env.get(env.sg, "/v1/deployments/nope/events")
	if rr.Code != http.StatusNotFound {
		t.Fatalf("unknown deployment status = %d, want 404", rr.Code)
	}
}

func TestEvents_JSONShapeGolden(t *testing.T) {
	env := newTestEnv(t)
	env.bus.Publish(events.Event{
		Type:         apitypes.EventServiceDied,
		DeploymentID: "app-7f3a9c",
		Service:      "web",
		Data:         json.RawMessage(`{"exit_code":137,"oom_killed":true}`),
	})
	rr := env.get(env.sg, "/v1/events")
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	testutil.Golden(t, "events_ndjson", rr.Body.Bytes())
}

func TestEvents_NoSecretsInPayload(t *testing.T) {
	env := newTestEnv(t)
	env.bus.Publish(events.Event{
		Type:         apitypes.EventServiceDied,
		DeploymentID: "app-1",
		Service:      "web",
		Data:         json.RawMessage(`{"exit_code":137,"oom_killed":true}`),
	})
	rr := env.get(env.sg, "/v1/events")
	body := rr.Body.String()
	for _, secret := range []string{"PASSWORD", "SECRET", "token=", "env="} {
		if strings.Contains(body, secret) {
			t.Fatalf("secret %q leaked into event payload: %s", secret, body)
		}
	}
	if !strings.Contains(body, `"exit_code":137`) || !strings.Contains(body, `"oom_killed":true`) {
		t.Fatalf("allowlisted payload fields missing: %s", body)
	}
}

func TestEvents_FollowOverflowEventSentToSlowClient(t *testing.T) {
	env := newTestEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	req := env.sg.req("GET", "/v1/events?follow=true", nil).WithContext(ctx)
	rr := &blockingWriter{ResponseRecorder: httptest.NewRecorder(), block: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		env.api.Handler().ServeHTTP(rr, req)
		close(done)
	}()
	// The first event flows through; the second write blocks, making the
	// client too slow to keep up.
	env.bus.Publish(events.Event{Type: apitypes.EventServiceStarted, DeploymentID: "app-1", Service: "web"})
	waitFor(t, func() bool { return strings.Contains(rr.body(), `"type":"service.started"`) })
	// Publish more than the subscriber buffer (256): the bus drops the
	// slow subscriber with a final overflow event.
	for i := 0; i < 300; i++ {
		env.bus.Publish(events.Event{Type: apitypes.EventServiceStarted, DeploymentID: "app-1", Service: "web"})
	}
	close(rr.block)
	waitFor(t, func() bool { return strings.Contains(rr.body(), `"type":"overflow"`) })
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("follow did not stop after overflow")
	}
}

// blockingWriter blocks the second Write until block is closed, so a
// handler appears to be a slow client. Body reads are synchronized with
// the handler's writes.
type blockingWriter struct {
	*httptest.ResponseRecorder
	mu    sync.Mutex
	n     int
	block chan struct{}
}

func (b *blockingWriter) Write(p []byte) (int, error) {
	b.mu.Lock()
	b.n++
	if b.n == 2 {
		ch := b.block
		b.mu.Unlock()
		<-ch
		b.mu.Lock()
	}
	defer b.mu.Unlock()
	return b.ResponseRecorder.Write(p)
}

func (b *blockingWriter) body() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.ResponseRecorder.Body.String()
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

type fakeReadiness struct{ ok bool }

func (f *fakeReadiness) Ready() (bool, string) { return f.ok, "" }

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
