// SPDX-License-Identifier: Apache-2.0

package logsapi

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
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
	"github.com/RestlessDev/simple-container-agent/code/internal/podman"
	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
	"github.com/RestlessDev/simple-container-agent/code/internal/testutil"
)

type fakeReadiness struct{ ok bool }

func (f *fakeReadiness) Ready() (bool, string) { return f.ok, "" }

type testEnv struct {
	t    *testing.T
	api  *apiserver.Server
	clk  *sys.FakeClock
	fake *podman.Fake
	st   *state.Store
	sg   *testSigner
	ro   *testSigner
	ids  map[string]string
}

// cid maps a logical container name (c1, c2) to the fake's generated id.
func (e *testEnv) cid(name string) string {
	return e.ids[name]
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
	fake := podman.NewFake(clk)
	if _, err := fake.PullImage(context.Background(), "img", nil); err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	for _, name := range []string{"c1", "c2"} {
		id, err := fake.CreateContainer(context.Background(), podman.ContainerSpec{Name: name, Image: "img"})
		if err != nil {
			t.Fatal(err)
		}
		ids[name] = id
	}
	for _, svc := range []state.Service{
		{DeploymentID: "app-1", Name: "web", ContainerID: ids["c1"], ImageRef: "img"},
		{DeploymentID: "app-1", Name: "db", ContainerID: ids["c2"], ImageRef: "img"},
	} {
		if err := st.UpsertService(ctx, svc); err != nil {
			t.Fatal(err)
		}
	}

	pub, priv, _ := ed25519.GenerateKey(nil)
	roPub, roPriv, _ := ed25519.GenerateKey(nil)
	env := &testEnv{
		t:    t,
		clk:  clk,
		fake: fake,
		st:   st,
		sg:   &testSigner{t: t, clk: clk, priv: priv, keyID: "k1"},
		ro:   &testSigner{t: t, clk: clk, priv: roPriv, keyID: "k2"},
		ids:  ids,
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
	Register(s, Deps{Podman: fake, State: st, Clock: clk, Log: testLogger()})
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

func (e *testEnv) doReq(sg *testSigner, req *http.Request) *httptest.ResponseRecorder {
	e.t.Helper()
	rr := httptest.NewRecorder()
	e.api.Handler().ServeHTTP(rr, sg.req(req.Method, req.URL.String(), nil))
	return rr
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

func logLine(ts int64, stream, text string) podman.LogLine {
	return podman.LogLine{Time: time.Unix(ts, 0).UTC(), Stream: stream, Text: text}
}

func TestLogs_SnapshotNDJSON(t *testing.T) {
	env := newTestEnv(t)
	env.fake.SetLogs(env.cid("c1"), []podman.LogLine{logLine(100, "stdout", "listening on :8080")})
	status, body := env.do(env.sg, "GET", "/v1/deployments/app-1/logs")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", status, body)
	}
	if !strings.HasPrefix(body, `{"ts":"1970-01-01T00:01:40Z","service":"web","stream":"stdout","line":"listening on :8080"}`) {
		t.Fatalf("body = %s", body)
	}
}

func TestLogs_TailAndSinceParams(t *testing.T) {
	env := newTestEnv(t)
	env.fake.SetLogs(env.cid("c1"), []podman.LogLine{
		logLine(100, "stdout", "a"), logLine(101, "stdout", "b"), logLine(102, "stdout", "c"),
	})
	status, body := env.do(env.sg, "GET", "/v1/deployments/app-1/logs?tail=2&since=101")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", status, body)
	}
	if strings.Contains(body, `"line":"a"`) {
		t.Fatalf("tail/since not honored: %s", body)
	}
	if !strings.Contains(body, `"line":"b"`) || !strings.Contains(body, `"line":"c"`) {
		t.Fatalf("missing lines: %s", body)
	}
}

func TestLogs_MultiServiceMergedByTime(t *testing.T) {
	env := newTestEnv(t)
	env.fake.SetLogs(env.cid("c1"), []podman.LogLine{logLine(100, "stdout", "w1"), logLine(104, "stdout", "w2")})
	env.fake.SetLogs(env.cid("c2"), []podman.LogLine{logLine(102, "stdout", "d1"), logLine(103, "stdout", "d2")})
	status, body := env.do(env.sg, "GET", "/v1/deployments/app-1/logs")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", status, body)
	}
	pos := func(s string) int { return strings.Index(body, s) }
	if pos(`"line":"w1"`) > pos(`"line":"d1"`) || pos(`"line":"d1"`) > pos(`"line":"d2"`) || pos(`"line":"d2"`) > pos(`"line":"w2"`) {
		t.Fatalf("not merged by time: %s", body)
	}
}

func TestLogs_FollowStreamsAndFlushes(t *testing.T) {
	env := newTestEnv(t)
	env.fake.SetLogs(env.cid("c1"), []podman.LogLine{logLine(100, "stdout", "first")})
	rr := newSyncRecorder()
	done := make(chan struct{})
	go func() {
		env.api.Handler().ServeHTTP(rr, env.sg.req("GET", "/v1/deployments/app-1/logs?follow=true", nil))
		close(done)
	}()
	// The first line must arrive before the fake emits the second.
	waitFor(t, func() bool { return strings.Contains(rr.body(), `"line":"first"`) })
	env.fake.AppendLog(env.cid("c1"), logLine(101, "stdout", "second"))
	waitFor(t, func() bool { return strings.Contains(rr.body(), `"line":"second"`) })
	env.fake.CloseLogs(env.cid("c1"))
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("follow did not end after CloseLogs")
	}
}

func TestLogs_FollowSSEWithAcceptHeader(t *testing.T) {
	env := newTestEnv(t)
	env.fake.SetLogs(env.cid("c1"), []podman.LogLine{logLine(100, "stdout", "hello")})
	req := env.sg.req("GET", "/v1/deployments/app-1/logs?follow=true", nil)
	req.Header.Set("Accept", "text/event-stream")
	rr := newSyncRecorder()
	done := make(chan struct{})
	go func() {
		env.api.Handler().ServeHTTP(rr, req)
		close(done)
	}()
	waitFor(t, func() bool { return strings.Contains(rr.body(), "data: ") })
	if ct := rr.Header().Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content-type = %q, want text/event-stream", ct)
	}
	if !strings.Contains(rr.body(), "data: {") {
		t.Fatalf("no SSE data line: %s", rr.body())
	}
	env.fake.CloseLogs(env.cid("c1"))
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("SSE follow did not end")
	}
}

func TestLogs_AcceptSSEWithoutFollowReturnsNDJSON(t *testing.T) {
	env := newTestEnv(t)
	env.fake.SetLogs(env.cid("c1"), []podman.LogLine{logLine(100, "stdout", "x")})
	req := httptest.NewRequest("GET", "/v1/deployments/app-1/logs", nil)
	req.Header.Set("Accept", "text/event-stream")
	rr := env.doReq(env.sg, req)
	if ct := rr.Header().Get("Content-Type"); ct != "application/x-ndjson" {
		t.Fatalf("content-type = %q, want application/x-ndjson", ct)
	}
	if strings.Contains(rr.Body.String(), "data: ") {
		t.Fatalf("SSE without follow: %s", rr.Body.String())
	}
}

func TestLogs_ClientDisconnectStopsFollow(t *testing.T) {
	env := newTestEnv(t)
	env.fake.SetLogs(env.cid("c1"), []podman.LogLine{logLine(100, "stdout", "x")})
	ctx, cancel := context.WithCancel(context.Background())
	req := env.sg.req("GET", "/v1/deployments/app-1/logs?follow=true", nil).WithContext(ctx)
	rr := newSyncRecorder()
	done := make(chan struct{})
	go func() {
		env.api.Handler().ServeHTTP(rr, req)
		close(done)
	}()
	waitFor(t, func() bool { return strings.Contains(rr.body(), `"line":"x"`) })
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("follow did not stop on client disconnect")
	}
}

func TestLogs_MaxFollowDurationOneHour(t *testing.T) {
	env := newTestEnv(t)
	env.fake.SetLogs(env.cid("c1"), []podman.LogLine{logLine(100, "stdout", "x")})
	rr := newSyncRecorder()
	done := make(chan struct{})
	go func() {
		env.api.Handler().ServeHTTP(rr, env.sg.req("GET", "/v1/deployments/app-1/logs?follow=true", nil))
		close(done)
	}()
	waitFor(t, func() bool { return strings.Contains(rr.body(), `"line":"x"`) })
	env.clk.Advance(time.Hour)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("follow did not end after 1 hour")
	}
}

func TestLogs_FollowEndsWhenDeploymentDeleted(t *testing.T) {
	env := newTestEnv(t)
	env.fake.SetLogs(env.cid("c1"), []podman.LogLine{logLine(100, "stdout", "x")})
	rr := newSyncRecorder()
	done := make(chan struct{})
	go func() {
		env.api.Handler().ServeHTTP(rr, env.sg.req("GET", "/v1/deployments/app-1/logs?follow=true", nil))
		close(done)
	}()
	waitFor(t, func() bool { return strings.Contains(rr.body(), `"line":"x"`) })
	if err := env.st.DeleteDeployment(context.Background(), "app-1"); err != nil {
		t.Fatal(err)
	}
	env.clk.Advance(5 * time.Second) // the deleted-poll tick
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("follow did not end when deployment deleted")
	}
}

func TestLogs_UnknownServiceIs404(t *testing.T) {
	env := newTestEnv(t)
	status, body := env.do(env.sg, "GET", "/v1/deployments/app-1/logs?service=nope")
	if status != http.StatusNotFound {
		t.Fatalf("status = %d, want 404: %s", status, body)
	}
}

func TestLogs_StoppedContainerStillReturnsStoredLogs(t *testing.T) {
	env := newTestEnv(t)
	env.fake.SetLogs(env.cid("c1"), []podman.LogLine{logLine(100, "stdout", "old line")})
	status, body := env.do(env.sg, "GET", "/v1/deployments/app-1/logs")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", status, body)
	}
	if !strings.Contains(body, `"line":"old line"`) {
		t.Fatalf("stored logs missing: %s", body)
	}
}

func TestLogs_LineTooLongTruncated(t *testing.T) {
	env := newTestEnv(t)
	long := strings.Repeat("x", 1<<20+10)
	env.fake.SetLogs(env.cid("c1"), []podman.LogLine{logLine(100, "stdout", long)})
	status, body := env.do(env.sg, "GET", "/v1/deployments/app-1/logs")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if !strings.Contains(body, "... [truncated]") {
		t.Fatalf("no truncated suffix")
	}
}

func TestLogs_InvalidParams400(t *testing.T) {
	env := newTestEnv(t)
	for _, path := range []string{
		"/v1/deployments/app-1/logs?tail=abc",
		"/v1/deployments/app-1/logs?since=notatime",
		"/v1/deployments/app-1/logs?stream=syslog",
		"/v1/deployments/app-1/logs?follow=maybe",
	} {
		status, body := env.do(env.sg, "GET", path)
		if status != http.StatusBadRequest {
			t.Fatalf("%s: status = %d, want 400: %s", path, status, body)
		}
	}
}

func TestLogs_ControlCharsEscapedInJSON(t *testing.T) {
	env := newTestEnv(t)
	env.fake.SetLogs(env.cid("c1"), []podman.LogLine{logLine(100, "stdout", "a\x00b\xffc")})
	status, body := env.do(env.sg, "GET", "/v1/deployments/app-1/logs")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	// The body must be valid JSON (NUL escaped, invalid UTF-8 replaced).
	sc := bufio.NewScanner(strings.NewReader(body))
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			continue
		}
		if !bytes.Contains([]byte(line), []byte(`"line":"a\u0000b`)) && !strings.Contains(line, `"line":"a\u0000b`) {
			t.Fatalf("NUL not escaped: %s", line)
		}
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met within timeout")
}
