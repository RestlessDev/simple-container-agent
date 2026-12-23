// SPDX-License-Identifier: Apache-2.0

package webhooks

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/cpclient"
	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/internal/events"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

type testEnv struct {
	t      *testing.T
	clk    *sys.FakeClock
	st     *state.Store
	bus    *events.Bus
	agent  ed25519.PrivateKey
	agentP ed25519.PublicKey
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	st := testutil.TempStoreClock(t, clk)
	bus := events.NewBus(st, clk)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &testEnv{t: t, clk: clk, st: st, bus: bus, agent: priv, agentP: pub}
}

func (e *testEnv) sender(client *http.Client) *Sender {
	return NewSender(e.st, e.bus, e.clk, testutil.SeededRand(1), testLogger(), "agt_01HZXK3M9P", e.agent, client)
}

// drain runs s.drain in a goroutine, advancing the fake clock so the
// 1 s batch window fires, and returns its result.
func (e *testEnv) drain(s *Sender) error {
	e.t.Helper()
	done := make(chan error, 1)
	go func() { done <- s.drain(context.Background()) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		select {
		case err := <-done:
			return err
		default:
		}
		if time.Now().After(deadline) {
			return errors.New("drain did not finish")
		}
		e.clk.Advance(time.Second)
		time.Sleep(10 * time.Millisecond)
	}
}

func (e *testEnv) setConfig(url string, evts ...string) {
	e.t.Helper()
	if err := e.st.SetWebhookConfig(context.Background(), state.WebhookConfig{URL: url, Events: evts}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *testEnv) publish(typ string, data string) {
	e.t.Helper()
	e.bus.Publish(events.Event{Type: typ, DeploymentID: "app-1", Service: "web", Data: json.RawMessage(data)})
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// cpServer is a fake CP that records requests.
type cpServer struct {
	mu       sync.Mutex
	statuses []int
	bodies   [][]byte
	headers  http.Header
	reqs     int
	handler  func(w http.ResponseWriter, r *http.Request)
}

func newCPServer(statuses ...int) *cpServer {
	return &cpServer{statuses: statuses}
}

func (c *cpServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reqs++
	c.headers = r.Header.Clone()
	b, _ := io.ReadAll(r.Body)
	c.bodies = append(c.bodies, b)
	if c.handler != nil {
		c.handler(w, r)
		return
	}
	code := http.StatusOK
	if len(c.statuses) > 0 {
		code = c.statuses[0]
		c.statuses = c.statuses[1:]
	}
	w.WriteHeader(code)
}

func (c *cpServer) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reqs
}

func (c *cpServer) lastBody() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.bodies[len(c.bodies)-1]...)
}

func (c *cpServer) firstBody() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte(nil), c.bodies[0]...)
}

func (c *cpServer) lastHeaders() http.Header {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.headers.Clone()
}

func TestSender_PostsBatchWithSignature(t *testing.T) {
	env := newTestEnv(t)
	cp := newCPServer()
	srv := httptest.NewServer(cp)
	defer srv.Close()
	env.setConfig(srv.URL)
	env.publish("service.started", `{"exit_code":0}`)
	env.publish("service.died", `{"exit_code":137,"oom_killed":true}`)

	s := env.sender(cpclient.NewHTTPClient(""))
	if err := env.drain(s); err != nil {
		t.Fatal(err)
	}
	if cp.count() != 1 {
		t.Fatalf("requests = %d, want 1", cp.count())
	}
	hdr := cp.lastHeaders()
	if hdr.Get("X-SCA-Key-Id") != "agt_01HZXK3M9P" {
		t.Fatalf("X-SCA-Key-Id = %q, want agent id", hdr.Get("X-SCA-Key-Id"))
	}
	// Verify the signature with the agent's public key.
	req := httptest.NewRequest(http.MethodPost, srv.URL, bytes.NewReader(cp.lastBody()))
	for _, k := range []string{"X-SCA-Key-Id", "X-SCA-Timestamp", "X-SCA-Nonce", "X-SCA-Signature"} {
		req.Header.Set(k, hdr.Get(k))
	}
	v := &sign.Verifier{
		Keys:  sign.NewKeySet(sign.PinnedKey{ID: "agt_01HZXK3M9P", Pub: env.agentP, Role: sign.RoleAdmin}),
		Clock: env.clk,
	}
	if _, err := v.Verify(req, cp.lastBody()); err != nil {
		t.Fatalf("signature verify: %v", err)
	}
	// Body shape {agent_id, events[]}.
	var batch apitypes.EventBatch
	if err := json.Unmarshal(cp.lastBody(), &batch); err != nil {
		t.Fatal(err)
	}
	if batch.AgentID != "agt_01HZXK3M9P" {
		t.Fatalf("agent_id = %q", batch.AgentID)
	}
	if len(batch.Events) != 2 || batch.Events[0].Seq != 1 || batch.Events[1].Seq != 2 {
		t.Fatalf("events = %+v, want seqs [1 2]", batch.Events)
	}
	if batch.Events[1].Type != "service.died" || string(batch.Events[1].Data) != `{"exit_code":137,"oom_killed":true}` {
		t.Fatalf("event 2 = %+v", batch.Events[1])
	}
}

func TestSender_BatchesUpTo50OrOneSecond(t *testing.T) {
	env := newTestEnv(t)
	cp := newCPServer()
	srv := httptest.NewServer(cp)
	defer srv.Close()
	env.setConfig(srv.URL)
	for i := 0; i < 50; i++ {
		env.publish("service.started", `{}`)
	}
	s := env.sender(cpclient.NewHTTPClient(""))
	if err := s.drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	if cp.count() != 1 {
		t.Fatalf("requests = %d, want 1 (50 events in one batch)", cp.count())
	}
	var batch apitypes.EventBatch
	_ = json.Unmarshal(cp.lastBody(), &batch)
	if len(batch.Events) != 50 {
		t.Fatalf("batch size = %d, want 50", len(batch.Events))
	}

	// A single event waits up to 1 s for more before flushing.
	env.publish("service.started", `{}`)
	done := make(chan error, 1)
	go func() { done <- s.drain(context.Background()) }()
	select {
	case err := <-done:
		t.Fatalf("drain returned early: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	env.clk.Advance(time.Second)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("drain did not flush after 1 s window")
	}
	if cp.count() != 2 {
		t.Fatalf("requests = %d, want 2", cp.count())
	}
}

func TestSender_EventsFilterAppliesToTypes(t *testing.T) {
	env := newTestEnv(t)
	cp := newCPServer()
	srv := httptest.NewServer(cp)
	defer srv.Close()
	env.setConfig(srv.URL, "service.died", "service.oom")
	env.publish("service.started", `{}`)
	env.publish("service.died", `{"exit_code":1}`)
	env.publish("service.oom", `{}`)
	s := env.sender(cpclient.NewHTTPClient(""))
	if err := env.drain(s); err != nil {
		t.Fatal(err)
	}
	var batch apitypes.EventBatch
	_ = json.Unmarshal(cp.lastBody(), &batch)
	if len(batch.Events) != 2 {
		t.Fatalf("events = %d, want 2 (filtered)", len(batch.Events))
	}
	if batch.Events[0].Type != "service.died" || batch.Events[1].Type != "service.oom" {
		t.Fatalf("types = %s, %s", batch.Events[0].Type, batch.Events[1].Type)
	}
}

func TestSender_Retries5xxWithBackoff(t *testing.T) {
	env := newTestEnv(t)
	cp := newCPServer(http.StatusInternalServerError, http.StatusBadGateway, http.StatusOK)
	srv := httptest.NewServer(cp)
	defer srv.Close()
	env.setConfig(srv.URL)
	for i := 0; i < 50; i++ {
		env.publish("service.started", `{}`)
	}
	s := env.sender(cpclient.NewHTTPClient(""))
	done := make(chan error, 1)
	go func() { done <- s.drain(context.Background()) }()
	// attempt 0: 500 -> backoff 1 s (±20 %)
	env.clk.BlockUntil(1)
	env.clk.Advance(2 * time.Second)
	// attempt 1: 502 -> backoff 2 s (±20 %)
	env.clk.BlockUntil(2)
	env.clk.Advance(4 * time.Second)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("drain did not finish after retries")
	}
	if cp.count() != 3 {
		t.Fatalf("requests = %d, want 3 (two retries)", cp.count())
	}
}

func TestSender_Retries429HonoringRetryAfter(t *testing.T) {
	env := newTestEnv(t)
	cp := newCPServer()
	var reqs int
	cp.handler = func(w http.ResponseWriter, r *http.Request) {
		reqs++
		if reqs == 1 {
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	}
	srv := httptest.NewServer(cp)
	defer srv.Close()
	env.setConfig(srv.URL)
	for i := 0; i < 50; i++ {
		env.publish("service.started", `{}`)
	}
	s := env.sender(cpclient.NewHTTPClient(""))
	done := make(chan error, 1)
	go func() { done <- s.drain(context.Background()) }()
	// Retry-After: 5 s must be honored (not the 1 s base backoff).
	env.clk.BlockUntil(1)
	env.clk.Advance(2 * time.Second)
	select {
	case err := <-done:
		t.Fatalf("drain returned before Retry-After: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	env.clk.Advance(4 * time.Second)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("drain did not finish after Retry-After")
	}
	if cp.count() != 2 {
		t.Fatalf("requests = %d, want 2", cp.count())
	}
}

func TestSender_DoesNotRetryOther4xx(t *testing.T) {
	for _, code := range []int{400, 401, 403, 404} {
		t.Run(strings.TrimPrefix(http.StatusText(code), " "), func(t *testing.T) {
			env := newTestEnv(t)
			cp := newCPServer(code)
			srv := httptest.NewServer(cp)
			defer srv.Close()
			env.setConfig(srv.URL)
			env.publish("service.started", `{}`)
			s := env.sender(cpclient.NewHTTPClient(""))
			if err := env.drain(s); err != nil {
				t.Fatal(err)
			}
			if cp.count() != 1 {
				t.Fatalf("requests = %d, want 1 (no retry)", cp.count())
			}
			if s.Rejected() != 1 {
				t.Fatalf("rejected = %d, want 1", s.Rejected())
			}
			cursor, _ := env.st.GetWebhookCursor(context.Background())
			if cursor != 1 {
				t.Fatalf("cursor = %d, want 1 (advanced past dropped batch)", cursor)
			}
		})
	}
}

func TestSender_2xxAcknowledgesAndAdvancesCursor(t *testing.T) {
	env := newTestEnv(t)
	cp := newCPServer()
	srv := httptest.NewServer(cp)
	defer srv.Close()
	env.setConfig(srv.URL)
	env.publish("service.started", `{}`)
	env.publish("service.died", `{}`)
	s := env.sender(cpclient.NewHTTPClient(""))
	if err := env.drain(s); err != nil {
		t.Fatal(err)
	}
	cursor, _ := env.st.GetWebhookCursor(context.Background())
	if cursor != 2 {
		t.Fatalf("cursor = %d, want 2", cursor)
	}
	// Nothing left to deliver.
	if err := env.drain(s); err != nil {
		t.Fatal(err)
	}
	if cp.count() != 1 {
		t.Fatalf("requests = %d, want 1 (no redelivery)", cp.count())
	}
}

func TestSender_PersistsCursorAcrossRestart(t *testing.T) {
	ctx := context.Background()
	path := t.TempDir() + "/state.db"
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	st, err := state.Open(ctx, path, clk)
	if err != nil {
		t.Fatal(err)
	}
	bus := events.NewBus(st, clk)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_ = pub
	cp := newCPServer()
	srv := httptest.NewServer(cp)
	defer srv.Close()
	if err := st.SetWebhookConfig(ctx, state.WebhookConfig{URL: srv.URL}); err != nil {
		t.Fatal(err)
	}
	bus.Publish(events.Event{Type: "service.started", DeploymentID: "app-1"})
	bus.Publish(events.Event{Type: "service.died", DeploymentID: "app-1"})
	s1 := NewSender(st, bus, clk, testutil.SeededRand(1), testLogger(), "agt_1", priv, cpclient.NewHTTPClient(""))
	done1 := make(chan error, 1)
	go func() { done1 <- s1.drain(ctx) }()
	clk.BlockUntil(1)
	clk.Advance(time.Second)
	if err := <-done1; err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	st2, err := state.Open(ctx, path, clk)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st2.Close() }()
	bus2 := events.NewBus(st2, clk)
	bus2.Publish(events.Event{Type: "service.oom", DeploymentID: "app-1"})
	s2 := NewSender(st2, bus2, clk, testutil.SeededRand(1), testLogger(), "agt_1", priv, cpclient.NewHTTPClient(""))
	done2 := make(chan error, 1)
	go func() { done2 <- s2.drain(ctx) }()
	clk.BlockUntil(2) // first drain's timer is still registered
	clk.Advance(time.Second)
	if err := <-done2; err != nil {
		t.Fatal(err)
	}
	var batch apitypes.EventBatch
	_ = json.Unmarshal(cp.lastBody(), &batch)
	if len(batch.Events) != 1 || batch.Events[0].Seq != 3 {
		t.Fatalf("after restart delivered %+v, want only seq 3 (no loss, no dup)", batch.Events)
	}
}

func TestSender_EventsDeliveredInSeqOrder(t *testing.T) {
	env := newTestEnv(t)
	cp := newCPServer()
	srv := httptest.NewServer(cp)
	defer srv.Close()
	env.setConfig(srv.URL)
	for i := 0; i < 5; i++ {
		env.publish("service.started", `{}`)
	}
	s := env.sender(cpclient.NewHTTPClient(""))
	if err := env.drain(s); err != nil {
		t.Fatal(err)
	}
	var batch apitypes.EventBatch
	_ = json.Unmarshal(cp.lastBody(), &batch)
	for i, e := range batch.Events {
		if e.Seq != int64(i+1) {
			t.Fatalf("seq[%d] = %d, want %d", i, e.Seq, i+1)
		}
	}
}

func TestSender_PinnedTLSOnly(t *testing.T) {
	env := newTestEnv(t)
	cp := newCPServer()
	srv := httptest.NewTLSServer(cp)
	defer srv.Close()
	env.setConfig(srv.URL)
	env.publish("service.started", `{}`)
	// Pin to a different certificate than the server's.
	_, otherPin := testutil.GenCert(t)
	s := env.sender(cpclient.NewHTTPClient(otherPin))
	if err := env.drain(s); err == nil {
		t.Fatal("drain succeeded with wrong pin, want error")
	}
	cursor, _ := env.st.GetWebhookCursor(context.Background())
	if cursor != 0 {
		t.Fatalf("cursor = %d, want 0 (event stays queued)", cursor)
	}
}

func TestSender_QueueBounded(t *testing.T) {
	env := newTestEnv(t)
	cp := newCPServer()
	srv := httptest.NewServer(cp)
	defer srv.Close()
	env.setConfig(srv.URL)
	// Fill past the retention, then prune so the oldest are gone.
	for i := 0; i < events.RetentionCount+5; i++ {
		env.publish("service.started", `{}`)
	}
	if err := env.st.PruneEvents(context.Background(), events.RetentionCount); err != nil {
		t.Fatal(err)
	}
	s := env.sender(cpclient.NewHTTPClient(""))
	if err := env.drain(s); err != nil {
		t.Fatal(err)
	}
	var batch apitypes.EventBatch
	_ = json.Unmarshal(cp.firstBody(), &batch)
	if len(batch.Events) == 0 {
		t.Fatal("no events delivered")
	}
	// The gap between the cursor and the oldest retained event becomes
	// one synthetic events_dropped event with data.count.
	if batch.Events[0].Type != apitypes.EventEventsDropped {
		t.Fatalf("first event type = %q, want events_dropped", batch.Events[0].Type)
	}
	var data struct{ Count int64 }
	_ = json.Unmarshal(batch.Events[0].Data, &data)
	if data.Count != 5 {
		t.Fatalf("events_dropped count = %d, want 5", data.Count)
	}
}

func TestSender_TimeoutPerRequest(t *testing.T) {
	env := newTestEnv(t)
	cp := newCPServer()
	cp.handler = func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second)
		w.WriteHeader(http.StatusOK)
	}
	srv := httptest.NewServer(cp)
	defer srv.Close()
	env.setConfig(srv.URL)
	env.publish("service.started", `{}`)
	// A client with a short timeout: the request must fail fast.
	client := &http.Client{Timeout: 100 * time.Millisecond}
	s := env.sender(client)
	start := time.Now()
	if err := env.drain(s); err == nil {
		t.Fatal("drain succeeded, want timeout error")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("drain took %v, want fast timeout", elapsed)
	}
	cursor, _ := env.st.GetWebhookCursor(context.Background())
	if cursor != 0 {
		t.Fatalf("cursor = %d, want 0 (not acked on failure)", cursor)
	}
}

func TestSender_DisabledWhenNoURL(t *testing.T) {
	env := newTestEnv(t)
	env.publish("service.started", `{}`)
	s := env.sender(cpclient.NewHTTPClient(""))
	if err := env.drain(s); err != nil {
		t.Fatal(err)
	}
	cursor, _ := env.st.GetWebhookCursor(context.Background())
	if cursor != 0 {
		t.Fatalf("cursor = %d, want 0 (disabled)", cursor)
	}
}

func TestSender_StopsOnCancelFlushesNothing(t *testing.T) {
	env := newTestEnv(t)
	cp := newCPServer()
	srv := httptest.NewServer(cp)
	defer srv.Close()
	env.setConfig(srv.URL)
	env.publish("service.started", `{}`)
	s := env.sender(cpclient.NewHTTPClient(""))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.drain(ctx); err == nil {
		t.Fatal("drain succeeded on cancelled ctx, want error")
	}
	if cp.count() != 0 {
		t.Fatalf("requests = %d, want 0", cp.count())
	}
}

func TestSender_RedirectsNotFollowed(t *testing.T) {
	env := newTestEnv(t)
	cp := newCPServer()
	var reqs int
	cp.handler = func(w http.ResponseWriter, r *http.Request) {
		reqs++
		w.Header().Set("Location", "https://evil.example.com/steal")
		if reqs == 1 {
			w.WriteHeader(http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}
	srv := httptest.NewServer(cp)
	defer srv.Close()
	env.setConfig(srv.URL)
	for i := 0; i < 50; i++ {
		env.publish("service.started", `{}`)
	}
	s := env.sender(cpclient.NewHTTPClient(""))
	done := make(chan error, 1)
	go func() { done <- s.drain(context.Background()) }()
	// 3xx counts as failure and is retried with backoff; the redirect
	// target must never be contacted.
	env.clk.BlockUntil(1)
	env.clk.Advance(2 * time.Second)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("drain did not finish")
	}
	if cp.count() != 2 {
		t.Fatalf("requests = %d, want 2 (3xx retried, not followed)", cp.count())
	}
}

func TestSender_PayloadNeverContainsSecretsOrLogText(t *testing.T) {
	env := newTestEnv(t)
	cp := newCPServer()
	srv := httptest.NewServer(cp)
	defer srv.Close()
	env.setConfig(srv.URL)
	env.publish("service.died", `{"exit_code":137,"oom_killed":true,"env":{"PASSWORD":"hunter2"},"log":"secret log line"}`)
	s := env.sender(cpclient.NewHTTPClient(""))
	if err := env.drain(s); err != nil {
		t.Fatal(err)
	}
	body := string(cp.lastBody())
	for _, secret := range []string{"hunter2", "PASSWORD", "secret log line"} {
		if strings.Contains(body, secret) {
			t.Fatalf("secret %q leaked into payload: %s", secret, body)
		}
	}
	if !strings.Contains(body, `"exit_code":137`) || !strings.Contains(body, `"oom_killed":true`) {
		t.Fatalf("allowlisted fields missing: %s", body)
	}
}

// guide §15.3: container events tell which container they are about.
func TestSender_ContainerEventsCarryContainerID(t *testing.T) {
	for _, typ := range []string{"service.started", "service.died", "service.oom", "service.unhealthy"} {
		got := string(sanitizeData(typ, []byte(`{"container_id":"c1","log":"secret"}`)))
		if got != `{"container_id":"c1"}` {
			t.Errorf("%s: data = %s", typ, got)
		}
	}
}

func TestConfig_Allows(t *testing.T) {
	all := Config{URL: "https://x", Events: []string{"*"}}
	if !all.Allows("anything") {
		t.Fatal("wildcard must allow everything")
	}
	empty := Config{URL: "https://x"}
	if !empty.Allows("anything") {
		t.Fatal("empty filter must allow everything")
	}
	filtered := Config{URL: "https://x", Events: []string{"service.died"}}
	if !filtered.Allows("service.died") || filtered.Allows("service.oom") {
		t.Fatal("filter must allow only listed types")
	}
}

func TestAllowlistFromTagsMatches(t *testing.T) {
	got := allowlistFromTags()
	for typ, keys := range eventDataFields {
		want, ok := got[typ]
		if !ok {
			t.Fatalf("type %q missing from struct-tag allowlist", typ)
		}
		if len(keys) != len(want) {
			t.Fatalf("type %q: %d keys in map, %d in tags", typ, len(keys), len(want))
		}
	}
	if len(got) != len(eventDataFields) {
		t.Fatalf("%d types in tags, %d in map", len(got), len(eventDataFields))
	}
}
