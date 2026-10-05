// SPDX-License-Identifier: Apache-2.0

package push

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/identity"
	"github.com/RestlessDev/simple-container-agent/internal/register"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// newPusher builds a pusher over an httptest server and returns the
// server's metrics URL.
func newPusher(t *testing.T, handler http.HandlerFunc) (*Pusher, *sys.FakeClock, *atomic.Int64, string) {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	dir := t.TempDir()
	keys, _, err := identity.LoadOrCreate(dir, rand.Reader, clk)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	var posts atomic.Int64
	url := srv.URL + "/metrics"
	p := &Pusher{
		HTTP:     srv.Client(),
		Signer:   &register.Signer{Priv: keys.SignPriv, ID: "agt_01HZXK3M9P", Clk: clk, Rnd: testutil.SeededRand(1)},
		Clock:    clk,
		Log:      testLogger(),
		Interval: 30 * time.Second,
		Host: func() (apitypes.HostSample, bool) {
			return apitypes.HostSample{CPU: apitypes.HostCPU{Percent: 10}}, true
		},
		Deployments: func() []apitypes.DeploymentSample {
			return []apitypes.DeploymentSample{{DeploymentID: "app-1"}}
		},
		MetricsURL: func() *string { return &url },
	}
	return p, clk, &posts, url
}

func TestPusher_PostsSignedBatchEvery30s(t *testing.T) {
	var got apitypes.MetricsPushBody
	var hdr http.Header
	var body []byte
	var posts atomic.Int64
	received := make(chan struct{})
	p, clk, _, _ := newPusher(t, func(w http.ResponseWriter, r *http.Request) {
		posts.Add(1)
		hdr = r.Header.Clone()
		body, _ = io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &got)
		w.WriteHeader(http.StatusNoContent)
		close(received)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	clk.BlockUntil(1)
	clk.Advance(30 * time.Second)
	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("no push after one 30 s tick")
	}
	if got.AgentID != "agt_01HZXK3M9P" {
		t.Fatalf("agent_id = %q", got.AgentID)
	}
	if len(got.Host) != 1 || got.Host[0].CPU.Percent != 10 {
		t.Fatalf("host = %+v", got.Host)
	}
	if len(got.Deployments) != 1 || got.Deployments[0].DeploymentID != "app-1" {
		t.Fatalf("deployments = %+v", got.Deployments)
	}
	if hdr.Get("X-SCA-Key-Id") != "agt_01HZXK3M9P" {
		t.Fatalf("X-SCA-Key-Id = %q", hdr.Get("X-SCA-Key-Id"))
	}
	if hdr.Get("X-SCA-Timestamp") == "" || hdr.Get("X-SCA-Nonce") == "" || hdr.Get("X-SCA-Signature") == "" {
		t.Fatalf("signature headers missing: %v", hdr)
	}
	if hdr.Get("Content-Type") != "application/json" {
		t.Fatalf("content-type = %q", hdr.Get("Content-Type"))
	}
	cancel()
	<-done
}

func TestPusher_Retries5xxWithBackoff(t *testing.T) {
	var calls atomic.Int64
	p, clk, _, _ := newPusher(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	clk.BlockUntil(1)
	clk.Advance(30 * time.Second) // first POST fails (500), queued
	deadline := time.Now().Add(2 * time.Second)
	for calls.Load() < 1 {
		if time.Now().After(deadline) {
			t.Fatal("first POST never happened")
		}
		time.Sleep(10 * time.Millisecond)
	}
	clk.Advance(30 * time.Second) // next tick: backoff (1 s) has elapsed, retry succeeds
	deadline = time.Now().Add(2 * time.Second)
	for calls.Load() < 3 {
		if time.Now().After(deadline) {
			t.Fatal("retry never happened")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Call 1 failed (500), call 2 is the retry (200), call 3 is the new
	// current batch of the same tick (200).
	if calls.Load() != 3 {
		t.Fatalf("calls = %d, want 3", calls.Load())
	}
	cancel()
	<-done
}

func TestPusher_Drops4xx(t *testing.T) {
	var calls atomic.Int64
	p, clk, _, _ := newPusher(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	clk.BlockUntil(1)
	clk.Advance(30 * time.Second)
	deadline := time.Now().Add(2 * time.Second)
	for calls.Load() < 1 {
		if time.Now().After(deadline) {
			t.Fatal("first POST never happened")
		}
		time.Sleep(10 * time.Millisecond)
	}
	clk.Advance(30 * time.Second) // next tick: a NEW batch, no retry of the dropped one
	deadline = time.Now().Add(2 * time.Second)
	for calls.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatal("second tick never posted")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2 (4xx drops the batch, no retry)", calls.Load())
	}
	cancel()
	<-done
}

func TestPusher_QueueCappedAt100(t *testing.T) {
	p, clk, _, _ := newPusher(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	clk.BlockUntil(1)
	// 150 ticks of failures: the queue must never exceed 100 batches.
	for i := 0; i < 150; i++ {
		clk.Advance(30 * time.Second)
	}
	cancel()
	<-done // no more queue writes after Run returns
	if len(p.queue) > 100 {
		t.Fatalf("queue = %d batches, want <= 100", len(p.queue))
	}
}

func TestPusher_StopsWhenMetricsURLRemoved(t *testing.T) {
	var calls atomic.Int64
	p, clk, _, srvURL := newPusher(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	current := &srvURL
	p.MetricsURL = func() *string { return current }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	clk.BlockUntil(1)
	clk.Advance(30 * time.Second)
	deadline := time.Now().Add(2 * time.Second)
	for calls.Load() < 1 {
		if time.Now().After(deadline) {
			t.Fatal("first push never happened")
		}
		time.Sleep(10 * time.Millisecond)
	}
	current = nil // metrics_url removed in a later generation
	clk.Advance(2 * time.Minute)
	time.Sleep(50 * time.Millisecond)
	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1 (pusher must stop when metrics_url is null)", calls.Load())
	}
	cancel()
	<-done
}

func TestPusher_TruncatesAt1000Samples(t *testing.T) {
	var got apitypes.MetricsPushBody
	p, _, _, _ := newPusher(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &got)
		w.WriteHeader(http.StatusNoContent)
	})
	p.Deployments = func() []apitypes.DeploymentSample {
		out := make([]apitypes.DeploymentSample, 0, 1001)
		for i := 0; i < 1001; i++ {
			out = append(out, apitypes.DeploymentSample{DeploymentID: "app-" + itoa(i)})
		}
		return out
	}
	body := p.buildBatch()
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Host)+len(got.Deployments) != 1000 {
		t.Fatalf("batch has %d samples, want 1000", len(got.Host)+len(got.Deployments))
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
