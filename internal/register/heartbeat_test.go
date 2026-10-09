// SPDX-License-Identifier: Apache-2.0

package register

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/identity"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

func newHeartbeater(t *testing.T, hbHandler func(w http.ResponseWriter, r *http.Request)) (*Heartbeater, *sys.FakeClock, *identity.Identity) {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	st := testutil.TempStoreClock(t, clk)
	dir := t.TempDir()
	keys, _, err := identity.LoadOrCreate(dir, rand.Reader, clk)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(hbHandler))
	t.Cleanup(srv.Close)
	if err := st.SetIdentity(context.Background(), state.Identity{
		AgentID: "agt_01HZXK3M9P", CPURL: srv.URL,
		CPKeys:   []state.CPKey{{ID: "cp1", Ed25519: "AAAA", Role: "admin"}},
		TunnelIP: "10.8.0.2", OverlayCIDR: "10.8.0.0/16", TunnelMode: "wireguard",
		MachineID: "m1", RegisteredAt: clk.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	h := &Heartbeater{
		HTTP:   srv.Client(),
		Signer: &Signer{Priv: keys.SignPriv, ID: "agt_01HZXK3M9P", Clk: clk, Rnd: testutil.SeededRand(1)},
		Store:  NewIdentityStore(st),
		Clock:  clk,
		Log:    testLogger(),
		State: func() HeartbeatState {
			return HeartbeatState{
				Version: "0.1.0", UptimeS: 42, AppliedGeneration: 3,
				Deployments: apitypes.HeartbeatDeployments{Total: 2, Running: 1},
				Capacity:    apitypes.HeartbeatCapacity{MemoryFreeBytes: 100, CPUFreeMillicores: 200, DiskFreeBytes: 300, PortsFree: 4},
				Health:      "ok",
			}
		},
		Interval: func() time.Duration { return 30 * time.Second },
	}
	return h, clk, keys
}

func TestHeartbeat_PostsSignedBody(t *testing.T) {
	var got apitypes.Heartbeat
	var hdr http.Header
	var body []byte
	h, _, _ := newHeartbeater(t, func(w http.ResponseWriter, r *http.Request) {
		hdr = r.Header.Clone()
		body, _ = io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &got)
		w.WriteHeader(http.StatusNoContent)
	})
	if err := h.Beat(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got.AgentID != "agt_01HZXK3M9P" || got.Version != "0.1.0" || got.UptimeS != 42 {
		t.Fatalf("heartbeat = %+v", got)
	}
	if got.AppliedGeneration != 3 || got.Deployments.Total != 2 || got.Health != "ok" {
		t.Fatalf("heartbeat = %+v", got)
	}
	if hdr.Get("X-SCA-Key-Id") != "agt_01HZXK3M9P" {
		t.Fatalf("X-SCA-Key-Id = %q", hdr.Get("X-SCA-Key-Id"))
	}
	if hdr.Get("X-SCA-Signature") == "" || hdr.Get("X-SCA-Nonce") == "" || hdr.Get("X-SCA-Timestamp") == "" {
		t.Fatal("missing X-SCA-* headers")
	}
}

func TestHeartbeat_NewerGenerationTriggersPull(t *testing.T) {
	gen := int64(9)
	pulled := false
	h, _, _ := newHeartbeater(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(apitypes.HeartbeatResponse{LatestGeneration: &gen})
	})
	h.OnNewGen = func(ctx context.Context) { pulled = true }
	if err := h.Beat(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !pulled {
		t.Fatal("OnNewGen not called for newer generation")
	}
}

func TestHeartbeat_NoPullWhenGenerationNotNewer(t *testing.T) {
	gen := int64(3) // == applied
	pulled := false
	h, _, _ := newHeartbeater(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(apitypes.HeartbeatResponse{LatestGeneration: &gen})
	})
	h.OnNewGen = func(ctx context.Context) { pulled = true }
	if err := h.Beat(context.Background()); err != nil {
		t.Fatal(err)
	}
	if pulled {
		t.Fatal("OnNewGen called for equal generation")
	}
}

func TestHeartbeat_NotRegisteredIsError(t *testing.T) {
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	st := testutil.TempStoreClock(t, clk)
	h := &Heartbeater{
		Store: NewIdentityStore(st),
		Clock: clk,
		Log:   testLogger(),
		State: func() HeartbeatState { return HeartbeatState{} },
	}
	if err := h.Beat(context.Background()); err == nil || !strings.Contains(err.Error(), "not registered") {
		t.Fatalf("err = %v, want not registered", err)
	}
}

func TestHeartbeat_CPErrorSurfaced(t *testing.T) {
	h, _, _ := newHeartbeater(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	if err := h.Beat(context.Background()); err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("err = %v, want 500", err)
	}
}

func TestHeartbeat_RunPeriodic(t *testing.T) {
	var count atomic.Int64
	h, clk, _ := newHeartbeater(t, func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.Run(ctx); close(done) }()
	clk.BlockUntil(1)
	clk.Advance(30 * time.Second)
	waitForCount(t, &count, 1)
	clk.Advance(30 * time.Second)
	waitForCount(t, &count, 2)
	cancel()
	<-done
}

func waitForCount(t *testing.T, n *atomic.Int64, want int64) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if n.Load() >= want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("count = %d, want %d", n.Load(), want)
}

var _ = ed25519.PublicKey(nil)

// The CP's Date header measures the agent's clock offset; the next
// heartbeat carries it as clock_skew_ms.
func TestHeartbeat_ReportsClockSkewFromDate(t *testing.T) {
	var got apitypes.Heartbeat
	var clk *sys.FakeClock
	h, c, _ := newHeartbeater(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &got)
		// The CP is 5 s behind the agent.
		w.Header().Set("Date", clk.Now().Add(-5*time.Second).UTC().Format(http.TimeFormat))
		w.WriteHeader(http.StatusNoContent)
	})
	clk = c
	ctx := context.Background()
	if err := h.Beat(ctx); err != nil {
		t.Fatal(err)
	}
	if got.ClockSkewMS != 0 {
		t.Fatalf("first heartbeat skew = %d, want 0 (nothing measured yet)", got.ClockSkewMS)
	}
	if err := h.Beat(ctx); err != nil {
		t.Fatal(err)
	}
	if got.ClockSkewMS != 4500 || h.ClockSkew() != 4500*time.Millisecond {
		t.Fatalf("skew = %d ms (ClockSkew %v), want 4500", got.ClockSkewMS, h.ClockSkew())
	}
}
