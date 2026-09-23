// SPDX-License-Identifier: Apache-2.0

package register

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/identity"
	"github.com/RestlessDev/simple-container-agent/code/internal/state"
	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
	"github.com/RestlessDev/simple-container-agent/code/internal/testutil"
)

func newConfigPuller(t *testing.T, cfgHandler func(w http.ResponseWriter, r *http.Request)) (*ConfigPuller, *sys.FakeClock, *state.Store) {
	t.Helper()
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	st := testutil.TempStoreClock(t, clk)
	dir := t.TempDir()
	keys, _, err := identity.LoadOrCreate(dir, rand.Reader, clk)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(cfgHandler))
	t.Cleanup(srv.Close)
	if err := st.SetIdentity(context.Background(), state.Identity{
		AgentID: "agt_01HZXK3M9P", CPURL: srv.URL,
		CPKeys:   []state.CPKey{{ID: "cp1", Ed25519: "AAAA", Role: "admin"}},
		TunnelIP: "10.8.0.2", OverlayCIDR: "10.8.0.0/16", TunnelMode: "wireguard",
		MachineID: "m1", RegisteredAt: clk.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	p := &ConfigPuller{
		HTTP:      srv.Client(),
		Signer:    &Signer{Priv: keys.SignPriv, ID: "agt_01HZXK3M9P", Clk: clk, Rnd: testutil.SeededRand(1)},
		Store:     NewIdentityStore(st),
		Applier:   &recordingApplier{},
		Clock:     clk,
		Log:       testLogger(),
		Interval:  func() time.Duration { return 30 * time.Second },
		ETagStore: NewKVETagStore(st),
	}
	return p, clk, st
}

func TestConfigPull_SendsIfNoneMatchAndHandles304(t *testing.T) {
	var inm string
	p, _, st := newConfigPuller(t, func(w http.ResponseWriter, r *http.Request) {
		inm = r.Header.Get("If-None-Match")
		w.WriteHeader(http.StatusNotModified)
	})
	if err := st.KVPut(context.Background(), "fleet_config_etag", []byte("v1")); err != nil {
		t.Fatal(err)
	}
	applier := p.Applier.(*recordingApplier)
	if err := p.PullNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if inm != "v1" {
		t.Fatalf("If-None-Match = %q, want v1", inm)
	}
	if len(applier.calls) != 0 {
		t.Fatalf("applier calls = %v, want none on 304", applier.calls)
	}
}

func TestConfigPull_200AppliesAndStoresETag(t *testing.T) {
	p, _, st := newConfigPuller(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", "v2")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"generation":7}`))
	})
	applier := p.Applier.(*recordingApplier)
	if err := p.PullNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(applier.calls) != 1 || applier.calls[0] != "pull" {
		t.Fatalf("applier calls = %v, want [pull]", applier.calls)
	}
	b, err := st.KVGet(context.Background(), "fleet_config_etag")
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "v2" {
		t.Fatalf("stored etag = %q, want v2", b)
	}
}

func TestConfigPull_ETagNotStoredWhenApplyFails(t *testing.T) {
	p, _, st := newConfigPuller(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", "v2")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"generation":7}`))
	})
	p.Applier = &recordingApplier{err: errors.New("apply failed")}
	if err := p.PullNow(context.Background()); err == nil || !strings.Contains(err.Error(), "apply") {
		t.Fatalf("err = %v, want apply failure", err)
	}
	if _, err := st.KVGet(context.Background(), "fleet_config_etag"); !errors.Is(err, state.ErrNotFound) {
		t.Fatalf("etag stored despite failed apply: %v", err)
	}
}

func TestConfigPull_RequestSignedWithAgentID(t *testing.T) {
	var keyID string
	p, _, _ := newConfigPuller(t, func(w http.ResponseWriter, r *http.Request) {
		keyID = r.Header.Get("X-SCA-Key-Id")
		w.WriteHeader(http.StatusNotModified)
	})
	if err := p.PullNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if keyID != "agt_01HZXK3M9P" {
		t.Fatalf("X-SCA-Key-Id = %q", keyID)
	}
}

func TestConfigPull_PullsAtStartup(t *testing.T) {
	var count atomic.Int64
	p, clk, _ := newConfigPuller(t, func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		w.WriteHeader(http.StatusNotModified)
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	waitForCount(t, &count, 1)
	clk.BlockUntil(1)
	clk.Advance(30 * time.Second)
	waitForCount(t, &count, 2)
	cancel()
	<-done
}

func TestConfigPull_NotRegisteredIsError(t *testing.T) {
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	st := testutil.TempStoreClock(t, clk)
	p := &ConfigPuller{
		Store:     NewIdentityStore(st),
		Clock:     clk,
		Log:       testLogger(),
		ETagStore: NewKVETagStore(st),
	}
	if err := p.PullNow(context.Background()); err == nil || !strings.Contains(err.Error(), "not registered") {
		t.Fatalf("err = %v, want not registered", err)
	}
}
