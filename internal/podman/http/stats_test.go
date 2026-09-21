// SPDX-License-Identifier: Apache-2.0

package http

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/RestlessDev/simple-container-agent/code/internal/podman"
)

func TestStats_ParsesFixture(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v5.0.0/libpod/containers/abc123/stats" {
			t.Fatalf("path: got %q", r.URL.Path)
		}
		q := r.URL.Query()
		if q.Get("stream") != "false" || q.Get("oneShot") != "true" {
			t.Fatalf("query: got %v", q)
		}
		_, _ = w.Write(fixture(t, "stats.json"))
	}))
	st, err := c.Stats(context.Background(), "abc123")
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if st.CPUTotalNanos != 123456789 {
		t.Fatalf("CPUTotalNanos: got %d, want 123456789", st.CPUTotalNanos)
	}
	if st.CPUSystemNanos != 987654321 {
		t.Fatalf("CPUSystemNanos: got %d, want 987654321", st.CPUSystemNanos)
	}
	if st.MemUsage != 1048576 {
		t.Fatalf("MemUsage: got %d, want 1048576", st.MemUsage)
	}
	if st.MemLimit != 1073741824 {
		t.Fatalf("MemLimit: got %d, want 1073741824", st.MemLimit)
	}
	if st.NetRx != 1000 || st.NetTx != 2000 {
		t.Fatalf("net: got rx=%d tx=%d, want 1000/2000", st.NetRx, st.NetTx)
	}
	if st.BlockRead != 3000 || st.BlockWrite != 4000 {
		t.Fatalf("block: got r=%d w=%d, want 3000/4000", st.BlockRead, st.BlockWrite)
	}
	if st.PIDs != 5 {
		t.Fatalf("PIDs: got %d, want 5", st.PIDs)
	}
	if st.Time.IsZero() {
		t.Fatalf("Time not set")
	}
}

func TestStats_ErrorFieldSurfaced(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"Error":"container state improper","Stats":null}`))
	}))
	_, err := c.Stats(context.Background(), "abc123")
	if !errors.Is(err, podman.ErrNotRunning) {
		t.Fatalf("Stats: got %v, want ErrNotRunning", err)
	}
}

func TestStats_NotFound(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"message":"no such container"}`, http.StatusNotFound)
	}))
	_, err := c.Stats(context.Background(), "missing")
	if !errors.Is(err, podman.ErrNotFound) {
		t.Fatalf("Stats: got %v, want ErrNotFound", err)
	}
}

func TestStats_NotRunning(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"Error":"container state improper","Stats":null}`, http.StatusConflict)
	}))
	_, err := c.Stats(context.Background(), "abc123")
	if !errors.Is(err, podman.ErrNotRunning) {
		t.Fatalf("Stats: got %v, want ErrNotRunning", err)
	}
}
