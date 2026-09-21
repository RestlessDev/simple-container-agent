// SPDX-License-Identifier: Apache-2.0

package http

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/podman"
	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
)

func TestEvents_ParsesFixture(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(fixture(t, "events.ndjson"))
	}))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch, err := c.Events(ctx, time.Time{})
	if err != nil {
		t.Fatalf("Events: %v", err)
	}
	var got []podman.Event
	for i := 0; i < 2; i++ {
		select {
		case e := <-ch:
			got = append(got, e)
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for event %d", i)
		}
	}
	if len(got) != 2 {
		t.Fatalf("got %d events, want 2", len(got))
	}
	e := got[0]
	if e.Type != "container" || e.Action != "die" || e.ID != "abc123" || e.Name != "web" {
		t.Fatalf("event 0: got %+v", e)
	}
	if e.ExitCode != 0 {
		t.Fatalf("event 0 ExitCode: got %d, want 0", e.ExitCode)
	}
	want := time.Unix(0, 1789952400123456789)
	if !e.Time.Equal(want) {
		t.Fatalf("event 0 Time: got %v, want %v", e.Time, want)
	}
	if got[1].Action != "start" {
		t.Fatalf("event 1 Action: got %q, want start", got[1].Action)
	}
	cancel()
	select {
	case _, ok := <-ch:
		if ok {
			t.Fatalf("channel must close after cancel")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("channel did not close after cancel")
	}
}

func TestEvents_ReconnectsWithSinceAfterDrop(t *testing.T) {
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	var mu sync.Mutex
	conns := 0
	var sinceParams []string
	connCh := make(chan int, 4)
	c := newTestClientClk(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		conns++
		n := conns
		sinceParams = append(sinceParams, r.URL.Query().Get("since"))
		mu.Unlock()
		connCh <- n
		if n == 1 {
			// First connection: two events, then the stream drops.
			_, _ = w.Write([]byte(`{"Type":"container","Action":"die","Actor":{"ID":"abc123","Attributes":{"name":"web","containerExitCode":"0"}},"time":1789952400,"timeNano":1789952400123456789}` + "\n"))
			_, _ = w.Write([]byte(`{"Type":"container","Action":"start","Actor":{"ID":"abc123","Attributes":{"name":"web"}},"time":1789952401,"timeNano":1789952401123456789}` + "\n"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		}
		// Return: the stream closes. Reconnects send no events.
	}), clk)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch, err := c.Events(ctx, time.Date(2026, 9, 20, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("Events: %v", err)
	}
	for i := 0; i < 2; i++ {
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for event %d", i)
		}
	}
	// First connection's since param is the caller's since.
	select {
	case n := <-connCh:
		if n != 1 {
			t.Fatalf("first conn: got %d", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("first connection not seen")
	}
	wantSince := time.Date(2026, 9, 20, 0, 0, 0, 0, time.UTC).Format(time.RFC3339Nano)
	if sinceParams[0] != wantSince {
		t.Fatalf("first since: got %q, want %q", sinceParams[0], wantSince)
	}
	// The stream dropped: the client waits 1 s, then reconnects with
	// since = last event time + 1 ns.
	clk.BlockUntil(1) // the 1 s backoff timer
	clk.Advance(time.Second)
	select {
	case n := <-connCh:
		if n != 2 {
			t.Fatalf("second conn: got %d", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("reconnect not seen")
	}
	last := time.Unix(0, 1789952401123456789)
	wantSince = last.Add(time.Nanosecond).Format(time.RFC3339Nano)
	if sinceParams[1] != wantSince {
		t.Fatalf("reconnect since: got %q, want %q", sinceParams[1], wantSince)
	}
	// No duplicate events on reconnect: the channel must stay quiet.
	cancel()
	select {
	case e, ok := <-ch:
		if ok {
			t.Fatalf("unexpected event after reconnect: %+v", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("channel did not close after cancel")
	}
}

func TestEvents_ChannelClosesOnCancel(t *testing.T) {
	bodyClosed := make(chan struct{})
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"Type":"container","Action":"start","Actor":{"ID":"abc123","Attributes":{"name":"web"}},"time":1726000000,"timeNano":1726000000123456789}` + "\n"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-r.Context().Done()
		close(bodyClosed)
	}))
	ctx, cancel := context.WithCancel(context.Background())
	ch, err := c.Events(ctx, time.Time{})
	if err != nil {
		t.Fatalf("Events: %v", err)
	}
	select {
	case e := <-ch:
		if e.Action != "start" {
			t.Fatalf("event Action: got %q, want start", e.Action)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for event")
	}
	cancel()
	select {
	case _, ok := <-ch:
		if ok {
			t.Fatalf("channel must close after cancel")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("channel did not close after cancel")
	}
	select {
	case <-bodyClosed:
	case <-time.After(5 * time.Second):
		t.Fatalf("HTTP body was not closed after cancel")
	}
}

func TestEvents_QueryParams(t *testing.T) {
	seen := make(chan struct{})
	since := time.Date(2026, 9, 20, 1, 2, 3, 456789000, time.UTC)
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v5.0.0/libpod/events" {
			t.Fatalf("path: got %q", r.URL.Path)
		}
		q := r.URL.Query()
		if q.Get("stream") != "true" {
			t.Fatalf("stream: got %q, want true", q.Get("stream"))
		}
		if q.Get("filters") != `{"type":["container"]}` {
			t.Fatalf("filters: got %q", q.Get("filters"))
		}
		if q.Get("since") != since.Format(time.RFC3339Nano) {
			t.Fatalf("since: got %q, want %q", q.Get("since"), since.Format(time.RFC3339Nano))
		}
		close(seen)
	}))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch, err := c.Events(ctx, since)
	if err != nil {
		t.Fatalf("Events: %v", err)
	}
	select {
	case <-seen:
	case <-time.After(5 * time.Second):
		t.Fatalf("request not seen")
	}
	cancel()
	select {
	case _, ok := <-ch:
		if ok {
			t.Fatalf("channel must close after cancel")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("channel did not close after cancel")
	}
}
