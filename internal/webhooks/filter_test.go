// SPDX-License-Identifier: Apache-2.0

package webhooks

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Events the filter leaves out are passed over: they make no request, and
// they do not hold up the cursor.
func TestSender_NothingLeftAfterTheFilter(t *testing.T) {
	e := newTestEnv(t)
	var got []apitypes.EventBatch
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var b apitypes.EventBatch
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			t.Error(err)
		}
		got = append(got, b)
	}))
	defer srv.Close()
	e.setConfig(srv.URL, "service.died")
	ctx := context.Background()
	add := func(typ string) int64 {
		t.Helper()
		seq, err := e.st.AppendEvent(ctx, state.Event{Type: typ})
		if err != nil {
			t.Fatal(err)
		}
		return seq
	}
	s := e.sender(srv.Client())
	last := add("deployment.created")
	for i, want := range []int{0, 1} {
		if err := e.drain(s); err != nil {
			t.Fatal(err)
		}
		if len(got) != want {
			t.Fatalf("round %d: %d requests, want %d: %+v", i, len(got), want, got)
		}
		if cursor, err := e.st.GetWebhookCursor(ctx); err != nil || cursor != last {
			t.Errorf("round %d: cursor = %d, %v; want %d", i, cursor, err, last)
		}
		add("service.died")
		last = add("deployment.created")
	}
}

// A new event wakes the running sender; cancelling stops it.
func TestSender_RunDelivers(t *testing.T) {
	e := newTestEnv(t)
	got := make(chan string, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var b apitypes.EventBatch
		_ = json.NewDecoder(r.Body).Decode(&b)
		for _, ev := range b.Events {
			got <- ev.Type
		}
	}))
	defer srv.Close()
	e.setConfig(srv.URL)
	ctx, cancel := context.WithCancel(context.Background())
	s := e.sender(srv.Client())
	stopped := make(chan struct{})
	go func() { s.Run(ctx); close(stopped) }()
	e.publish("service.died", `{}`)
	deadline := time.After(5 * time.Second)
	for delivered := false; !delivered; {
		e.clk.Advance(time.Second)
		select {
		case typ := <-got:
			if typ != "service.died" {
				t.Errorf("event %q", typ)
			}
			delivered = true
		case <-deadline:
			t.Fatal("the event was not delivered")
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Error("Run did not stop")
	}
}

func TestSender_DrainErrors(t *testing.T) {
	e := newTestEnv(t)
	e.publish("service.died", `{}`)
	for _, url := range []string{"http://bad host", "http://127.0.0.1:1"} {
		e.setConfig(url)
		if err := e.drain(e.sender(http.DefaultClient)); err == nil {
			t.Errorf("%s: no error", url)
		}
	}
	noNonce := e.sender(http.DefaultClient)
	noNonce.rnd = strings.NewReader("")
	e.setConfig("http://127.0.0.1:1")
	if err := e.drain(noNonce); err == nil {
		t.Error("no random numbers: no error")
	}
	if cursor, err := e.st.GetWebhookCursor(context.Background()); err != nil || cursor != 0 {
		t.Errorf("cursor = %d, %v; an undelivered event must stay queued", cursor, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := e.sender(http.DefaultClient).wait(ctx, time.Hour); err == nil {
		t.Error("a cancelled wait: no error")
	}
	_ = e.st.Close()
	if err := e.drain(e.sender(http.DefaultClient)); err == nil {
		t.Error("closed database: no error")
	}
}

func TestRetryDelay(t *testing.T) {
	zero := bytes.NewReader(make([]byte, 1024))
	for attempt, want := range map[int]time.Duration{0: 800 * time.Millisecond, 1: 1600 * time.Millisecond, 20: 204800 * time.Millisecond} {
		if got := retryDelay(attempt, 0, zero); got != want {
			t.Errorf("attempt %d: %v, want %v", attempt, got, want)
		}
	}
	if got := retryDelay(3, time.Minute, zero); got != time.Minute {
		t.Errorf("Retry-After ignored: %v", got)
	}
	for v, ok := range map[string]bool{"": false, "soon": false, "-1": false, "30": true, time.Now().Add(time.Hour).UTC().Format(http.TimeFormat): true} {
		if got := retryAfter(v); got > 0 != ok {
			t.Errorf("retryAfter(%q) = %v", v, got)
		}
	}
}

func TestSanitizeData_NotAnObject(t *testing.T) {
	for typ, data := range map[string]string{"service.died": "[", "no.such.event": `{"a":1}`} {
		if got := string(sanitizeData(typ, []byte(data))); got != "{}" {
			t.Errorf("%s %s = %s", typ, data, got)
		}
	}
}
