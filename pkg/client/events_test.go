// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestEvents_NDJSON verifies the client parses NDJSON events.
func TestEvents_NDJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		_, _ = w.Write([]byte(
			`{"seq":1,"type":"deployment.created","deployment_id":"d1"}` + "\n" +
				`{"seq":2,"type":"deployment.started","deployment_id":"d1"}` + "\n",
		))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	ch, err := c.Events(context.Background(), 0, false)
	if err != nil {
		t.Fatal(err)
	}
	var seqs []int64
	for ev := range ch {
		seqs = append(seqs, ev.Seq)
	}
	if len(seqs) != 2 || seqs[0] != 1 || seqs[1] != 2 {
		t.Fatalf("seqs = %v", seqs)
	}
}

// TestEvents_Since verifies the since query is sent.
func TestEvents_Since(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/x-ndjson")
		_, _ = w.Write([]byte(`{"seq":5,"type":"deployment.created"}` + "\n"))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	ch, err := c.Events(context.Background(), 5, false)
	if err != nil {
		t.Fatal(err)
	}
	<-ch
	if gotQuery != "since=5" {
		t.Fatalf("query = %q, want since=5", gotQuery)
	}
}

// TestDeploymentEvents_RequestShape verifies the deployment-scoped path.
func TestDeploymentEvents_RequestShape(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/x-ndjson")
		_, _ = w.Write([]byte(`{"seq":1,"type":"deployment.created","deployment_id":"d1"}` + "\n"))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	ch, err := c.DeploymentEvents(context.Background(), "d1", 0, false)
	if err != nil {
		t.Fatal(err)
	}
	<-ch
	if gotPath != "/v1/deployments/d1/events" {
		t.Fatalf("path = %q", gotPath)
	}
}

// TestEvents_Follow_Reconnect verifies follow reconnects on a dropped
// connection and resumes from the last sequence.
func TestEvents_Follow_Reconnect(t *testing.T) {
	var calls int
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/x-ndjson")
		if calls == 1 {
			_, _ = w.Write([]byte(`{"seq":1,"type":"deployment.created"}` + "\n"))
			return // drop the connection
		}
		// Second call: verify it resumed from seq 1.
		if r.URL.Query().Get("since") != "1" {
			t.Errorf("second call since = %q, want 1", r.URL.Query().Get("since"))
		}
		_, _ = w.Write([]byte(`{"seq":2,"type":"deployment.started"}` + "\n"))
		http.NewResponseController(w).Flush()
		// Hold the connection open so the client does not reconnect.
		<-done
	}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, _ := New(Options{BaseURL: srv.URL})
	ch, err := c.Events(ctx, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	var seqs []int64
	timeout := time.After(5 * time.Second)
loop:
	for {
		select {
		case ev, ok := <-ch:
			if !ok {
				break loop
			}
			seqs = append(seqs, ev.Seq)
			if ev.Seq == 2 {
				break loop
			}
		case <-timeout:
			t.Fatal("timed out waiting for events")
		}
	}
	close(done)
	cancel()
	if len(seqs) != 2 || seqs[0] != 1 || seqs[1] != 2 {
		t.Fatalf("seqs = %v", seqs)
	}
}
