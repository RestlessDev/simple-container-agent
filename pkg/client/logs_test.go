// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestLogs_NDJSON verifies the client parses NDJSON log lines.
func TestLogs_NDJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		_, _ = w.Write([]byte(
			`{"service":"web","stream":"stdout","line":"one"}` + "\n" +
				`{"service":"web","stream":"stderr","line":"two"}` + "\n",
		))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	ch, err := c.Logs(context.Background(), "d1", LogOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for ll := range ch {
		lines = append(lines, ll.Line)
	}
	if len(lines) != 2 || lines[0] != "one" || lines[1] != "two" {
		t.Fatalf("lines = %v", lines)
	}
}

// TestLogs_Query verifies the query parameters.
func TestLogs_Query(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/x-ndjson")
		_, _ = w.Write([]byte(`{"service":"web","stream":"stdout","line":"x"}` + "\n"))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	ch, err := c.Logs(context.Background(), "d1", LogOptions{
		Service: "web", Tail: 10, Since: 100, Until: 200,
		Streams: []string{"stdout"}, Timestamps: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	<-ch
	for _, want := range []string{"service=web", "tail=10", "since=100", "until=200", "streams=stdout", "timestamps=true"} {
		if !containsStr(gotQuery, want) {
			t.Fatalf("query %q missing %q", gotQuery, want)
		}
	}
}

// TestLogs_Follow_SSE verifies follow uses SSE and parses data: lines.
func TestLogs_Follow_SSE(t *testing.T) {
	var gotAccept string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAccept = r.Header.Get("Accept")
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(`data: {"service":"web","stream":"stdout","line":"sse"}` + "\n\n"))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	ch, err := c.Logs(context.Background(), "d1", LogOptions{Follow: true})
	if err != nil {
		t.Fatal(err)
	}
	if gotAccept != "text/event-stream" {
		t.Fatalf("Accept = %q", gotAccept)
	}
	ll, ok := <-ch
	if !ok {
		t.Fatal("expected a line")
	}
	if ll.Line != "sse" {
		t.Fatalf("line = %q", ll.Line)
	}
}

// TestLogs_Error verifies a non-2xx response is an *APIError.
func TestLogs_Error(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(404)
		_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"no such deployment"}}`))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	_, err := c.Logs(context.Background(), "nope", LogOptions{})
	if err == nil {
		t.Fatal("expected error")
	}
	if !IsAPIError(err, "not_found") {
		t.Fatalf("error = %v", err)
	}
}

func containsStr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
