// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestHostMetrics_RequestShape verifies GET /metrics/host.
func TestHostMetrics_RequestShape(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"cpu":{"percent":1.5}}`))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	s, err := c.HostMetrics(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/metrics/host" {
		t.Fatalf("path = %q", gotPath)
	}
	if s.CPU.Percent != 1.5 {
		t.Fatalf("cpu = %v", s.CPU.Percent)
	}
}

// TestHostMetricsHistory_RequestShape verifies the from/to/resolution
// query.
func TestHostMetricsHistory_RequestShape(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	from := time.Unix(1000, 0)
	to := time.Unix(2000, 0)
	if _, err := c.HostMetricsHistory(context.Background(), from, to, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"from=1000", "to=2000", "resolution=30"} {
		if !containsStr(gotQuery, want) {
			t.Fatalf("query %q missing %q", gotQuery, want)
		}
	}
}

// TestDeploymentsMetrics_RequestShape verifies GET /metrics/deployments.
func TestDeploymentsMetrics_RequestShape(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[]}`))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	if _, err := c.DeploymentsMetrics(context.Background()); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/metrics/deployments" {
		t.Fatalf("path = %q", gotPath)
	}
}

// TestDeploymentMetrics_RequestShape verifies GET /deployments/{id}/metrics.
func TestDeploymentMetrics_RequestShape(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"deployment_id":"d1"}`))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	s, err := c.DeploymentMetrics(context.Background(), "d1")
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/deployments/d1/metrics" {
		t.Fatalf("path = %q", gotPath)
	}
	if s.DeploymentID != "d1" {
		t.Fatalf("id = %q", s.DeploymentID)
	}
}

// TestDeploymentMetricsHistory_RequestShape verifies the history query.
func TestDeploymentMetricsHistory_RequestShape(t *testing.T) {
	var gotPath, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	if _, err := c.DeploymentMetricsHistory(context.Background(), "d1", time.Unix(1, 0), time.Unix(2, 0), 0); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/deployments/d1/metrics/history" {
		t.Fatalf("path = %q", gotPath)
	}
	if !containsStr(gotQuery, "from=1") || !containsStr(gotQuery, "to=2") {
		t.Fatalf("query = %q", gotQuery)
	}
}

// TestPrometheusText verifies the raw text body is returned.
func TestPrometheusText(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("# HELP scagent_cpu CPU percent\nscagent_cpu 1.5\n"))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	rc, err := c.PrometheusText(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	b, _ := io.ReadAll(rc)
	if !strings.Contains(string(b), "scagent_cpu 1.5") {
		t.Fatalf("body = %q", b)
	}
}

// TestStreamMetrics_SSE verifies the SSE stream is parsed into events.
func TestStreamMetrics_SSE(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte(
			"event: host\ndata: {\"cpu\":{\"percent\":1.5}}\n\n" +
				"event: deployment\ndata: {\"deployment_id\":\"d1\"}\n\n",
		))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	ch, err := c.StreamMetrics(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	var got []MetricsEvent
	for ev := range ch {
		got = append(got, ev)
	}
	if len(got) != 2 {
		t.Fatalf("got %d events, want 2", len(got))
	}
	if got[0].Event != "host" || got[1].Event != "deployment" {
		t.Fatalf("events = %+v", got)
	}
}
