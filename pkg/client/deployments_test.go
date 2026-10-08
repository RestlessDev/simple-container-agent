// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// TestCreateDeployment_RealServer exercises POST /deployments against the
// real apiserver.
func TestCreateDeployment_RealServer(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()
	op, err := ts.client.CreateDeployment(context.Background(), apitypes.DeploymentRequest{DeploymentID: "d1"})
	if err != nil {
		t.Fatal(err)
	}
	if op.State != apitypes.OpSucceeded {
		t.Fatalf("state = %q", op.State)
	}
	if len(ts.eng.created) != 1 {
		t.Fatalf("engine created %d, want 1", len(ts.eng.created))
	}
}

// TestCreateDeployment_Wait verifies ?wait=true is sent.
func TestCreateDeployment_Wait(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"op-1","state":"succeeded"}`))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	if _, err := c.CreateDeployment(context.Background(), apitypes.DeploymentRequest{}, WithWait()); err != nil {
		t.Fatal(err)
	}
	if gotQuery != "wait=true" {
		t.Fatalf("query = %q, want wait=true", gotQuery)
	}
}

// TestDryRunDeployment_RealServer exercises ?dry_run=true.
func TestDryRunDeployment_RealServer(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()
	res, err := ts.client.DryRunDeployment(context.Background(), apitypes.DeploymentRequest{DeploymentID: "d1"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Valid {
		t.Fatal("expected valid dry run")
	}
}

// TestValidateCompose_RequestShape verifies POST /compose/validate.
func TestValidateCompose_RequestShape(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"valid":true}`))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	res, err := c.ValidateCompose(context.Background(), apitypes.ComposeValidateRequest{Compose: "services: {}"})
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/compose/validate" {
		t.Fatalf("path = %q", gotPath)
	}
	if !res.Valid {
		t.Fatal("expected valid")
	}
}

// TestListDeployments_RealServer exercises GET /deployments.
func TestListDeployments_RealServer(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()
	list, err := ts.client.ListDeployments(context.Background(), ListOptions{State: "running"})
	if err != nil {
		t.Fatal(err)
	}
	if list.Items == nil {
		t.Fatal("expected a list")
	}
}

// TestListDeployments_Query verifies the query parameters.
func TestListDeployments_Query(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[]}`))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	_, _ = c.ListDeployments(context.Background(), ListOptions{
		State: "running", Hostname: "app.example.com", Limit: 10,
		Labels: map[string]string{"tier": "web"},
	})
	for _, want := range []string{"state=running", "hostname=app.example.com", "limit=10", "label=tier%3Dweb"} {
		if !strings.Contains(gotQuery, want) {
			t.Fatalf("query %q missing %q", gotQuery, want)
		}
	}
}

// TestGetDeployment_RealServer exercises GET /deployments/{id}.
func TestGetDeployment_RealServer(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()
	dep, err := ts.client.GetDeployment(context.Background(), "d1")
	if err != nil {
		t.Fatal(err)
	}
	if dep.DeploymentID != "" {
		t.Fatalf("unexpected id %q", dep.DeploymentID)
	}
}

// TestUpdateDeployment_RequestShape verifies PUT /deployments/{id}.
func TestUpdateDeployment_RequestShape(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"op-u","state":"succeeded"}`))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	if _, err := c.UpdateDeployment(context.Background(), "d1", apitypes.DeploymentRequest{}); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/deployments/d1" {
		t.Fatalf("path = %q", gotPath)
	}
}

// TestPatchDeployment_RequestShape verifies PATCH /deployments/{id}.
func TestPatchDeployment_RequestShape(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"op-p","state":"succeeded"}`))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	if _, err := c.PatchDeployment(context.Background(), "d1", apitypes.DeploymentPatch{}); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/deployments/d1" {
		t.Fatalf("path = %q", gotPath)
	}
}

// TestPutHostnames_RequestShape verifies PUT /deployments/{id}/hostnames.
func TestPutHostnames_RequestShape(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.WriteHeader(200)
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	if err := c.PutHostnames(context.Background(), "d1", apitypes.HostnamesRequest{Hostnames: []string{"a.example.com"}}); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/deployments/d1/hostnames" {
		t.Fatalf("path = %q", gotPath)
	}
}

// TestLifecycle_RealServer exercises start/stop/restart/delete/exec.
func TestLifecycle_RealServer(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		fn   func() error
	}{
		{"start", func() error { _, err := ts.client.StartDeployment(ctx, "d1"); return err }},
		{"stop", func() error { _, err := ts.client.StopDeployment(ctx, "d1", nil); return err }},
		{"restart", func() error { _, err := ts.client.RestartDeployment(ctx, "d1"); return err }},
		{"delete", func() error { _, err := ts.client.DeleteDeployment(ctx, "d1"); return err }},
		{"exec", func() error {
			_, err := ts.client.Exec(ctx, "d1", apitypes.ExecRequest{Service: "web", Cmd: []string{"ls"}})
			return err
		}},
	} {
		if err := tc.fn(); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
}

// TestLifecycle_ServiceQuery verifies ?service= is sent.
func TestLifecycle_ServiceQuery(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"op","state":"succeeded"}`))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	if _, err := c.StartDeployment(context.Background(), "d1", WithService("web")); err != nil {
		t.Fatal(err)
	}
	if gotQuery != "service=web" {
		t.Fatalf("query = %q, want service=web", gotQuery)
	}
}

// TestDeleteDeployment_Purge verifies ?purge_volumes=true.
func TestDeleteDeployment_Purge(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"op","state":"succeeded"}`))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	if _, err := c.DeleteDeployment(context.Background(), "d1", WithPurgeVolumes(true)); err != nil {
		t.Fatal(err)
	}
	if gotQuery != "purge_volumes=true" {
		t.Fatalf("query = %q, want purge_volumes=true", gotQuery)
	}
}

// TestRedeploy_RequestShape verifies POST /deployments/{id}/redeploy.
func TestRedeploy_RequestShape(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"op-r","state":"succeeded"}`))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	if _, err := c.RedeployDeployment(context.Background(), "d1", true); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/deployments/d1/redeploy" {
		t.Fatalf("path = %q", gotPath)
	}
}

// TestListHostnames_RealServer exercises GET /hostnames.
func TestListHostnames_RealServer(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()
	rows, err := ts.client.ListHostnames(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if rows == nil {
		t.Fatal("expected a list")
	}
}

// TestGetHostname_RequestShape verifies GET /hostnames/{name}.
func TestGetHostname_RequestShape(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[{"hostname":"a.example.com","deployment_id":"d1"}]}`))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	row, err := c.GetHostname(context.Background(), "a.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/hostnames/a.example.com" {
		t.Fatalf("path = %q", gotPath)
	}
	if row.Hostname != "a.example.com" {
		t.Fatalf("hostname = %q", row.Hostname)
	}
}

// TestWaitOperation verifies polling until a terminal state.
func TestWaitOperation(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()
	ctx := context.Background()
	op, err := ts.ops.Start(ctx, "d1", apitypes.OpDeploymentCreate, "pull", "start")
	if err != nil {
		t.Fatal(err)
	}
	// Complete it in a goroutine so the poll sees the transition.
	go func() {
		_ = ts.ops.Succeed(ctx, op.ID, nil)
	}()
	got, err := ts.client.WaitOperation(ctx, op.ID, 10*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != apitypes.OpSucceeded {
		t.Fatalf("state = %q", got.State)
	}
}
