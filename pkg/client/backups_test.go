// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// TestCreateBackup_RequestShape verifies POST /deployments/{id}/backups.
func TestCreateBackup_RequestShape(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"op-b","state":"succeeded"}`))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	op, err := c.CreateBackup(context.Background(), "d1", apitypes.BackupRequest{Target: "s3"})
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/deployments/d1/backups" {
		t.Fatalf("path = %q", gotPath)
	}
	if op.ID != "op-b" {
		t.Fatalf("op id = %q", op.ID)
	}
}

// TestListBackups_RequestShape verifies GET /deployments/{id}/backups.
func TestListBackups_RequestShape(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		// guide §16.5: items inside the usual {items,next} envelope.
		_, _ = w.Write([]byte(`{"items":[{"deployment_id":"d1","backup_id":"2026-09-20T03-00-00Z","created_at":"2026-09-20T03:00:12Z","bytes":5,"target":"b2"}],"next":null}`))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	items, err := c.ListBackups(context.Background(), "d1")
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/deployments/d1/backups" {
		t.Fatalf("path = %q", gotPath)
	}
	if items == nil {
		t.Fatal("expected a list")
	}
}

// TestDiscoverBackups_RequestShape verifies GET /backups with query.
func TestDiscoverBackups_RequestShape(t *testing.T) {
	var gotPath, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[],"next":null}`))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	if _, err := c.DiscoverBackups(context.Background(), "s3", "pre"); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/backups" {
		t.Fatalf("path = %q", gotPath)
	}
	if gotQuery != "prefix=pre&target=s3" && gotQuery != "target=s3&prefix=pre" {
		t.Fatalf("query = %q", gotQuery)
	}
}

// TestDeleteBackup_RequestShape verifies DELETE /backups/{id}.
func TestDeleteBackup_RequestShape(t *testing.T) {
	var gotPath, gotQuery, gotMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotQuery, gotMethod = r.URL.Path, r.URL.RawQuery, r.Method
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"op-d","state":"succeeded"}`))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	if _, err := c.DeleteBackup(context.Background(), "b2", "dep-1", "2026-09-20T03-00-00Z"); err != nil {
		t.Fatal(err)
	}
	if gotMethod != "DELETE" || gotPath != "/v1/backups/2026-09-20T03-00-00Z" || gotQuery != "deployment_id=dep-1&target=b2" {
		t.Fatalf("request = %s %s?%s", gotMethod, gotPath, gotQuery)
	}
}

// TestVerifyBackup_RequestShape verifies POST /deployments/{id}/backups/verify.
func TestVerifyBackup_RequestShape(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"op-v","state":"succeeded"}`))
	}))
	defer srv.Close()
	c, _ := New(Options{BaseURL: srv.URL})
	if _, err := c.VerifyBackup(context.Background(), "d1", apitypes.VerifyBackupRequest{Target: "s3", BackupID: "b1"}); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/deployments/d1/backups/verify" {
		t.Fatalf("path = %q", gotPath)
	}
}
