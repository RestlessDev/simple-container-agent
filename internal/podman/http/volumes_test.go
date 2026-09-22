// SPDX-License-Identifier: Apache-2.0

package http

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"

	"github.com/RestlessDev/simple-container-agent/code/internal/podman"
)

func TestCreateVolume_PassesLabelsAndOptions(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v5.0.0/libpod/volumes/create" {
			t.Fatalf("path: got %q", r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		var sent map[string]any
		if err := json.Unmarshal(body, &sent); err != nil {
			t.Fatalf("body not JSON: %v", err)
		}
		if sent["Name"] != "scagent-app-1-data" {
			t.Fatalf("Name: got %v", sent["Name"])
		}
		labels, _ := sent["Label"].(map[string]any)
		if labels["app"] != "db" {
			t.Fatalf("Label: got %v", sent["Label"])
		}
		opts, _ := sent["Options"].(map[string]any)
		if opts["o"] != "size=1073741824" {
			t.Fatalf("Options: got %v", sent["Options"])
		}
		_, _ = w.Write(fixture(t, "volume_create.json"))
	}))
	_, err := c.CreateVolume(context.Background(), podman.VolumeSpec{
		Name:   "scagent-app-1-data",
		Labels: map[string]string{"app": "db"},
		Options: map[string]string{
			"o":    "size=1073741824",
			"type": "",
		},
	})
	if err != nil {
		t.Fatalf("CreateVolume: %v", err)
	}
}

func TestCreateVolume_ReturnsMountpoint(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(fixture(t, "volume_create.json"))
	}))
	info, err := c.CreateVolume(context.Background(), podman.VolumeSpec{Name: "scagent-app-1-data"})
	if err != nil {
		t.Fatalf("CreateVolume: %v", err)
	}
	if info.Name != "scagent-app-1-data" {
		t.Fatalf("Name: got %q", info.Name)
	}
	if info.Mountpoint != "/var/lib/containers/storage/volumes/scagent-app-1-data/_data" {
		t.Fatalf("Mountpoint: got %q", info.Mountpoint)
	}
	if info.Labels["app"] != "db" {
		t.Fatalf("Labels: got %v", info.Labels)
	}
}

func TestRemoveVolume_InUse(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"cause":"volume is being used","message":"volume is being used","response":409}`))
	}))
	if err := c.RemoveVolume(context.Background(), "scagent-app-1-data", false); !errors.Is(err, podman.ErrConflict) {
		t.Fatalf("got %v, want ErrConflict", err)
	}
}

func TestRemoveVolume_ForceQuery(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			t.Fatalf("method: got %s, want DELETE", r.Method)
		}
		if r.URL.Path != "/v5.0.0/libpod/volumes/scagent-app-1-data" {
			t.Fatalf("path: got %q", r.URL.Path)
		}
		if got := r.URL.Query().Get("force"); got != "true" {
			t.Fatalf("force: got %q, want true", got)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	if err := c.RemoveVolume(context.Background(), "scagent-app-1-data", true); err != nil {
		t.Fatalf("RemoveVolume: %v", err)
	}
}

func TestRemoveVolume_NotFound(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	if err := c.RemoveVolume(context.Background(), "nope", false); !errors.Is(err, podman.ErrNotFound) {
		t.Fatalf("got %v, want ErrNotFound", err)
	}
}

func TestListVolumes_ReturnsAll(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v5.0.0/libpod/volumes/json" {
			t.Fatalf("path: got %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(`[
			{"Name":"scagent-app-1-data","Mountpoint":"/var/lib/containers/storage/volumes/scagent-app-1-data/_data","Labels":{"scagent.managed":"true","scagent.deployment":"app-1"}},
			{"Name":"other","Mountpoint":"/var/lib/containers/storage/volumes/other/_data","Labels":{}}
		]`))
	}))
	vs, err := c.ListVolumes(context.Background())
	if err != nil {
		t.Fatalf("ListVolumes: %v", err)
	}
	if len(vs) != 2 {
		t.Fatalf("got %d volumes, want 2", len(vs))
	}
	if vs[0].Name != "scagent-app-1-data" || vs[0].Labels["scagent.managed"] != "true" {
		t.Fatalf("volume 0: %+v", vs[0])
	}
}
