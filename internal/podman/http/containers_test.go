// SPDX-License-Identifier: Apache-2.0

package http

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/podman"
)

func TestCreateContainer_SendsGeneratedBodyAndReturnsID(t *testing.T) {
	spec := podman.ContainerSpec{
		Name:    "web",
		Image:   "alpine:3.20",
		Command: []string{"sleep", "infinity"},
		Labels:  map[string]string{"app": "web"},
	}
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v5.0.0/libpod/containers/create" {
			t.Fatalf("path: got %q", r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		var sent map[string]any
		if err := json.Unmarshal(body, &sent); err != nil {
			t.Fatalf("body not JSON: %v", err)
		}
		// Compare via JSON: unmarshal produces float64 where the
		// generator produces int, so DeepEqual on the maps is wrong.
		wantBytes, _ := json.Marshal(buildSpecGenerator(spec))
		gotBytes, _ := json.Marshal(sent)
		if string(gotBytes) != string(wantBytes) {
			t.Fatalf("body:\n got %s\nwant %s", gotBytes, wantBytes)
		}
		_, _ = w.Write([]byte(`{"Id":"abc123","Warnings":[]}`))
	}))
	id, err := c.CreateContainer(context.Background(), spec)
	if err != nil {
		t.Fatalf("CreateContainer: %v", err)
	}
	if id != "abc123" {
		t.Fatalf("id: got %q, want abc123", id)
	}
}

func TestStart_304IsSuccess(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v5.0.0/libpod/containers/abc123/start" {
			t.Fatalf("path: got %q", r.URL.Path)
		}
		w.WriteHeader(http.StatusNotModified)
	}))
	if err := c.StartContainer(context.Background(), "abc123"); err != nil {
		t.Fatalf("StartContainer 304: %v", err)
	}
}

func TestStart_Other3xxIsError(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusFound)
	}))
	if err := c.StartContainer(context.Background(), "abc123"); err == nil {
		t.Fatalf("StartContainer 302: want error, got nil")
	}
}

func TestStop_304IsSuccess(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v5.0.0/libpod/containers/abc123/stop" {
			t.Fatalf("path: got %q", r.URL.Path)
		}
		if got := r.URL.Query().Get("timeout"); got != "10" {
			t.Fatalf("timeout: got %q, want 10", got)
		}
		w.WriteHeader(http.StatusNotModified)
	}))
	if err := c.StopContainer(context.Background(), "abc123", 10); err != nil {
		t.Fatalf("StopContainer 304: %v", err)
	}
}

func TestRestart_SendsTQuery(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v5.0.0/libpod/containers/abc123/restart" {
			t.Fatalf("path: got %q", r.URL.Path)
		}
		if got := r.URL.Query().Get("t"); got != "10" {
			t.Fatalf("t: got %q, want 10", got)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	if err := c.RestartContainer(context.Background(), "abc123", 10); err != nil {
		t.Fatalf("RestartContainer: %v", err)
	}
}

func TestRemove_ForceQueryAndVFalse(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			t.Fatalf("method: got %s, want DELETE", r.Method)
		}
		if r.URL.Path != "/v5.0.0/libpod/containers/abc123" {
			t.Fatalf("path: got %q", r.URL.Path)
		}
		if got := r.URL.Query().Get("force"); got != "true" {
			t.Fatalf("force: got %q, want true", got)
		}
		if got := r.URL.Query().Get("v"); got != "false" {
			t.Fatalf("v: got %q, want false (never remove anonymous volumes)", got)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	if err := c.RemoveContainer(context.Background(), "abc123", true); err != nil {
		t.Fatalf("RemoveContainer: %v", err)
	}
}

func TestInspectContainer_MapsFields(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v5.0.0/libpod/containers/abc123/json" {
			t.Fatalf("path: got %q", r.URL.Path)
		}
		_, _ = w.Write(fixture(t, "inspect_container_running.json"))
	}))
	info, err := c.InspectContainer(context.Background(), "abc123")
	if err != nil {
		t.Fatalf("InspectContainer: %v", err)
	}
	if info.Name != "web" {
		t.Fatalf("Name: got %q, want web (leading slash stripped)", info.Name)
	}
	if info.State != "running" {
		t.Fatalf("State: got %q, want running", info.State)
	}
	if info.ExitCode != 0 || info.OOMKilled {
		t.Fatalf("exit/oom: got %d/%v", info.ExitCode, info.OOMKilled)
	}
	if info.Health != "healthy" {
		t.Fatalf("Health: got %q, want healthy", info.Health)
	}
	if info.RestartCount != 2 {
		t.Fatalf("RestartCount: got %d, want 2", info.RestartCount)
	}
	if info.Pid != 12345 {
		t.Fatalf("Pid: got %d, want 12345", info.Pid)
	}
	if info.CgroupPath == "" {
		t.Fatalf("CgroupPath: empty")
	}
	wantStart := time.Date(2026, 9, 21, 0, 0, 1, 123456789, time.UTC)
	if !info.StartedAt.Equal(wantStart) {
		t.Fatalf("StartedAt: got %v, want %v", info.StartedAt, wantStart)
	}
	if !info.FinishedAt.IsZero() {
		t.Fatalf("FinishedAt: got %v, want zero", info.FinishedAt)
	}
	if info.Labels["app"] != "web" || info.Labels["tier"] != "x" {
		t.Fatalf("Labels: got %v", info.Labels)
	}
	if len(info.Ports) != 2 {
		t.Fatalf("Ports: got %v", info.Ports)
	}
	var tcp, udp *podman.PortPublish
	for i := range info.Ports {
		switch info.Ports[i].Protocol {
		case "tcp":
			tcp = &info.Ports[i]
		case "udp":
			udp = &info.Ports[i]
		}
	}
	if tcp == nil || tcp.HostIP != "0.0.0.0" || tcp.HostPort != 8080 || tcp.ContainerPort != 8080 {
		t.Fatalf("tcp port: got %+v", tcp)
	}
	if udp == nil || udp.HostIP != "127.0.0.1" || udp.HostPort != 5353 || udp.ContainerPort != 53 {
		t.Fatalf("udp port: got %+v", udp)
	}
	if len(info.Networks) != 2 || info.Networks[0] != "podman" || info.Networks[1] != "sca-net" {
		t.Fatalf("Networks: got %v, want sorted [podman sca-net]", info.Networks)
	}
}

func TestInspectContainer_StateMapping(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"configured", "created"},
		{"stopping", "running"},
		{"exited", "exited"},
		{"weird", "weird"},
	} {
		if got := mapState(tc.in); got != tc.want {
			t.Fatalf("mapState(%q): got %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestListContainers_LabelFilterEncoding(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v5.0.0/libpod/containers/json" {
			t.Fatalf("path: got %q", r.URL.Path)
		}
		if got := r.URL.Query().Get("all"); got != "true" {
			t.Fatalf("all: got %q, want true", got)
		}
		// The handler sees the decoded value: encoded exactly once.
		if got := r.URL.Query().Get("filters"); got != `{"label":["app=web","tier=x"]}` {
			t.Fatalf("filters: got %q", got)
		}
		_, _ = w.Write(fixture(t, "list_containers.json"))
	}))
	got, err := c.ListContainers(context.Background(), map[string]string{"app": "web", "tier": "x"})
	if err != nil {
		t.Fatalf("ListContainers: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d containers, want 2", len(got))
	}
	if got[0].Name != "web" || got[0].State != "running" {
		t.Fatalf("first: got %+v", got[0])
	}
	if len(got[0].Ports) != 1 || got[0].Ports[0].ContainerPort != 8080 {
		t.Fatalf("ports: got %+v", got[0].Ports)
	}
	if got[1].Name != "db" || got[1].State != "exited" {
		t.Fatalf("second: got %+v", got[1])
	}
}

func TestListContainers_NoFilterParam(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("filters"); got != "" {
			t.Fatalf("filters: got %q, want empty", got)
		}
		_, _ = w.Write([]byte(`[]`))
	}))
	got, err := c.ListContainers(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListContainers: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("got %d containers, want 0", len(got))
	}
}

// The reconciler decides restarts from the list alone, so the list must
// carry the exit code and the times.
func TestListContainers_ExitCodeAndTimes(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"Id":"a","State":"exited","ExitCode":3,"StartedAt":1700000000,"ExitedAt":1700000060},
			{"Id":"b","State":"created","StartedAt":-62135596800,"ExitedAt":-62135596800}]`))
	}))
	got, err := c.ListContainers(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got[0].ExitCode != 3 || got[0].StartedAt.Unix() != 1700000000 || got[0].FinishedAt.Unix() != 1700000060 {
		t.Fatalf("exited: %+v", got[0])
	}
	if !got[1].StartedAt.IsZero() || !got[1].FinishedAt.IsZero() {
		t.Fatalf("never started: %+v", got[1])
	}
}
