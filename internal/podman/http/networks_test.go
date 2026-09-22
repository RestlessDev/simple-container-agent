// SPDX-License-Identifier: Apache-2.0

package http

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/RestlessDev/simple-container-agent/code/internal/podman"
	"github.com/RestlessDev/simple-container-agent/code/internal/testutil"
)

func TestCreateNetwork_SendsExpectedBody(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v5.0.0/libpod/networks/create" {
			t.Fatalf("path: got %q", r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		var sent map[string]any
		if err := json.Unmarshal(body, &sent); err != nil {
			t.Fatalf("body not JSON: %v", err)
		}
		b, _ := json.MarshalIndent(sent, "", "  ")
		b = append(b, '\n')
		testutil.Golden(t, "network_create_body", b)
		_, _ = w.Write(fixture(t, "network_create.json"))
	}))
	_, err := c.CreateNetwork(context.Background(), podman.NetworkSpec{
		Name:       "scagent-app-1-net",
		Subnet:     "10.89.5.0/24",
		Internal:   true,
		DNSEnabled: true,
		Labels:     map[string]string{"app": "db"},
	})
	if err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}
}

func TestCreateNetwork_NoSubnetsWhenEmpty(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var sent map[string]any
		_ = json.Unmarshal(body, &sent)
		if _, ok := sent["subnets"]; ok {
			t.Fatalf("subnets must be omitted when Subnet==\"\": %v", sent)
		}
		_, _ = w.Write(fixture(t, "network_create.json"))
	}))
	if _, err := c.CreateNetwork(context.Background(), podman.NetworkSpec{Name: "scagent-app-1-net"}); err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}
}

func TestCreateNetwork_ReturnsSubnetGatewayInterface(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(fixture(t, "network_create.json"))
	}))
	info, err := c.CreateNetwork(context.Background(), podman.NetworkSpec{Name: "scagent-app-1-net"})
	if err != nil {
		t.Fatalf("CreateNetwork: %v", err)
	}
	if info.ID != "n1" {
		t.Fatalf("ID: got %q, want n1", info.ID)
	}
	if info.Interface != "podman1" {
		t.Fatalf("Interface: got %q, want podman1", info.Interface)
	}
	if len(info.Subnets) != 1 || info.Subnets[0] != "10.89.5.0/24" {
		t.Fatalf("Subnets: got %v", info.Subnets)
	}
	if info.Gateway != "10.89.5.1" {
		t.Fatalf("Gateway: got %q, want 10.89.5.1", info.Gateway)
	}
}

func TestCreateNetwork_ConflictIsErrConflict(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"cause":"network name already exists","message":"network name already exists","response":409}`))
	}))
	_, err := c.CreateNetwork(context.Background(), podman.NetworkSpec{Name: "scagent-app-1-net"})
	if !errors.Is(err, podman.ErrConflict) {
		t.Fatalf("got %v, want ErrConflict", err)
	}
}

func TestCreateNetwork_InvalidName(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Only the valid name reaches the handler; invalid names are
		// rejected client-side before any request is made.
		_, _ = w.Write(fixture(t, "network_create.json"))
	}))
	for _, name := range []string{"", "-bad", "has space", "has/slash", "9starts-with-digit-ok"} {
		_, err := c.CreateNetwork(context.Background(), podman.NetworkSpec{Name: name})
		if name == "9starts-with-digit-ok" {
			if err != nil {
				t.Fatalf("valid name %q rejected: %v", name, err)
			}
			continue
		}
		if err == nil {
			t.Fatalf("invalid name %q accepted", name)
		}
	}
}

func TestInspectNetwork_MapsFields(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v5.0.0/libpod/networks/scagent-app-1-net/json" {
			t.Fatalf("path: got %q", r.URL.Path)
		}
		_, _ = w.Write(fixture(t, "network_inspect.json"))
	}))
	info, err := c.InspectNetwork(context.Background(), "scagent-app-1-net")
	if err != nil {
		t.Fatalf("InspectNetwork: %v", err)
	}
	if info.ID != "n1" || info.Interface != "podman1" || info.Gateway != "10.89.5.1" {
		t.Fatalf("info: got %+v", info)
	}
}

func TestInspectNetwork_NotFound(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"cause":"no such network","message":"no such network","response":404}`))
	}))
	_, err := c.InspectNetwork(context.Background(), "nope")
	if !errors.Is(err, podman.ErrNotFound) {
		t.Fatalf("got %v, want ErrNotFound", err)
	}
}

func TestRemoveNetwork_InUseError(t *testing.T) {
	// 409 -> ErrConflict.
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"cause":"network has containers","message":"network has containers","response":409}`))
	}))
	err := c.RemoveNetwork(context.Background(), "scagent-app-1-net")
	if !errors.Is(err, podman.ErrConflict) {
		t.Fatalf("409: got %v, want ErrConflict", err)
	}
	// 500 with "has containers" -> APIError, NOT ErrConflict.
	c2 := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"cause":"network has containers","message":"network has containers","response":500}`))
	}))
	err = c2.RemoveNetwork(context.Background(), "scagent-app-1-net")
	if err == nil || !strings.Contains(err.Error(), "has containers") {
		t.Fatalf("500: got %v, want APIError mentioning containers", err)
	}
	if errors.Is(err, podman.ErrConflict) {
		t.Fatalf("500 must not map to ErrConflict")
	}
}

func TestRemoveNetwork_NotFound(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("force"); got != "false" {
			t.Fatalf("force: got %q, want false", got)
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	if err := c.RemoveNetwork(context.Background(), "nope"); !errors.Is(err, podman.ErrNotFound) {
		t.Fatalf("got %v, want ErrNotFound", err)
	}
}

func TestListNetworks_ReturnsAll(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v5.0.0/libpod/networks/json" {
			t.Fatalf("path: got %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(`[
			{"name":"scagent-app-1-net","id":"n1","network_interface":"podman3","labels":{"scagent.managed":"true","scagent.deployment":"app-1"}},
			{"name":"podman","id":"n0","network_interface":"podman1","labels":{}}
		]`))
	}))
	ns, err := c.ListNetworks(context.Background())
	if err != nil {
		t.Fatalf("ListNetworks: %v", err)
	}
	if len(ns) != 2 {
		t.Fatalf("got %d networks, want 2", len(ns))
	}
	if ns[0].Name != "scagent-app-1-net" || ns[0].Labels["scagent.managed"] != "true" {
		t.Fatalf("network 0: %+v", ns[0])
	}
}
