// SPDX-License-Identifier: Apache-2.0

package deployments

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

func TestHostnames_ListsFullTable(t *testing.T) {
	env := newTestEnv(t)
	env.hn.allFn = func(ctx context.Context) ([]apitypes.HostnameRow, error) {
		return guideHostnameRows(), nil
	}
	status, body := env.do(env.signer(), "GET", "/v1/hostnames", nil)
	if status != http.StatusOK {
		t.Fatalf("status: got %d, want 200 (body %s)", status, body)
	}
	var rows apitypes.List[apitypes.HostnameRow]
	assertGolden(t, "hostnames", []byte(body), &rows)
}

func TestHostnames_WildcardMatchesConcreteName(t *testing.T) {
	env := newTestEnv(t)
	env.hn.allFn = func(ctx context.Context) ([]apitypes.HostnameRow, error) {
		return []apitypes.HostnameRow{
			{Hostname: "*.hosts.example.com", DeploymentID: "app-1", Service: "web",
				ContainerPort: 80, Protocol: "tcp", HostIP: "10.77.0.7", HostPort: 20417},
		}, nil
	}
	status, body := env.do(env.signer(), "GET", "/v1/hostnames/blog.hosts.example.com", nil)
	if status != http.StatusOK {
		t.Fatalf("status: got %d, want 200 (body %s)", status, body)
	}
	var rows apitypes.List[apitypes.HostnameRow]
	if err := json.Unmarshal([]byte(body), &rows); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(rows.Items) != 1 || rows.Items[0].Hostname != "*.hosts.example.com" {
		t.Fatalf("items: got %+v, want the wildcard row", rows.Items)
	}
}

func TestHostnames_ExactBeatsWildcard(t *testing.T) {
	env := newTestEnv(t)
	env.hn.allFn = func(ctx context.Context) ([]apitypes.HostnameRow, error) {
		return []apitypes.HostnameRow{
			{Hostname: "*.hosts.example.com", DeploymentID: "app-1", Service: "web",
				ContainerPort: 80, Protocol: "tcp", HostIP: "10.77.0.7", HostPort: 20417},
			{Hostname: "blog.hosts.example.com", DeploymentID: "app-2", Service: "web",
				ContainerPort: 80, Protocol: "tcp", HostIP: "10.77.0.7", HostPort: 20418},
		}, nil
	}
	status, body := env.do(env.signer(), "GET", "/v1/hostnames/blog.hosts.example.com", nil)
	if status != http.StatusOK {
		t.Fatalf("status: got %d, want 200 (body %s)", status, body)
	}
	var rows apitypes.List[apitypes.HostnameRow]
	if err := json.Unmarshal([]byte(body), &rows); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(rows.Items) != 1 || rows.Items[0].Hostname != "blog.hosts.example.com" {
		t.Fatalf("items: got %+v, want the exact row", rows.Items)
	}
}

func TestHostnames_UnknownName404(t *testing.T) {
	env := newTestEnv(t)
	status, body := env.do(env.signer(), "GET", "/v1/hostnames/nope.example.com", nil)
	assertError(t, status, body, wantErr{status: http.StatusNotFound, code: apierr.NotFound})
}

func TestHostnames_EscapedPathName(t *testing.T) {
	env := newTestEnv(t)
	env.hn.allFn = func(ctx context.Context) ([]apitypes.HostnameRow, error) {
		return []apitypes.HostnameRow{
			{Hostname: "*.hosts.example.com", DeploymentID: "app-1", Service: "web",
				ContainerPort: 80, Protocol: "tcp", HostIP: "10.77.0.7", HostPort: 20417},
		}, nil
	}
	// The signature is made over the still-escaped path; the mux decodes
	// the segment to *.hosts.example.com before the handler sees it.
	status, body := env.do(env.signer(), "GET", "/v1/hostnames/%2A.hosts.example.com", nil)
	if status != http.StatusOK {
		t.Fatalf("status: got %d, want 200 (body %s)", status, body)
	}
	var rows apitypes.List[apitypes.HostnameRow]
	if err := json.Unmarshal([]byte(body), &rows); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(rows.Items) != 1 || rows.Items[0].Hostname != "*.hosts.example.com" {
		t.Fatalf("items: got %+v, want the wildcard row", rows.Items)
	}
}
