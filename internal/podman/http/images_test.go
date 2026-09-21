// SPDX-License-Identifier: Apache-2.0

package http

import (
	"context"
	"net/http"
	"testing"
)

func TestInspectImage_MapsFields(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v5.0.0/libpod/images/docker.io/library/alpine:3.20/json" {
			t.Fatalf("path: got %q", r.URL.Path)
		}
		_, _ = w.Write(fixture(t, "inspect_image.json"))
	}))
	info, err := c.InspectImage(context.Background(), "docker.io/library/alpine:3.20")
	if err != nil {
		t.Fatalf("InspectImage: %v", err)
	}
	if info.ID != "sha256:beefcafe00000000000000000000000000000000000000000000000000000000" {
		t.Fatalf("ID: got %q", info.ID)
	}
	if info.Digest != "sha256:beefcafe00000000000000000000000000000000000000000000000000000000" {
		t.Fatalf("Digest: got %q", info.Digest)
	}
	if len(info.RepoDigests) != 1 || info.Size != 3456789 {
		t.Fatalf("info: got %+v", info)
	}
}

func TestInspectImage_DigestMatchesRefRepo(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{
			"Id": "sha256:aaa",
			"RepoDigests": [
				"quay.io/other@sha256:111",
				"docker.io/library/alpine@sha256:222"
			],
			"Size": 1
		}`))
	}))
	info, err := c.InspectImage(context.Background(), "alpine:3.20")
	if err != nil {
		t.Fatalf("InspectImage: %v", err)
	}
	if info.Digest != "sha256:222" {
		t.Fatalf("Digest: got %q, want sha256:222 (matching ref repo)", info.Digest)
	}
}

func TestRemoveImage_ForceQuery(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			t.Fatalf("method: got %s, want DELETE", r.Method)
		}
		if r.URL.Path != "/v5.0.0/libpod/images/alpine:3.20" {
			t.Fatalf("path: got %q", r.URL.Path)
		}
		if got := r.URL.Query().Get("force"); got != "true" {
			t.Fatalf("force: got %q, want true", got)
		}
		w.WriteHeader(http.StatusOK)
	}))
	if err := c.RemoveImage(context.Background(), "alpine:3.20", true); err != nil {
		t.Fatalf("RemoveImage: %v", err)
	}
}

func TestPruneImages_SumsSizes(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v5.0.0/libpod/images/prune" {
			t.Fatalf("path: got %q", r.URL.Path)
		}
		if got := r.URL.Query().Get("all"); got != "false" {
			t.Fatalf("all: got %q, want false", got)
		}
		_, _ = w.Write([]byte(`[{"Size":100},{"Size":200}]`))
	}))
	freed, err := c.PruneImages(context.Background())
	if err != nil {
		t.Fatalf("PruneImages: %v", err)
	}
	if freed != 300 {
		t.Fatalf("freed: got %d, want 300", freed)
	}
}
