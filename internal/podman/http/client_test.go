// SPDX-License-Identifier: Apache-2.0

package http

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/podman"
)

// newTestClient spins up an httptest.Server and returns a client pointed
// at it.
func newTestClient(t *testing.T, h http.Handler) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return NewWithHTTPClient(srv.URL, srv.Client())
}

// fixture reads a testdata file.
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	// #nosec G304 -- name is a fixed testdata filename from the test.
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatalf("fixture %s: %v", name, err)
	}
	return b
}

func TestPing(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/_ping" {
			t.Fatalf("path: got %q, want /_ping", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	}))
	if err := c.Ping(context.Background()); err != nil {
		t.Fatalf("Ping: %v", err)
	}
}

func TestVersion(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/version" {
			t.Fatalf("path: got %q, want /version", r.URL.Path)
		}
		_, _ = w.Write(fixture(t, "version.json"))
	}))
	v, err := c.Version(context.Background())
	if err != nil {
		t.Fatalf("Version: %v", err)
	}
	if v.Version != "5.0.3" || v.APIVersion != "5.0.0" || v.OS != "linux" || v.Arch != "amd64" {
		t.Fatalf("Version: got %+v", v)
	}
}

func TestErrors_404IsErrNotFound(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"cause":"no such container","message":"no such container","response":404}`))
	}))
	_, err := c.InspectContainer(context.Background(), "nope")
	if !errors.Is(err, podman.ErrNotFound) {
		t.Fatalf("got %v, want ErrNotFound", err)
	}
}

func TestErrors_409IsErrConflict(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"cause":"container already exists","message":"container already exists","response":409}`))
	}))
	err := c.RemoveContainer(context.Background(), "web", false)
	if !errors.Is(err, podman.ErrConflict) {
		t.Fatalf("got %v, want ErrConflict", err)
	}
}

func TestErrors_ParsesLibpodErrorBody(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"cause":"no such container","message":"no such container","response":404}`))
	}))
	_, err := c.InspectContainer(context.Background(), "nope")
	if err == nil || !strings.Contains(err.Error(), "no such container") {
		t.Fatalf("got %v, want message from libpod error body", err)
	}
}

func TestErrors_NonJSONBody(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("boom"))
	}))
	err := c.Ping(context.Background())
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("got %v, want raw body in message", err)
	}
}

func TestPullImage_Success(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v5.0.0/libpod/images/pull":
			if r.Method != http.MethodPost {
				t.Fatalf("method: got %s, want POST", r.Method)
			}
			if got := r.URL.Query().Get("reference"); got != "docker.io/library/alpine:3.20" {
				t.Fatalf("reference: got %q", got)
			}
			if got := r.URL.Query().Get("policy"); got != "always" {
				t.Fatalf("policy: got %q", got)
			}
			_, _ = w.Write(fixture(t, "pull_success.ndjson"))
		case "/v5.0.0/libpod/images/docker.io/library/alpine:3.20/json":
			_, _ = w.Write(fixture(t, "inspect_image.json"))
		default:
			t.Fatalf("unexpected path %q", r.URL.Path)
		}
	}))
	digest, err := c.PullImage(context.Background(), "docker.io/library/alpine:3.20", nil)
	if err != nil {
		t.Fatalf("PullImage: %v", err)
	}
	if digest != "sha256:beefcafe00000000000000000000000000000000000000000000000000000000" {
		t.Fatalf("digest: got %q", digest)
	}
}

func TestPullImage_ErrorInsideStream(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK) // HTTP 200 does not mean success
		_, _ = w.Write(fixture(t, "pull_error.ndjson"))
	}))
	_, err := c.PullImage(context.Background(), "docker.io/library/nope:latest", nil)
	if err == nil || !strings.Contains(err.Error(), "manifest unknown") {
		t.Fatalf("got %v, want manifest unknown", err)
	}
}

func TestPullImage_PartialStreamThenEOFWithoutTerminalIsError(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(fixture(t, "pull_partial.ndjson"))
	}))
	_, err := c.PullImage(context.Background(), "docker.io/library/alpine:3.20", nil)
	if err == nil || !strings.Contains(err.Error(), "without an image id") {
		t.Fatalf("got %v, want EOF-without-terminal error", err)
	}
}

func TestPullImage_AuthHeader(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v5.0.0/libpod/images/pull" {
			hdr := r.Header.Get("X-Registry-Auth")
			if hdr == "" {
				t.Fatalf("missing X-Registry-Auth header")
			}
			raw, err := base64.URLEncoding.DecodeString(hdr)
			if err != nil {
				t.Fatalf("auth header not base64url: %v", err)
			}
			var auth map[string]string
			if err := json.Unmarshal(raw, &auth); err != nil {
				t.Fatalf("auth header not JSON: %v", err)
			}
			if auth["username"] != "u" || auth["password"] != "p" || auth["serveraddress"] != "https://registry.example.com" {
				t.Fatalf("auth: got %v", auth)
			}
			if strings.Contains(r.URL.String(), "p") && !strings.Contains(r.URL.String(), "pull") {
				t.Fatalf("password leaked into URL: %s", r.URL.String())
			}
			_, _ = w.Write(fixture(t, "pull_success.ndjson"))
			return
		}
		_, _ = w.Write(fixture(t, "inspect_image.json"))
	}))
	_, err := c.PullImage(context.Background(), "docker.io/library/alpine:3.20", &podman.RegistryAuth{
		Server:   "https://registry.example.com",
		Username: "u",
		Password: "p",
	})
	if err != nil {
		t.Fatalf("PullImage: %v", err)
	}
}

func TestPullImage_ContextCancelStopsReading(t *testing.T) {
	blocked := make(chan struct{})
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("{\"stream\":\"Pulling...\\n\"}\n"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-r.Context().Done()
		close(blocked)
	}))
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	_, err := c.PullImage(ctx, "docker.io/library/alpine:3.20", nil)
	if err == nil {
		t.Fatalf("PullImage: want error after ctx cancel, got nil")
	}
	select {
	case <-blocked:
	case <-time.After(5 * time.Second):
		t.Fatalf("handler did not observe client disconnect")
	}
}
