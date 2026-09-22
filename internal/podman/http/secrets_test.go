// SPDX-License-Identifier: Apache-2.0

package http

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/RestlessDev/simple-container-agent/code/internal/podman"
)

func TestCreateSecret_RawBodyAndQuery(t *testing.T) {
	payload := []byte{0x00, 0x01, 0xfe, 0xff, 'b', 'i', 'n'}
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v5.0.0/libpod/secrets/create" {
			t.Fatalf("path: got %q", r.URL.Path)
		}
		if got := r.URL.Query().Get("name"); got != "scagent-app-1-dbpass" {
			t.Fatalf("name: got %q", got)
		}
		if got := r.URL.Query().Get("driver"); got != "file" {
			t.Fatalf("driver: got %q, want file", got)
		}
		if got := r.Header.Get("Content-Type"); got != "application/octet-stream" {
			t.Fatalf("Content-Type: got %q, want application/octet-stream", got)
		}
		body, _ := io.ReadAll(r.Body)
		if !bytes.Equal(body, payload) {
			t.Fatalf("body: got %v, want %v (raw bytes, not JSON)", body, payload)
		}
		w.WriteHeader(http.StatusCreated)
	}))
	if err := c.CreateSecret(context.Background(), "scagent-app-1-dbpass", payload); err != nil {
		t.Fatalf("CreateSecret: %v", err)
	}
}

func TestCreateSecret_NameQueryEscaped(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("name"); got != "scagent-app-1-a b" {
			t.Fatalf("name: got %q, want decoded value", got)
		}
		if !strings.Contains(r.URL.RawQuery, "a+b") {
			t.Fatalf("raw query must be escaped: %s", r.URL.RawQuery)
		}
		w.WriteHeader(http.StatusCreated)
	}))
	if err := c.CreateSecret(context.Background(), "scagent-app-1-a b", []byte("x")); err != nil {
		t.Fatalf("CreateSecret: %v", err)
	}
}

func TestCreateSecret_DuplicateIsConflict(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"cause":"secret already exists","message":"secret already exists","response":409}`))
	}))
	if err := c.CreateSecret(context.Background(), "scagent-app-1-dbpass", []byte("x")); !errors.Is(err, podman.ErrConflict) {
		t.Fatalf("got %v, want ErrConflict", err)
	}
}

func TestCreateSecret_InvalidName(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("handler must not be called for an invalid name")
	}))
	if err := c.CreateSecret(context.Background(), strings.Repeat("a", 254), []byte("x")); err == nil {
		t.Fatalf("over-long name accepted")
	}
	if err := c.CreateSecret(context.Background(), "", []byte("x")); err == nil {
		t.Fatalf("empty name accepted")
	}
}

func TestRemoveSecret_NotFound(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			t.Fatalf("method: got %s, want DELETE", r.Method)
		}
		if r.URL.Path != "/v5.0.0/libpod/secrets/scagent-app-1-dbpass" {
			t.Fatalf("path: got %q", r.URL.Path)
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	if err := c.RemoveSecret(context.Background(), "scagent-app-1-dbpass"); !errors.Is(err, podman.ErrNotFound) {
		t.Fatalf("got %v, want ErrNotFound", err)
	}
}

// captureHandler records every slog record at Debug level.
type captureHandler struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (h *captureHandler) Enabled(_ context.Context, _ slog.Level) bool { return true }

func (h *captureHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.buf.WriteString(r.Message)
	r.Attrs(func(a slog.Attr) bool {
		h.buf.WriteString(" ")
		h.buf.WriteString(a.Key)
		h.buf.WriteString("=")
		h.buf.WriteString(a.Value.String())
		return true
	})
	h.buf.WriteString("\n")
	return nil
}

func (h *captureHandler) WithAttrs(_ []slog.Attr) slog.Handler { return h }
func (h *captureHandler) WithGroup(_ string) slog.Handler      { return h }

func (h *captureHandler) String() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.buf.String()
}

// TestSecret_NeverLogged asserts the payload never reaches logs or error
// messages, on both the success and the failure path.
func TestSecret_NeverLogged(t *testing.T) {
	payload := "super-secret-payload-7f3a9c"
	cap := &captureHandler{}
	logger := slog.New(cap)
	slog.SetDefault(logger)
	defer slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))

	// Success path.
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))
	if err := c.CreateSecret(context.Background(), "scagent-app-1-dbpass", []byte(payload)); err != nil {
		t.Fatalf("CreateSecret: %v", err)
	}
	// Failure path: the server's error message must not echo the payload.
	c2 := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"cause":"boom","message":"boom","response":500}`))
	}))
	if err := c2.CreateSecret(context.Background(), "scagent-app-1-dbpass", []byte(payload)); err == nil {
		t.Fatalf("CreateSecret: want error")
	} else if strings.Contains(err.Error(), payload) {
		t.Fatalf("payload leaked into error: %v", err)
	}
	if strings.Contains(cap.String(), payload) {
		t.Fatalf("payload leaked into logs:\n%s", cap.String())
	}
}

func TestListSecrets_ReturnsAll(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v5.0.0/libpod/secrets/json" {
			t.Fatalf("path: got %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(`[
			{"ID":"s1","Name":"scagent-app-1-dbpass","CreatedAt":"2026-09-20T15:03:58Z"},
			{"ID":"s2","Name":"other","CreatedAt":"2026-09-20T15:03:58Z"}
		]`))
	}))
	ss, err := c.ListSecrets(context.Background())
	if err != nil {
		t.Fatalf("ListSecrets: %v", err)
	}
	if len(ss) != 2 {
		t.Fatalf("got %d secrets, want 2", len(ss))
	}
	if ss[0].Name != "scagent-app-1-dbpass" || ss[0].ID != "s1" {
		t.Fatalf("secret 0: %+v", ss[0])
	}
}
