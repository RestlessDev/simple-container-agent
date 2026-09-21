// SPDX-License-Identifier: Apache-2.0

package http

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/podman"
	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
)

// newTestClientClk is newTestClient with an injectable clock.
func newTestClientClk(t *testing.T, h http.Handler, clk sys.Clock) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &Client{root: srv.URL, apiVer: "v5.0.0", hc: srv.Client(), timeout: 60 * time.Second, clk: clk}
}

// execHandler serves the three exec endpoints with canned responses.
func execHandler(t *testing.T, start func(w http.ResponseWriter, r *http.Request), inspect func(w http.ResponseWriter, r *http.Request)) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v5.0.0/libpod/containers/abc123/exec":
			if r.Method != http.MethodPost {
				t.Fatalf("create method: got %s, want POST", r.Method)
			}
			_, _ = w.Write([]byte(`{"Id":"exec1"}`))
		case "/v5.0.0/libpod/exec/exec1/start":
			if r.Method != http.MethodPost {
				t.Fatalf("start method: got %s, want POST", r.Method)
			}
			start(w, r)
		case "/v5.0.0/libpod/exec/exec1/json":
			if r.Method != http.MethodGet {
				t.Fatalf("inspect method: got %s, want GET", r.Method)
			}
			inspect(w, r)
		default:
			t.Fatalf("unexpected path %q", r.URL.Path)
		}
	})
}

func TestExec_ExitCodeAndOutput(t *testing.T) {
	c := newTestClient(t, execHandler(t,
		func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(frame(1, []byte("hello\n")))
			_, _ = w.Write(frame(2, []byte("warn\n")))
		},
		func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(fixture(t, "exec_inspect.json"))
		},
	))
	res, err := c.Exec(context.Background(), "abc123", podman.ExecSpec{Cmd: []string{"sh", "-c", "echo hello; echo warn >&2; exit 3"}})
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if res.ExitCode != 3 {
		t.Fatalf("ExitCode: got %d, want 3", res.ExitCode)
	}
	if string(res.Stdout) != "hello\n" {
		t.Fatalf("Stdout: got %q, want %q", res.Stdout, "hello\n")
	}
	if string(res.Stderr) != "warn\n" {
		t.Fatalf("Stderr: got %q, want %q", res.Stderr, "warn\n")
	}
	if res.Truncated || res.TimedOut {
		t.Fatalf("got Truncated=%v TimedOut=%v, want false/false", res.Truncated, res.TimedOut)
	}
}

func TestExec_EnvAndUserPassedThrough(t *testing.T) {
	// The create body is captured by the handler below.
	var createBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v5.0.0/libpod/containers/abc123/exec":
			b, _ := io.ReadAll(r.Body)
			if err := json.Unmarshal(b, &createBody); err != nil {
				t.Fatalf("create body not JSON: %v", err)
			}
			_, _ = w.Write([]byte(`{"Id":"exec1"}`))
		case "/v5.0.0/libpod/exec/exec1/start":
			_, _ = w.Write(frame(1, []byte("out\n")))
		case "/v5.0.0/libpod/exec/exec1/json":
			_, _ = w.Write([]byte(`{"Running":false,"ExitCode":0}`))
		default:
			t.Fatalf("unexpected path %q", r.URL.Path)
		}
	}))
	t.Cleanup(srv.Close)
	c2 := NewWithHTTPClient(srv.URL, srv.Client())
	_, err := c2.Exec(context.Background(), "abc123", podman.ExecSpec{
		Cmd:        []string{"env"},
		Env:        []string{"A=1", "B=2"},
		User:       "nobody",
		WorkingDir: "/tmp",
	})
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if createBody == nil {
		t.Fatalf("create body not captured")
	}
	cmd, _ := createBody["Cmd"].([]any)
	if len(cmd) != 1 || cmd[0] != "env" {
		t.Fatalf("Cmd: got %v", createBody["Cmd"])
	}
	env, _ := createBody["Env"].([]any)
	if len(env) != 2 || env[0] != "A=1" || env[1] != "B=2" {
		t.Fatalf("Env: got %v", createBody["Env"])
	}
	if createBody["User"] != "nobody" {
		t.Fatalf("User: got %v", createBody["User"])
	}
	if createBody["WorkingDir"] != "/tmp" {
		t.Fatalf("WorkingDir: got %v", createBody["WorkingDir"])
	}
	if createBody["Tty"] != false {
		t.Fatalf("Tty: got %v, want false", createBody["Tty"])
	}
}

func TestExec_ContainerNotFound(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"message":"no such container"}`, http.StatusNotFound)
	}))
	_, err := c.Exec(context.Background(), "missing", podman.ExecSpec{Cmd: []string{"true"}})
	if !errors.Is(err, podman.ErrNotFound) {
		t.Fatalf("Exec: got %v, want ErrNotFound", err)
	}
}

func TestExec_Timeout(t *testing.T) {
	disconnected := make(chan struct{})
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	c := newTestClientClk(t, execHandler(t,
		func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(frame(1, []byte("partial")))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			<-r.Context().Done()
			close(disconnected)
		},
		func(w http.ResponseWriter, r *http.Request) {
			t.Fatalf("inspect must not be called after timeout")
		},
	), clk)
	resCh := make(chan podman.ExecResult, 1)
	errCh := make(chan error, 1)
	go func() {
		res, err := c.Exec(context.Background(), "abc123", podman.ExecSpec{Cmd: []string{"sleep", "10"}, Timeout: 5 * time.Second})
		if err != nil {
			errCh <- err
			return
		}
		resCh <- res
	}()
	clk.BlockUntil(1) // the timeout timer
	clk.Advance(5 * time.Second)
	select {
	case res := <-resCh:
		if !res.TimedOut {
			t.Fatalf("TimedOut: got false, want true")
		}
	case err := <-errCh:
		t.Fatalf("Exec: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatalf("Exec did not return after timeout")
	}
	select {
	case <-disconnected:
	case <-time.After(5 * time.Second):
		t.Fatalf("connection was not closed after timeout")
	}
}

func TestExec_ContextCancel(t *testing.T) {
	disconnected := make(chan struct{})
	c := newTestClient(t, execHandler(t,
		func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(frame(1, []byte("partial")))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			<-r.Context().Done()
			close(disconnected)
		},
		func(w http.ResponseWriter, r *http.Request) {
			t.Fatalf("inspect must not be called after cancel")
		},
	))
	ctx, cancel := context.WithCancel(context.Background())
	resCh := make(chan podman.ExecResult, 1)
	errCh := make(chan error, 1)
	go func() {
		res, err := c.Exec(ctx, "abc123", podman.ExecSpec{Cmd: []string{"sleep", "10"}})
		if err != nil {
			errCh <- err
			return
		}
		resCh <- res
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case res := <-resCh:
		if !res.TimedOut {
			t.Fatalf("TimedOut: got false, want true")
		}
	case err := <-errCh:
		t.Fatalf("Exec: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatalf("Exec did not return after cancel")
	}
	select {
	case <-disconnected:
	case <-time.After(5 * time.Second):
		t.Fatalf("connection was not closed after cancel")
	}
}

func TestExec_TruncatedOutput(t *testing.T) {
	c := newTestClient(t, execHandler(t,
		func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(frame(1, bytes.Repeat([]byte("a"), 100)))
		},
		func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"Running":false,"ExitCode":0}`))
		},
	))
	res, err := c.Exec(context.Background(), "abc123", podman.ExecSpec{Cmd: []string{"yes"}, MaxOutput: 10})
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if !res.Truncated {
		t.Fatalf("Truncated: got false, want true")
	}
	if len(res.Stdout) != 10 {
		t.Fatalf("Stdout: got %d bytes, want 10", len(res.Stdout))
	}
}

func TestExec_ExitCodePoll(t *testing.T) {
	clk := sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC))
	inspections := 0
	c := newTestClientClk(t, execHandler(t,
		func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(frame(1, []byte("out\n")))
		},
		func(w http.ResponseWriter, r *http.Request) {
			inspections++
			if inspections == 1 {
				_, _ = w.Write([]byte(`{"Running":true,"ExitCode":0}`))
				return
			}
			_, _ = w.Write([]byte(`{"Running":false,"ExitCode":7}`))
		},
	), clk)
	resCh := make(chan podman.ExecResult, 1)
	errCh := make(chan error, 1)
	go func() {
		res, err := c.Exec(context.Background(), "abc123", podman.ExecSpec{Cmd: []string{"sh", "-c", "exit 7"}})
		if err != nil {
			errCh <- err
			return
		}
		resCh <- res
	}()
	clk.BlockUntil(1) // the 100 ms poll timer
	clk.Advance(100 * time.Millisecond)
	select {
	case res := <-resCh:
		if res.ExitCode != 7 {
			t.Fatalf("ExitCode: got %d, want 7", res.ExitCode)
		}
		if string(res.Stdout) != "out\n" {
			t.Fatalf("Stdout: got %q, want %q", res.Stdout, "out\n")
		}
	case err := <-errCh:
		t.Fatalf("Exec: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatalf("Exec did not return after poll")
	}
	if inspections != 2 {
		t.Fatalf("inspections: got %d, want 2", inspections)
	}
}

func TestExecStream_RawDial(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "podman.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	served := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		br := bufio.NewReader(conn)
		req, err := http.ReadRequest(br)
		if err != nil {
			t.Errorf("ReadRequest: %v", err)
			return
		}
		if req.URL.Path != "/v5.0.0/libpod/exec/exec1/start" {
			t.Errorf("path: got %q", req.URL.Path)
		}
		if req.Header.Get("Upgrade") != "tcp" {
			t.Errorf("Upgrade header: got %q", req.Header.Get("Upgrade"))
		}
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 101 UPGRADED\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
		_, _ = conn.Write(frame(1, []byte("hi\n")))
		close(served)
	}()
	c := &Client{root: "http://d", apiVer: "v5.0.0", hc: &http.Client{}, timeout: 60 * time.Second, clk: sys.RealClock{}, socket: sock}
	body, err := c.rawExecStream(context.Background(), "http://d/v5.0.0/libpod/exec/exec1/start", []byte(`{"Detach":false,"Tty":false}`))
	if err != nil {
		t.Fatalf("rawExecStream: %v", err)
	}
	defer func() { _ = body.Close() }()
	got, err := io.ReadAll(body)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, frame(1, []byte("hi\n"))) {
		t.Fatalf("got %q, want frame with %q", got, "hi\n")
	}
	select {
	case <-served:
	case <-time.After(5 * time.Second):
		t.Fatalf("server did not finish")
	}
}

func TestExecStream_PlainPath(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(frame(1, []byte("out\n")))
	}))
	body, err := c.execStream(context.Background(), c.libpodPath("exec/exec1/start"), []byte(`{}`))
	if err != nil {
		t.Fatalf("execStream: %v", err)
	}
	defer func() { _ = body.Close() }()
	got, err := io.ReadAll(body)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, frame(1, []byte("out\n"))) {
		t.Fatalf("got %q, want frame with %q", got, "out\n")
	}
}

func TestExecStream_NotFound(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"message":"no such exec instance"}`, http.StatusNotFound)
	}))
	_, err := c.execStream(context.Background(), c.libpodPath("exec/nope/start"), []byte(`{}`))
	if !errors.Is(err, podman.ErrNotFound) {
		t.Fatalf("execStream: got %v, want ErrNotFound", err)
	}
}
