// SPDX-License-Identifier: Apache-2.0

package http

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/podman"
)

// drainLogLines reads a log channel to completion.
func drainLogLines(ch <-chan podman.LogLine) []podman.LogLine {
	var out []podman.LogLine
	for l := range ch {
		out = append(out, l)
	}
	return out
}

func TestLogs_LinesSpanFrames(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// "hello world\n" split as "hel"|"lo wor"|"ld\n".
		_, _ = w.Write(frame(1, []byte("hel")))
		_, _ = w.Write(frame(1, []byte("lo wor")))
		_, _ = w.Write(frame(1, []byte("ld\n")))
	}))
	ch, err := c.Logs(context.Background(), "abc123", podman.LogOptions{Tail: -1})
	if err != nil {
		t.Fatalf("Logs: %v", err)
	}
	lines := drainLogLines(ch)
	if len(lines) != 1 || lines[0].Text != "hello world" || lines[0].Stream != "stdout" {
		t.Fatalf("got %v, want one stdout line %q", lines, "hello world")
	}
}

func TestLogs_MultipleLinesInOneFrame(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(frame(1, []byte("a\nb\nc\n")))
	}))
	ch, err := c.Logs(context.Background(), "abc123", podman.LogOptions{Tail: -1})
	if err != nil {
		t.Fatalf("Logs: %v", err)
	}
	lines := drainLogLines(ch)
	if len(lines) != 3 {
		t.Fatalf("got %d lines %v, want 3", len(lines), lines)
	}
	for i, want := range []string{"a", "b", "c"} {
		if lines[i].Text != want {
			t.Fatalf("line %d: got %q, want %q", i, lines[i].Text, want)
		}
	}
}

func TestLogs_StreamsKeptSeparate(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Interleaved partial lines must not mix.
		_, _ = w.Write(frame(1, []byte("hel")))
		_, _ = w.Write(frame(2, []byte("wa")))
		_, _ = w.Write(frame(1, []byte("lo\n")))
		_, _ = w.Write(frame(2, []byte("rn\n")))
	}))
	ch, err := c.Logs(context.Background(), "abc123", podman.LogOptions{Tail: -1})
	if err != nil {
		t.Fatalf("Logs: %v", err)
	}
	lines := drainLogLines(ch)
	if len(lines) != 2 {
		t.Fatalf("got %d lines %v, want 2", len(lines), lines)
	}
	if lines[0].Stream != "stdout" || lines[0].Text != "hello" {
		t.Fatalf("line 0: got %+v, want stdout %q", lines[0], "hello")
	}
	if lines[1].Stream != "stderr" || lines[1].Text != "warn" {
		t.Fatalf("line 1: got %+v, want stderr %q", lines[1], "warn")
	}
}

func TestLogs_FinalPartialLineFlushedAtEOF(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(frame(1, []byte("partial")))
	}))
	ch, err := c.Logs(context.Background(), "abc123", podman.LogOptions{Tail: -1})
	if err != nil {
		t.Fatalf("Logs: %v", err)
	}
	lines := drainLogLines(ch)
	if len(lines) != 1 || lines[0].Text != "partial" {
		t.Fatalf("got %v, want one line %q", lines, "partial")
	}
}

func TestLogs_TimestampsParsed(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(frame(1, []byte("2026-09-21T00:00:00.123456789Z hello\n")))
	}))
	ch, err := c.Logs(context.Background(), "abc123", podman.LogOptions{Tail: -1})
	if err != nil {
		t.Fatalf("Logs: %v", err)
	}
	lines := drainLogLines(ch)
	if len(lines) != 1 {
		t.Fatalf("got %d lines, want 1", len(lines))
	}
	if lines[0].Text != "hello" {
		t.Fatalf("text: got %q, want %q", lines[0].Text, "hello")
	}
	want := time.Date(2026, 9, 21, 0, 0, 0, 123456789, time.UTC)
	if !lines[0].Time.Equal(want) {
		t.Fatalf("time: got %v, want %v", lines[0].Time, want)
	}
}

func TestLogs_TTYContainerIsRawStream(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// First byte 'r' (0x72) is not a stream type: raw fallback.
		_, _ = w.Write([]byte("raw line\n"))
	}))
	ch, err := c.Logs(context.Background(), "abc123", podman.LogOptions{Tail: -1})
	if err != nil {
		t.Fatalf("Logs: %v", err)
	}
	lines := drainLogLines(ch)
	if len(lines) != 1 || lines[0].Stream != "stdout" || lines[0].Text != "raw line" {
		t.Fatalf("got %v, want one stdout line %q", lines, "raw line")
	}
}

func TestLogs_FollowStopsOnContextCancel(t *testing.T) {
	bodyClosed := make(chan struct{})
	before := runtime.NumGoroutine()
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(frame(1, []byte("one\n")))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		// Keep the stream open until the client disconnects.
		<-r.Context().Done()
		close(bodyClosed)
	}))
	ctx, cancel := context.WithCancel(context.Background())
	ch, err := c.Logs(ctx, "abc123", podman.LogOptions{Follow: true, Tail: -1})
	if err != nil {
		t.Fatalf("Logs: %v", err)
	}
	select {
	case l, ok := <-ch:
		if !ok {
			t.Fatalf("channel closed before any line")
		}
		if l.Text != "one" {
			t.Fatalf("line: got %q, want %q", l.Text, "one")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for first line")
	}
	cancel()
	select {
	case _, ok := <-ch:
		if ok {
			t.Fatalf("channel must close after ctx cancel")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("channel did not close after ctx cancel")
	}
	select {
	case <-bodyClosed:
	case <-time.After(5 * time.Second):
		t.Fatalf("HTTP body was not closed after ctx cancel")
	}
	// No goroutine leak: the readLogs and watcher goroutines must exit.
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before+1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if runtime.NumGoroutine() > before+1 {
		t.Fatalf("goroutine leak: before=%d after=%d", before, runtime.NumGoroutine())
	}
}

func TestLogs_QueryParams(t *testing.T) {
	since := time.Date(2026, 9, 21, 1, 2, 3, 0, time.UTC)
	until := time.Date(2026, 9, 21, 4, 5, 6, 0, time.UTC)
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v5.0.0/libpod/containers/abc123/logs" {
			t.Fatalf("path: got %q", r.URL.Path)
		}
		q := r.URL.Query()
		if got := q.Get("tail"); got != "all" {
			t.Fatalf("tail: got %q, want all", got)
		}
		if got := q.Get("since"); got != strconv.FormatInt(since.Unix(), 10) {
			t.Fatalf("since: got %q, want %d", got, since.Unix())
		}
		if got := q.Get("until"); got != strconv.FormatInt(until.Unix(), 10) {
			t.Fatalf("until: got %q, want %d", got, until.Unix())
		}
		if got := q.Get("follow"); got != "true" {
			t.Fatalf("follow: got %q, want true", got)
		}
		if got := q.Get("timestamps"); got != "true" {
			t.Fatalf("timestamps: got %q, want true", got)
		}
		if got := q.Get("stdout"); got != "true" {
			t.Fatalf("stdout: got %q, want true", got)
		}
		if got := q.Get("stderr"); got != "true" {
			t.Fatalf("stderr: got %q, want true", got)
		}
	}))
	ch, err := c.Logs(context.Background(), "abc123", podman.LogOptions{
		Follow: true,
		Tail:   -1,
		Since:  since,
		Until:  until,
	})
	if err != nil {
		t.Fatalf("Logs: %v", err)
	}
	if got := drainLogLines(ch); len(got) != 0 {
		t.Fatalf("got %d lines, want 0", len(got))
	}
}

func TestLogs_NotFound(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"message":"no such container"}`, http.StatusNotFound)
	}))
	ch, err := c.Logs(context.Background(), "missing", podman.LogOptions{Tail: -1})
	if !errors.Is(err, podman.ErrNotFound) {
		t.Fatalf("Logs: got %v, want ErrNotFound", err)
	}
	if ch != nil {
		t.Fatalf("Logs returned a channel with an error")
	}
}

func TestLogs_LongLineOver1MiB(t *testing.T) {
	c := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(frame(1, append(bytes.Repeat([]byte("a"), maxLogLine+100), '\n')))
	}))
	ch, err := c.Logs(context.Background(), "abc123", podman.LogOptions{Tail: -1})
	if err != nil {
		t.Fatalf("Logs: %v", err)
	}
	lines := drainLogLines(ch)
	if len(lines) != 1 {
		t.Fatalf("got %d lines, want 1", len(lines))
	}
	if !strings.HasSuffix(lines[0].Text, "... [truncated]") {
		t.Fatalf("line does not end with truncation suffix: %q...", lines[0].Text[:20])
	}
	if len(lines[0].Text) != maxLogLine+len("... [truncated]") {
		t.Fatalf("line length: got %d, want %d", len(lines[0].Text), maxLogLine+len("... [truncated]"))
	}
}
