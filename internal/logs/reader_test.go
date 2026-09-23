// SPDX-License-Identifier: Apache-2.0

package logs

import (
	"context"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/podman"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// fakeSource serves canned lines per container id.
type fakeSource struct {
	mu    sync.Mutex
	lines map[string][]podman.LogLine
	opts  []podman.LogOptions
}

func (f *fakeSource) Logs(ctx context.Context, id string, o podman.LogOptions) (<-chan podman.LogLine, error) {
	f.mu.Lock()
	f.opts = append(f.opts, o)
	f.mu.Unlock()
	ch := make(chan podman.LogLine, 64)
	go func() {
		defer close(ch)
		for _, l := range f.lines[id] {
			select {
			case ch <- l:
			case <-ctx.Done():
				return
			}
		}
	}()
	return ch, nil
}

func lines(stream string, texts ...string) []podman.LogLine {
	var out []podman.LogLine
	for i, t := range texts {
		out = append(out, podman.LogLine{Time: time.Unix(int64(100+i), 0).UTC(), Stream: stream, Text: t})
	}
	return out
}

func readAll(t *testing.T, ch <-chan apitypes.LogLine) []apitypes.LogLine {
	t.Helper()
	var out []apitypes.LogLine
	for l := range ch {
		out = append(out, l)
	}
	return out
}

func TestReader_TailAll(t *testing.T) {
	src := &fakeSource{lines: map[string][]podman.LogLine{"c1": lines("stdout", "a", "b", "c")}}
	r := NewReader(src)
	ch, err := r.Read(context.Background(), map[string]string{"web": "c1"}, Query{Tail: -1, Streams: []string{"stdout", "stderr"}})
	if err != nil {
		t.Fatal(err)
	}
	got := readAll(t, ch)
	if len(got) != 3 {
		t.Fatalf("got %d lines, want 3", len(got))
	}
	if src.opts[0].Tail != -1 {
		t.Fatalf("tail = %d, want -1", src.opts[0].Tail)
	}
}

func TestReader_TailDefault200(t *testing.T) {
	src := &fakeSource{lines: map[string][]podman.LogLine{"c1": lines("stdout", "a", "b")}}
	r := NewReader(src)
	ch, _ := r.Read(context.Background(), map[string]string{"web": "c1"}, Query{Tail: DefaultTail, Streams: []string{"stdout", "stderr"}})
	readAll(t, ch)
	if src.opts[0].Tail != 200 {
		t.Fatalf("tail = %d, want 200", src.opts[0].Tail)
	}
}

func TestReader_SinceUntilRFC3339(t *testing.T) {
	src := &fakeSource{lines: map[string][]podman.LogLine{"c1": lines("stdout", "a", "b")}}
	r := NewReader(src)
	since := time.Unix(101, 0).UTC()
	until := time.Unix(102, 0).UTC()
	ch, _ := r.Read(context.Background(), map[string]string{"web": "c1"}, Query{
		Tail: -1, Since: since, Until: until, Streams: []string{"stdout", "stderr"},
	})
	readAll(t, ch)
	if !src.opts[0].Since.Equal(since) || !src.opts[0].Until.Equal(until) {
		t.Fatalf("since/until = %v/%v", src.opts[0].Since, src.opts[0].Until)
	}
}

func TestReader_SinceUntilUnixSeconds(t *testing.T) {
	q, err := ParseQuery(url.Values{"since": {"101"}, "until": {"102"}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if q.Since.Unix() != 101 || q.Until.Unix() != 102 {
		t.Fatalf("since/until = %v/%v", q.Since, q.Until)
	}
}

func TestReader_StreamFilterStdoutOnly(t *testing.T) {
	src := &fakeSource{lines: map[string][]podman.LogLine{"c1": lines("stdout", "a")}}
	r := NewReader(src)
	ch, _ := r.Read(context.Background(), map[string]string{"web": "c1"}, Query{Tail: -1, Streams: []string{"stdout"}})
	readAll(t, ch)
	if !src.opts[0].Stdout || src.opts[0].Stderr {
		t.Fatalf("stream filter = stdout:%v stderr:%v, want stdout only", src.opts[0].Stdout, src.opts[0].Stderr)
	}
}

func TestReader_TimestampsFalseOmitsTs(t *testing.T) {
	q, err := ParseQuery(url.Values{"timestamps": {"false"}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if q.Timestamps {
		t.Fatalf("timestamps = true, want false")
	}
}

func TestReader_MultiServiceMergedByTime(t *testing.T) {
	// web lines at t=100,104; db lines at t=102,103.
	src := &fakeSource{lines: map[string][]podman.LogLine{
		"c1": {{Time: time.Unix(100, 0).UTC(), Stream: "stdout", Text: "w1"}, {Time: time.Unix(104, 0).UTC(), Stream: "stdout", Text: "w2"}},
		"c2": {{Time: time.Unix(102, 0).UTC(), Stream: "stdout", Text: "d1"}, {Time: time.Unix(103, 0).UTC(), Stream: "stdout", Text: "d2"}},
	}}
	r := NewReader(src)
	ch, _ := r.Read(context.Background(), map[string]string{"web": "c1", "db": "c2"}, Query{Tail: -1, Streams: []string{"stdout", "stderr"}})
	got := readAll(t, ch)
	if len(got) != 4 {
		t.Fatalf("got %d lines, want 4", len(got))
	}
	want := []string{"w1", "d1", "d2", "w2"}
	wantSvc := []string{"web", "db", "db", "web"}
	for i, w := range want {
		if got[i].Line != w {
			t.Fatalf("line %d = %q, want %q (merged by time)", i, got[i].Line, w)
		}
		if got[i].Service != wantSvc[i] {
			t.Fatalf("line %d service = %q, want %q", i, got[i].Service, wantSvc[i])
		}
	}
}

func TestReader_LineTooLongTruncated(t *testing.T) {
	long := strings.Repeat("x", maxLineBytes+10)
	src := &fakeSource{lines: map[string][]podman.LogLine{"c1": {{Time: time.Unix(100, 0).UTC(), Stream: "stdout", Text: long}}}}
	r := NewReader(src)
	ch, _ := r.Read(context.Background(), map[string]string{"web": "c1"}, Query{Tail: -1, Streams: []string{"stdout", "stderr"}})
	got := readAll(t, ch)
	if len(got) != 1 {
		t.Fatalf("got %d lines", len(got))
	}
	if len(got[0].Line) != maxLineBytes+len(truncatedSuffix) {
		t.Fatalf("line length = %d, want %d", len(got[0].Line), maxLineBytes+len(truncatedSuffix))
	}
	if !strings.HasSuffix(got[0].Line, truncatedSuffix) {
		t.Fatalf("line has no truncated suffix")
	}
}

func TestReader_ControlCharsEscapedInJSON(t *testing.T) {
	raw := "a\x00b\xffc" // NUL + invalid UTF-8
	src := &fakeSource{lines: map[string][]podman.LogLine{"c1": {{Time: time.Unix(100, 0).UTC(), Stream: "stdout", Text: raw}}}}
	r := NewReader(src)
	ch, _ := r.Read(context.Background(), map[string]string{"web": "c1"}, Query{Tail: -1, Streams: []string{"stdout", "stderr"}})
	got := readAll(t, ch)
	if len(got) != 1 {
		t.Fatalf("got %d lines", len(got))
	}
	if !strings.Contains(got[0].Line, "\x00") {
		t.Fatalf("NUL lost")
	}
	if strings.Contains(got[0].Line, "\xff") {
		t.Fatalf("invalid UTF-8 not replaced")
	}
}
