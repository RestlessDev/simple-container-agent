// SPDX-License-Identifier: Apache-2.0

package http

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/podman"
)

// maxLogLine caps one emitted log line; longer lines are truncated with
// a suffix (the rest is discarded, never split into bogus lines).
const maxLogLine = 1 << 20

// Logs streams the container's log lines. The HTTP request completes
// before the channel is returned, so 404 is reported synchronously. A
// goroutine reads the multiplexed body, splits it into lines per stream,
// and closes the channel (and the body) on exit or ctx cancel.
func (c *Client) Logs(ctx context.Context, id string, o podman.LogOptions) (<-chan podman.LogLine, error) {
	q := url.Values{
		"stdout":     {"true"},
		"stderr":     {"true"},
		"follow":     {strconv.FormatBool(o.Follow)},
		"timestamps": {"true"},
	}
	if o.Tail < 0 {
		q.Set("tail", "all")
	} else {
		q.Set("tail", strconv.Itoa(o.Tail))
	}
	if !o.Since.IsZero() {
		q.Set("since", strconv.FormatInt(o.Since.Unix(), 10))
	}
	if !o.Until.IsZero() {
		q.Set("until", strconv.FormatInt(o.Until.Unix(), 10))
	}
	resp, err := c.doStream(ctx, http.MethodGet, c.libpodPath("containers/"+id+"/logs"), q, nil, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		return nil, mapError(resp.StatusCode, body)
	}
	ch := make(chan podman.LogLine, 64)
	go c.readLogs(ctx, resp.Body, ch)
	return ch, nil
}

// readLogs reads the body, demuxes it (or falls back to raw stdout when
// the first byte is not a stream type), splits lines, and flushes
// partial lines at EOF. A watcher goroutine closes the body when ctx is
// cancelled so a follow stream (which never reaches EOF) unblocks.
func (c *Client) readLogs(ctx context.Context, body io.ReadCloser, ch chan<- podman.LogLine) {
	defer close(ch)
	defer func() { _ = body.Close() }()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = body.Close()
		case <-done:
		}
	}()
	br := bufio.NewReader(body)
	first, err := br.Peek(1)
	if err != nil {
		return // empty body: no lines
	}
	bufs := map[string]*bytes.Buffer{"stdout": {}, "stderr": {}}
	emit := func(stream string, chunk []byte) {
		buf, ok := bufs[stream]
		if !ok {
			return // stdin frames are not log lines
		}
		buf.Write(chunk)
		for {
			i := bytes.IndexByte(buf.Bytes(), '\n')
			if i < 0 {
				break
			}
			line := buf.Next(i + 1)
			line = bytes.TrimSuffix(line, []byte("\n"))
			line = bytes.TrimSuffix(line, []byte("\r"))
			sendLogLine(ctx, ch, stream, line)
		}
	}
	if first[0] <= 2 {
		// Multiplexed stream. Any demux error (including a truncated
		// final frame) still flushes the partial lines below.
		_ = demux(br, emit)
	} else {
		// Raw stream (TTY container): the whole body is stdout.
		buf := make([]byte, 32<<10)
		for {
			n, rerr := br.Read(buf)
			if n > 0 {
				emit("stdout", buf[:n])
			}
			if rerr != nil {
				break
			}
		}
	}
	for _, stream := range []string{"stdout", "stderr"} {
		if bufs[stream].Len() > 0 {
			sendLogLine(ctx, ch, stream, bufs[stream].Bytes())
		}
	}
}

// sendLogLine emits one line, truncating over-long lines, and stops
// blocking when ctx is cancelled.
func sendLogLine(ctx context.Context, ch chan<- podman.LogLine, stream string, line []byte) {
	text := string(line)
	var ts time.Time
	if i := bytes.IndexByte(line, ' '); i > 0 {
		if t, err := time.Parse(time.RFC3339Nano, string(line[:i])); err == nil {
			ts = t
			text = string(line[i+1:])
		}
	}
	if len(text) > maxLogLine {
		text = text[:maxLogLine] + "... [truncated]"
	}
	select {
	case ch <- podman.LogLine{Time: ts, Stream: stream, Text: text}:
	case <-ctx.Done():
	}
}
