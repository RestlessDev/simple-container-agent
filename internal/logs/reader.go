// SPDX-License-Identifier: Apache-2.0

// Package logs reads and merges container log lines (guide §15.1,
// task 34). The Reader takes a Source abstraction (Podman logs for a
// container, or the agent's own log file for task 26) so both
// endpoints share the parsing of tail/since/until/stream/timestamps,
// line truncation and UTF-8 cleanup. Lines are untrusted data: they are
// never interpreted, only cleaned and re-encoded.
package logs

import (
	"context"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/podman"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// maxLineBytes is the per-line cap; longer lines get the truncated
// suffix (guide §15.1).
const maxLineBytes = 1 << 20 // 1 MiB

// truncatedSuffix marks a line that was cut at maxLineBytes.
const truncatedSuffix = " ... [truncated]"

// Source provides the raw log lines of one container (or the agent's
// own log file).
type Source interface {
	Logs(ctx context.Context, id string, o podman.LogOptions) (<-chan podman.LogLine, error)
}

// Query is one parsed log request (guide §15.1).
type Query struct {
	Service    string    // "" = all services
	Tail       int       // -1 = all, 0 = default 200
	Since      time.Time // zero = none
	Until      time.Time // zero = none
	Timestamps bool      // include ts in the output
	Streams    []string  // stdout, stderr subset
	Follow     bool
}

// DefaultTail is the tail default (guide §15.1).
const DefaultTail = 200

// ParseQuery parses the log query parameters. now is the reference for
// the default window (unused today; kept for the agent-logs endpoint).
func ParseQuery(v url.Values, now time.Time) (Query, error) {
	q := Query{Timestamps: true, Streams: []string{"stdout", "stderr"}}
	q.Service = v.Get("service")

	switch t := v.Get("tail"); t {
	case "":
		q.Tail = DefaultTail
	case "all":
		q.Tail = -1
	default:
		n, err := strconv.Atoi(t)
		if err != nil || n < 1 {
			return Query{}, apierr.NewCode(apierr.InvalidRequest, "tail must be a positive integer or all").
				WithDetails("parameter", "tail")
		}
		q.Tail = n
	}

	var err error
	if q.Since, err = parseTime("since", v); err != nil {
		return Query{}, err
	}
	if q.Until, err = parseTime("until", v); err != nil {
		return Query{}, err
	}
	if !q.Since.IsZero() && !q.Until.IsZero() && q.Since.After(q.Until) {
		return Query{}, apierr.NewCode(apierr.InvalidRequest, "since must not be after until").
			WithDetails("parameter", "since")
	}

	if ts := v.Get("timestamps"); ts != "" {
		b, err := strconv.ParseBool(ts)
		if err != nil {
			return Query{}, apierr.NewCode(apierr.InvalidRequest, "timestamps must be true or false").
				WithDetails("parameter", "timestamps")
		}
		q.Timestamps = b
	}

	if s := v.Get("stream"); s != "" {
		var streams []string
		for _, part := range strings.Split(s, ",") {
			part = strings.TrimSpace(part)
			if part != "stdout" && part != "stderr" {
				return Query{}, apierr.NewCode(apierr.InvalidRequest, "stream must be a subset of stdout,stderr").
					WithDetails("parameter", "stream")
			}
			streams = append(streams, part)
		}
		q.Streams = streams
	}

	if f := v.Get("follow"); f != "" {
		b, err := strconv.ParseBool(f)
		if err != nil {
			return Query{}, apierr.NewCode(apierr.InvalidRequest, "follow must be true or false").
				WithDetails("parameter", "follow")
		}
		q.Follow = b
	}
	return q, nil
}

// parseTime parses one time parameter: RFC3339 or unix seconds.
func parseTime(param string, q url.Values) (time.Time, error) {
	v := q.Get(param)
	if v == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t, nil
	}
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		return time.Unix(n, 0).UTC(), nil
	}
	return time.Time{}, apierr.NewCode(apierr.InvalidRequest, "time must be RFC3339 or unix seconds").
		WithDetails("parameter", param)
}

// Reader reads and merges the logs of one or more containers.
type Reader struct {
	src Source
}

// NewReader builds a reader over a source.
func NewReader(src Source) *Reader { return &Reader{src: src} }

// Read streams the logs of the given containers (map service ->
// container id), merged by timestamp, honoring q. The returned channel
// closes when every service stream is exhausted or ctx is cancelled.
func (r *Reader) Read(ctx context.Context, containers map[string]string, q Query) (<-chan apitypes.LogLine, error) {
	out := make(chan apitypes.LogLine)
	streams := make(map[string]<-chan apitypes.LogLine, len(containers))
	for svc, id := range containers {
		ch := make(chan apitypes.LogLine, 64)
		streams[svc] = ch
		go r.readService(ctx, svc, id, q, ch)
	}
	go merge(ctx, streams, out, q.Follow)
	return out, nil
}

// readService reads one container's lines and forwards them, cleaned.
func (r *Reader) readService(ctx context.Context, svc, id string, q Query, out chan<- apitypes.LogLine) {
	defer close(out)
	o := podman.LogOptions{
		Tail:   q.Tail,
		Since:  q.Since,
		Until:  q.Until,
		Follow: q.Follow,
	}
	for _, s := range q.Streams {
		if s == "stdout" {
			o.Stdout = true
		}
		if s == "stderr" {
			o.Stderr = true
		}
	}
	lines, err := r.src.Logs(ctx, id, o)
	if err != nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case line, ok := <-lines:
			if !ok {
				return
			}
			select {
			case out <- apitypes.LogLine{TS: line.Time, Service: svc, Stream: line.Stream, Line: cleanLine(line.Text)}:
			case <-ctx.Done():
				return
			}
		}
	}
}

// cleanLine makes a line safe to re-encode: valid UTF-8, capped length.
func cleanLine(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if len(s) > maxLineBytes {
		s = s[:maxLineBytes] + truncatedSuffix
	}
	return s
}
