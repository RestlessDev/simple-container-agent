// SPDX-License-Identifier: Apache-2.0

package http

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/podman"
)

// Events streams container events starting at since. The channel is
// closed only when ctx is cancelled; dropped connections are replayed
// from the last event time + 1 ns with exponential backoff (1 s..30 s,
// reset after 60 s healthy).
func (c *Client) Events(ctx context.Context, since time.Time) (<-chan podman.Event, error) {
	ch := make(chan podman.Event, 64)
	go c.readEvents(ctx, since, ch)
	return ch, nil
}

func (c *Client) readEvents(ctx context.Context, since time.Time, ch chan<- podman.Event) {
	defer close(ch)
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		started := c.clk.Now()
		last, err := c.readEventsOnce(ctx, since, ch)
		if ctx.Err() != nil {
			return
		}
		if err == nil && c.clk.Now().Sub(started) >= 60*time.Second {
			backoff = time.Second // healthy for 60 s: reset
		}
		if last.After(since) {
			since = last.Add(time.Nanosecond)
		}
		select {
		case <-ctx.Done():
			return
		case <-c.clk.After(backoff):
		}
		backoff *= 2
		if backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
	}
}

// readEventsOnce streams events until the connection drops, returning
// the newest event time seen.
func (c *Client) readEventsOnce(ctx context.Context, since time.Time, ch chan<- podman.Event) (time.Time, error) {
	q := url.Values{
		"stream":  {"true"},
		"filters": {`{"type":["container"]}`},
	}
	if !since.IsZero() {
		q.Set("since", since.Format(time.RFC3339Nano))
	}
	resp, err := c.doStream(ctx, http.MethodGet, c.libpodPath("events"), q, nil, nil)
	if err != nil {
		return since, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return since, mapError(resp.StatusCode, b)
	}
	// Watch ctx: closing the body unblocks a pending Decode.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = resp.Body.Close()
		case <-done:
		}
	}()
	dec := json.NewDecoder(resp.Body)
	last := since
	for {
		var raw struct {
			Type   string `json:"Type"`
			Action string `json:"Action"`
			Actor  struct {
				ID         string            `json:"ID"`
				Attributes map[string]string `json:"Attributes"`
			} `json:"Actor"`
			Time         int64  `json:"time"`
			TimeNano     int64  `json:"timeNano"`
			HealthStatus string `json:"HealthStatus"`
		}
		if err := dec.Decode(&raw); err != nil {
			return last, err
		}
		t := time.Unix(0, raw.TimeNano)
		if raw.TimeNano == 0 {
			t = time.Unix(raw.Time, 0)
		}
		e := podman.Event{
			Type:   raw.Type,
			Action: raw.Action,
			ID:     raw.Actor.ID,
			Name:   raw.Actor.Attributes["name"],
			Labels: raw.Actor.Attributes,
			Time:   t,
		}
		e.Health = raw.HealthStatus
		if e.Health == "" {
			e.Health = raw.Actor.Attributes["health_status"]
		}
		if code, err := strconv.Atoi(raw.Actor.Attributes["containerExitCode"]); err == nil {
			e.ExitCode = code
		}
		if t.After(last) {
			last = t
		}
		select {
		case ch <- e:
		case <-ctx.Done():
			return last, ctx.Err()
		}
	}
}
