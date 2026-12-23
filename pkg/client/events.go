// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Events streams events (guide §15.3). When follow is true the stream
// stays open and reconnects from the last sequence number on a dropped
// connection. A first request that fails is returned as an error. The
// channel closes when the stream ends or ctx is
// cancelled.
func (c *Client) Events(ctx context.Context, since int64, follow bool) (<-chan apitypes.Event, error) {
	return c.events(ctx, "", since, follow)
}

// DeploymentEvents streams one deployment's events (guide §15.3).
func (c *Client) DeploymentEvents(ctx context.Context, id string, since int64, follow bool) (<-chan apitypes.Event, error) {
	return c.events(ctx, id, since, follow)
}

func (c *Client) events(ctx context.Context, id string, since int64, follow bool) (<-chan apitypes.Event, error) {
	path := "/v1/events"
	if id != "" {
		path = "/v1/deployments/" + id + "/events"
	}
	resp, err := c.openEvents(ctx, path, since, follow)
	if err != nil {
		return nil, err
	}
	ch := make(chan apitypes.Event)
	go func() {
		defer close(ch)
		lastSeq := since
		for {
			if resp != nil {
				lastSeq = readEvents(ctx, resp.Body, ch, lastSeq)
				_ = resp.Body.Close()
			}
			if !follow {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(eventsReconnectDelay):
			}
			// A failure leaves resp nil and is tried again.
			resp, _ = c.openEvents(ctx, path, lastSeq, follow)
		}
	}()
	return ch, nil
}

// eventsReconnectDelay is the pause before a dropped stream is reopened.
var eventsReconnectDelay = time.Second

// openEvents requests the events after seq.
func (c *Client) openEvents(ctx context.Context, path string, seq int64, follow bool) (*http.Response, error) {
	q := url.Values{}
	if seq > 0 {
		q.Set("since", strconv.FormatInt(seq, 10))
	}
	if follow {
		q.Set("follow", "true")
	}
	req, err := http.NewRequestWithContext(ctx, "GET", c.baseURL+path+"?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	if c.opts.SignKey != nil {
		nonce, err := sign.NewNonce(c.opts.Rand)
		if err != nil {
			return nil, err
		}
		sign.Sign(c.opts.SignKey, c.opts.KeyID, req, nil, c.opts.Clock(), nonce)
	}
	resp, err := c.stream.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
		_ = resp.Body.Close()
		return nil, decodeError(resp, body)
	}
	return resp, nil
}

// readEvents sends the events of one response, NDJSON or SSE, to ch until
// it ends or ctx is cancelled. It returns the last sequence number seen.
func readEvents(ctx context.Context, body io.Reader, ch chan<- apitypes.Event, lastSeq int64) int64 {
	br := bufio.NewReader(body)
	for {
		line, err := br.ReadBytes('\n')
		s := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(line)), "data:"))
		var ev apitypes.Event
		if s != "" && json.Unmarshal([]byte(s), &ev) == nil {
			lastSeq = ev.Seq
			select {
			case ch <- ev:
			case <-ctx.Done():
				return lastSeq
			}
		}
		if err != nil {
			return lastSeq
		}
	}
}
