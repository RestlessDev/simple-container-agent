// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Events streams events (guide §15.3). When follow is true the stream
// stays open and reconnects from the last sequence number on a dropped
// connection. The channel closes when the stream ends or ctx is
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
	q := url.Values{}
	if since > 0 {
		q.Set("since", strconv.FormatInt(since, 10))
	}
	if follow {
		q.Set("follow", "true")
	}
	ch := make(chan apitypes.Event)
	go func() {
		defer close(ch)
		lastSeq := since
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			qq := url.Values{}
			if lastSeq > 0 {
				qq.Set("since", strconv.FormatInt(lastSeq, 10))
			}
			if follow {
				qq.Set("follow", "true")
			}
			req, err := http.NewRequestWithContext(ctx, "GET", c.baseURL+path+"?"+qq.Encode(), nil)
			if err != nil {
				return
			}
			if c.opts.SignKey != nil {
				nonce, err := sign.NewNonce(c.opts.Rand)
				if err != nil {
					return
				}
				sign.Sign(c.opts.SignKey, c.opts.KeyID, req, nil, c.opts.Clock(), nonce)
			}
			resp, err := c.stream.Do(req)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				if !follow {
					return
				}
				continue // reconnect
			}
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				_ = resp.Body.Close()
				if !follow {
					return
				}
				continue
			}
			br := bufio.NewReader(resp.Body)
			for {
				line, err := br.ReadBytes('\n')
				if len(line) > 0 {
					s := strings.TrimSpace(string(line))
					if strings.HasPrefix(s, "data:") {
						s = strings.TrimSpace(s[len("data:"):])
					}
					if s != "" {
						var ev apitypes.Event
						if json.Unmarshal([]byte(s), &ev) == nil {
							lastSeq = ev.Seq
							select {
							case ch <- ev:
							case <-ctx.Done():
								_ = resp.Body.Close()
								return
							}
						}
					}
				}
				if err != nil {
					break
				}
			}
			_ = resp.Body.Close()
			if !follow {
				return
			}
		}
	}()
	return ch, nil
}
