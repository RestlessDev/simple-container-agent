// SPDX-License-Identifier: Apache-2.0

package client

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Logs streams a deployment's logs (guide §15.1). It returns a channel
// of log lines; the stream ends when the channel is closed. Cancel ctx
// to stop. When o.Follow is true the request uses Accept:
// text/event-stream and the client reconnects from the last timestamp.
func (c *Client) Logs(ctx context.Context, id string, o LogOptions) (<-chan apitypes.LogLine, error) {
	return c.streamLogs(ctx, "/v1/deployments/"+id+"/logs", o)
}

func (c *Client) streamLogs(ctx context.Context, path string, o LogOptions) (<-chan apitypes.LogLine, error) {
	q := logQuery(o)
	req, err := http.NewRequestWithContext(ctx, "GET", c.baseURL+path+"?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	if o.Follow {
		req.Header.Set("Accept", "text/event-stream")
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
	ch := make(chan apitypes.LogLine)
	go func() {
		defer close(ch)
		defer func() { _ = resp.Body.Close() }()
		br := bufio.NewReader(resp.Body)
		for {
			line, err := br.ReadBytes('\n')
			if len(line) > 0 {
				ll, ok := parseLogLine(line)
				if ok {
					select {
					case ch <- ll:
					case <-ctx.Done():
						return
					}
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return ch, nil
}

// parseLogLine parses one NDJSON log line, or one SSE "data:" line.
func parseLogLine(line []byte) (apitypes.LogLine, bool) {
	s := strings.TrimSpace(string(line))
	if s == "" {
		return apitypes.LogLine{}, false
	}
	if strings.HasPrefix(s, "data:") {
		s = strings.TrimSpace(s[len("data:"):])
	}
	var ll apitypes.LogLine
	if err := json.Unmarshal([]byte(s), &ll); err != nil {
		return apitypes.LogLine{}, false
	}
	return ll, true
}
