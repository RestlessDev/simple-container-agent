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
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// HostMetrics returns the latest host metrics sample (guide §15.2).
func (c *Client) HostMetrics(ctx context.Context) (*apitypes.HostSample, error) {
	var out apitypes.HostSample
	if err := c.do(ctx, "GET", "/v1/metrics/host", nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// HostMetricsHistory returns host metrics history (guide §15.2).
func (c *Client) HostMetricsHistory(ctx context.Context, from, to time.Time, resolution time.Duration) ([]apitypes.HostSample, error) {
	q := url.Values{}
	q.Set("from", strconv.FormatInt(from.Unix(), 10))
	q.Set("to", strconv.FormatInt(to.Unix(), 10))
	if resolution > 0 {
		q.Set("resolution", strconv.FormatInt(int64(resolution.Seconds()), 10))
	}
	var out []apitypes.HostSample
	if err := c.do(ctx, "GET", "/v1/metrics/host/history", q, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// DeploymentsMetrics returns the latest sample of every deployment
// (guide §15.2).
func (c *Client) DeploymentsMetrics(ctx context.Context) (apitypes.List[apitypes.DeploymentSample], error) {
	var out apitypes.List[apitypes.DeploymentSample]
	if err := c.do(ctx, "GET", "/v1/metrics/deployments", nil, nil, &out); err != nil {
		return apitypes.List[apitypes.DeploymentSample]{}, err
	}
	return out, nil
}

// DeploymentMetrics returns the latest sample of one deployment (guide
// §15.2).
func (c *Client) DeploymentMetrics(ctx context.Context, id string) (*apitypes.DeploymentSample, error) {
	var out apitypes.DeploymentSample
	if err := c.do(ctx, "GET", "/v1/deployments/"+id+"/metrics", nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeploymentMetricsHistory returns one deployment's metrics history
// (guide §15.2).
func (c *Client) DeploymentMetricsHistory(ctx context.Context, id string, from, to time.Time, resolution time.Duration) ([]apitypes.DeploymentSample, error) {
	q := url.Values{}
	q.Set("from", strconv.FormatInt(from.Unix(), 10))
	q.Set("to", strconv.FormatInt(to.Unix(), 10))
	if resolution > 0 {
		q.Set("resolution", strconv.FormatInt(int64(resolution.Seconds()), 10))
	}
	var out []apitypes.DeploymentSample
	if err := c.do(ctx, "GET", "/v1/deployments/"+id+"/metrics/history", q, nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// PrometheusText returns the Prometheus text exposition (guide §15.2).
// The caller must close the returned reader.
func (c *Client) PrometheusText(ctx context.Context) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", c.baseURL+"/v1/metrics/prometheus", nil)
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
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
		_ = resp.Body.Close()
		return nil, decodeError(resp, body)
	}
	return resp.Body, nil
}

// MetricsEvent is one SSE message of GET /v1/metrics/stream (guide
// §15.2): event is "host" or "deployment".
type MetricsEvent struct {
	Event string          `json:"event"`
	Data  json.RawMessage `json:"data"`
}

// StreamMetrics streams metrics over SSE (guide §15.2). The channel
// closes when the stream ends or ctx is cancelled.
func (c *Client) StreamMetrics(ctx context.Context, deploymentID string) (<-chan MetricsEvent, error) {
	q := url.Values{}
	if deploymentID != "" {
		q.Set("deployment_id", deploymentID)
	}
	req, err := http.NewRequestWithContext(ctx, "GET", c.baseURL+"/v1/metrics/stream?"+q.Encode(), nil)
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
	ch := make(chan MetricsEvent)
	go func() {
		defer close(ch)
		defer func() { _ = resp.Body.Close() }()
		br := bufio.NewReader(resp.Body)
		var ev MetricsEvent
		for {
			line, err := br.ReadString('\n')
			line = trimCRLF(line)
			if line == "" {
				if ev.Event != "" {
					select {
					case ch <- ev:
					case <-ctx.Done():
						return
					}
					ev = MetricsEvent{}
				}
			} else if len(line) > 6 && line[:6] == "event:" {
				ev.Event = trimSpace(line[6:])
			} else if len(line) > 5 && line[:5] == "data:" {
				ev.Data = json.RawMessage(trimSpace(line[5:]))
			}
			if err != nil {
				return
			}
		}
	}()
	return ch, nil
}

func trimCRLF(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}

func trimSpace(s string) string {
	start := 0
	for start < len(s) && (s[start] == ' ' || s[start] == '\t') {
		start++
	}
	end := len(s)
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t') {
		end--
	}
	return s[start:end]
}
