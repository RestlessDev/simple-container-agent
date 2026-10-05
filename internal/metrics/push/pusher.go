// SPDX-License-Identifier: Apache-2.0

// Package push implements the optional metrics push (guide §15.2,
// task 33): when fleet config carries a metrics_url, the agent POSTs
// compact batches of host and deployment samples to it every 30 s,
// signed exactly like a heartbeat. 5xx/429 responses are retried with
// backoff (1 s up to 5 min); the batch is dropped after the queue
// exceeds 100 batches (oldest first); other 4xx responses drop the
// batch. metrics_url: null stops the pusher within one tick.
package push

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/register"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

const (
	defaultInterval = 30 * time.Second
	maxSamples      = 1000
	maxQueue        = 100
	minBackoff      = 1 * time.Second
	maxBackoff      = 5 * time.Minute
)

// Pusher sends signed metrics batches to the control plane.
type Pusher struct {
	HTTP        *http.Client
	Signer      *register.Signer
	Clock       sys.Clock
	Log         *slog.Logger
	Interval    time.Duration // batch period, default 30 s
	Host        func() (apitypes.HostSample, bool)
	Deployments func() []apitypes.DeploymentSample
	MetricsURL  func() *string // current metrics_url from fleet config

	queue []queuedBatch
}

// queuedBatch is one batch waiting for a retry.
type queuedBatch struct {
	body    []byte
	next    time.Time
	backoff time.Duration
}

// Run pushes a batch every Interval until ctx is cancelled.
func (p *Pusher) Run(ctx context.Context) {
	if p.Interval <= 0 {
		p.Interval = defaultInterval
	}
	if p.Log == nil {
		p.Log = slog.Default()
	}
	ticker := p.Clock.NewTicker(p.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C():
			p.tick(ctx)
		}
	}
}

// tick sends the queued retries whose backoff has elapsed, then the
// current batch. A nil metrics_url stops the pusher within one tick:
// nothing is sent and the retry queue is dropped.
func (p *Pusher) tick(ctx context.Context) {
	url := p.MetricsURL()
	if url == nil {
		p.queue = nil
		return
	}
	now := p.Clock.Now()
	kept := p.queue[:0]
	for _, b := range p.queue {
		if b.next.After(now) {
			kept = append(kept, b)
			continue
		}
		if p.post(ctx, *url, b.body) {
			continue // acked or dropped: remove from the queue
		}
		b.backoff *= 2
		if b.backoff > maxBackoff {
			b.backoff = maxBackoff
		}
		b.next = now.Add(b.backoff)
		kept = append(kept, b)
	}
	p.queue = kept
	if body := p.buildBatch(); body != nil && !p.post(ctx, *url, body) {
		p.enqueue(body)
	}
}

// enqueue adds a failed batch to the retry queue, dropping the oldest
// batch when the queue exceeds 100 entries.
func (p *Pusher) enqueue(body []byte) {
	if len(p.queue) >= maxQueue {
		p.queue = p.queue[1:]
	}
	p.queue = append(p.queue, queuedBatch{
		body:    body,
		next:    p.Clock.Now().Add(minBackoff),
		backoff: minBackoff,
	})
}

// buildBatch assembles one compact batch: the latest host sample and
// every deployment sample, at most 1000 samples per POST.
func (p *Pusher) buildBatch() []byte {
	body := apitypes.MetricsPushBody{AgentID: p.Signer.ID}
	if host, ok := p.Host(); ok {
		body.Host = []apitypes.HostSample{host}
	}
	body.Deployments = p.Deployments()
	total := len(body.Host) + len(body.Deployments)
	if total > maxSamples {
		body.Deployments = body.Deployments[:maxSamples-len(body.Host)]
	}
	b, err := json.Marshal(body)
	if err != nil {
		p.Log.Warn("metrics push: marshal batch", "err", err)
		return nil
	}
	return b
}

// post sends one batch. It returns true when the batch is settled
// (2xx ack, or a non-retryable 4xx) and false when it must be retried
// (5xx or 429).
func (p *Pusher) post(ctx context.Context, url string, body []byte) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		p.Log.Warn("metrics push: build request", "err", err)
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	if err := p.Signer.Sign(req, body); err != nil {
		p.Log.Warn("metrics push: sign", "err", err)
		return false
	}
	resp, err := p.HTTP.Do(req)
	if err != nil {
		p.Log.Warn("metrics push: post", "err", err)
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return true
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return false
	default:
		return true // other 4xx: drop the batch
	}
}
