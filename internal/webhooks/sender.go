// SPDX-License-Identifier: Apache-2.0

package webhooks

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/internal/events"
	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

const (
	batchSize    = 50
	batchWindow  = time.Second
	pollInterval = time.Second
	baseBackoff  = time.Second
	maxBackoff   = 5 * time.Minute
)

// Sender delivers events to the CP webhook URL. It is a consumer of the
// events store: it reads events with seq > cursor in order, so the same
// persistence gives durability (no second queue on disk). The cursor is
// advanced only after a 2xx (or a non-retryable 4xx drop).
type Sender struct {
	st       *state.Store
	bus      *events.Bus
	clk      sys.Clock
	rnd      io.Reader
	log      *slog.Logger
	agentID  string
	signPriv ed25519.PrivateKey
	client   *http.Client
	wake     *Queue
	rejected atomic.Int64
}

// NewSender builds a sender. client must be a pinned-TLS client
// (cpclient.NewHTTPClient); the agent's identity key signs the batches.
func NewSender(st *state.Store, bus *events.Bus, clk sys.Clock, rnd io.Reader, log *slog.Logger, agentID string, signPriv ed25519.PrivateKey, client *http.Client) *Sender {
	return &Sender{
		st:       st,
		bus:      bus,
		clk:      clk,
		rnd:      rnd,
		log:      log,
		agentID:  agentID,
		signPriv: signPriv,
		client:   client,
		wake:     NewQueue(),
	}
}

// Rejected returns the number of batches dropped by non-retryable 4xx
// responses (webhook_rejected counter).
func (s *Sender) Rejected() int64 { return s.rejected.Load() }

// Run delivers events until ctx is cancelled. It wakes on new events
// (via the bus) and on a periodic poll, so a missed wake-up (e.g. the
// bus dropped a slow subscriber) never stalls delivery.
func (s *Sender) Run(ctx context.Context) {
	go s.watchBus(ctx)
	ticker := s.clk.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.wake.C():
		case <-ticker.C():
		}
		if err := s.drain(ctx); err != nil {
			s.log.Error("webhooks: drain", "err", err)
		}
	}
}

// watchBus turns bus publications into wake-ups. The subscription is
// only a signal; events are read from the store. If the bus drops the
// subscriber (overflow), it re-subscribes.
func (s *Sender) watchBus(ctx context.Context) {
	for {
		ch, err := s.bus.Subscribe(ctx, 0)
		if err != nil {
			return
		}
		for {
			select {
			case <-ctx.Done():
				return
			case _, ok := <-ch:
				if !ok {
					goto resubscribe
				}
				s.wake.Notify()
			}
		}
	resubscribe:
	}
}

// drain reads events after the cursor, batches them (up to 50 or 1 s)
// and delivers. It returns when no events remain or on error.
func (s *Sender) drain(ctx context.Context) error {
	cfg, ok, err := s.st.GetWebhookConfig(ctx)
	if err != nil {
		return err
	}
	if !ok || cfg.URL == "" {
		return nil // disabled
	}
	wc := Config{URL: cfg.URL, Events: cfg.Events}
	for {
		cursor, err := s.st.GetWebhookCursor(ctx)
		if err != nil {
			return err
		}
		evs, err := s.st.EventsSince(ctx, cursor, batchSize)
		if err != nil {
			return err
		}
		if len(evs) == 0 {
			return nil
		}
		// The cursor also passes the events that the filter leaves out.
		last := evs[len(evs)-1].Seq
		batch := s.buildBatch(cursor, evs, wc)
		if len(batch) == 0 {
			if err := s.st.SetWebhookCursor(ctx, last); err != nil {
				return err
			}
			continue
		}
		if len(batch) < batchSize {
			// Wait up to 1 s for more events before flushing.
			select {
			case <-s.clk.After(batchWindow):
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if err := s.send(ctx, wc, batch, last); err != nil {
			return err
		}
	}
}

// buildBatch converts store events into a deliverable batch, applying
// the type filter and the data allowlist. A gap between the cursor and
// the oldest retained event (the store pruned) becomes one synthetic
// events_dropped event with data.count.
func (s *Sender) buildBatch(cursor int64, evs []state.Event, cfg Config) []apitypes.Event {
	var batch []apitypes.Event
	if evs[0].Seq > cursor+1 {
		count := evs[0].Seq - cursor - 1
		batch = append(batch, apitypes.Event{
			Seq:  evs[0].Seq - 1,
			Type: apitypes.EventEventsDropped,
			Time: s.clk.Now(),
			Data: json.RawMessage(fmt.Sprintf(`{"count":%d}`, count)),
		})
	}
	for _, e := range evs {
		if !cfg.Allows(e.Type) {
			continue
		}
		batch = append(batch, apitypes.Event{
			Seq:          e.Seq,
			Type:         e.Type,
			Time:         e.TS,
			DeploymentID: e.DeploymentID,
			Service:      e.Service,
			Data:         sanitizeData(e.Type, e.DataJSON),
		})
	}
	return batch
}

// send POSTs one batch, retrying 5xx/429/3xx with exponential backoff
// (1 s up to 5 min, ±20 % jitter, honoring Retry-After). 2xx and
// non-retryable 4xx advance the cursor to last; the latter also count as
// rejected.
func (s *Sender) send(ctx context.Context, cfg Config, batch []apitypes.Event, last int64) error {
	body, err := json.Marshal(apitypes.EventBatch{AgentID: s.agentID, Events: batch})
	if err != nil {
		return err
	}
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		nonce, err := sign.NewNonce(s.rnd)
		if err != nil {
			return err
		}
		sign.Sign(s.signPriv, s.agentID, req, body, s.clk.Now(), nonce)

		resp, err := s.client.Do(req)
		if err != nil {
			return err // network/TLS failure: retried on the next drain
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()

		switch {
		case resp.StatusCode >= 200 && resp.StatusCode < 300:
			return s.st.SetWebhookCursor(ctx, last)
		case resp.StatusCode == 429:
			delay := retryDelay(attempt, retryAfter(resp.Header.Get("Retry-After")), s.rnd)
			if err := s.wait(ctx, delay); err != nil {
				return err
			}
		case resp.StatusCode >= 500 || resp.StatusCode >= 300 && resp.StatusCode < 400:
			delay := retryDelay(attempt, 0, s.rnd)
			if err := s.wait(ctx, delay); err != nil {
				return err
			}
		default:
			// 400/401/403/404: drop the batch, advance the cursor.
			s.rejected.Add(1)
			return s.st.SetWebhookCursor(ctx, last)
		}
	}
}

// wait sleeps for delay or until ctx is cancelled.
func (s *Sender) wait(ctx context.Context, delay time.Duration) error {
	select {
	case <-s.clk.After(delay):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// retryDelay returns the backoff for attempt: 1 s doubling to 5 min,
// with ±20 % jitter; a Retry-After header overrides it.
func retryDelay(attempt int, retryAfter time.Duration, rnd io.Reader) time.Duration {
	if retryAfter > 0 {
		return retryAfter
	}
	base := baseBackoff << min(attempt, 8)
	if base > maxBackoff {
		base = maxBackoff
	}
	return jittered(base, rnd)
}

// jittered scales base by a factor in [0.8, 1.2) drawn from rnd.
func jittered(base time.Duration, rnd io.Reader) time.Duration {
	var b [8]byte
	_, _ = rnd.Read(b[:])
	f := float64(binary.BigEndian.Uint64(b[:])) / float64(math.MaxUint64)
	return time.Duration(float64(base) * (0.8 + 0.4*f))
}

// retryAfter parses a Retry-After header (seconds or HTTP date).
func retryAfter(v string) time.Duration {
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil && secs >= 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return time.Until(t)
	}
	return 0
}
