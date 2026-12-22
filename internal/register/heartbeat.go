// SPDX-License-Identifier: Apache-2.0

package register

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// DefaultHeartbeatInterval is the heartbeat period when the CP did not
// specify one (guide §5.3).
const DefaultHeartbeatInterval = 30 * time.Second

// maxHeartbeatBackoff caps the retry backoff (guide §5.3: 5 minutes).
const maxHeartbeatBackoff = 5 * time.Minute

// HeartbeatState is what the heartbeater reports about the agent.
type HeartbeatState struct {
	Version           string
	UptimeS           int64
	AppliedGeneration int64
	Deployments       apitypes.HeartbeatDeployments
	Capacity          apitypes.HeartbeatCapacity
	LastHandshake     *time.Time
	Health            string
	DegradedReasons   []string
	HostRestart       *apitypes.HostRestart // nil: no restart needed
}

// Heartbeater sends periodic signed heartbeats to the CP and triggers
// an immediate config pull when the CP reports a newer generation.
type Heartbeater struct {
	HTTP     *http.Client
	Signer   *Signer
	Store    *IdentityStore
	Clock    sys.Clock
	Log      *slog.Logger
	State    func() HeartbeatState
	Interval func() time.Duration      // current interval (from fleet config)
	OnNewGen func(ctx context.Context) // called when latest_generation > applied

	skewMS atomic.Int64 // last measured agent-minus-CP clock offset
}

// ClockSkew returns the last measured offset of the agent's clock from
// the CP's (positive: the agent is ahead), from the CP's Date header.
func (h *Heartbeater) ClockSkew() time.Duration {
	return time.Duration(h.skewMS.Load()) * time.Millisecond
}

// measureSkew estimates agent-minus-CP clock offset from a response's
// Date header. Date has one-second resolution, so the CP's time is taken
// as Date + 500 ms and compared with the midpoint of the round trip;
// the result is accurate to about ±500 ms plus half the round trip.
func measureSkew(sent, received time.Time, date string) (int64, bool) {
	if date == "" {
		return 0, false
	}
	t, err := http.ParseTime(date)
	if err != nil {
		return 0, false
	}
	mid := sent.Add(received.Sub(sent) / 2)
	return mid.Sub(t.Add(500 * time.Millisecond)).Milliseconds(), true
}

// Run sends heartbeats every interval until ctx is cancelled.
func (h *Heartbeater) Run(ctx context.Context) {
	interval := h.Interval()
	if interval <= 0 {
		interval = DefaultHeartbeatInterval
	}
	ticker := h.Clock.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C():
		}
		if err := h.Beat(ctx); err != nil {
			h.Log.Error("heartbeat", "err", err)
		}
	}
}

// Beat sends one heartbeat. A 200 body with latest_generation greater
// than the applied generation triggers OnNewGen.
func (h *Heartbeater) Beat(ctx context.Context) error {
	rec, ok, err := h.Store.Get(ctx)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("heartbeat: not registered")
	}
	st := h.State()
	body, err := json.Marshal(apitypes.Heartbeat{
		AgentID:           rec.AgentID,
		Time:              h.Clock.Now().UTC(),
		Version:           st.Version,
		UptimeS:           st.UptimeS,
		AppliedGeneration: st.AppliedGeneration,
		ClockSkewMS:       h.skewMS.Load(),
		Deployments:       st.Deployments,
		Capacity:          st.Capacity,
		Tunnel:            apitypes.HeartbeatTunnel{LastHandshake: st.LastHandshake},
		Health:            st.Health,
		DegradedReasons:   st.DegradedReasons,
		HostRestart:       st.HostRestart,
	})
	if err != nil {
		return err
	}
	u := strings.TrimSuffix(rec.CPURL, "/") + "/api/agents/" + rec.AgentID + "/heartbeat"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if err := h.Signer.Sign(req, body); err != nil {
		return err
	}
	sent := h.Clock.Now()
	resp, err := h.HTTP.Do(req)
	if err != nil {
		return err
	}
	if ms, ok := measureSkew(sent, h.Clock.Now(), resp.Header.Get("Date")); ok {
		h.skewMS.Store(ms)
	}
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("heartbeat: CP returned %d", resp.StatusCode)
	}
	if resp.StatusCode == http.StatusOK && len(respBody) > 0 {
		var out apitypes.HeartbeatResponse
		if err := json.Unmarshal(respBody, &out); err != nil {
			return fmt.Errorf("heartbeat: malformed response: %w", err)
		}
		if out.LatestGeneration != nil && *out.LatestGeneration > st.AppliedGeneration && h.OnNewGen != nil {
			h.OnNewGen(ctx)
		}
	}
	return nil
}
