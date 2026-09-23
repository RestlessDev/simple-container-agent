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
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/sys"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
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
		ClockSkewMS:       0,
		Deployments:       st.Deployments,
		Capacity:          st.Capacity,
		Tunnel:            apitypes.HeartbeatTunnel{LastHandshake: st.LastHandshake},
		Health:            st.Health,
		DegradedReasons:   st.DegradedReasons,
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
	resp, err := h.HTTP.Do(req)
	if err != nil {
		return err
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
