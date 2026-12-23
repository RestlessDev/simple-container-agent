// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"net/url"
	"time"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// AgentInfo returns GET /v1/agent/info (guide §10.1).
func (c *Client) AgentInfo(ctx context.Context) (*apitypes.AgentInfo, error) {
	var out apitypes.AgentInfo
	if err := c.do(ctx, "GET", "/v1/agent/info", nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AgentHealth returns GET /v1/agent/health (guide §10.2).
func (c *Client) AgentHealth(ctx context.Context) (*apitypes.Health, error) {
	var out apitypes.Health
	if err := c.do(ctx, "GET", "/v1/agent/health", nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Capacity returns GET /v1/agent/capacity (guide §14.1).
func (c *Client) Capacity(ctx context.Context) (*apitypes.Capacity, error) {
	var out apitypes.Capacity
	if err := c.do(ctx, "GET", "/v1/agent/capacity", nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// WireGuard returns GET /v1/agent/wireguard (guide §6.3).
func (c *Client) WireGuard(ctx context.Context) (*apitypes.WireGuardStatus, error) {
	var out apitypes.WireGuardStatus
	if err := c.do(ctx, "GET", "/v1/agent/wireguard", nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PutNetwork applies a fleet-config bundle's network section only
// (guide §10.3). b is the full signed bundle; the agent applies only
// proxy_groups, api_sources and generation.
func (c *Client) PutNetwork(ctx context.Context, b apitypes.SignedBundle) (*apitypes.ConfigApplied, error) {
	var out apitypes.ConfigApplied
	if err := c.do(ctx, "PUT", "/v1/agent/network", nil, b, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PutConfig applies a full fleet-config bundle (guide §10.3).
func (c *Client) PutConfig(ctx context.Context, b apitypes.SignedBundle) (*apitypes.ConfigApplied, error) {
	var out apitypes.ConfigApplied
	if err := c.do(ctx, "PUT", "/v1/agent/config", nil, b, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PutBackupTargets sets the agent's backup targets (guide §16.1).
func (c *Client) PutBackupTargets(ctx context.Context, req apitypes.BackupTargetsRequest) error {
	return c.do(ctx, "PUT", "/v1/agent/backup-targets", nil, req, nil)
}

// ListBackupTargets lists the configured backup targets (guide §16.1).
func (c *Client) ListBackupTargets(ctx context.Context) (apitypes.BackupTargetsRequest, error) {
	var out apitypes.BackupTargetsRequest
	if err := c.do(ctx, "GET", "/v1/agent/backup-targets", nil, nil, &out); err != nil {
		return apitypes.BackupTargetsRequest{}, err
	}
	return out, nil
}

// PutWebhooks sets the agent's webhook URL and subscribed events
// (guide §10.5).
func (c *Client) PutWebhooks(ctx context.Context, req apitypes.WebhooksRequest) error {
	return c.do(ctx, "PUT", "/v1/agent/webhooks", nil, req, nil)
}

// RotateKey rotates the agent's signing and encryption keys (guide
// §10.6).
func (c *Client) RotateKey(ctx context.Context) (*apitypes.RotateKeyResponse, error) {
	var out apitypes.RotateKeyResponse
	if err := c.do(ctx, "POST", "/v1/agent/rotate-key", nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Upgrade triggers an agent self-upgrade (guide §10.7). It returns the
// operation; poll it with WaitOperation.
func (c *Client) Upgrade(ctx context.Context, req apitypes.UpgradeRequest) (*apitypes.Operation, error) {
	var out apitypes.Operation
	if err := c.do(ctx, "POST", "/v1/agent/upgrade", nil, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// HostRestart reports the host's pending restart (guide §18.6).
func (c *Client) HostRestart(ctx context.Context) (*apitypes.HostRestart, error) {
	var out apitypes.HostRestart
	if err := c.do(ctx, "GET", "/v1/agent/host-restart", nil, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ScheduleHostRestart moves the host's planned restart to at, normally to
// delay it; at must not be later than latest_at (guide §18.6).
func (c *Client) ScheduleHostRestart(ctx context.Context, at time.Time) (*apitypes.HostRestart, error) {
	var out apitypes.HostRestart
	req := apitypes.HostRestartRequest{ScheduledAt: at}
	if err := c.do(ctx, "PUT", "/v1/agent/host-restart", nil, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Decommission decommissions the agent (guide §10.8). confirmAgentID
// must equal the agent's id. It returns the operation.
func (c *Client) Decommission(ctx context.Context, confirmAgentID string) (*apitypes.Operation, error) {
	var out apitypes.Operation
	req := apitypes.DecommissionRequest{Confirm: confirmAgentID}
	if err := c.do(ctx, "POST", "/v1/agent/decommission", nil, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AgentLogs streams the agent's own logs (guide §10.4), addressed as
// container id "agent". See Logs for the options.
func (c *Client) AgentLogs(ctx context.Context, o LogOptions) (<-chan apitypes.LogLine, error) {
	return c.streamLogs(ctx, "/v1/agent/logs", o)
}

// LogOptions controls a log stream (guide §15.1).
type LogOptions struct {
	Service    string
	Tail       int // -1 = all
	Since      int64
	Until      int64
	Streams    []string // stdout|stderr; empty = both
	Follow     bool
	Timestamps bool
}

// logQuery builds the query string for a log request.
func logQuery(o LogOptions) url.Values {
	q := url.Values{}
	if o.Service != "" {
		q.Set("service", o.Service)
	}
	if o.Tail != 0 {
		if o.Tail == -1 {
			q.Set("tail", "all")
		} else {
			q.Set("tail", itoa(int64(o.Tail)))
		}
	}
	if o.Since != 0 {
		q.Set("since", itoa(o.Since))
	}
	if o.Until != 0 {
		q.Set("until", itoa(o.Until))
	}
	if len(o.Streams) > 0 {
		q.Set("streams", join(o.Streams, ","))
	}
	if o.Follow {
		q.Set("follow", "true")
	}
	if o.Timestamps {
		q.Set("timestamps", "true")
	}
	return q
}

func itoa(i int64) string {
	if i == 0 {
		return "0"
	}
	neg := i < 0
	if neg {
		i = -i
	}
	var b [20]byte
	p := len(b)
	for i > 0 {
		p--
		b[p] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		p--
		b[p] = '-'
	}
	return string(b[p:])
}

func join(ss []string, sep string) string {
	out := ""
	for i, s := range ss {
		if i > 0 {
			out += sep
		}
		out += s
	}
	return out
}
