// SPDX-License-Identifier: Apache-2.0

package http

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/RestlessDev/simple-container-agent/code/internal/podman"
)

// Stats returns one stats sample for a running container (libpod
// endpoint, one-shot). A stopped container is ErrNotRunning (errors.Is).
// CPUNano is cumulative CPU time in ns; the metrics task computes
// percentages from two samples.
func (c *Client) Stats(ctx context.Context, id string) (podman.ContainerStats, error) {
	q := url.Values{
		"stream":  {"false"},
		"oneShot": {"true"},
	}
	resp, err := c.doStream(ctx, http.MethodGet, c.libpodPath("containers/"+id+"/stats"), q, nil, nil)
	if err != nil {
		return podman.ContainerStats{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return podman.ContainerStats{}, err
	}
	if resp.StatusCode >= 300 {
		if resp.StatusCode == http.StatusConflict {
			return podman.ContainerStats{}, fmt.Errorf("%w: %s", podman.ErrNotRunning, strings.TrimSpace(string(body)))
		}
		return podman.ContainerStats{}, mapError(resp.StatusCode, body)
	}
	var raw struct {
		Error *string `json:"Error"`
		Stats []struct {
			CPUNano     int64 `json:"CPUNano"`
			SystemNano  int64 `json:"SystemNano"`
			MemUsage    int64 `json:"MemUsage"`
			MemLimit    int64 `json:"MemLimit"`
			NetInput    int64 `json:"NetInput"`
			NetOutput   int64 `json:"NetOutput"`
			BlockInput  int64 `json:"BlockInput"`
			BlockOutput int64 `json:"BlockOutput"`
			PIDs        int   `json:"PIDs"`
		} `json:"Stats"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return podman.ContainerStats{}, err
	}
	if raw.Error != nil && *raw.Error != "" {
		return podman.ContainerStats{}, fmt.Errorf("%w: %s", podman.ErrNotRunning, *raw.Error)
	}
	if len(raw.Stats) == 0 {
		return podman.ContainerStats{}, fmt.Errorf("podman: stats: empty Stats array")
	}
	s := raw.Stats[0]
	return podman.ContainerStats{
		Time:           c.clk.Now(),
		CPUTotalNanos:  s.CPUNano,
		CPUSystemNanos: s.SystemNano,
		MemUsage:       s.MemUsage,
		MemLimit:       s.MemLimit,
		NetRx:          s.NetInput,
		NetTx:          s.NetOutput,
		BlockRead:      s.BlockInput,
		BlockWrite:     s.BlockOutput,
		PIDs:           s.PIDs,
	}, nil
}
