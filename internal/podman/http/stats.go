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

	"github.com/RestlessDev/simple-container-agent/internal/podman"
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
		// Non-streaming (stream=false) podman stats put the per-container
		// counters in top-level fields; the array-based `Stats` envelope
		// only exists in streaming mode.
		CPU struct {
			Usage struct {
				Total  int64 `json:"total_usage"`
				Kernel int64 `json:"usage_in_kernelmode"`
				User   int64 `json:"usage_in_usermode"`
			} `json:"cpu_usage"`
			SystemCPU int64 `json:"system_cpu_usage"`
		} `json:"cpu_stats"`
		Memory struct {
			Usage int64 `json:"usage"`
			Limit int64 `json:"limit"`
		} `json:"memory_stats"`
		PIDs struct {
			Current int `json:"current"`
		} `json:"pids_stats"`
		Networks map[string]struct {
			RxBytes int64 `json:"rx_bytes"`
			TxBytes int64 `json:"tx_bytes"`
		} `json:"networks"`
		Blkio struct {
			IOServiceBytes []struct {
				Op    string `json:"op"`
				Value int64  `json:"value"`
			} `json:"io_service_bytes_recursive"`
		} `json:"blkio_stats"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return podman.ContainerStats{}, err
	}
	if raw.Error != nil && *raw.Error != "" {
		return podman.ContainerStats{}, fmt.Errorf("%w: %s", podman.ErrNotRunning, *raw.Error)
	}
	// net rx/tx across all interfaces.
	var netRx, netTx int64
	for _, n := range raw.Networks {
		netRx += n.RxBytes
		netTx += n.TxBytes
	}
	// blkio read/write across all devices (op = "read"/"write").
	var blockRead, blockWrite int64
	for _, io := range raw.Blkio.IOServiceBytes {
		switch io.Op {
		case "read":
			blockRead += io.Value
		case "write":
			blockWrite += io.Value
		}
	}
	return podman.ContainerStats{
		Time:           c.clk.Now(),
		CPUTotalNanos:  raw.CPU.Usage.Total,
		CPUSystemNanos: raw.CPU.SystemCPU,
		MemUsage:       raw.Memory.Usage,
		MemLimit:       raw.Memory.Limit,
		NetRx:          netRx,
		NetTx:          netTx,
		BlockRead:      blockRead,
		BlockWrite:     blockWrite,
		PIDs:           raw.PIDs.Current,
	}, nil
}
