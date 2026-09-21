// SPDX-License-Identifier: Apache-2.0

package http

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/RestlessDev/simple-container-agent/code/internal/podman"
)

// Ping checks the socket is alive (GET /_ping, no version prefix).
func (c *Client) Ping(ctx context.Context) error {
	return c.do(ctx, http.MethodGet, c.root+"/_ping", nil, nil, nil)
}

// Version returns the podman/libpod version (compat /version).
func (c *Client) Version(ctx context.Context) (podman.VersionInfo, error) {
	var raw struct {
		Version    string `json:"Version"`
		ApiVersion string `json:"ApiVersion"`
		GoVersion  string `json:"GoVersion"`
		Os         string `json:"Os"`
		Arch       string `json:"Arch"`
	}
	if err := c.do(ctx, http.MethodGet, c.root+"/version", nil, nil, &raw); err != nil {
		return podman.VersionInfo{}, err
	}
	return podman.VersionInfo{
		Version:    raw.Version,
		APIVersion: raw.ApiVersion,
		GoVersion:  raw.GoVersion,
		OS:         raw.Os,
		Arch:       raw.Arch,
	}, nil
}

// Task 15: logs, stats, exec, events.

// Logs is not implemented until task 15.
func (c *Client) Logs(ctx context.Context, id string, o podman.LogOptions) (<-chan podman.LogLine, error) {
	return nil, errors.New("not implemented")
}

// Stats is not implemented until task 15.
func (c *Client) Stats(ctx context.Context, id string) (podman.ContainerStats, error) {
	return podman.ContainerStats{}, errors.New("not implemented")
}

// Exec is not implemented until task 15.
func (c *Client) Exec(ctx context.Context, id string, s podman.ExecSpec) (podman.ExecResult, error) {
	return podman.ExecResult{}, errors.New("not implemented")
}

// Events is not implemented until task 15.
func (c *Client) Events(ctx context.Context, since time.Time) (<-chan podman.Event, error) {
	return nil, errors.New("not implemented")
}
