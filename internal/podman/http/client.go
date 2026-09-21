// SPDX-License-Identifier: Apache-2.0

package http

import (
	"context"
	"net/http"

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
