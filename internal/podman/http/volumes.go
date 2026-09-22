// SPDX-License-Identifier: Apache-2.0

package http

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"

	"github.com/RestlessDev/simple-container-agent/code/internal/podman"
)

// volumeRaw is the subset of libpod volume JSON the agent reads. Volumes
// use upper-case keys (unlike networks — a libpod inconsistency).
type volumeRaw struct {
	Name       string            `json:"Name"`
	Mountpoint string            `json:"Mountpoint"`
	Labels     map[string]string `json:"Labels"`
}

// CreateVolume posts the libpod volume create body. Options (e.g. size
// quotas) are passed verbatim; interpreting them is task 27's spike.
func (c *Client) CreateVolume(ctx context.Context, s podman.VolumeSpec) (podman.VolumeInfo, error) {
	body := map[string]any{}
	if s.Name != "" {
		body["Name"] = s.Name
	}
	if len(s.Labels) > 0 {
		body["Label"] = s.Labels
	}
	if len(s.Options) > 0 {
		body["Options"] = s.Options
	}
	b, err := json.Marshal(body)
	if err != nil {
		return podman.VolumeInfo{}, err
	}
	var raw volumeRaw
	if err := c.do(ctx, http.MethodPost, c.libpodPath("volumes/create"), nil, b, &raw); err != nil {
		return podman.VolumeInfo{}, err
	}
	return podman.VolumeInfo{Name: raw.Name, Mountpoint: raw.Mountpoint, Labels: raw.Labels}, nil
}

// RemoveVolume deletes the volume; 404 -> ErrNotFound, 409 ->
// ErrConflict (in use).
func (c *Client) RemoveVolume(ctx context.Context, name string, force bool) error {
	q := url.Values{"force": {strconv.FormatBool(force)}}
	return c.do(ctx, http.MethodDelete, c.libpodPath("volumes/"+name), q, nil, nil)
}

// ListVolumes returns every volume (libpod GET /volumes/json).
func (c *Client) ListVolumes(ctx context.Context) ([]podman.VolumeInfo, error) {
	var raws []volumeRaw
	if err := c.do(ctx, http.MethodGet, c.libpodPath("volumes/json"), nil, nil, &raws); err != nil {
		return nil, err
	}
	out := make([]podman.VolumeInfo, 0, len(raws))
	for _, r := range raws {
		out = append(out, podman.VolumeInfo{Name: r.Name, Mountpoint: r.Mountpoint, Labels: r.Labels})
	}
	return out, nil
}
