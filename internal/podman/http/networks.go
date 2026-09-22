// SPDX-License-Identifier: Apache-2.0

package http

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"

	"github.com/RestlessDev/simple-container-agent/code/internal/podman"
)

// networkNamePattern is the libpod network name restriction; task 18
// generates names scagent-<dep>-<net> which always match.
var networkNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)

// networkRaw is the subset of libpod network JSON the agent reads.
// Networks use lower-case keys (unlike volumes).
type networkRaw struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	NetworkInterface string            `json:"network_interface"`
	Labels           map[string]string `json:"labels"`
	Subnets          []struct {
		Subnet  string `json:"subnet"`
		Gateway string `json:"gateway"`
	} `json:"subnets"`
}

// CreateNetwork posts the libpod network create body. Every agent-created
// network gets options.isolate=true (netavark blocks traffic between
// bridge networks; the agent's own nft rules are the primary control).
func (c *Client) CreateNetwork(ctx context.Context, s podman.NetworkSpec) (podman.NetworkInfo, error) {
	if !networkNamePattern.MatchString(s.Name) {
		return podman.NetworkInfo{}, fmt.Errorf("podman: invalid network name %q", s.Name)
	}
	body := map[string]any{
		"name":         s.Name,
		"driver":       "bridge",
		"dns_enabled":  s.DNSEnabled,
		"internal":     s.Internal,
		"options":      map[string]any{"isolate": "true"},
		"ipv6_enabled": false,
	}
	if len(s.Labels) > 0 {
		body["labels"] = s.Labels
	}
	if s.Subnet != "" {
		body["subnets"] = []any{map[string]any{"subnet": s.Subnet}}
	}
	b, err := json.Marshal(body)
	if err != nil {
		return podman.NetworkInfo{}, err
	}
	var raw networkRaw
	if err := c.do(ctx, http.MethodPost, c.libpodPath("networks/create"), nil, b, &raw); err != nil {
		return podman.NetworkInfo{}, err
	}
	return networkInfoFromRaw(s.Name, raw), nil
}

// InspectNetwork returns the network, or ErrNotFound.
func (c *Client) InspectNetwork(ctx context.Context, name string) (podman.NetworkInfo, error) {
	var raw networkRaw
	if err := c.do(ctx, http.MethodGet, c.libpodPath("networks/"+name+"/json"), nil, nil, &raw); err != nil {
		return podman.NetworkInfo{}, err
	}
	return networkInfoFromRaw(name, raw), nil
}

// RemoveNetwork deletes the network; 404 -> ErrNotFound, 409 ->
// ErrConflict (containers attached).
func (c *Client) RemoveNetwork(ctx context.Context, name string) error {
	q := url.Values{"force": {"false"}}
	return c.do(ctx, http.MethodDelete, c.libpodPath("networks/"+name), q, nil, nil)
}

// ListNetworks returns every network (libpod GET /networks/json).
func (c *Client) ListNetworks(ctx context.Context) ([]podman.NetworkInfo, error) {
	var raws []networkRaw
	if err := c.do(ctx, http.MethodGet, c.libpodPath("networks/json"), nil, nil, &raws); err != nil {
		return nil, err
	}
	out := make([]podman.NetworkInfo, 0, len(raws))
	for _, r := range raws {
		out = append(out, networkInfoFromRaw(r.Name, r))
	}
	return out, nil
}

// networkInfoFromRaw maps the libpod network JSON. The bridge interface
// name may be absent in some Podman versions; task 28's firewall model
// matches on subnet instead when it is empty.
func networkInfoFromRaw(name string, raw networkRaw) podman.NetworkInfo {
	info := podman.NetworkInfo{Name: name, ID: raw.ID, Interface: raw.NetworkInterface, Labels: raw.Labels}
	for _, s := range raw.Subnets {
		info.Subnets = append(info.Subnets, s.Subnet)
		if info.Gateway == "" {
			info.Gateway = s.Gateway
		}
	}
	return info
}
