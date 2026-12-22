// SPDX-License-Identifier: Apache-2.0

package http

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/podman"
)

// CreateContainer posts the SpecGenerator JSON and returns the new id.
func (c *Client) CreateContainer(ctx context.Context, s podman.ContainerSpec) (string, error) {
	body, err := json.Marshal(buildSpecGenerator(s))
	if err != nil {
		return "", err
	}
	var raw struct {
		Id string `json:"Id"`
	}
	if err := c.do(ctx, http.MethodPost, c.libpodPath("containers/create"), nil, body, &raw); err != nil {
		return "", err
	}
	if raw.Id == "" {
		return "", fmt.Errorf("podman: create returned empty id")
	}
	return raw.Id, nil
}

// StartContainer starts the container; 304 (already started) is success.
func (c *Client) StartContainer(ctx context.Context, id string) error {
	return c.do304(ctx, http.MethodPost, c.libpodPath("containers/"+id+"/start"), nil, nil, nil)
}

// StopContainer stops the container; 304 (already stopped) is success.
func (c *Client) StopContainer(ctx context.Context, id string, timeoutSec int) error {
	q := url.Values{"timeout": {strconv.Itoa(timeoutSec)}}
	return c.do304(ctx, http.MethodPost, c.libpodPath("containers/"+id+"/stop"), q, nil, nil)
}

// RestartContainer restarts the container.
func (c *Client) RestartContainer(ctx context.Context, id string, timeoutSec int) error {
	q := url.Values{"t": {strconv.Itoa(timeoutSec)}}
	return c.do(ctx, http.MethodPost, c.libpodPath("containers/"+id+"/restart"), q, nil, nil)
}

// RemoveContainer removes the container. v=false: anonymous volumes are
// never removed by accident.
func (c *Client) RemoveContainer(ctx context.Context, id string, force bool) error {
	q := url.Values{
		"force": {strconv.FormatBool(force)},
		"v":     {"false"},
	}
	return c.do(ctx, http.MethodDelete, c.libpodPath("containers/"+id), q, nil, nil)
}

// UpdateLimits applies new cgroup limits to a running container
// (podman update). Runtimes that cannot update a limit live fail.
func (c *Client) UpdateLimits(ctx context.Context, id string, s podman.ContainerSpec) error {
	body, err := json.Marshal(map[string]any{
		"memory":      s.Limits.MemoryBytes,
		"memory_swap": -1,
		"cpus":        float64(s.Limits.CPUQuotaMicros) / float64(s.Limits.CPUPeriodMicros),
		"pids_limit":  s.Limits.PidsLimit,
	})
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, c.libpodPath("containers/"+id+"/update"), nil, body, nil)
}

// inspectRaw is the subset of libpod inspect JSON the agent reads.
type inspectRaw struct {
	Id           string `json:"Id"`
	Name         string `json:"Name"`
	Image        string `json:"Image"`
	RestartCount int    `json:"RestartCount"`
	State        struct {
		Status     string `json:"Status"`
		ExitCode   int    `json:"ExitCode"`
		OOMKilled  bool   `json:"OOMKilled"`
		Pid        int    `json:"Pid"`
		StartedAt  string `json:"StartedAt"`
		FinishedAt string `json:"FinishedAt"`
		CgroupPath string `json:"CgroupPath"`
		Health     *struct {
			Status string `json:"Status"`
		} `json:"Health"`
	} `json:"State"`
	Config struct {
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
	NetworkSettings struct {
		Ports map[string][]struct {
			HostIp   string `json:"HostIp"`
			HostPort string `json:"HostPort"`
		} `json:"Ports"`
		Networks map[string]struct{} `json:"Networks"`
	} `json:"NetworkSettings"`
}

// InspectContainer maps GET /containers/<id>/json.
func (c *Client) InspectContainer(ctx context.Context, id string) (podman.ContainerInfo, error) {
	var raw inspectRaw
	if err := c.do(ctx, http.MethodGet, c.libpodPath("containers/"+id+"/json"), nil, nil, &raw); err != nil {
		return podman.ContainerInfo{}, err
	}
	info := podman.ContainerInfo{
		ID:           raw.Id,
		Name:         strings.TrimPrefix(raw.Name, "/"),
		Image:        raw.Image,
		State:        mapState(raw.State.Status),
		ExitCode:     raw.State.ExitCode,
		OOMKilled:    raw.State.OOMKilled,
		StartedAt:    parseTime(raw.State.StartedAt),
		FinishedAt:   parseTime(raw.State.FinishedAt),
		Labels:       raw.Config.Labels,
		RestartCount: raw.RestartCount,
		Pid:          raw.State.Pid,
		CgroupPath:   raw.State.CgroupPath,
	}
	if raw.State.Health != nil {
		info.Health = raw.State.Health.Status
	}
	for proto, bindings := range raw.NetworkSettings.Ports {
		port, protocol := splitPortProto(proto)
		for _, b := range bindings {
			hp, _ := strconv.Atoi(b.HostPort)
			info.Ports = append(info.Ports, podman.PortPublish{
				HostIP:        b.HostIp,
				HostPort:      hp,
				ContainerPort: port,
				Protocol:      protocol,
			})
		}
	}
	for name := range raw.NetworkSettings.Networks {
		info.Networks = append(info.Networks, name)
	}
	sort.Strings(info.Networks)
	return info, nil
}

// unixTime maps libpod's list timestamps; zero and Go's zero time (a
// large negative number) mean "never".
func unixTime(s int64) time.Time {
	if s <= 0 {
		return time.Time{}
	}
	return time.Unix(s, 0).UTC()
}

// ListContainers maps GET /containers/json?all=true&filters=... The
// filters value is JSON {"label":["k=v",...]} URL-encoded exactly once.
func (c *Client) ListContainers(ctx context.Context, labels map[string]string) ([]podman.ContainerInfo, error) {
	q := url.Values{"all": {"true"}}
	if len(labels) > 0 {
		pairs := make([]string, 0, len(labels))
		for k, v := range labels {
			pairs = append(pairs, k+"="+v)
		}
		sort.Strings(pairs)
		filt, err := json.Marshal(map[string]any{"label": pairs})
		if err != nil {
			return nil, err
		}
		q.Set("filters", string(filt))
	}
	var raw []struct {
		Id     string            `json:"Id"`
		Names  []string          `json:"Names"`
		Image  string            `json:"Image"`
		State  string            `json:"State"`
		Labels map[string]string `json:"Labels"`
		// Unix seconds here, unlike inspect.
		ExitCode  int   `json:"ExitCode"`
		StartedAt int64 `json:"StartedAt"`
		ExitedAt  int64 `json:"ExitedAt"`
		Ports     []struct {
			ContainerPort int    `json:"container_port"`
			HostPort      int    `json:"host_port"`
			HostIp        string `json:"host_ip"`
			Protocol      string `json:"protocol"`
		} `json:"Ports"`
	}
	if err := c.do(ctx, http.MethodGet, c.libpodPath("containers/json"), q, nil, &raw); err != nil {
		return nil, err
	}
	out := make([]podman.ContainerInfo, 0, len(raw))
	for _, r := range raw {
		name := ""
		if len(r.Names) > 0 {
			name = strings.TrimPrefix(r.Names[0], "/")
		}
		ci := podman.ContainerInfo{
			ID:     r.Id,
			Name:   name,
			Image:  r.Image,
			State:  mapState(r.State),
			Labels: r.Labels,

			ExitCode:   r.ExitCode,
			StartedAt:  unixTime(r.StartedAt),
			FinishedAt: unixTime(r.ExitedAt),
		}
		for _, p := range r.Ports {
			ci.Ports = append(ci.Ports, podman.PortPublish{
				HostIP:        p.HostIp,
				HostPort:      p.HostPort,
				ContainerPort: p.ContainerPort,
				Protocol:      p.Protocol,
			})
		}
		out = append(out, ci)
	}
	return out, nil
}

// mapState normalizes libpod state strings: configured -> created,
// stopping -> running; everything else passes through as-is (callers
// treat unknown as "not running").
func mapState(s string) string {
	switch s {
	case "configured":
		return "created"
	case "stopping":
		return "running"
	}
	return s
}

// parseTime parses an RFC3339 timestamp; the zero time and parse
// failures become the zero time.Time.
func parseTime(s string) time.Time {
	if s == "" || s == "0001-01-01T00:00:00Z" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

// splitPortProto splits "8080/tcp" into (8080, "tcp").
func splitPortProto(s string) (int, string) {
	port, proto, _ := strings.Cut(s, "/")
	p, _ := strconv.Atoi(port)
	if proto == "" {
		proto = "tcp"
	}
	return p, proto
}
