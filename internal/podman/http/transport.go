// SPDX-License-Identifier: Apache-2.0

package http

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/sys"
)

// Config configures the libpod HTTP client.
type Config struct {
	Socket     string        // unix socket; default /run/podman/podman.sock
	APIVersion string        // default v5.0.0 (works on Podman 4.9 too; libpod paths are stable)
	Timeout    time.Duration // per non-streaming request; default 60s. Pulls use the caller's context.
}

// Client implements podman.Client over the libpod REST API.
type Client struct {
	root    string // e.g. "http://d" — the host is ignored by the transport
	apiVer  string
	hc      *http.Client
	timeout time.Duration
	clk     sys.Clock
	socket  string // unix socket path; empty when using an injected http.Client
}

// New returns a client dialing the unix socket.
func New(cfg Config) *Client {
	if cfg.Socket == "" {
		cfg.Socket = "/run/podman/podman.sock"
	}
	// Accept both a plain path and the "unix://" scheme form (as written in
	// the agent config). Dial requires a bare socket path, so strip any
	// leading scheme.
	cfg.Socket = normalizeSocket(cfg.Socket)
	if cfg.APIVersion == "" {
		cfg.APIVersion = "v5.0.0"
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 60 * time.Second
	}
	hc := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", cfg.Socket)
		},
		DisableCompression: true,
	}}
	return &Client{root: "http://d", apiVer: cfg.APIVersion, hc: hc, timeout: cfg.Timeout, clk: sys.RealClock{}, socket: cfg.Socket}
}

// normalizeSocket returns the bare socket path for a unix socket, accepting
// both a plain path and the "unix://" scheme form.
func normalizeSocket(path string) string {
	return strings.TrimPrefix(path, "unix://")
}

// NewWithHTTPClient returns a client pointed at baseURL (an
// httptest.Server in unit tests) using hc for transport.
func NewWithHTTPClient(baseURL string, hc *http.Client) *Client {
	return &Client{root: baseURL, apiVer: "v5.0.0", hc: hc, timeout: 60 * time.Second, clk: sys.RealClock{}}
}

// libpodPath returns the full URL for a libpod endpoint.
func (c *Client) libpodPath(endpoint string) string {
	return c.root + "/" + c.apiVer + "/libpod/" + endpoint
}

// do performs a non-streaming request: applies the client timeout,
// checks the status, and decodes the JSON body into out (if non-nil).
// 2xx is success; 304 is success only via do304.
func (c *Client) do(ctx context.Context, method, path string, query url.Values, body []byte, out any) error {
	ct := ""
	if body != nil {
		ct = "application/json"
	}
	return c.doStatus(ctx, method, path, query, body, out, false, ct)
}

// do304 is do with 304 treated as success (start/stop on an already
// started/stopped container).
func (c *Client) do304(ctx context.Context, method, path string, query url.Values, body []byte, out any) error {
	ct := ""
	if body != nil {
		ct = "application/json"
	}
	return c.doStatus(ctx, method, path, query, body, out, true, ct)
}

func (c *Client) doStatus(ctx context.Context, method, path string, query url.Values, body []byte, out any, ok304 bool, ct string) error {
	if c.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.timeout)
		defer cancel()
	}
	u := path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 && (!ok304 || resp.StatusCode != http.StatusNotModified) {
		return mapError(resp.StatusCode, respBody)
	}
	if out != nil && len(respBody) > 0 {
		return json.Unmarshal(respBody, out)
	}
	return nil
}

// doStream performs a request without the client timeout (long pulls use
// the caller's context) and returns the response for streaming.
func (c *Client) doStream(ctx context.Context, method, path string, query url.Values, body []byte, headers map[string]string) (*http.Response, error) {
	u := path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return c.hc.Do(req)
}
