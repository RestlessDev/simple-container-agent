// SPDX-License-Identifier: Apache-2.0

// Package client is the reference Go client for the scagent API (task
// 39). It signs every request (guide §7.2), verifies the agent's TLS
// certificate against a pinned SPKI (guide §7.1), and provides a typed
// method for every endpoint in the API guide. All wire types come from
// pkg/apitypes; the client defines none of its own.
package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
)

// maxBodyBytes is the largest request body the client will send (the
// agent's own limit, guide §9.4).
const maxBodyBytes = 1 << 20

// Client is a typed client for one agent.
type Client struct {
	baseURL string
	http    *http.Client
	stream  *http.Client // no Timeout, for SSE/NDJSON streams
	opts    Options
}

// New builds a Client. BaseURL must be set. The TLS config pins the
// agent's SPKI when AgentSPKIPin is set; otherwise the system roots are
// used. The signing key is optional (tests only).
func New(o Options) (*Client, error) {
	if o.BaseURL == "" {
		return nil, errors.New("client: BaseURL is required")
	}
	if o.Clock == nil {
		o.Clock = time.Now
	}
	if o.Rand == nil {
		o.Rand = rand.Reader
	}
	tlsCfg, err := tlsConfig(o)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		TLSClientConfig:       tlsCfg,
		MaxIdleConns:          10,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	streamTr := tr.Clone()
	streamTr.ResponseHeaderTimeout = 30 * time.Second
	c := &Client{
		baseURL: strings.TrimSuffix(o.BaseURL, "/"),
		http:    &http.Client{Transport: tr, Timeout: o.Timeout},
		stream:  &http.Client{Transport: streamTr}, // no Timeout: streams
		opts:    o,
	}
	return c, nil
}

// tlsConfig builds the pinned TLS config. When a pin is set, the
// certificate chain is not validated against the system roots; instead
// the leaf's SPKI must match the pin (the intended pinned-key design,
// guide §7.1). HTTP/2 stays enabled.
func tlsConfig(o Options) (*tls.Config, error) {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
	}
	if o.ClientCert.Certificate != nil {
		cfg.Certificates = []tls.Certificate{o.ClientCert}
	}
	if o.InsecureSkipVerify {
		cfg.InsecureSkipVerify = true
		return cfg, nil
	}
	if o.AgentSPKIPin == "" {
		return cfg, nil
	}
	pin, err := parsePin(o.AgentSPKIPin)
	if err != nil {
		return nil, err
	}
	cfg.InsecureSkipVerify = true // the pin below is the trust anchor
	cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 {
			return errors.New("client: no server certificate")
		}
		leaf, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return fmt.Errorf("client: parse server cert: %w", err)
		}
		sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
		if !bytes.Equal(sum[:], pin) {
			return errors.New("client: server SPKI does not match the pinned key")
		}
		return nil
	}
	return cfg, nil
}

// parsePin parses "sha256:<hex>" into the raw 32-byte digest.
func parsePin(s string) ([]byte, error) {
	if !strings.HasPrefix(s, "sha256:") {
		return nil, errors.New("client: pin must be sha256:<hex>")
	}
	b, err := hex.DecodeString(s[len("sha256:"):])
	if err != nil || len(b) != sha256.Size {
		return nil, errors.New("client: pin must be sha256:<64 hex chars>")
	}
	return b, nil
}

// do performs a signed request and decodes the response. body is
// marshaled once and the exact bytes are signed and sent. A non-2xx
// response is decoded into an *APIError. out, when non-nil, is the
// destination for a 2xx JSON body.
func (c *Client) do(ctx context.Context, method, path string, query url.Values, body any, out any, opts ...CallOption) error {
	co := &callOpts{}
	for _, o := range opts {
		o(co)
	}
	var bodyBytes []byte
	if body != nil {
		var err error
		bodyBytes, err = json.Marshal(body)
		if err != nil {
			return fmt.Errorf("client: marshal body: %w", err)
		}
		if len(bodyBytes) > maxBodyBytes {
			return errors.New("client: request body exceeds 1 MiB")
		}
	}
	u := c.baseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(bodyBytes))
	if err != nil {
		return err
	}
	if bodyBytes != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if co.idempotencyKey != "" {
		req.Header.Set("X-SCA-Idempotency-Key", co.idempotencyKey)
	}
	if c.opts.SignKey != nil {
		nonce, err := sign.NewNonce(c.opts.Rand)
		if err != nil {
			return err
		}
		sign.Sign(c.opts.SignKey, c.opts.KeyID, req, bodyBytes, c.opts.Clock(), nonce)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return decodeError(resp, respBody)
	}
	if out != nil && len(respBody) > 0 {
		if err := jsonUnmarshal(respBody, out); err != nil {
			return fmt.Errorf("client: decode response: %w", err)
		}
	}
	return nil
}

// jsonUnmarshal decodes JSON, ignoring unknown fields (forward
// compatibility: the agent may add fields the client does not know).
func jsonUnmarshal(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		// Retry leniently: unknown fields are ignored.
		return json.Unmarshal(b, v)
	}
	return nil
}

// RouteTable maps "METHOD /v1/path" to the client method that covers it.
// It is the single place to update when an endpoint is added; the
// contract test asserts every server route has an entry and every entry
// names a real method.
var RouteTable = map[string]string{
	"GET /v1/agent/info":                              "AgentInfo",
	"GET /v1/agent/health":                            "AgentHealth",
	"GET /v1/agent/capacity":                          "Capacity",
	"GET /v1/agent/wireguard":                         "WireGuard",
	"PUT /v1/agent/network":                           "PutNetwork",
	"PUT /v1/agent/config":                            "PutConfig",
	"PUT /v1/agent/backup-targets":                    "PutBackupTargets",
	"GET /v1/agent/backup-targets":                    "ListBackupTargets",
	"PUT /v1/agent/webhooks":                          "PutWebhooks",
	"POST /v1/agent/rotate-key":                       "RotateKey",
	"POST /v1/agent/upgrade":                          "Upgrade",
	"GET /v1/agent/host-restart":                      "HostRestart",
	"PUT /v1/agent/host-restart":                      "ScheduleHostRestart",
	"POST /v1/agent/decommission":                     "Decommission",
	"GET /v1/agent/logs":                              "AgentLogs",
	"GET /v1/operations/{id}":                         "GetOperation",
	"POST /v1/deployments":                            "CreateDeployment",
	"POST /v1/compose/validate":                       "ValidateCompose",
	"GET /v1/deployments":                             "ListDeployments",
	"GET /v1/deployments/{id}":                        "GetDeployment",
	"PUT /v1/deployments/{id}":                        "UpdateDeployment",
	"PATCH /v1/deployments/{id}":                      "PatchDeployment",
	"PUT /v1/deployments/{id}/hostnames":              "PutHostnames",
	"POST /v1/deployments/{id}/start":                 "StartDeployment",
	"POST /v1/deployments/{id}/stop":                  "StopDeployment",
	"POST /v1/deployments/{id}/restart":               "RestartDeployment",
	"POST /v1/deployments/{id}/redeploy":              "RedeployDeployment",
	"DELETE /v1/deployments/{id}":                     "DeleteDeployment",
	"POST /v1/deployments/{id}/exec":                  "Exec",
	"GET /v1/hostnames":                               "ListHostnames",
	"GET /v1/hostnames/{name}":                        "GetHostname",
	"POST /v1/deployments/{id}/backups":               "CreateBackup",
	"GET /v1/deployments/{id}/backups":                "ListBackups",
	"GET /v1/backups":                                 "DiscoverBackups",
	"DELETE /v1/deployments/{id}/backups/{backup_id}": "DeleteBackup",
	"DELETE /v1/backups/{backup_id}":                  "DeleteBackup",
	"POST /v1/deployments/{id}/backups/verify":        "VerifyBackup",
	"GET /v1/metrics/host":                            "HostMetrics",
	"GET /v1/metrics/host/history":                    "HostMetricsHistory",
	"GET /v1/metrics/deployments":                     "DeploymentsMetrics",
	"GET /v1/deployments/{id}/metrics":                "DeploymentMetrics",
	"GET /v1/deployments/{id}/metrics/history":        "DeploymentMetricsHistory",
	"GET /v1/metrics/prometheus":                      "PrometheusText",
	"GET /v1/metrics/stream":                          "StreamMetrics",
	"GET /v1/events":                                  "Events",
	"GET /v1/deployments/{id}/events":                 "DeploymentEvents",
	"GET /v1/deployments/{id}/logs":                   "Logs",
}

// sortedRoutes returns the RouteTable keys sorted, for stable output.
func sortedRoutes() []string {
	keys := make([]string, 0, len(RouteTable))
	for k := range RouteTable {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// ed25519KeyID derives a stable key id from a public key (the first 8
// bytes of the SHA-256 of the public key, base64url). Used by helpers
// that need a key id for a freshly generated key.
func ed25519KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return base64.RawURLEncoding.EncodeToString(sum[:8])
}
