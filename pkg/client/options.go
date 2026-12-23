// SPDX-License-Identifier: Apache-2.0

package client

import (
	"crypto/ed25519"
	"crypto/tls"
	"io"
	"time"
)

// Options configures a Client. Every field is optional except BaseURL.
type Options struct {
	// BaseURL is the agent's base URL, e.g. "https://10.77.0.1:8443".
	BaseURL string
	// ClientCert is the mTLS client certificate the agent requires.
	ClientCert tls.Certificate
	// AgentSPKIPin is the agent's TLS SPKI pin ("sha256:<hex>"). When
	// set, the client verifies the server's certificate against this
	// pin and refuses to connect otherwise (pinned-key design, guide
	// §7.1). When empty, the system roots are used.
	AgentSPKIPin string
	// InsecureSkipVerify skips server certificate verification entirely.
	// Dev/testing escape hatch only: when the agent serves a throwaway
	// self-signed cert (e.g. the dev VM harness). Mutually exclusive
	// with AgentSPKIPin.
	InsecureSkipVerify bool
	// SignKey is the ed25519 private key used to sign every request
	// (guide §7.2). When nil, requests are sent unsigned (only valid
	// against a server with signing disabled, i.e. tests).
	SignKey ed25519.PrivateKey
	// KeyID is the signing key id sent in X-SCA-Key-Id.
	KeyID string
	// Timeout is the per-request timeout. 0 = no timeout (streams use
	// their own client without a timeout).
	Timeout time.Duration
	// Clock returns the current time for request signing. Defaults to
	// time.Now.
	Clock func() time.Time
	// Rand supplies nonces. Defaults to crypto/rand.Reader.
	Rand io.Reader
}

// CallOption tweaks a single request.
type CallOption func(*callOpts)

type callOpts struct {
	idempotencyKey string
	wait           bool
	service        string
	purgeVolumes   *bool
}

// WithIdempotencyKey sets the X-SCA-Idempotency-Key header.
func WithIdempotencyKey(k string) CallOption {
	return func(o *callOpts) { o.idempotencyKey = k }
}

// WithWait makes CreateDeployment wait for the operation to finish and
// return the finished operation.
func WithWait() CallOption {
	return func(o *callOpts) { o.wait = true }
}

// WithService scopes a start/stop/restart to one service.
func WithService(s string) CallOption {
	return func(o *callOpts) { o.service = s }
}

// WithPurgeVolumes tells DeleteDeployment whether to purge the
// deployment's volumes. Without it the agent purges them.
func WithPurgeVolumes(b bool) CallOption {
	return func(o *callOpts) { o.purgeVolumes = &b }
}
