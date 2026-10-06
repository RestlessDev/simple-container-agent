// SPDX-License-Identifier: Apache-2.0

// Package cpclient builds the HTTP client the agent uses for agent→CP
// calls (webhooks, registration, heartbeat, config pull): HTTPS pinned
// to the CP's certificate (or system roots when pin is empty), no
// redirects, 10 s per-request timeout.
package cpclient

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Timeout is the per-request timeout (guide §15.3 webhooks).
const Timeout = 10 * time.Second

// NewHTTPClient returns a client for agent→CP calls. pin is the CP's
// certificate SPKI pin ("sha256:<64 hex>"); when empty the system roots
// are used. Redirects are never followed (a 3xx counts as a failure).
func NewHTTPClient(pin string) *http.Client {
	return &http.Client{
		Timeout: Timeout,
		Transport: &http.Transport{
			TLSClientConfig: tlsConfig(pin),
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// NewInsecureClient returns a client for agent→CP calls that skips TLS
// verification entirely. Development only (--allow-insecure-cp): the
// connection is not authenticated.
func NewInsecureClient() *http.Client {
	return &http.Client{
		Timeout: Timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}, // #nosec G402 -- dev flag
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func tlsConfig(pin string) *tls.Config {
	if pin == "" {
		return &tls.Config{MinVersion: tls.VersionTLS13}
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// The pin is the trust anchor; the chain is not validated.
		InsecureSkipVerify: true, // #nosec G402 -- deliberate pinning
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("cpclient: no server certificate")
			}
			cert, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return fmt.Errorf("cpclient: parse server certificate: %w", err)
			}
			sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
			got := "sha256:" + hex.EncodeToString(sum[:])
			if !strings.EqualFold(got, pin) {
				return fmt.Errorf("cpclient: server pin %s does not match expected %s", got, pin)
			}
			return nil
		},
	}
}
