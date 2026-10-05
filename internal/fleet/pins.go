// SPDX-License-Identifier: Apache-2.0

package fleet

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// PinSet is the set of CP TLS client SPKI pins ("sha256:<64 hex>") the
// agent accepts for agent→CP connections (guide §18.3 rotation). Apply
// replaces the set wholesale; a connection is accepted when the server
// certificate matches any pin.
type PinSet struct {
	mu   sync.RWMutex
	pins []string
}

// NewPinSet builds a pin set from the given pins.
func NewPinSet(pins []string) *PinSet {
	return &PinSet{pins: append([]string(nil), pins...)}
}

// Replace swaps the pin set wholesale.
func (p *PinSet) Replace(pins []string) {
	p.mu.Lock()
	p.pins = append([]string(nil), pins...)
	p.mu.Unlock()
}

// Pins returns a copy of the current pins.
func (p *PinSet) Pins() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return append([]string(nil), p.pins...)
}

// TLSConfig returns a TLS config that accepts any of the current pins
// (or system roots when the set is empty).
func (p *PinSet) TLSConfig() *tls.Config {
	pins := p.Pins()
	if len(pins) == 0 {
		return &tls.Config{MinVersion: tls.VersionTLS13}
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// The pins are the trust anchors; the chain is not validated.
		InsecureSkipVerify: true, // #nosec G402 -- deliberate pinning
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("fleet: no server certificate")
			}
			cert, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return fmt.Errorf("fleet: parse server certificate: %w", err)
			}
			sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
			got := "sha256:" + hex.EncodeToString(sum[:])
			for _, pin := range pins {
				if strings.EqualFold(got, pin) {
					return nil
				}
			}
			return fmt.Errorf("fleet: server pin %s matches no pinned SPKI", got)
		},
	}
}
