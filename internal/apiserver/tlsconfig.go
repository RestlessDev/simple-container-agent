// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
)

// errClientRejected is the generic handshake failure returned for every
// client-certificate problem: no cert, unparsable cert, non-Ed25519 key,
// or a key that is not in the pinned set. The client must not learn which
// check failed.
var errClientRejected = errors.New("apiserver: client certificate rejected")

// TLSConfig returns the server TLS configuration: TLS 1.3 only, the
// agent's self-signed certificate, a required client certificate whose
// Ed25519 public key must be in the pinned CP key set (guide §7.1), and
// session tickets disabled so a removed key takes effect on the next
// connection. Client certificate expiry is ignored: trust comes from the
// pin, not the clock.
func (s *Server) TLSConfig() *tls.Config {
	getCert := s.opts.GetCert
	if getCert == nil {
		getCert = func() tls.Certificate { return s.opts.Cert }
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			cert := getCert()
			return &cert, nil
		},
		ClientAuth:             tls.RequireAnyClientCert,
		SessionTicketsDisabled: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errClientRejected
			}
			cert, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return errClientRejected
			}
			pub, ok := cert.PublicKey.(ed25519.PublicKey)
			if !ok {
				return errClientRejected
			}
			if s.opts.Keys == nil {
				return errClientRejected
			}
			if _, ok := s.opts.Keys.ContainsPub(pub); !ok {
				return errClientRejected
			}
			return nil
		},
	}
}
