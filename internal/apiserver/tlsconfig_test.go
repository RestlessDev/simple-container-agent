// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"crypto/ed25519"
	"crypto/tls"
	"testing"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/crypto/sign"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/internal/testutil"
)

func TestTLSConfig_Properties(t *testing.T) {
	cert, _ := testutil.GenCert(t)
	s := New(Options{
		Cert:  *cert,
		Keys:  sign.NewKeySet(),
		Clock: sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC)),
		Rnd:   testutil.SeededRand(1),
	})
	cfg := s.TLSConfig()
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Fatalf("MinVersion: got %d, want TLS 1.3", cfg.MinVersion)
	}
	if cfg.ClientAuth != tls.RequireAnyClientCert {
		t.Fatalf("ClientAuth: got %v, want RequireAnyClientCert", cfg.ClientAuth)
	}
	if !cfg.SessionTicketsDisabled {
		t.Fatalf("session tickets must be disabled")
	}
	got, err := cfg.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil || got.Leaf != cert.Leaf {
		t.Fatalf("GetCertificate = %v, %v; want the configured certificate", got, err)
	}
	// A rotated certificate applies to the next connection.
	rotated, _ := testutil.GenCert(t)
	s.opts.GetCert = func() tls.Certificate { return *rotated }
	if got, err := s.TLSConfig().GetCertificate(&tls.ClientHelloInfo{}); err != nil || got.Leaf != rotated.Leaf {
		t.Fatalf("GetCertificate = %v, %v; want the rotated certificate", got, err)
	}
}

func TestTLSConfig_VerifyPeerCertificate(t *testing.T) {
	cert, _ := testutil.GenCert(t)
	pinned, _ := clientCert(t)
	pinnedPub := pinned.Leaf.PublicKey.(ed25519.PublicKey)
	unpinned, _ := clientCert(t)

	s := New(Options{
		Cert:  *cert,
		Keys:  sign.NewKeySet(sign.PinnedKey{ID: "k1", Pub: pinnedPub, Role: sign.RoleAdmin}),
		Clock: sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC)),
		Rnd:   testutil.SeededRand(1),
	})
	verify := s.TLSConfig().VerifyPeerCertificate

	// Pinned key: accepted.
	if err := verify([][]byte{pinned.Leaf.Raw}, nil); err != nil {
		t.Fatalf("pinned key rejected: %v", err)
	}
	// Unpinned key: rejected with the generic error.
	if err := verify([][]byte{unpinned.Leaf.Raw}, nil); err == nil {
		t.Fatalf("unpinned key accepted")
	} else if err.Error() != errClientRejected.Error() {
		t.Fatalf("error must be generic, got %q", err)
	}
	// No certificate: rejected.
	if err := verify(nil, nil); err == nil {
		t.Fatalf("missing certificate accepted")
	}
	// Garbage bytes: rejected.
	if err := verify([][]byte{[]byte("not a cert")}, nil); err == nil {
		t.Fatalf("garbage certificate accepted")
	}
}

func TestTLSConfig_ExpiredClientCertAccepted(t *testing.T) {
	cert, _ := testutil.GenCert(t)
	expired := expiredClientCert(t)
	pub := expired.Leaf.PublicKey.(ed25519.PublicKey)
	s := New(Options{
		Cert:  *cert,
		Keys:  sign.NewKeySet(sign.PinnedKey{ID: "k1", Pub: pub, Role: sign.RoleAdmin}),
		Clock: sys.NewFakeClock(time.Date(2026, 9, 21, 0, 0, 0, 0, time.UTC)),
		Rnd:   testutil.SeededRand(1),
	})
	verify := s.TLSConfig().VerifyPeerCertificate
	if err := verify([][]byte{expired.Leaf.Raw}, nil); err != nil {
		t.Fatalf("expired but pinned cert rejected: %v", err)
	}
}
