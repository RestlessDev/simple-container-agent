// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/RestlessDev/simple-container-agent/internal/fsx"
	"github.com/RestlessDev/simple-container-agent/internal/sys"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// Identity is everything that makes an agent this agent: four independent
// private keys (never reused across purposes) and the self-signed API TLS
// certificate.
type Identity struct {
	SignPriv ed25519.PrivateKey
	SignPub  ed25519.PublicKey
	EncPriv  []byte // X25519, 32 bytes
	EncPub   []byte // X25519, 32 bytes
	WGPriv   [32]byte
	WGPub    [32]byte
	TLS      tls.Certificate
	CertPin  string // "sha256:<64 hex>" of the cert's SubjectPublicKeyInfo

	dir     string
	mu      sync.Mutex
	pending *tls.Certificate // set by Rotate, consumed by NextTLSConfig
}

const (
	signKeyFile = "sign.key"
	encKeyFile  = "enc.key"
	wgKeyFile   = "wg.key"
	tlsKeyFile  = "tls.key"
	tlsCertFile = "tls.crt"
)

var identityFiles = []string{signKeyFile, encKeyFile, wgKeyFile, tlsKeyFile, tlsCertFile}

// LoadOrCreate loads the identity from dir, or creates it on first start
// (created=true). Creation writes tls.crt last, so a crash mid-creation
// leaves the one healable partial state: all keys present, no cert. Any
// other partial directory is an error: a half-wiped identity is
// suspicious and must not be silently mixed with fresh keys.
//
// A flock on <dir>/.lock serializes concurrent first-boot callers (the
// agent service and `scagent doctor` both boot on a fresh install): the
// second caller blocks until the first has created the identity, then
// loads it as a complete set instead of racing mid-creation.
func LoadOrCreate(dir string, rnd io.Reader, clk sys.Clock) (*Identity, bool, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, err
	}
	unlock, err := lockDir(dir)
	if err != nil {
		return nil, false, err
	}
	defer unlock()
	present := map[string]bool{}
	for _, f := range identityFiles {
		_, err := os.Stat(filepath.Join(dir, f))
		switch {
		case err == nil:
			present[f] = true
		case errors.Is(err, os.ErrNotExist):
		default:
			return nil, false, err
		}
	}
	n := 0
	for _, f := range identityFiles {
		if present[f] {
			n++
		}
	}
	switch {
	case n == 0:
		return createAll(dir, rnd, clk)
	case n == len(identityFiles):
		return loadAll(dir)
	case n == len(identityFiles)-1 && present[tlsKeyFile] && !present[tlsCertFile]:
		// Healable: a crash between writing tls.key and tls.crt.
		// Regenerate only the cert from the existing key.
		return healCert(dir, rnd, clk)
	default:
		var have []string
		for _, f := range identityFiles {
			if present[f] {
				have = append(have, f)
			}
		}
		return nil, false, fmt.Errorf("identity: partial identity in %s (found %s); a half-wiped identity is suspicious — move the directory aside and re-bootstrap with a new setup code", dir, strings.Join(have, ", "))
	}
}

// createAll generates a fresh identity and persists it. tls.crt is
// written last so a crash mid-creation leaves the healable partial state.
func createAll(dir string, rnd io.Reader, clk sys.Clock) (*Identity, bool, error) {
	signPriv, _, err := newEd25519KeyPair(rnd)
	if err != nil {
		return nil, false, err
	}
	encPriv, _, err := newX25519KeyPair(rnd)
	if err != nil {
		return nil, false, err
	}
	wgPriv, err := NewWGPrivate(rnd)
	if err != nil {
		return nil, false, err
	}
	tlsPriv, _, err := newEd25519KeyPair(rnd)
	if err != nil {
		return nil, false, err
	}
	cert, err := newTLSCertificate(rnd, clk, tlsPriv)
	if err != nil {
		return nil, false, err
	}
	writes := []struct {
		name string
		data []byte
	}{
		{signKeyFile, signPriv.Seed()},
		{encKeyFile, encPriv},
		{wgKeyFile, wgPriv[:]},
		{tlsKeyFile, tlsPriv.Seed()},
		{tlsCertFile, marshalCertPEM(cert.Certificate[0])},
	}
	for _, w := range writes {
		if err := fsx.WriteFileAtomic(filepath.Join(dir, w.name), w.data, 0o600); err != nil {
			return nil, false, err
		}
	}
	return assemble(signPriv, encPriv, wgPriv, tlsPriv, cert, dir), true, nil
}

// loadAll loads a complete identity from disk and verifies that the
// certificate's public key matches tls.key.
func loadAll(dir string) (*Identity, bool, error) {
	signSeed, err := readKeyFile(dir, signKeyFile)
	if err != nil {
		return nil, false, err
	}
	encPriv, err := readKeyFile(dir, encKeyFile)
	if err != nil {
		return nil, false, err
	}
	wgRaw, err := readKeyFile(dir, wgKeyFile)
	if err != nil {
		return nil, false, err
	}
	tlsSeed, err := readKeyFile(dir, tlsKeyFile)
	if err != nil {
		return nil, false, err
	}
	// #nosec G304 -- tlsCertFile is a fixed identity file name.
	certPEM, err := os.ReadFile(filepath.Join(dir, tlsCertFile))
	if err != nil {
		return nil, false, err
	}
	cert, err := parseCertPEM(certPEM)
	if err != nil {
		return nil, false, err
	}
	tlsPriv := ed25519.NewKeyFromSeed(tlsSeed)
	cert.PrivateKey = tlsPriv
	certPub, ok := cert.Leaf.PublicKey.(ed25519.PublicKey)
	if !ok || !certPub.Equal(tlsPriv.Public().(ed25519.PublicKey)) {
		return nil, false, errors.New("identity: tls.crt public key does not match tls.key; identity is corrupt")
	}
	var wgPriv [32]byte
	copy(wgPriv[:], wgRaw)
	return assemble(ed25519.NewKeyFromSeed(signSeed), encPriv, wgPriv, tlsPriv, cert, dir), false, nil
}

// healCert regenerates only the certificate from the existing tls.key
// (the one safe partial state: a crash between writing tls.key and
// tls.crt).
func healCert(dir string, rnd io.Reader, clk sys.Clock) (*Identity, bool, error) {
	signSeed, err := readKeyFile(dir, signKeyFile)
	if err != nil {
		return nil, false, err
	}
	encPriv, err := readKeyFile(dir, encKeyFile)
	if err != nil {
		return nil, false, err
	}
	wgRaw, err := readKeyFile(dir, wgKeyFile)
	if err != nil {
		return nil, false, err
	}
	tlsSeed, err := readKeyFile(dir, tlsKeyFile)
	if err != nil {
		return nil, false, err
	}
	tlsPriv := ed25519.NewKeyFromSeed(tlsSeed)
	cert, err := newTLSCertificate(rnd, clk, tlsPriv)
	if err != nil {
		return nil, false, err
	}
	if err := fsx.WriteFileAtomic(filepath.Join(dir, tlsCertFile), marshalCertPEM(cert.Certificate[0]), 0o600); err != nil {
		return nil, false, err
	}
	var wgPriv [32]byte
	copy(wgPriv[:], wgRaw)
	return assemble(ed25519.NewKeyFromSeed(signSeed), encPriv, wgPriv, tlsPriv, cert, dir), false, nil
}

// assemble builds the Identity value from its parts.
func assemble(signPriv ed25519.PrivateKey, encPriv []byte, wgPriv [32]byte, tlsPriv ed25519.PrivateKey, cert tls.Certificate, dir string) *Identity {
	encPub, err := x25519Public(encPriv)
	if err != nil {
		panic("identity: X25519 failed on a 32-byte scalar")
	}
	return &Identity{
		SignPriv: signPriv,
		SignPub:  signPriv.Public().(ed25519.PublicKey),
		EncPriv:  encPriv,
		EncPub:   encPub,
		WGPriv:   wgPriv,
		WGPub:    WGPublic(wgPriv),
		TLS:      cert,
		CertPin:  SPKIPin(cert.Leaf),
		dir:      dir,
	}
}

// readKeyFile reads a 32-byte key file.
func readKeyFile(dir, name string) ([]byte, error) {
	// #nosec G304 -- name is a fixed identity file name.
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return nil, err
	}
	if len(b) != 32 {
		return nil, fmt.Errorf("identity: %s is %d bytes, want 32", name, len(b))
	}
	return b, nil
}

// Rotate generates a new Ed25519 TLS key and self-signed certificate,
// persists them atomically, and returns the rotate-key response (guide
// §10.6). The in-memory certificate stays the old one until
// NextTLSConfig is called, so the server can flush the response over the
// still-valid channel before swapping the listener. Only the TLS key is
// rotated; the sign and enc keys are unchanged and returned as-is.
func (id *Identity) Rotate(ctx context.Context, rnd io.Reader, clk sys.Clock) (apitypes.RotateKeyResponse, error) {
	var resp apitypes.RotateKeyResponse
	if err := ctx.Err(); err != nil {
		return resp, err
	}
	tlsPriv, _, err := newEd25519KeyPair(rnd)
	if err != nil {
		return resp, err
	}
	cert, err := newTLSCertificate(rnd, clk, tlsPriv)
	if err != nil {
		return resp, err
	}
	if err := fsx.WriteFileAtomic(filepath.Join(id.dir, tlsKeyFile), tlsPriv.Seed(), 0o600); err != nil {
		return resp, err
	}
	if err := fsx.WriteFileAtomic(filepath.Join(id.dir, tlsCertFile), marshalCertPEM(cert.Certificate[0]), 0o600); err != nil {
		return resp, err
	}
	id.mu.Lock()
	id.pending = &cert
	id.mu.Unlock()
	resp.TLSSPKI = SPKIPin(cert.Leaf)
	resp.PublicKeys = apitypes.PublicKeys{
		Sign: base64.StdEncoding.EncodeToString(id.SignPub),
		Enc:  base64.StdEncoding.EncodeToString(id.EncPub),
	}
	resp.EffectiveAt = clk.Now().UTC()
	return resp, nil
}

// NextTLSConfig returns a TLS config serving the current certificate,
// swapping in the rotated one if Rotate was called. Call it only after
// the rotate-key response has been flushed.
func (id *Identity) NextTLSConfig() *tls.Config {
	id.mu.Lock()
	defer id.mu.Unlock()
	if id.pending != nil {
		id.TLS = *id.pending
		id.CertPin = SPKIPin(id.TLS.Leaf)
		id.pending = nil
	}
	return &tls.Config{Certificates: []tls.Certificate{id.TLS}}
}

// Current returns the TLS certificate in use and its pin. It is safe to
// call while NextTLSConfig swaps in a rotated one.
func (id *Identity) Current() (tls.Certificate, string) {
	id.mu.Lock()
	defer id.mu.Unlock()
	return id.TLS, id.CertPin
}

// lockDir takes an exclusive advisory lock on <dir>/.lock so concurrent
// processes (the agent service and a doctor/CLI boot racing on first
// install) serialize their identity create/load. The lock file itself
// is persistent (an empty 0600 file); the flock vanishes with the fd.
func lockDir(dir string) (func(), error) {
	// #nosec G304 -- dir is the fixed identity directory.
	f, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("identity: lock dir: %w", err)
	}
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if err == nil {
			break
		}
		if err != syscall.EINTR {
			_ = f.Close()
			return nil, fmt.Errorf("identity: flock: %w", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
