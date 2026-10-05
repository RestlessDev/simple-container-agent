// SPDX-License-Identifier: Apache-2.0

package cpkit

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// IssueOptions describes one setup code (guide §5.1). The token is 256
// bits; only its sha256 is stored server-side.
type IssueOptions struct {
	BaseURL    string            // -> "u" (HTTPS)
	TLSPin     string            // -> "p", optional "sha256:<hex>"
	Labels     map[string]string // -> "l"
	MinVersion string            // -> "v"
	TTL        time.Duration     // default 1 h (guide §5.1)
	Meta       map[string]string // server-side only (VM record id, expected public IP, cloud instance id); never in the code
}

// SetupCodes issues and consumes one-time setup codes.
type SetupCodes interface {
	// Issue creates a code valid until exp. The plaintext token exists only
	// inside the returned code; the store keeps only its sha256.
	Issue(ctx context.Context, o IssueOptions) (code string, exp time.Time, err error)
	// Consume looks the token up by sha256, marks it used ATOMICALLY and
	// returns the Issue-time options. Unknown, expired and already-used
	// tokens return the SAME error (ErrBadToken).
	Consume(ctx context.Context, token string) (IssueOptions, error)
}

// ErrBadToken is returned for unknown, expired and already-used tokens.
var ErrBadToken = errors.New("cpkit: unknown, expired or used setup token")

// DefaultSetupCodeTTL is the default code lifetime (guide §5.1).
const DefaultSetupCodeTTL = time.Hour

// NewMemorySetupCodes returns an in-memory SetupCodes for tests and the
// fake control plane. clk supplies the current time; rnd supplies the
// token bytes (crypto/rand.Reader in production).
func NewMemorySetupCodes(clk func() time.Time, rnd io.Reader) SetupCodes {
	return &memorySetupCodes{clk: clk, rnd: rnd, codes: make(map[string]*codeRecord)}
}

type codeRecord struct {
	hash      string // sha256(token) hex
	opts      IssueOptions
	expiresAt time.Time
	used      bool
}

type memorySetupCodes struct {
	clk   func() time.Time
	rnd   io.Reader
	mu    sync.Mutex
	codes map[string]*codeRecord
}

// Issue implements SetupCodes.
func (m *memorySetupCodes) Issue(ctx context.Context, o IssueOptions) (string, time.Time, error) {
	ttl := o.TTL
	if ttl == 0 {
		ttl = DefaultSetupCodeTTL
	}
	tokenBytes := make([]byte, 32) // 256 bits
	if _, err := io.ReadFull(m.rnd, tokenBytes); err != nil {
		return "", time.Time{}, err
	}
	token := base64.RawURLEncoding.EncodeToString(tokenBytes)
	exp := m.clk().Add(ttl)

	code, err := apitypes.EncodeSetupCode(apitypes.SetupCode{
		URL:        o.BaseURL,
		Token:      token,
		Pin:        o.TLSPin,
		Labels:     o.Labels,
		MinVersion: o.MinVersion,
	})
	if err != nil {
		return "", time.Time{}, err
	}

	sum := sha256.Sum256([]byte(token))
	m.mu.Lock()
	defer m.mu.Unlock()
	m.codes[hex.EncodeToString(sum[:])] = &codeRecord{
		hash:      hex.EncodeToString(sum[:]),
		opts:      o,
		expiresAt: exp,
	}
	return code, exp, nil
}

// Consume implements SetupCodes.
func (m *memorySetupCodes) Consume(ctx context.Context, token string) (IssueOptions, error) {
	sum := sha256.Sum256([]byte(token))
	hash := hex.EncodeToString(sum[:])
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.codes[hash]
	if !ok {
		return IssueOptions{}, ErrBadToken
	}
	if rec.used || !m.clk().Before(rec.expiresAt) {
		return IssueOptions{}, ErrBadToken
	}
	rec.used = true
	return rec.opts, nil
}

// Snapshot returns a copy of the store for persistence (used by fakecp).
// The plaintext tokens are never present, only their sha256 hashes.
func (m *memorySetupCodes) Snapshot() map[string]codeRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]codeRecord, len(m.codes))
	for k, v := range m.codes {
		cp := *v
		out[k] = cp
	}
	return out
}

// Restore replaces the store contents (used by fakecp).
func (m *memorySetupCodes) Restore(records map[string]codeRecord) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.codes = make(map[string]*codeRecord, len(records))
	for k, v := range records {
		cp := v
		m.codes[k] = &cp
	}
}

var _ = rand.Reader
