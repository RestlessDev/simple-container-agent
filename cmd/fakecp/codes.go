// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
	"github.com/RestlessDev/simple-container-agent/pkg/cpkit"
)

// fileSetupCodes is a SetupCodes that persists issued codes to a JSON
// file so the `code` and `serve` subcommands share the store. Only the
// sha256 of each token is stored (guide §5.1).
type fileSetupCodes struct {
	path string
	clk  func() time.Time
	mu   sync.Mutex
	recs map[string]*fileCodeRecord
}

type fileCodeRecord struct {
	Hash      string             `json:"hash"`
	Opts      cpkit.IssueOptions `json:"opts"`
	ExpiresAt time.Time          `json:"expires_at"`
	Used      bool               `json:"used"`
	Meta      map[string]string  `json:"meta,omitempty"`
}

// newFileSetupCodes loads or creates a file-backed SetupCodes.
func newFileSetupCodes(path string, clk func() time.Time) (*fileSetupCodes, error) {
	s := &fileSetupCodes{path: path, clk: clk, recs: make(map[string]*fileCodeRecord)}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *fileSetupCodes) load() error {
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var recs map[string]*fileCodeRecord
	if err := json.Unmarshal(b, &recs); err != nil {
		return err
	}
	s.recs = recs
	return nil
}

func (s *fileSetupCodes) save() error {
	b, err := json.Marshal(s.recs)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	return writeFile0600(s.path, b)
}

// Issue implements cpkit.SetupCodes.
func (s *fileSetupCodes) Issue(_ context.Context, o cpkit.IssueOptions) (string, time.Time, error) {
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		return "", time.Time{}, err
	}
	tokenStr := base64.RawURLEncoding.EncodeToString(token)
	code, err := apitypes.EncodeSetupCode(apitypes.SetupCode{
		URL:        o.BaseURL,
		Token:      tokenStr,
		Pin:        o.TLSPin,
		Labels:     o.Labels,
		MinVersion: o.MinVersion,
	})
	if err != nil {
		return "", time.Time{}, err
	}
	hash := sha256Hex([]byte(tokenStr))
	ttl := o.TTL
	if ttl == 0 {
		ttl = cpkit.DefaultSetupCodeTTL
	}
	exp := s.clk().Add(ttl)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recs[hash] = &fileCodeRecord{Hash: hash, Opts: o, ExpiresAt: exp}
	if err := s.save(); err != nil {
		return "", time.Time{}, err
	}
	return code, exp, nil
}

// Consume implements cpkit.SetupCodes. The file is re-read first so
// codes issued by the `code` subcommand while `serve` is running are
// visible.
func (s *fileSetupCodes) Consume(_ context.Context, token string) (cpkit.IssueOptions, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return cpkit.IssueOptions{}, err
	}
	hash := sha256Hex([]byte(token))
	rec, ok := s.recs[hash]
	if !ok || rec.Used || s.clk().After(rec.ExpiresAt) {
		return cpkit.IssueOptions{}, cpkit.ErrBadToken
	}
	rec.Used = true
	if err := s.save(); err != nil {
		return cpkit.IssueOptions{}, err
	}
	return rec.Opts, nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
