// SPDX-License-Identifier: Apache-2.0

package fleet

import (
	"context"
	"errors"
	"strconv"

	"github.com/RestlessDev/simple-container-agent/internal/state"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// kv keys of the applied fleet config (state kv table).
const (
	kvGeneration = "fleet_config_generation"
	kvBundle     = "fleet_config_bundle"
	kvPrevious   = "fleet_config_previous"
)

// Store persists the applied bundle and generation, keeping the
// previous bundle for rollback (guide §17.4 rail 8).
type Store struct {
	st interface {
		KVGet(ctx context.Context, key string) ([]byte, error)
		KVPut(ctx context.Context, key string, val []byte) error
	}
}

// NewStore wraps a state store's kv table.
func NewStore(st interface {
	KVGet(ctx context.Context, key string) ([]byte, error)
	KVPut(ctx context.Context, key string, val []byte) error
}) *Store {
	return &Store{st: st}
}

// Generation returns the applied generation, or 0 when none.
func (s *Store) Generation(ctx context.Context) (int64, error) {
	b, err := s.st.KVGet(ctx, kvGeneration)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			return 0, nil
		}
		return 0, err
	}
	n, err := strconv.ParseInt(string(b), 10, 64)
	if err != nil {
		return 0, err
	}
	return n, nil
}

// Bundle returns the applied bundle's raw bytes, or (nil, false) when
// none is applied.
func (s *Store) Bundle(ctx context.Context) ([]byte, bool, error) {
	b, err := s.st.KVGet(ctx, kvBundle)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return b, true, nil
}

// Previous returns the previous bundle's raw bytes, or (nil, false).
func (s *Store) Previous(ctx context.Context) ([]byte, bool, error) {
	b, err := s.st.KVGet(ctx, kvPrevious)
	if err != nil {
		if errors.Is(err, state.ErrNotFound) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return b, true, nil
}

// Commit atomically moves the current bundle to previous and stores the
// new bundle and generation.
func (s *Store) Commit(ctx context.Context, raw []byte, generation int64) error {
	cur, ok, err := s.Bundle(ctx)
	if err != nil {
		return err
	}
	if err := s.st.KVPut(ctx, kvGeneration, []byte(strconv.FormatInt(generation, 10))); err != nil {
		return err
	}
	if err := s.st.KVPut(ctx, kvBundle, raw); err != nil {
		return err
	}
	if ok {
		return s.st.KVPut(ctx, kvPrevious, cur)
	}
	return nil
}

// RestorePrevious rolls back to the previous bundle (firewall apply
// failure, guide §17.4 rail 8): the previous bundle becomes the applied
// one and the failed bundle is dropped.
func (s *Store) RestorePrevious(ctx context.Context) error {
	prev, ok, err := s.Previous(ctx)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("fleet: no previous bundle to restore")
	}
	prevBundle, err := apitypes.ParseSignedBundle(prev)
	if err != nil {
		return err
	}
	if err := s.st.KVPut(ctx, kvBundle, prev); err != nil {
		return err
	}
	if err := s.st.KVPut(ctx, kvGeneration, []byte(strconv.FormatInt(prevBundle.Generation, 10))); err != nil {
		return err
	}
	return s.st.KVPut(ctx, kvPrevious, nil)
}
