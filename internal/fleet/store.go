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
func (s *Store) Bundle(ctx context.Context) ([]byte, bool, error) { return s.get(ctx, kvBundle) }

// Previous returns the previous bundle's raw bytes, or (nil, false).
func (s *Store) Previous(ctx context.Context) ([]byte, bool, error) { return s.get(ctx, kvPrevious) }

// get returns a stored bundle; an empty value means none.
func (s *Store) get(ctx context.Context, key string) ([]byte, bool, error) {
	b, err := s.st.KVGet(ctx, key)
	if errors.Is(err, state.ErrNotFound) || err == nil && len(b) == 0 {
		return nil, false, nil
	}
	return b, err == nil, err
}

// Commit moves the current bundle to previous and stores the new bundle
// and generation. The generation comes last, so that a bundle whose commit
// was interrupted is fetched and applied again.
func (s *Store) Commit(ctx context.Context, raw []byte, generation int64) error {
	cur, _, err := s.Bundle(ctx)
	if err != nil {
		return err
	}
	return s.put(ctx, cur, raw, generation)
}

// put stores both bundles, nil for none, and the generation.
func (s *Store) put(ctx context.Context, previous, bundle []byte, generation int64) error {
	for _, kv := range []struct {
		key string
		val []byte
	}{{kvPrevious, previous}, {kvBundle, bundle}, {kvGeneration, strconv.AppendInt(nil, generation, 10)}} {
		if kv.val == nil {
			kv.val = []byte{} // the kv table takes no NULL
		}
		if err := s.st.KVPut(ctx, kv.key, kv.val); err != nil {
			return err
		}
	}
	return nil
}

// RestorePrevious rolls back to the previous bundle (firewall apply
// failure, guide §17.4 rail 8): the previous bundle becomes the applied
// one and the failed bundle is dropped. Without a previous bundle none is
// applied afterwards.
func (s *Store) RestorePrevious(ctx context.Context) error {
	prev, ok, err := s.Previous(ctx)
	if err != nil {
		return err
	}
	if !ok {
		return s.put(ctx, nil, nil, 0)
	}
	prevBundle, err := apitypes.ParseSignedBundle(prev)
	if err != nil {
		return err
	}
	return s.put(ctx, nil, prev, prevBundle.Generation)
}
