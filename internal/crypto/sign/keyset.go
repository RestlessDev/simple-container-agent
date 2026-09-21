// SPDX-License-Identifier: Apache-2.0

package sign

import (
	"bytes"
	"crypto/ed25519"
	"sync/atomic"
)

// PinnedKey is one control-plane signing key the agent trusts (guide §7.1,
// §17.1): an id, the Ed25519 public key, and a role.
type PinnedKey struct {
	ID   string
	Pub  ed25519.PublicKey
	Role Role
}

// KeySet is a concurrency-safe set of pinned keys backed by an atomic
// pointer to an immutable map: Replace swaps the whole map, so concurrent
// readers always see a consistent snapshot.
type KeySet struct {
	keys atomic.Pointer[map[string]PinnedKey]
}

// NewKeySet returns a KeySet holding keys.
func NewKeySet(keys ...PinnedKey) *KeySet {
	k := &KeySet{}
	k.Replace(keys)
	return k
}

// Replace atomically swaps the key set.
func (k *KeySet) Replace(keys []PinnedKey) {
	m := make(map[string]PinnedKey, len(keys))
	for _, pk := range keys {
		m[pk.ID] = pk
	}
	k.keys.Store(&m)
}

// Lookup returns the pinned key with the given id.
func (k *KeySet) Lookup(id string) (PinnedKey, bool) {
	m := k.keys.Load()
	pk, ok := (*m)[id]
	return pk, ok
}

// ContainsPub returns the pinned key whose public key equals pub.
func (k *KeySet) ContainsPub(pub ed25519.PublicKey) (PinnedKey, bool) {
	m := k.keys.Load()
	for _, pk := range *m {
		if bytes.Equal(pk.Pub, pub) {
			return pk, true
		}
	}
	return PinnedKey{}, false
}
